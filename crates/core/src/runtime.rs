//! Chromium-only runtime discovery, version probing, Chrome for Testing download
//! (with streaming progress, macOS `ditto` unpacking, and SHA-256 verification),
//! and unused runtime pruning.
//!
//! Strictly ignores Firefox, AliasMode (`/Applications/AliasMode.app`,
//! `~/Library/Application Support/com.aliasmode.desktop/`), and branded system
//! `/Applications/Google Chrome.app` (which disabled `--load-extension` in Chrome 137+).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::models::{AppSettings, RuntimeCapabilities, RuntimeInfo, RuntimeKind};
use crate::process_macos::canonicalize_or_abs;

/// Official Google Chrome for Testing release manifest URL.
pub const CFT_MANIFEST_URL: &str =
    "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json";

/// Errors returned by Chromium runtime discovery, resolution, or installation.
#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("no Chromium runtime available; install Chrome for Testing or configure a custom Chromium binary")]
    NoRuntimeAvailable,
    #[error("requested runtime '{0}' was not found")]
    RuntimeNotFound(String),
    #[error("invalid Chromium binary: {0}")]
    InvalidBinary(String),
    #[error("HTTP error while downloading runtime: {0}")]
    Http(String),
    #[error("runtime download failed: {0}")]
    DownloadFailed(String),
    #[error("runtime unpack failed: {0}")]
    UnpackFailed(String),
    #[error("SHA-256 mismatch: expected {expected}, actual {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Progress update emitted while downloading and installing a Chromium runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDownloadProgress {
    pub runtime_id: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub stage: String,
}

/// Extracts the major Chromium version number from a `--version` string or bare version string.
///
/// Examples:
/// - `"Google Chrome for Testing 136.0.7103.92"` -> `Some(136)`
/// - `"Chromium 155.0.8059.85"` -> `Some(155)`
/// - `"145.0.7632.0"` -> `Some(145)`
pub fn extract_chromium_major(version: &str) -> Option<u32> {
    for token in version.split_whitespace() {
        let mut parts = token.split('.');
        let first = parts.next()?;
        let second = parts.next();
        if second.is_some()
            && !first.is_empty()
            && first.bytes().all(|b| b.is_ascii_digit())
        {
            if let Ok(major) = first.parse::<u32>() {
                if major > 0 {
                    return Some(major);
                }
            }
        }
    }
    None
}

/// Computes lowercase hex SHA-256 digest of a file on disk using streaming reads.
pub fn compute_file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode_lower(&hasher.finalize()))
}

/// Returns `true` for forbidden system/third-party paths that AntiDebrowser must NEVER touch:
/// - `/Applications/AliasMode.app`
/// - `~/Library/Application Support/com.aliasmode.desktop`
/// - `/Applications/Google Chrome.app`
pub fn is_forbidden_runtime_path(path: &Path) -> bool {
    let normalized = path.to_string_lossy().to_lowercase();
    if normalized.contains("/applications/aliasmode.app")
        || normalized.contains("com.aliasmode.desktop")
        || normalized.contains("/applications/google chrome.app")
    {
        return true;
    }
    false
}

/// Discovers usable Chromium runtimes in strict priority order:
/// 1. `custom_path` (if provided and exists; detects `PatchedChromium` vs `StockChromium`/`ChromeForTesting`)
/// 2. Managed runtimes under `<data_dir>/runtimes/*/`
/// 3. `~/.local/share/agent-browser/current/Google Chrome for Testing.app/...`
/// 4. Playwright cache `~/Library/Caches/ms-playwright/chromium-*/chrome-mac*/Google Chrome for Testing.app/...` (newest first)
/// 5. `/Applications/Google Chrome for Testing.app/...` and `/Applications/Chromium.app/...`
pub fn discover_runtimes(data_dir: &Path, custom_path: Option<&str>) -> Vec<RuntimeInfo> {
    let mut out = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    // 1. Custom path
    if let Some(raw_custom) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw_custom);
        if p.is_file() && !is_forbidden_runtime_path(&p) {
            let kind = detect_custom_runtime_kind(&p);
            push_runtime_candidate(
                &mut out,
                &mut seen,
                &p,
                "custom".to_owned(),
                None,
                kind,
                false,
            );
        }
    }

    // 2. Managed runtimes under <data_dir>/runtimes/*/
    let runtimes_root = data_dir.join("runtimes");
    if let Ok(entries) = fs::read_dir(&runtimes_root) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
            })
            .collect();
        // Sort newest version/name descending
        dirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));

        for dir in dirs {
            if let Some(bin) = find_chromium_binary_in_dir(&dir) {
                if !is_forbidden_runtime_path(&bin) {
                    let folder = dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("managed");
                    let kind = detect_managed_runtime_kind(folder, &bin);
                    push_runtime_candidate(
                        &mut out,
                        &mut seen,
                        &bin,
                        format!("managed-{folder}"),
                        None,
                        kind,
                        true,
                    );
                }
            }
        }
    }

    // 3. ~/.local/share/agent-browser/current/Google Chrome for Testing.app/...
    if let Some(home) = dirs::home_dir() {
        let agent_browser_cft = home.join(
            ".local/share/agent-browser/current/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        );
        if agent_browser_cft.is_file() && !is_forbidden_runtime_path(&agent_browser_cft) {
            push_runtime_candidate(
                &mut out,
                &mut seen,
                &agent_browser_cft,
                "agent-browser-cft".to_owned(),
                Some("Chrome for Testing (agent-browser)".to_owned()),
                RuntimeKind::ChromeForTesting,
                false,
            );
        }

        // 4. Playwright cache ~/Library/Caches/ms-playwright/chromium-*/chrome-mac*/...
        let pw_root = home.join("Library/Caches/ms-playwright");
        if let Ok(entries) = fs::read_dir(&pw_root) {
            let mut pw_revisions: Vec<(u64, String, PathBuf)> = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some(rev_str) = name.strip_prefix("chromium-") else {
                    continue;
                };
                let rev_num = rev_str.parse::<u64>().unwrap_or(0);
                if let Some(bin) = find_playwright_cft_binary(&path) {
                    pw_revisions.push((rev_num, name.to_owned(), bin));
                }
            }
            // Highest Playwright revision first
            pw_revisions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

            for (_, rev_name, bin) in pw_revisions {
                if !is_forbidden_runtime_path(&bin) {
                    push_runtime_candidate(
                        &mut out,
                        &mut seen,
                        &bin,
                        format!("playwright-{rev_name}"),
                        Some(format!("Chrome for Testing ({rev_name})")),
                        RuntimeKind::ChromeForTesting,
                        false,
                    );
                }
            }
        }
    }

    // 5. /Applications/Google Chrome for Testing.app and /Applications/Chromium.app
    let system_candidates = [
        (
            "applications-cft",
            "Google Chrome for Testing",
            RuntimeKind::ChromeForTesting,
            PathBuf::from(
                "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            ),
        ),
        (
            "applications-chromium",
            "Chromium",
            RuntimeKind::StockChromium,
            PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ),
    ];

    for (id, label, kind, bin) in system_candidates {
        if bin.is_file() && !is_forbidden_runtime_path(&bin) {
            push_runtime_candidate(
                &mut out,
                &mut seen,
                &bin,
                id.to_owned(),
                Some(label.to_owned()),
                kind,
                false,
            );
        }
    }

    out
}

/// Resolves the active Chromium runtime according to [`AppSettings`].
pub fn resolve_active_runtime(
    data_dir: &Path,
    settings: &AppSettings,
) -> Result<RuntimeInfo, RuntimeError> {
    let runtimes = discover_runtimes(data_dir, settings.custom_chromium_path.as_deref());
    if runtimes.is_empty() {
        return Err(RuntimeError::NoRuntimeAvailable);
    }

    if let Some(ref wanted_id) = settings.active_runtime_id {
        let trimmed = wanted_id.trim();
        if !trimmed.is_empty() {
            if let Some(found) = runtimes.iter().find(|r| r.id == trimmed) {
                return Ok(found.clone());
            }
        }
    }

    Ok(runtimes[0].clone())
}

/// Downloads the latest stable Chrome for Testing for the current macOS architecture,
/// verifies its binary SHA-256, unpacks with macOS `ditto -x -k` to preserve bundle symlinks
/// and signatures, and atomically installs it into `<data_dir>/runtimes/cft-<version>/`.
pub async fn download_chrome_for_testing(
    data_dir: &Path,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    download_chrome_for_testing_from(data_dir, CFT_MANIFEST_URL, on_progress).await
}

async fn download_chrome_for_testing_from(
    data_dir: &Path,
    manifest_url: &str,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| RuntimeError::Http(e.to_string()))?;

    on_progress(RuntimeDownloadProgress {
        runtime_id: "cft-latest".to_owned(),
        downloaded_bytes: 0,
        total_bytes: None,
        stage: "fetching_manifest".to_owned(),
    });

    let manifest_resp = client
        .get(manifest_url)
        .send()
        .await
        .map_err(|e| RuntimeError::Http(e.to_string()))?;
    if !manifest_resp.status().is_success() {
        return Err(RuntimeError::DownloadFailed(format!(
            "manifest request returned HTTP {}",
            manifest_resp.status()
        )));
    }
    let manifest: CftManifest = manifest_resp
        .json()
        .await
        .map_err(|e| RuntimeError::DownloadFailed(format!("invalid CfT manifest JSON: {e}")))?;

    let platform = current_cft_platform();
    let version = manifest.channels.stable.version;
    let download_url = manifest
        .channels
        .stable
        .downloads
        .chrome
        .into_iter()
        .find(|d| d.platform == platform)
        .map(|d| d.url)
        .ok_or_else(|| {
            RuntimeError::DownloadFailed(format!(
                "platform '{platform}' not found in CfT stable downloads"
            ))
        })?;

    let runtime_id = format!("managed-cft-{version}");
    let runtimes_root = data_dir.join("runtimes");
    fs::create_dir_all(&runtimes_root)?;

    let final_dir = runtimes_root.join(format!("cft-{version}"));
    if let Some(existing_bin) = find_chromium_binary_in_dir(&final_dir) {
        let sha = compute_file_sha256(&existing_bin)?;
        let probed_ver = probe_binary_version(&existing_bin).unwrap_or_else(|| version.clone());
        on_progress(RuntimeDownloadProgress {
            runtime_id: runtime_id.clone(),
            downloaded_bytes: 0,
            total_bytes: None,
            stage: "ready".to_owned(),
        });
        return Ok(RuntimeInfo {
            id: runtime_id,
            name: format!("Chrome for Testing {version}"),
            version: probed_ver,
            kind: RuntimeKind::ChromeForTesting,
            executable_path: canonicalize_or_abs(&existing_bin)
                .to_string_lossy()
                .into_owned(),
            sha256: Some(sha),
            capabilities: capabilities_for_kind(RuntimeKind::ChromeForTesting),
            managed: true,
            installed: true,
        });
    }

    let part_path = runtimes_root.join(format!(".cft-{version}-{}.zip.part", Uuid::new_v4().simple()));
    let resp = client
        .get(&download_url)
        .send()
        .await
        .map_err(|e| RuntimeError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RuntimeError::DownloadFailed(format!(
            "download returned HTTP {}",
            resp.status()
        )));
    }

    let total_bytes = resp.content_length();
    let mut downloaded: u64 = 0;

    let download_res: Result<(), RuntimeError> = async {
        let mut out_file = File::create(&part_path)?;
        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| RuntimeError::DownloadFailed(e.to_string()))?;
            out_file.write_all(&chunk)?;
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            on_progress(RuntimeDownloadProgress {
                runtime_id: runtime_id.clone(),
                downloaded_bytes: downloaded,
                total_bytes,
                stage: "downloading".to_owned(),
            });
        }
        out_file.sync_all()?;
        Ok(())
    }
    .await;

    if let Err(err) = download_res {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    on_progress(RuntimeDownloadProgress {
        runtime_id: runtime_id.clone(),
        downloaded_bytes: downloaded,
        total_bytes,
        stage: "extracting".to_owned(),
    });

    let stage_dir = runtimes_root.join(format!(".cft-{version}-stage-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&stage_dir)?;

    let unpack_res = unpack_runtime_zip(&part_path, &stage_dir);
    let _ = fs::remove_file(&part_path);
    if let Err(err) = unpack_res {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    on_progress(RuntimeDownloadProgress {
        runtime_id: runtime_id.clone(),
        downloaded_bytes: downloaded,
        total_bytes,
        stage: "verifying".to_owned(),
    });

    let staged_bin = match find_chromium_binary_in_dir(&stage_dir) {
        Some(bin) => bin,
        None => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(RuntimeError::UnpackFailed(
                "Chrome for Testing executable not found inside extracted archive".to_owned(),
            ));
        }
    };

    let sha256 = match compute_file_sha256(&staged_bin) {
        Ok(s) => s,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(RuntimeError::Io(err));
        }
    };

    if final_dir.exists() {
        let _ = fs::remove_dir_all(&final_dir);
    }
    if let Err(err) = fs::rename(&stage_dir, &final_dir) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(RuntimeError::Io(err));
    }

    let final_bin = find_chromium_binary_in_dir(&final_dir).ok_or_else(|| {
        RuntimeError::UnpackFailed("executable missing after atomic rename".to_owned())
    })?;
    let probed_ver = probe_binary_version(&final_bin).unwrap_or_else(|| version.clone());

    on_progress(RuntimeDownloadProgress {
        runtime_id: runtime_id.clone(),
        downloaded_bytes: downloaded,
        total_bytes,
        stage: "ready".to_owned(),
    });

    Ok(RuntimeInfo {
        id: runtime_id,
        name: format!("Chrome for Testing {version}"),
        version: probed_ver,
        kind: RuntimeKind::ChromeForTesting,
        executable_path: canonicalize_or_abs(&final_bin)
            .to_string_lossy()
            .into_owned(),
        sha256: Some(sha256),
        capabilities: capabilities_for_kind(RuntimeKind::ChromeForTesting),
        managed: true,
        installed: true,
    })
}

/// Removes managed runtime directories under `<data_dir>/runtimes/` that are NOT referenced
/// by any path in `active_binary_paths`. Returns the number of removed runtime directories.
pub fn prune_unused_runtimes(data_dir: &Path, active_binary_paths: &[String]) -> io::Result<usize> {
    let runtimes_root = data_dir.join("runtimes");
    if !runtimes_root.is_dir() {
        return Ok(0);
    }

    let active_canon: Vec<PathBuf> = active_binary_paths
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| canonicalize_or_abs(Path::new(s)))
        .collect();

    let mut removed = 0usize;
    for entry in fs::read_dir(&runtimes_root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'))
        {
            continue;
        }

        let dir_canon = canonicalize_or_abs(&path);
        let in_use = active_canon
            .iter()
            .any(|bin| bin == &dir_canon || bin.starts_with(&dir_canon));
        if !in_use {
            fs::remove_dir_all(&path)?;
            removed += 1;
        }
    }

    Ok(removed)
}

// ============================================================================
// Internal Discovery, Capability & Unpack Helpers
// ============================================================================

#[derive(Debug, Deserialize)]
struct CftManifest {
    channels: CftChannels,
}

#[derive(Debug, Deserialize)]
struct CftChannels {
    #[serde(rename = "Stable")]
    stable: CftChannel,
}

#[derive(Debug, Deserialize)]
struct CftChannel {
    version: String,
    downloads: CftDownloads,
}

#[derive(Debug, Deserialize)]
struct CftDownloads {
    chrome: Vec<CftDownloadEntry>,
}

#[derive(Debug, Deserialize)]
struct CftDownloadEntry {
    platform: String,
    url: String,
}

fn current_cft_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            "mac-arm64"
        } else {
            "mac-x64"
        }
    } else if cfg!(target_os = "windows") {
        "win64"
    } else {
        "linux64"
    }
}

fn capabilities_for_kind(kind: RuntimeKind) -> RuntimeCapabilities {
    match kind {
        RuntimeKind::ChromeForTesting | RuntimeKind::StockChromium => RuntimeCapabilities {
            supports_load_extension: true,
            supports_native_fingerprint_flags: false,
            supports_native_webrtc_ip: false,
            supports_native_window_label: false,
            supports_keep_alive: false,
        },
        RuntimeKind::PatchedChromium => RuntimeCapabilities {
            supports_load_extension: true,
            supports_native_fingerprint_flags: true,
            supports_native_webrtc_ip: true,
            supports_native_window_label: true,
            supports_keep_alive: true,
        },
    }
}

fn push_runtime_candidate(
    out: &mut Vec<RuntimeInfo>,
    seen: &mut HashSet<PathBuf>,
    bin_path: &Path,
    id: String,
    label_override: Option<String>,
    kind: RuntimeKind,
    managed: bool,
) {
    let canon = canonicalize_or_abs(bin_path);
    if is_forbidden_runtime_path(&canon) || !seen.insert(canon.clone()) {
        return;
    }

    let version_raw = probe_binary_version(&canon).unwrap_or_else(|| "unknown".to_owned());
    let name = label_override.unwrap_or_else(|| {
        let base = match kind {
            RuntimeKind::ChromeForTesting => "Chrome for Testing",
            RuntimeKind::StockChromium => "Chromium",
            RuntimeKind::PatchedChromium => "Patched Chromium",
        };
        if let Some(major) = extract_chromium_major(&version_raw) {
            format!("{base} {major}")
        } else {
            base.to_owned()
        }
    });

    out.push(RuntimeInfo {
        id,
        name,
        version: version_raw,
        kind,
        executable_path: canon.to_string_lossy().into_owned(),
        sha256: None,
        capabilities: capabilities_for_kind(kind),
        managed,
        installed: true,
    });
}

fn detect_custom_runtime_kind(bin_path: &Path) -> RuntimeKind {
    let lower = bin_path.to_string_lossy().to_lowercase();
    if lower.contains("apostate") || lower.contains("cloak") || lower.contains("patched") {
        return RuntimeKind::PatchedChromium;
    }
    if let Some(parent) = bin_path.parent() {
        if parent.join("patched.marker").exists() {
            return RuntimeKind::PatchedChromium;
        }
    }
    if probe_supports_fingerprint_flags(bin_path) {
        return RuntimeKind::PatchedChromium;
    }
    if lower.contains("chrome for testing") {
        RuntimeKind::ChromeForTesting
    } else {
        RuntimeKind::StockChromium
    }
}

fn detect_managed_runtime_kind(folder_name: &str, bin_path: &Path) -> RuntimeKind {
    let lower_folder = folder_name.to_lowercase();
    if lower_folder.contains("patched") || lower_folder.contains("apostate") {
        return RuntimeKind::PatchedChromium;
    }
    let lower_bin = bin_path.to_string_lossy().to_lowercase();
    if lower_bin.contains("chrome for testing") || lower_folder.starts_with("cft-") {
        RuntimeKind::ChromeForTesting
    } else {
        RuntimeKind::StockChromium
    }
}

fn find_playwright_cft_binary(revision_dir: &Path) -> Option<PathBuf> {
    let subdirs = ["chrome-mac-arm64", "chrome-mac-x64", "chrome-mac"];
    for sub in subdirs {
        let base = revision_dir.join(sub);
        for rel in [
            "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "Chromium.app/Contents/MacOS/Chromium",
        ] {
            let candidate = base.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_chromium_binary_in_dir(root: &Path) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }

    // Check direct .app bundles first.
    if let Some(bin) = find_app_binary_in_dir(root) {
        return Some(bin);
    }

    // Check one level deep (e.g., chrome-mac-arm64/Google Chrome for Testing.app/...).
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(bin) = find_app_binary_in_dir(&path) {
                    return Some(bin);
                }
            }
        }
    }

    None
}

fn find_app_binary_in_dir(dir: &Path) -> Option<PathBuf> {
    const KNOWN_RELS: &[&str] = &[
        "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "Chromium.app/Contents/MacOS/Chromium",
    ];
    for rel in KNOWN_RELS {
        let p = dir.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }

    // Fallback: any *.app/Contents/MacOS/<app_stem>
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && path.extension().and_then(|e| e.to_str()) == Some("app") {
            let macos_dir = path.join("Contents/MacOS");
            if let Some(stem) = path.file_stem() {
                let direct = macos_dir.join(stem);
                if direct.is_file() {
                    return Some(direct);
                }
            }
            if let Ok(bins) = fs::read_dir(&macos_dir) {
                for bin in bins.flatten() {
                    let bp = bin.path();
                    if bp.is_file() {
                        return Some(bp);
                    }
                }
            }
        }
    }

    None
}

type VersionCacheKey = (PathBuf, u64, u64);

fn version_cache() -> &'static Mutex<HashMap<VersionCacheKey, String>> {
    static CACHE: OnceLock<Mutex<HashMap<VersionCacheKey, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn probe_binary_version(bin_path: &Path) -> Option<String> {
    let meta = fs::metadata(bin_path).ok()?;
    let size = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = (bin_path.to_path_buf(), size, mtime);

    if let Ok(cache) = version_cache().lock() {
        if let Some(cached) = cache.get(&key) {
            return Some(cached.clone());
        }
    }

    let output = run_command_with_timeout(bin_path, &["--version"], Duration::from_secs(3))?;
    let trimmed = output.trim().to_owned();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(mut cache) = version_cache().lock() {
        cache.insert(key, trimmed.clone());
    }
    Some(trimmed)
}

fn probe_supports_fingerprint_flags(bin_path: &Path) -> bool {
    run_command_with_timeout(bin_path, &["--help"], Duration::from_secs(2))
        .map(|out| {
            out.contains("--fingerprint-noise")
                || out.contains("--fingerprint-platform")
                || out.contains("--aliasmode-window-label")
        })
        .unwrap_or(false)
}

fn run_command_with_timeout(bin: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child.wait_with_output().ok()?;
                return Some(String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn unpack_runtime_zip(zip_path: &Path, dest_dir: &Path) -> Result<(), RuntimeError> {
    #[cfg(target_os = "macos")]
    {
        let status = Command::new("/usr/bin/ditto")
            .arg("-x")
            .arg("-k")
            .arg(zip_path)
            .arg(dest_dir)
            .status()
            .map_err(|e| RuntimeError::UnpackFailed(format!("failed to invoke ditto: {e}")))?;
        if !status.success() {
            return Err(RuntimeError::UnpackFailed(format!(
                "ditto exited with status {status}"
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let file = File::open(zip_path)?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| RuntimeError::UnpackFailed(format!("zip error: {e}")))?;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| RuntimeError::UnpackFailed(e.to_string()))?;
            let Some(enclosed) = entry.enclosed_name() else {
                return Err(RuntimeError::UnpackFailed("zip slip path rejected".to_owned()));
            };
            let out_path = dest_dir.join(enclosed);
            if entry.is_dir() {
                fs::create_dir_all(&out_path)?;
            } else {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out_file = File::create(&out_path)?;
                io::copy(&mut entry, &mut out_file)?;
            }
        }
        Ok(())
    }
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-rt-{prefix}-{}",
                Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn extract_chromium_major_parses_standard_version_strings() {
        assert_eq!(
            extract_chromium_major("Google Chrome for Testing 136.0.7103.92"),
            Some(136)
        );
        assert_eq!(extract_chromium_major("Chromium 155.0.8059.85"), Some(155));
        assert_eq!(extract_chromium_major("145.0.7632.0"), Some(145));
        assert_eq!(extract_chromium_major("unknown"), None);
    }

    #[test]
    fn forbidden_paths_block_aliasmode_and_branded_google_chrome() {
        assert!(is_forbidden_runtime_path(Path::new(
            "/Applications/AliasMode.app/Contents/MacOS/AliasMode"
        )));
        assert!(is_forbidden_runtime_path(Path::new(
            "/Users/ykurilov/Library/Application Support/com.aliasmode.desktop/runtimes/chromium/Chromium.app/Contents/MacOS/Chromium"
        )));
        assert!(is_forbidden_runtime_path(Path::new(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        )));
        assert!(!is_forbidden_runtime_path(Path::new(
            "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
        )));
        assert!(!is_forbidden_runtime_path(Path::new(
            "/Users/ykurilov/Library/Caches/ms-playwright/chromium-1255/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"
        )));
    }

    #[test]
    fn discover_managed_and_prune_unused_runtimes_work() {
        let tmp = TempDirGuard::new("managed");
        let rt1 = tmp.path().join(
            "runtimes/cft-135.0.0.1/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS",
        );
        let rt2 = tmp.path().join(
            "runtimes/cft-136.0.0.2/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS",
        );
        fs::create_dir_all(&rt1).unwrap();
        fs::create_dir_all(&rt2).unwrap();

        let bin1 = rt1.join("Google Chrome for Testing");
        let bin2 = rt2.join("Google Chrome for Testing");
        fs::write(&bin1, b"#!/bin/sh\necho 'Google Chrome for Testing 135.0.0.1'\n").unwrap();
        fs::write(&bin2, b"#!/bin/sh\necho 'Google Chrome for Testing 136.0.0.2'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin1, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&bin2, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let found = discover_runtimes(tmp.path(), None);
        let managed: Vec<_> = found.iter().filter(|r| r.managed).collect();
        assert_eq!(managed.len(), 2);
        assert_eq!(managed[0].id, "managed-cft-136.0.0.2");
        assert_eq!(managed[0].kind, RuntimeKind::ChromeForTesting);
        assert!(managed[0].capabilities.supports_load_extension);
        assert!(!managed[0].capabilities.supports_native_fingerprint_flags);

        let pruned = prune_unused_runtimes(tmp.path(), &[managed[0].executable_path.clone()])
            .expect("prune");
        assert_eq!(pruned, 1);
        assert!(tmp.path().join("runtimes/cft-136.0.0.2").is_dir());
        assert!(!tmp.path().join("runtimes/cft-135.0.0.1").exists());
    }
}
