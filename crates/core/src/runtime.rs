//! Chromium-only runtime discovery, version probing, Patched Chromium 155 & Chrome for Testing
//! downloads (streaming progress, macOS `ditto` unpacking, SHA-256 verification), and pruning.
//! Strictly excludes AliasMode and branded `/Applications/Google Chrome.app`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::models::{AppSettings, RuntimeCapabilities, RuntimeInfo, RuntimeKind};
use crate::process_macos::canonicalize_or_abs;

pub const CFT_MANIFEST_URL: &str =
    "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json";
pub const PATCHED_CHROMIUM_VERSION: &str = "155.0.8059.85";
pub const PATCHED_CHROMIUM_DIR_NAME: &str = "patched-chromium-155.0.8059.85";
pub const PATCHED_CHROMIUM_DOWNLOAD_URL: &str =
    "https://github.com/aliasmode/aliasmode-chromium/releases/download/v155.0.8059.85-aliasmode.5/aliasmode-chromium-155.0.8059.85-macos-arm64.zip";
pub const PATCHED_CHROMIUM_ARCHIVE_SHA256: &str =
    "5723d95c1d13e5efa6eba581ff799472cb9f4042a6a46961f43ba7eac7f78084";
pub const PATCHED_CHROMIUM_ARCHIVE_SIZE: u64 = 159_506_881;
pub const PATCHED_CHROMIUM_ARCHIVE_ROOT: &str = "aliasmode-chromium-155.0.8059.85-macos-arm64";
pub const PATCHED_CHROMIUM_EXECUTABLE_REL: &str = "Chromium.app/Contents/MacOS/Chromium";
pub const PATCHED_CHROMIUM_EXECUTABLE_SHA256: &str =
    "cb03f4622ea0dbbcb4fc0a5b8a2a3d63ed2e59f427230d4dcb6d494fdabf1744";
pub const PATCHED_CHROMIUM_DISPLAY_NAME: &str = "Patched Chromium 155 (C++ антидетект)";

const KNOWN_APP_RELS: &[&str] = &[
    "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    "Chromium.app/Contents/MacOS/Chromium",
];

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDownloadProgress {
    pub runtime_id: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub stage: String,
}

/// Extracts the major Chromium version number from a `--version` or bare version string.
pub fn extract_chromium_major(version: &str) -> Option<u32> {
    version.split_whitespace().find_map(|tok| {
        let mut parts = tok.split('.');
        let first = parts.next()?;
        parts.next()?;
        (!first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()))
            .then(|| first.parse::<u32>().ok().filter(|&m| m > 0))
            .flatten()
    })
}

/// Computes lowercase hex SHA-256 digest of a file on disk using streaming reads.
pub fn compute_file_sha256(path: &Path) -> io::Result<String> {
    let (mut file, mut hasher, mut buf) = (File::open(path)?, Sha256::new(), [0u8; 64 * 1024]);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    let mut out = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Returns `true` for forbidden paths (AliasMode and branded `/Applications/Google Chrome.app`).
pub fn is_forbidden_runtime_path(path: &Path) -> bool {
    let n = path.to_string_lossy().to_lowercase();
    n.contains("/applications/aliasmode.app")
        || n.contains("com.aliasmode.desktop")
        || n.contains("/applications/google chrome.app")
}

/// Discovers usable Chromium runtimes, prioritizing `PatchedChromium` above `ChromeForTesting` and `StockChromium`.
pub fn discover_runtimes(data_dir: &Path, custom_path: Option<&str>) -> Vec<RuntimeInfo> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());

    // 1. Custom path
    if let Some(p) = custom_path.map(str::trim).filter(|s| !s.is_empty()).and_then(|s| resolve_custom_runtime_binary(Path::new(s))) {
        let kind = detect_custom_runtime_kind(&p);
        push_candidate(&mut out, &mut seen, &p, "custom".into(), None, kind, false);
    }

    // 2. Managed runtimes under <data_dir>/runtimes/*/
    if let Ok(entries) = fs::read_dir(data_dir.join("runtimes")) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && !p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')))
            .collect();
        dirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
        for dir in dirs {
            if let Some(bin) = find_chromium_binary_in_dir(&dir) {
                let folder = dir.file_name().and_then(|n| n.to_str()).unwrap_or("managed");
                let kind = detect_managed_runtime_kind(folder, &bin);
                let label = (kind == RuntimeKind::PatchedChromium).then(|| {
                    patched_display_name(folder.strip_prefix("patched-chromium-").unwrap_or(folder), probe_binary_version(&bin).as_deref())
                });
                push_candidate(&mut out, &mut seen, &bin, format!("managed-{folder}"), label, kind, true);
            }
        }
    }

    // 3. agent-browser & 4. Playwright cache
    if let Some(home) = dirs::home_dir() {
        let ab = home.join(".local/share/agent-browser/current").join(KNOWN_APP_RELS[0]);
        if ab.is_file() {
            push_candidate(&mut out, &mut seen, &ab, "agent-browser-cft".into(), Some("Chrome for Testing (agent-browser)".into()), RuntimeKind::ChromeForTesting, false);
        }
        if let Ok(entries) = fs::read_dir(home.join("Library/Caches/ms-playwright")) {
            let mut revs: Vec<(u64, String, PathBuf)> = entries
                .flatten()
                .filter_map(|e| {
                    let path = e.path();
                    let name = path.is_dir().then(|| path.file_name()?.to_str().map(str::to_owned))??;
                    let rev = name.strip_prefix("chromium-")?.parse::<u64>().unwrap_or(0);
                    let bin = ["chrome-mac-arm64", "chrome-mac-x64", "chrome-mac"]
                        .iter()
                        .find_map(|sub| find_known_app_in(&path.join(sub)))?;
                    Some((rev, name, bin))
                })
                .collect();
            revs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            for (_, name, bin) in revs {
                push_candidate(&mut out, &mut seen, &bin, format!("playwright-{name}"), Some(format!("Chrome for Testing ({name})")), RuntimeKind::ChromeForTesting, false);
            }
        }
    }

    // 5. /Applications CfT and Stock Chromium
    for (id, label, kind, rel) in [
        ("applications-cft", "Google Chrome for Testing", RuntimeKind::ChromeForTesting, KNOWN_APP_RELS[0]),
        ("applications-chromium", "Chromium", RuntimeKind::StockChromium, KNOWN_APP_RELS[1]),
    ] {
        let bin = Path::new("/Applications").join(rel);
        if bin.is_file() {
            push_candidate(&mut out, &mut seen, &bin, id.into(), Some(label.into()), kind, false);
        }
    }

    out.sort_by_key(|r| match r.kind {
        RuntimeKind::PatchedChromium => 0u8,
        RuntimeKind::ChromeForTesting => 1,
        RuntimeKind::StockChromium => 2,
    });
    out
}

pub fn resolve_active_runtime(data_dir: &Path, settings: &AppSettings) -> Result<RuntimeInfo, RuntimeError> {
    let runtimes = discover_runtimes(data_dir, settings.custom_chromium_path.as_deref());
    if runtimes.is_empty() {
        return Err(RuntimeError::NoRuntimeAvailable);
    }
    if let Some(wanted) = settings.active_runtime_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = runtimes.iter().find(|r| r.id == wanted) {
            return Ok(found.clone());
        }
    }
    Ok(runtimes[0].clone())
}

struct RuntimeInstallSpec<'a> {
    url: &'a str,
    dir_name: &'a str,
    version: &'a str,
    kind: RuntimeKind,
    expected_archive_sha: Option<&'a str>,
    expected_archive_size: Option<u64>,
    archive_root: Option<&'a str>,
    executable_rel: Option<&'a str>,
    expected_exec_sha: Option<&'a str>,
    throttle_progress: bool,
}

async fn install_runtime_archive(
    data_dir: &Path,
    spec: RuntimeInstallSpec<'_>,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    let runtime_id = format!("managed-{}", spec.dir_name);
    let runtimes_root = data_dir.join("runtimes");
    fs::create_dir_all(&runtimes_root)?;
    let final_dir = runtimes_root.join(spec.dir_name);
    let emit = |stage: &str, dl: u64, tot: Option<u64>| {
        on_progress(RuntimeDownloadProgress { runtime_id: runtime_id.clone(), downloaded_bytes: dl, total_bytes: tot, stage: stage.into() });
    };
    let display_name = |probed: &str| match spec.kind {
        RuntimeKind::PatchedChromium => patched_display_name(spec.version, Some(probed)),
        _ => format!("Chrome for Testing {}", spec.version),
    };
    let find_bin = |dir: &Path| {
        spec.executable_rel.map(|rel| dir.join(rel)).filter(|p| p.is_file()).or_else(|| find_chromium_binary_in_dir(dir))
    };

    // Short-circuit if already installed (and SHA matches when pinned).
    if let Some(bin) = find_bin(&final_dir) {
        if let Ok(sha) = compute_file_sha256(&bin) {
            if spec.expected_exec_sha.is_none_or(|exp| sha.eq_ignore_ascii_case(exp)) {
                let probed = probe_binary_version(&bin).unwrap_or_else(|| format!("Chromium {}", spec.version));
                let sz = spec.expected_archive_size.unwrap_or(0);
                emit("ready", sz, spec.expected_archive_size);
                return Ok(make_runtime_info(runtime_id, display_name(&probed), probed, spec.kind, &bin, Some(sha), true));
            }
        }
    }

    let client = reqwest::Client::builder().connect_timeout(Duration::from_secs(30)).build().map_err(|e| RuntimeError::Http(e.to_string()))?;
    if spec.expected_archive_size.is_some() {
        emit("downloading", 0, spec.expected_archive_size);
    }

    let part_path = runtimes_root.join(format!(".{}-{}.zip.part", spec.dir_name, Uuid::new_v4().simple()));
    let resp = client.get(spec.url).send().await.map_err(|e| RuntimeError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RuntimeError::DownloadFailed(format!("download returned HTTP {}", resp.status())));
    }
    let total_bytes = resp.content_length().or(spec.expected_archive_size);
    let mut downloaded = 0u64;

    let dl_res: Result<String, RuntimeError> = async {
        let (mut out_file, mut hasher, mut stream) = (File::create(&part_path)?, Sha256::new(), resp.bytes_stream());
        let (mut last_at, mut last_bytes) = (Instant::now(), 0u64);
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| RuntimeError::DownloadFailed(e.to_string()))?;
            out_file.write_all(&chunk)?;
            hasher.update(&chunk);
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if !spec.throttle_progress || downloaded.saturating_sub(last_bytes) >= 256 * 1024 || last_at.elapsed() >= Duration::from_millis(120) {
                (last_bytes, last_at) = (downloaded, Instant::now());
                emit("downloading", downloaded, total_bytes);
            }
        }
        out_file.sync_all()?;
        let mut hex = String::with_capacity(64);
        for b in hasher.finalize() { let _ = write!(hex, "{b:02x}"); }
        Ok(hex)
    }
    .await;

    let archive_sha = match dl_res {
        Ok(s) => s,
        Err(e) => { let _ = fs::remove_file(&part_path); return Err(e); }
    };
    if let Some(exp) = spec.expected_archive_sha {
        emit("verifying_archive", downloaded, total_bytes.or(Some(downloaded)));
        if !archive_sha.eq_ignore_ascii_case(exp) {
            let _ = fs::remove_file(&part_path);
            return Err(RuntimeError::ChecksumMismatch { expected: exp.to_ascii_lowercase(), actual: archive_sha });
        }
    }

    emit("extracting", downloaded, total_bytes.or(Some(downloaded)));
    let stage_dir = runtimes_root.join(format!(".{}-stage-{}", spec.dir_name, Uuid::new_v4().simple()));
    fs::create_dir_all(&stage_dir)?;
    let unpack = unpack_runtime_zip(&part_path, &stage_dir);
    let _ = fs::remove_file(&part_path);
    if let Err(err) = unpack {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    emit("verifying", downloaded, total_bytes.or(Some(downloaded)));
    let (install_src, staged_bin) = if let (Some(root), Some(rel)) = (spec.archive_root, spec.executable_rel) {
        let nested = stage_dir.join(root);
        if nested.join(rel).is_file() {
            (nested.clone(), nested.join(rel))
        } else if stage_dir.join(rel).is_file() {
            (stage_dir.clone(), stage_dir.join(rel))
        } else if let Some(b) = find_chromium_binary_in_dir(&stage_dir) {
            (stage_dir.clone(), b)
        } else {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(RuntimeError::UnpackFailed(format!("executable '{rel}' not found in archive")));
        }
    } else if let Some(b) = find_chromium_binary_in_dir(&stage_dir) {
        (stage_dir.clone(), b)
    } else {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(RuntimeError::UnpackFailed("Chromium executable not found inside extracted archive".into()));
    };

    let exec_sha = compute_file_sha256(&staged_bin).map_err(|e| { let _ = fs::remove_dir_all(&stage_dir); RuntimeError::Io(e) })?;
    if let Some(exp) = spec.expected_exec_sha {
        if !exec_sha.eq_ignore_ascii_case(exp) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(RuntimeError::ChecksumMismatch { expected: exp.to_ascii_lowercase(), actual: exec_sha });
        }
    }

    let backup = if final_dir.exists() {
        let bak = runtimes_root.join(format!(".{}-old-{}", spec.dir_name, Uuid::new_v4().simple()));
        if fs::rename(&final_dir, &bak).is_ok() { Some(bak) } else { let _ = fs::remove_dir_all(&final_dir); None }
    } else {
        None
    };
    if let Err(err) = fs::rename(&install_src, &final_dir) {
        let _ = fs::remove_dir_all(&stage_dir);
        if let Some(bak) = backup { let _ = fs::rename(&bak, &final_dir); }
        return Err(RuntimeError::Io(err));
    }
    if install_src != stage_dir { let _ = fs::remove_dir_all(&stage_dir); }
    if let Some(bak) = backup { let _ = fs::remove_dir_all(&bak); }

    let final_bin = find_bin(&final_dir).ok_or_else(|| RuntimeError::UnpackFailed("executable missing after rename".into()))?;
    let probed = probe_binary_version(&final_bin).unwrap_or_else(|| format!("Chromium {}", spec.version));
    emit("ready", total_bytes.unwrap_or(downloaded), total_bytes.or(Some(downloaded)));
    Ok(make_runtime_info(runtime_id, display_name(&probed), probed, spec.kind, &final_bin, Some(exec_sha), true))
}

/// Downloads, two-layer SHA-256 verifies, and atomically installs Patched Chromium 155 (macOS arm64).
pub async fn download_patched_chromium(
    data_dir: &Path,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    if !(cfg!(target_os = "macos") && cfg!(target_arch = "aarch64")) {
        return Err(RuntimeError::DownloadFailed("Patched Chromium 155 currently supports macOS Apple Silicon (arm64)".into()));
    }
    install_runtime_archive(
        data_dir,
        RuntimeInstallSpec {
            url: PATCHED_CHROMIUM_DOWNLOAD_URL,
            dir_name: PATCHED_CHROMIUM_DIR_NAME,
            version: PATCHED_CHROMIUM_VERSION,
            kind: RuntimeKind::PatchedChromium,
            expected_archive_sha: Some(PATCHED_CHROMIUM_ARCHIVE_SHA256),
            expected_archive_size: Some(PATCHED_CHROMIUM_ARCHIVE_SIZE),
            archive_root: Some(PATCHED_CHROMIUM_ARCHIVE_ROOT),
            executable_rel: Some(PATCHED_CHROMIUM_EXECUTABLE_REL),
            expected_exec_sha: Some(PATCHED_CHROMIUM_EXECUTABLE_SHA256),
            throttle_progress: true,
        },
        on_progress,
    )
    .await
}

/// Downloads the latest stable Chrome for Testing, unpacks with `ditto`, and installs atomically.
pub async fn download_chrome_for_testing(
    data_dir: &Path,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    on_progress(RuntimeDownloadProgress { runtime_id: "cft-latest".into(), downloaded_bytes: 0, total_bytes: None, stage: "fetching_manifest".into() });
    let client = reqwest::Client::builder().connect_timeout(Duration::from_secs(30)).build().map_err(|e| RuntimeError::Http(e.to_string()))?;
    let resp = client.get(CFT_MANIFEST_URL).send().await.map_err(|e| RuntimeError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RuntimeError::DownloadFailed(format!("manifest request returned HTTP {}", resp.status())));
    }
    let manifest: Value = resp.json().await.map_err(|e| RuntimeError::DownloadFailed(format!("invalid CfT manifest JSON: {e}")))?;
    let platform = if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") { "mac-arm64" } else { "mac-x64" }
    } else if cfg!(target_os = "windows") { "win64" } else { "linux64" };

    let version = manifest.pointer("/channels/Stable/version").and_then(Value::as_str)
        .ok_or_else(|| RuntimeError::DownloadFailed("missing Stable version in CfT manifest".into()))?;
    let url = manifest.pointer("/channels/Stable/downloads/chrome").and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|d| d.get("platform").and_then(Value::as_str) == Some(platform)))
        .and_then(|d| d.get("url")?.as_str())
        .ok_or_else(|| RuntimeError::DownloadFailed(format!("platform '{platform}' not found in CfT stable downloads")))?;

    let dir_name = format!("cft-{version}");
    install_runtime_archive(
        data_dir,
        RuntimeInstallSpec {
            url, dir_name: &dir_name, version, kind: RuntimeKind::ChromeForTesting,
            expected_archive_sha: None, expected_archive_size: None, archive_root: None,
            executable_rel: None, expected_exec_sha: None, throttle_progress: false,
        },
        on_progress,
    )
    .await
}

/// Removes managed runtime directories under `<data_dir>/runtimes/` not referenced by `active_binary_paths`.
pub fn prune_unused_runtimes(data_dir: &Path, active_binary_paths: &[String]) -> io::Result<usize> {
    let root = data_dir.join("runtimes");
    if !root.is_dir() {
        return Ok(0);
    }
    let active: Vec<PathBuf> = active_binary_paths.iter().filter(|s| !s.trim().is_empty()).map(|s| canonicalize_or_abs(Path::new(s))).collect();
    let mut removed = 0usize;
    for entry in fs::read_dir(&root)? {
        let path = entry?.path();
        if !path.is_dir() || path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        let canon = canonicalize_or_abs(&path);
        if !active.iter().any(|bin| bin == &canon || bin.starts_with(&canon)) {
            fs::remove_dir_all(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn patched_display_name(hint: &str, probed: Option<&str>) -> String {
    match probed.and_then(extract_chromium_major).or_else(|| extract_chromium_major(hint)) {
        Some(155) => PATCHED_CHROMIUM_DISPLAY_NAME.to_owned(),
        Some(m) => format!("Patched Chromium {m} (C++ антидетект)"),
        None => "Patched Chromium (C++ антидетект)".to_owned(),
    }
}

fn make_runtime_info(id: String, name: String, version: String, kind: RuntimeKind, bin: &Path, sha256: Option<String>, managed: bool) -> RuntimeInfo {
    let p = kind == RuntimeKind::PatchedChromium;
    RuntimeInfo {
        id, name, version, kind,
        executable_path: canonicalize_or_abs(bin).to_string_lossy().into_owned(),
        sha256, managed, installed: true,
        capabilities: RuntimeCapabilities {
            supports_load_extension: true, supports_native_fingerprint_flags: p,
            supports_native_webrtc_ip: p, supports_native_window_label: p, supports_keep_alive: p,
        },
    }
}

fn push_candidate(out: &mut Vec<RuntimeInfo>, seen: &mut HashSet<PathBuf>, bin: &Path, id: String, label: Option<String>, kind: RuntimeKind, managed: bool) {
    let canon = canonicalize_or_abs(bin);
    if is_forbidden_runtime_path(&canon) || !seen.insert(canon.clone()) {
        return;
    }
    let ver = probe_binary_version(&canon).unwrap_or_else(|| "unknown".into());
    let name = label.unwrap_or_else(|| match kind {
        RuntimeKind::ChromeForTesting => extract_chromium_major(&ver).map_or_else(|| "Chrome for Testing".into(), |m| format!("Chrome for Testing {m}")),
        RuntimeKind::StockChromium => extract_chromium_major(&ver).map_or_else(|| "Chromium".into(), |m| format!("Chromium {m}")),
        RuntimeKind::PatchedChromium => patched_display_name(&ver, Some(&ver)),
    });
    out.push(make_runtime_info(id, name, ver, kind, &canon, None, managed));
}

fn resolve_custom_runtime_binary(custom: &Path) -> Option<PathBuf> {
    if is_forbidden_runtime_path(custom) { return None; }
    let bin = if custom.is_file() {
        custom.to_path_buf()
    } else if custom.is_dir() {
        if custom.extension().and_then(|e| e.to_str()) == Some("app") { app_bundle_executable(custom)? } else { find_chromium_binary_in_dir(custom)? }
    } else {
        return None;
    };
    (!is_forbidden_runtime_path(&bin)).then_some(bin)
}

fn app_bundle_executable(bundle: &Path) -> Option<PathBuf> {
    let macos = bundle.join("Contents/MacOS");
    if let Some(direct) = bundle.file_stem().map(|s| macos.join(s)).filter(|p| p.is_file()) {
        return Some(direct);
    }
    fs::read_dir(&macos).ok()?.flatten().map(|e| e.path()).find(|p| p.is_file())
}

fn detect_custom_runtime_kind(bin: &Path) -> RuntimeKind {
    let l = bin.to_string_lossy().to_lowercase();
    if l.contains("apostate") || l.contains("cloak") || l.contains("patched")
        || bin.parent().is_some_and(|p| p.join("patched.marker").exists())
        || run_command_with_timeout(bin, &["--help"], Duration::from_secs(2))
            .is_some_and(|o| o.contains("--fingerprint-noise") || o.contains("--fingerprint-platform") || o.contains("--aliasmode-window-label"))
    {
        return RuntimeKind::PatchedChromium;
    }
    if l.contains("chrome for testing") { RuntimeKind::ChromeForTesting } else { RuntimeKind::StockChromium }
}

fn detect_managed_runtime_kind(folder: &str, bin: &Path) -> RuntimeKind {
    let lf = folder.to_lowercase();
    if lf.contains("patched") || lf.contains("apostate") {
        RuntimeKind::PatchedChromium
    } else if bin.to_string_lossy().to_lowercase().contains("chrome for testing") || lf.starts_with("cft-") {
        RuntimeKind::ChromeForTesting
    } else {
        RuntimeKind::StockChromium
    }
}

fn find_known_app_in(dir: &Path) -> Option<PathBuf> {
    KNOWN_APP_RELS.iter().map(|rel| dir.join(rel)).find(|p| p.is_file())
}

fn find_app_binary_in_dir(dir: &Path) -> Option<PathBuf> {
    find_known_app_in(dir).or_else(|| {
        fs::read_dir(dir).ok()?.flatten().map(|e| e.path())
            .filter(|p| p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app"))
            .find_map(|p| app_bundle_executable(&p))
    })
}

fn find_chromium_binary_in_dir(root: &Path) -> Option<PathBuf> {
    if !root.is_dir() { return None; }
    find_app_binary_in_dir(root).or_else(|| {
        fs::read_dir(root).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_dir()).find_map(|p| find_app_binary_in_dir(&p))
    })
}

fn probe_binary_version(bin: &Path) -> Option<String> {
    static CACHE: OnceLock<Mutex<HashMap<(PathBuf, u64, u64), String>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let meta = fs::metadata(bin).ok()?;
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    let key = (bin.to_path_buf(), meta.len(), mtime);
    if let Some(hit) = cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return Some(hit);
    }
    let trimmed = run_command_with_timeout(bin, &["--version"], Duration::from_secs(3))?.trim().to_owned();
    if trimmed.is_empty() { return None; }
    if let Ok(mut c) = cache.lock() { c.insert(key, trimmed.clone()); }
    Some(trimmed)
}

fn run_command_with_timeout(bin: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new(bin).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Some(String::from_utf8_lossy(&child.wait_with_output().ok()?.stdout).into_owned()),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => { let _ = child.kill(); let _ = child.wait(); return None; }
        }
    }
}

fn unpack_runtime_zip(zip_path: &Path, dest_dir: &Path) -> Result<(), RuntimeError> {
    #[cfg(target_os = "macos")]
    {
        let st = Command::new("/usr/bin/ditto").args(["-x", "-k"]).arg(zip_path).arg(dest_dir).status()
            .map_err(|e| RuntimeError::UnpackFailed(format!("failed to invoke ditto: {e}")))?;
        if !st.success() { return Err(RuntimeError::UnpackFailed(format!("ditto exited with status {st}"))); }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut archive = zip::ZipArchive::new(File::open(zip_path)?).map_err(|e| RuntimeError::UnpackFailed(e.to_string()))?;
        for i in 0..archive.len() {
            let mut e = archive.by_index(i).map_err(|e| RuntimeError::UnpackFailed(e.to_string()))?;
            let out = dest_dir.join(e.enclosed_name().ok_or_else(|| RuntimeError::UnpackFailed("zip slip".into()))?);
            if e.is_dir() { fs::create_dir_all(&out)?; } else {
                if let Some(p) = out.parent() { fs::create_dir_all(p)?; }
                io::copy(&mut e, &mut File::create(&out)?)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let d = std::env::temp_dir().join(format!("antidebrowser-rt-{prefix}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempDirGuard { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

    fn write_fake_bin(path: &Path, ver: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, format!("#!/bin/sh\necho '{ver}'\n")).unwrap();
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap(); }
    }

    #[test]
    fn major_version_forbidden_paths_priority_prune_and_custom_bundle() {
        assert_eq!(extract_chromium_major("Google Chrome for Testing 136.0.7103.92"), Some(136));
        assert_eq!(extract_chromium_major("Chromium 155.0.8059.85"), Some(155));
        assert_eq!((extract_chromium_major("145.0.7632.0"), extract_chromium_major("unknown")), (Some(145), None));

        for bad in ["/Applications/AliasMode.app/Contents/MacOS/AliasMode", "/Users/u/Library/Application Support/com.aliasmode.desktop/runtimes/c", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"] {
            assert!(is_forbidden_runtime_path(Path::new(bad)), "{bad}");
        }
        for ok in ["/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing", "/Users/u/Library/Caches/ms-playwright/chromium-1255/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"] {
            assert!(!is_forbidden_runtime_path(Path::new(ok)), "{ok}");
        }

        let tmp = TempDirGuard::new("prio");
        write_fake_bin(&tmp.path().join("runtimes/cft-135.0.0.1/chrome-mac-arm64").join(KNOWN_APP_RELS[0]), "Google Chrome for Testing 135.0.0.1");
        write_fake_bin(&tmp.path().join("runtimes/cft-136.0.0.2/chrome-mac-arm64").join(KNOWN_APP_RELS[0]), "Google Chrome for Testing 136.0.0.2");
        write_fake_bin(&tmp.path().join("runtimes/patched-chromium-155.0.8059.85").join(KNOWN_APP_RELS[1]), "Chromium 155.0.8059.85");

        let found = discover_runtimes(tmp.path(), None);
        assert_eq!((found[0].id.as_str(), found[0].kind, found[0].name.as_str()), ("managed-patched-chromium-155.0.8059.85", RuntimeKind::PatchedChromium, PATCHED_CHROMIUM_DISPLAY_NAME));
        assert!(found[0].managed && found[0].capabilities.supports_native_fingerprint_flags && found[0].capabilities.supports_keep_alive);
        assert_eq!(resolve_active_runtime(tmp.path(), &AppSettings::default()).unwrap().kind, RuntimeKind::PatchedChromium);

        assert_eq!(prune_unused_runtimes(tmp.path(), &[found[0].executable_path.clone()]).unwrap(), 2);
        assert!(tmp.path().join("runtimes/patched-chromium-155.0.8059.85").is_dir() && !tmp.path().join("runtimes/cft-135.0.0.1").exists());

        let bundle = tmp.path().join("My Builds/Chromium.app");
        let bin = bundle.join("Contents/MacOS/Chromium");
        write_fake_bin(&bin, "Chromium 140.0.0.1");
        assert_eq!(resolve_custom_runtime_binary(&bundle), Some(bin.clone()));
        assert_eq!(resolve_custom_runtime_binary(bundle.parent().unwrap()), Some(bin.clone()));
        assert_eq!(resolve_custom_runtime_binary(&bin), Some(bin.clone()));
        assert_eq!(resolve_custom_runtime_binary(Path::new("/Applications/Google Chrome.app")), None);
        assert!(discover_runtimes(tmp.path(), Some(&bundle.to_string_lossy())).iter().any(|r| r.id == "custom" && Path::new(&r.executable_path) == canonicalize_or_abs(&bin)));
    }

    #[tokio::test]
    async fn download_patched_chromium_verifies_two_layer_sha256_and_caches() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tmp = TempDirGuard::new("dl-patched");
        let src = tmp.path().join("src_zip");
        let fake_bin = src.join(PATCHED_CHROMIUM_ARCHIVE_ROOT).join(PATCHED_CHROMIUM_EXECUTABLE_REL);
        write_fake_bin(&fake_bin, "Chromium 155.0.8059.85");
        let exec_sha = compute_file_sha256(&fake_bin).unwrap();
        let zip_path = tmp.path().join("fixture.zip");
        #[cfg(target_os = "macos")]
        assert!(Command::new("/usr/bin/ditto").args(["-c", "-k", "--sequesterRsrc"]).arg(&src).arg(&zip_path).status().unwrap().success());
        #[cfg(not(target_os = "macos"))]
        return;

        let archive_bytes = fs::read(&zip_path).unwrap();
        let archive_sha = compute_file_sha256(&zip_path).unwrap();
        let archive_size = archive_bytes.len() as u64;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = l.accept().await else { break };
                let _ = s.read(&mut [0u8; 1024]).await;
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", archive_bytes.len()).as_bytes()).await;
                let _ = s.write_all(&archive_bytes).await;
            }
        });

        let data_dir = tmp.path().join("app_data");
        let url = format!("http://{addr}/patched.zip");
        fn mk<'a>(url: &'a str, asha: &'a str, archive_size: u64, exec_sha: &'a str) -> RuntimeInstallSpec<'a> {
            RuntimeInstallSpec {
                url, dir_name: PATCHED_CHROMIUM_DIR_NAME, version: PATCHED_CHROMIUM_VERSION, kind: RuntimeKind::PatchedChromium,
                expected_archive_sha: Some(asha), expected_archive_size: Some(archive_size),
                archive_root: Some(PATCHED_CHROMIUM_ARCHIVE_ROOT), executable_rel: Some(PATCHED_CHROMIUM_EXECUTABLE_REL),
                expected_exec_sha: Some(exec_sha), throttle_progress: true,
            }
        }
        let bad_sha = "0".repeat(64);
        assert!(matches!(install_runtime_archive(&data_dir, mk(&url, &bad_sha, archive_size, &exec_sha), |_| {}).await, Err(RuntimeError::ChecksumMismatch { .. })));

        let info = install_runtime_archive(&data_dir, mk(&url, &archive_sha, archive_size, &exec_sha), |_| {}).await.unwrap();
        assert_eq!((info.id.as_str(), info.kind, info.name.as_str(), info.sha256.as_deref()),
            ("managed-patched-chromium-155.0.8059.85", RuntimeKind::PatchedChromium, PATCHED_CHROMIUM_DISPLAY_NAME, Some(exec_sha.as_str())));
        assert!(data_dir.join("runtimes").join(PATCHED_CHROMIUM_DIR_NAME).join(PATCHED_CHROMIUM_EXECUTABLE_REL).is_file());
        srv.abort();

        let cached = install_runtime_archive(&data_dir, mk("http://127.0.0.1:1/unreachable.zip", &archive_sha, archive_size, &exec_sha), |_| {}).await.unwrap();
        assert_eq!((cached.id, cached.sha256), (info.id, info.sha256));
    }
}
