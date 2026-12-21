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

/// Open GPL-3.0 Patched Chromium 155 (Apostate / Chromium 155) release constants for macOS arm64
/// with two-layer SHA-256 pinning (archive + extracted executable).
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
        if let Some(p) = resolve_custom_runtime_binary(Path::new(raw_custom)) {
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
                    let label_override = managed_runtime_label(folder, kind, &bin);
                    push_runtime_candidate(
                        &mut out,
                        &mut seen,
                        &bin,
                        format!("managed-{folder}"),
                        label_override,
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

    // Prioritize PatchedChromium above ChromeForTesting and StockChromium so that
    // the full C++ anti-detect runtime is always selected by default when present.
    out.sort_by_key(|r| runtime_kind_priority(r.kind));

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

/// Downloads the pinned open GPL-3.0 Patched Chromium 155 (macOS arm64) release,
/// verifies both the archive SHA-256 and the extracted executable SHA-256,
/// unpacks with `/usr/bin/ditto -x -k` (without adding `com.apple.quarantine`),
/// and atomically installs it into `<data_dir>/runtimes/patched-chromium-155.0.8059.85/`.
///
/// If already installed and the executable SHA-256 matches, returns immediately without re-downloading.
pub async fn download_patched_chromium(
    data_dir: &Path,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    if !(cfg!(target_os = "macos") && cfg!(target_arch = "aarch64")) {
        return Err(RuntimeError::DownloadFailed(
            "Patched Chromium 155 currently supports macOS Apple Silicon (arm64)".to_owned(),
        ));
    }

    download_patched_chromium_from(
        data_dir,
        PATCHED_CHROMIUM_DOWNLOAD_URL,
        PATCHED_CHROMIUM_ARCHIVE_SHA256,
        PATCHED_CHROMIUM_ARCHIVE_SIZE,
        PATCHED_CHROMIUM_ARCHIVE_ROOT,
        PATCHED_CHROMIUM_EXECUTABLE_REL,
        PATCHED_CHROMIUM_EXECUTABLE_SHA256,
        PATCHED_CHROMIUM_VERSION,
        PATCHED_CHROMIUM_DIR_NAME,
        on_progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn download_patched_chromium_from(
    data_dir: &Path,
    download_url: &str,
    expected_archive_sha256: &str,
    expected_archive_size: u64,
    archive_root: &str,
    executable_rel: &str,
    expected_executable_sha256: &str,
    version: &str,
    dir_name: &str,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    let runtime_id = format!("managed-{dir_name}");
    let runtimes_root = data_dir.join("runtimes");
    fs::create_dir_all(&runtimes_root)?;

    let final_dir = runtimes_root.join(dir_name);
    let direct_existing = final_dir.join(executable_rel);
    let existing_bin = if direct_existing.is_file() {
        Some(direct_existing)
    } else {
        find_chromium_binary_in_dir(&final_dir)
    };

    if let Some(bin) = existing_bin {
        if let Ok(actual_sha) = compute_file_sha256(&bin) {
            if actual_sha.eq_ignore_ascii_case(expected_executable_sha256) {
                let probed_ver =
                    probe_binary_version(&bin).unwrap_or_else(|| format!("Chromium {version}"));
                on_progress(RuntimeDownloadProgress {
                    runtime_id: runtime_id.clone(),
                    downloaded_bytes: expected_archive_size,
                    total_bytes: Some(expected_archive_size),
                    stage: "ready".to_owned(),
                });
                return Ok(RuntimeInfo {
                    id: runtime_id,
                    name: patched_display_name(version, Some(&probed_ver)),
                    version: probed_ver,
                    kind: RuntimeKind::PatchedChromium,
                    executable_path: canonicalize_or_abs(&bin)
                        .to_string_lossy()
                        .into_owned(),
                    sha256: Some(actual_sha),
                    capabilities: capabilities_for_kind(RuntimeKind::PatchedChromium),
                    managed: true,
                    installed: true,
                });
            }
        }
    }

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| RuntimeError::Http(e.to_string()))?;

    on_progress(RuntimeDownloadProgress {
        runtime_id: runtime_id.clone(),
        downloaded_bytes: 0,
        total_bytes: Some(expected_archive_size),
        stage: "downloading".to_owned(),
    });

    let part_path = runtimes_root.join(format!(".{dir_name}-{}.zip.part", Uuid::new_v4().simple()));
    let resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| RuntimeError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RuntimeError::DownloadFailed(format!(
            "download returned HTTP {}",
            resp.status()
        )));
    }

    let total_bytes = resp.content_length().or(Some(expected_archive_size));
    let mut downloaded: u64 = 0;

    let download_res: Result<String, RuntimeError> = async {
        let mut out_file = File::create(&part_path)?;
        let mut hasher = Sha256::new();
        let mut stream = resp.bytes_stream();
        let mut last_emit_at = Instant::now();
        let mut last_emit_bytes: u64 = 0;

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| RuntimeError::DownloadFailed(e.to_string()))?;
            out_file.write_all(&chunk)?;
            hasher.update(&chunk);
            downloaded = downloaded.saturating_add(chunk.len() as u64);

            if downloaded.saturating_sub(last_emit_bytes) >= 256 * 1024
                || last_emit_at.elapsed() >= Duration::from_millis(120)
            {
                last_emit_bytes = downloaded;
                last_emit_at = Instant::now();
                on_progress(RuntimeDownloadProgress {
                    runtime_id: runtime_id.clone(),
                    downloaded_bytes: downloaded,
                    total_bytes,
                    stage: "downloading".to_owned(),
                });
            }
        }
        out_file.sync_all()?;
        on_progress(RuntimeDownloadProgress {
            runtime_id: runtime_id.clone(),
            downloaded_bytes: downloaded,
            total_bytes: total_bytes.or(Some(downloaded)),
            stage: "verifying_archive".to_owned(),
        });
        Ok(hex_encode_lower(&hasher.finalize()))
    }
    .await;

    let actual_archive_sha = match download_res {
        Ok(sha) => sha,
        Err(err) => {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }
    };

    if !actual_archive_sha.eq_ignore_ascii_case(expected_archive_sha256) {
        let _ = fs::remove_file(&part_path);
        return Err(RuntimeError::ChecksumMismatch {
            expected: expected_archive_sha256.to_ascii_lowercase(),
            actual: actual_archive_sha,
        });
    }

    on_progress(RuntimeDownloadProgress {
        runtime_id: runtime_id.clone(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        stage: "extracting".to_owned(),
    });

    let stage_dir = runtimes_root.join(format!(
        ".{dir_name}-stage-{}",
        Uuid::new_v4().simple()
    ));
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
        total_bytes: total_bytes.or(Some(downloaded)),
        stage: "verifying".to_owned(),
    });

    let nested_root = stage_dir.join(archive_root);
    let (install_src_dir, staged_bin) = if nested_root.join(executable_rel).is_file() {
        (nested_root.clone(), nested_root.join(executable_rel))
    } else if stage_dir.join(executable_rel).is_file() {
        (stage_dir.clone(), stage_dir.join(executable_rel))
    } else if let Some(found_bin) = find_chromium_binary_in_dir(&stage_dir) {
        (stage_dir.clone(), found_bin)
    } else {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(RuntimeError::UnpackFailed(format!(
            "Patched Chromium executable '{executable_rel}' not found inside extracted archive"
        )));
    };

    let actual_exec_sha = match compute_file_sha256(&staged_bin) {
        Ok(s) => s,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(RuntimeError::Io(err));
        }
    };

    if !actual_exec_sha.eq_ignore_ascii_case(expected_executable_sha256) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(RuntimeError::ChecksumMismatch {
            expected: expected_executable_sha256.to_ascii_lowercase(),
            actual: actual_exec_sha,
        });
    }

    let backup_dir = if final_dir.exists() {
        let bak = runtimes_root.join(format!(".{dir_name}-old-{}", Uuid::new_v4().simple()));
        if fs::rename(&final_dir, &bak).is_ok() {
            Some(bak)
        } else {
            let _ = fs::remove_dir_all(&final_dir);
            None
        }
    } else {
        None
    };

    if let Err(err) = fs::rename(&install_src_dir, &final_dir) {
        let _ = fs::remove_dir_all(&stage_dir);
        if let Some(bak) = backup_dir {
            let _ = fs::rename(&bak, &final_dir);
        }
        return Err(RuntimeError::Io(err));
    }

    if install_src_dir != stage_dir {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    if let Some(bak) = backup_dir {
        let _ = fs::remove_dir_all(&bak);
    }

    let final_direct = final_dir.join(executable_rel);
    let final_bin = if final_direct.is_file() {
        final_direct
    } else {
        find_chromium_binary_in_dir(&final_dir).ok_or_else(|| {
            RuntimeError::UnpackFailed("executable missing after atomic rename".to_owned())
        })?
    };

    let probed_ver =
        probe_binary_version(&final_bin).unwrap_or_else(|| format!("Chromium {version}"));

    on_progress(RuntimeDownloadProgress {
        runtime_id: runtime_id.clone(),
        downloaded_bytes: total_bytes.unwrap_or(downloaded),
        total_bytes: total_bytes.or(Some(downloaded)),
        stage: "ready".to_owned(),
    });

    Ok(RuntimeInfo {
        id: runtime_id,
        name: patched_display_name(version, Some(&probed_ver)),
        version: probed_ver,
        kind: RuntimeKind::PatchedChromium,
        executable_path: canonicalize_or_abs(&final_bin)
            .to_string_lossy()
            .into_owned(),
        sha256: Some(actual_exec_sha),
        capabilities: capabilities_for_kind(RuntimeKind::PatchedChromium),
        managed: true,
        installed: true,
    })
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

fn runtime_kind_priority(kind: RuntimeKind) -> u8 {
    match kind {
        RuntimeKind::PatchedChromium => 0,
        RuntimeKind::ChromeForTesting => 1,
        RuntimeKind::StockChromium => 2,
    }
}

fn patched_display_name(version_hint: &str, probed_version: Option<&str>) -> String {
    let major = probed_version
        .and_then(extract_chromium_major)
        .or_else(|| extract_chromium_major(version_hint));
    match major {
        Some(155) => PATCHED_CHROMIUM_DISPLAY_NAME.to_owned(),
        Some(m) => format!("Patched Chromium {m} (C++ антидетект)"),
        None => "Patched Chromium (C++ антидетект)".to_owned(),
    }
}

fn managed_runtime_label(folder: &str, kind: RuntimeKind, bin_path: &Path) -> Option<String> {
    if kind != RuntimeKind::PatchedChromium {
        return None;
    }
    let version_hint = folder
        .strip_prefix("patched-chromium-")
        .unwrap_or(folder);
    let probed = probe_binary_version(bin_path);
    Some(patched_display_name(version_hint, probed.as_deref()))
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
    let name = label_override.unwrap_or_else(|| match kind {
        RuntimeKind::ChromeForTesting => {
            if let Some(major) = extract_chromium_major(&version_raw) {
                format!("Chrome for Testing {major}")
            } else {
                "Chrome for Testing".to_owned()
            }
        }
        RuntimeKind::StockChromium => {
            if let Some(major) = extract_chromium_major(&version_raw) {
                format!("Chromium {major}")
            } else {
                "Chromium".to_owned()
            }
        }
        RuntimeKind::PatchedChromium => patched_display_name(&version_raw, Some(&version_raw)),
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

/// Resolves a user-supplied custom runtime path to an executable: either the binary itself,
/// an `.app` bundle (`Chromium.app`), or a folder containing such a bundle.
/// Forbidden locations are rejected both for the supplied path and the resolved binary.
fn resolve_custom_runtime_binary(custom: &Path) -> Option<PathBuf> {
    if is_forbidden_runtime_path(custom) {
        return None;
    }
    let bin = if custom.is_file() {
        custom.to_path_buf()
    } else if custom.is_dir() {
        let is_app_bundle = custom.extension().and_then(|e| e.to_str()) == Some("app");
        if is_app_bundle {
            app_bundle_executable(custom)?
        } else {
            find_chromium_binary_in_dir(custom)?
        }
    } else {
        return None;
    };
    (!is_forbidden_runtime_path(&bin)).then_some(bin)
}

/// Returns `<Bundle>.app/Contents/MacOS/<Bundle>` or, failing that, the first file in `Contents/MacOS`.
fn app_bundle_executable(bundle: &Path) -> Option<PathBuf> {
    let macos_dir = bundle.join("Contents/MacOS");
    if let Some(stem) = bundle.file_stem() {
        let direct = macos_dir.join(stem);
        if direct.is_file() {
            return Some(direct);
        }
    }
    fs::read_dir(&macos_dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.is_file())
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
            if let Some(bin) = app_bundle_executable(&path) {
                return Some(bin);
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
        assert!(!is_forbidden_runtime_path(Path::new(
            "/Users/ykurilov/Library/Application Support/com.antidebrowser.desktop/runtimes/patched-chromium-155.0.8059.85/Chromium.app/Contents/MacOS/Chromium"
        )));
    }

    #[test]
    fn discover_runtimes_prioritizes_patched_chromium_above_cft() {
        let tmp = TempDirGuard::new("patched-priority");
        let cft_dir = tmp.path().join(
            "runtimes/cft-136.0.0.2/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS",
        );
        let patched_dir = tmp.path().join(
            "runtimes/patched-chromium-155.0.8059.85/Chromium.app/Contents/MacOS",
        );
        fs::create_dir_all(&cft_dir).unwrap();
        fs::create_dir_all(&patched_dir).unwrap();

        let cft_bin = cft_dir.join("Google Chrome for Testing");
        let patched_bin = patched_dir.join("Chromium");
        fs::write(&cft_bin, b"#!/bin/sh\necho 'Google Chrome for Testing 136.0.0.2'\n").unwrap();
        fs::write(&patched_bin, b"#!/bin/sh\necho 'Chromium 155.0.8059.85'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cft_bin, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&patched_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let found = discover_runtimes(tmp.path(), None);
        assert!(
            !found.is_empty(),
            "expected at least PatchedChromium and CfT to be discovered"
        );
        assert_eq!(found[0].id, "managed-patched-chromium-155.0.8059.85");
        assert_eq!(found[0].kind, RuntimeKind::PatchedChromium);
        assert_eq!(found[0].name, PATCHED_CHROMIUM_DISPLAY_NAME);
        assert!(found[0].managed);
        assert!(found[0].capabilities.supports_load_extension);
        assert!(found[0].capabilities.supports_native_fingerprint_flags);
        assert!(found[0].capabilities.supports_native_webrtc_ip);
        assert!(found[0].capabilities.supports_native_window_label);
        assert!(found[0].capabilities.supports_keep_alive);

        let resolved = resolve_active_runtime(tmp.path(), &AppSettings::default())
            .expect("resolve default runtime");
        assert_eq!(resolved.id, "managed-patched-chromium-155.0.8059.85");
        assert_eq!(resolved.kind, RuntimeKind::PatchedChromium);
    }

    #[tokio::test]
    async fn download_patched_chromium_verifies_two_layer_sha256_and_caches() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tmp = TempDirGuard::new("dl-patched");
        let src_tree = tmp.path().join("src_zip_tree");
        let app_macos = src_tree
            .join(PATCHED_CHROMIUM_ARCHIVE_ROOT)
            .join("Chromium.app/Contents/MacOS");
        fs::create_dir_all(&app_macos).unwrap();
        let fake_bin = app_macos.join("Chromium");
        fs::write(&fake_bin, b"#!/bin/sh\necho 'Chromium 155.0.8059.85'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let exec_sha = compute_file_sha256(&fake_bin).unwrap();
        let zip_path = tmp.path().join("fixture.zip");
        #[cfg(target_os = "macos")]
        {
            let status = Command::new("/usr/bin/ditto")
                .args(["-c", "-k", "--sequesterRsrc"])
                .arg(&src_tree)
                .arg(&zip_path)
                .status()
                .unwrap();
            assert!(status.success(), "ditto zip creation must succeed");
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = &zip_path;
            return;
        }

        let archive_bytes = fs::read(&zip_path).unwrap();
        let archive_sha = compute_file_sha256(&zip_path).unwrap();
        let archive_size = archive_bytes.len() as u64;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body_for_server = archive_bytes.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_for_server.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&body_for_server).await;
            }
        });

        let data_dir = tmp.path().join("app_data");
        let url = format!("http://{addr}/patched.zip");

        // 1. Mismatched archive SHA-256 must fail cleanly
        let bad_err = download_patched_chromium_from(
            &data_dir,
            &url,
            "0000000000000000000000000000000000000000000000000000000000000000",
            archive_size,
            PATCHED_CHROMIUM_ARCHIVE_ROOT,
            PATCHED_CHROMIUM_EXECUTABLE_REL,
            &exec_sha,
            PATCHED_CHROMIUM_VERSION,
            PATCHED_CHROMIUM_DIR_NAME,
            |_| {},
        )
        .await
        .expect_err("wrong archive SHA-256 must fail");
        assert!(matches!(bad_err, RuntimeError::ChecksumMismatch { .. }));

        // 2. Valid two-layer SHA-256 installs cleanly into final_dir/Chromium.app/Contents/MacOS/Chromium
        let info = download_patched_chromium_from(
            &data_dir,
            &url,
            &archive_sha,
            archive_size,
            PATCHED_CHROMIUM_ARCHIVE_ROOT,
            PATCHED_CHROMIUM_EXECUTABLE_REL,
            &exec_sha,
            PATCHED_CHROMIUM_VERSION,
            PATCHED_CHROMIUM_DIR_NAME,
            |_| {},
        )
        .await
        .expect("valid download must succeed");

        assert_eq!(info.id, "managed-patched-chromium-155.0.8059.85");
        assert_eq!(info.kind, RuntimeKind::PatchedChromium);
        assert_eq!(info.name, PATCHED_CHROMIUM_DISPLAY_NAME);
        assert_eq!(info.sha256.as_deref(), Some(exec_sha.as_str()));
        let expected_bin = data_dir
            .join("runtimes")
            .join(PATCHED_CHROMIUM_DIR_NAME)
            .join(PATCHED_CHROMIUM_EXECUTABLE_REL);
        assert!(expected_bin.is_file());

        server.abort();

        // 3. Re-calling with an unreachable URL returns cached RuntimeInfo immediately
        let cached = download_patched_chromium_from(
            &data_dir,
            "http://127.0.0.1:1/unreachable.zip",
            &archive_sha,
            archive_size,
            PATCHED_CHROMIUM_ARCHIVE_ROOT,
            PATCHED_CHROMIUM_EXECUTABLE_REL,
            &exec_sha,
            PATCHED_CHROMIUM_VERSION,
            PATCHED_CHROMIUM_DIR_NAME,
            |_| {},
        )
        .await
        .expect("already-installed matching binary must short-circuit");
        assert_eq!(cached.id, info.id);
        assert_eq!(cached.sha256, info.sha256);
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

    #[test]
    fn custom_runtime_path_accepts_app_bundle_and_parent_folder() {
        let tmp = TempDirGuard::new("custom-app");
        let bundle = tmp.path().join("My Builds/Chromium.app");
        let macos_dir = bundle.join("Contents/MacOS");
        fs::create_dir_all(&macos_dir).unwrap();
        let bin = macos_dir.join("Chromium");
        fs::write(&bin, b"#!/bin/sh\necho 'Chromium 140.0.0.1'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        assert_eq!(resolve_custom_runtime_binary(&bundle), Some(bin.clone()));
        assert_eq!(
            resolve_custom_runtime_binary(bundle.parent().unwrap()),
            Some(bin.clone())
        );
        assert_eq!(resolve_custom_runtime_binary(&bin), Some(bin.clone()));
        assert_eq!(resolve_custom_runtime_binary(&tmp.path().join("missing.app")), None);
        assert_eq!(
            resolve_custom_runtime_binary(Path::new("/Applications/Google Chrome.app")),
            None
        );

        let found = discover_runtimes(tmp.path(), Some(&bundle.to_string_lossy()));
        assert!(
            found
                .iter()
                .any(|r| r.id == "custom" && Path::new(&r.executable_path) == canonicalize_or_abs(&bin)),
            "custom .app bundle must resolve to its inner binary: {found:?}"
        );
    }
}
