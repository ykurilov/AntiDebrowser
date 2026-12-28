//! Chromium-only runtime discovery, version probing, Patched Chromium 159 & Chrome for Testing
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
pub const PATCHED_CHROMIUM_VERSION: &str = "159.0.8154.34";
pub const PATCHED_CHROMIUM_DIR_NAME: &str = "patched-chromium-159.0.8154.34";
pub const PATCHED_CHROMIUM_DOWNLOAD_URL: &str =
    "https://github.com/aliasmode/aliasmode-chromium/releases/download/v159.0.8154.34-aliasmode.1/aliasmode-chromium-159.0.8154.34-macos-arm64.zip";
pub const PATCHED_CHROMIUM_ARCHIVE_SHA256: &str =
    "03e4fb374a39159ed83cfc8248cec119ad94cc5669d3f33a3e99aa5f1da2f04c";
pub const PATCHED_CHROMIUM_ARCHIVE_SIZE: u64 = 167_691_557;
pub const PATCHED_CHROMIUM_ARCHIVE_ROOT: &str = "aliasmode-chromium-159.0.8154.34-macos-arm64";
pub const PATCHED_CHROMIUM_EXECUTABLE_REL: &str = "Chromium.app/Contents/MacOS/Chromium";
pub const PATCHED_CHROMIUM_EXECUTABLE_SHA256: &str =
    "cefb8981ec7f4bb55ba94434251f7986d39e448e80a59a407953843690a5aefa";
pub const PATCHED_CHROMIUM_WIN_DOWNLOAD_URL: &str =
    "https://github.com/aliasmode/aliasmode-chromium/releases/download/v159.0.8154.34-aliasmode.1/aliasmode-chromium-159.0.8154.34-windows-x64.zip";
pub const PATCHED_CHROMIUM_WIN_ARCHIVE_SHA256: &str =
    "eb6eb8dc1f11d728f7e4546fefd3433e23e367878c203ab4f2099a41d113b9c3";
pub const PATCHED_CHROMIUM_WIN_ARCHIVE_SIZE: u64 = 214_909_917;
pub const PATCHED_CHROMIUM_WIN_ARCHIVE_ROOT: &str = "aliasmode-chromium-159.0.8154.34-windows-x64";
pub const PATCHED_CHROMIUM_WIN_EXECUTABLE_REL: &str = "chrome.exe";
pub const PATCHED_CHROMIUM_WIN_EXECUTABLE_SHA256: &str =
    "e0a1b141108654a41fc4d03d1f6f95c92f16af954e5d8f16bec73a9aba24afcb";
pub const PATCHED_CHROMIUM_DISPLAY_NAME: &str = "Patched Chromium 159 (C++ антидетект)";

const KNOWN_APP_RELS: &[&str] = &[
    "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    "Chromium.app/Contents/MacOS/Chromium",
    "chrome.exe",
    "chrome-win64/chrome.exe",
    "chromium.exe",
    "chrome-win/chrome.exe",
];
const MANIFEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ARCHIVE_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RUNTIME_ARCHIVE_BYTES: u64 = 600 * 1024 * 1024;
const MAX_UNPACKED_RUNTIME_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_PROBE_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Validates that a CfT version string has strict `digits(.digits)*` form (no `/`, `..`, spaces).
pub fn is_valid_cft_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version.split('.').all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

struct PartFileGuard(Option<PathBuf>);
impl PartFileGuard {
    fn new(path: PathBuf) -> Self { Self(Some(path)) }
    fn disarm(&mut self) { self.0 = None; }
}
impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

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

/// Returns `true` for forbidden paths (AliasMode and branded Google Chrome on macOS/Windows).
pub fn is_forbidden_runtime_path(path: &Path) -> bool {
    let n = path.to_string_lossy().replace('\\', "/").to_lowercase();
    n.contains("/applications/aliasmode.app")
        || n.contains("com.aliasmode.desktop")
        || n.contains("/applications/google chrome.app")
        || n.contains("google/chrome/application/chrome.exe")
        || n.contains("program files/google/chrome")
        || n.contains("program files (x86)/google/chrome")
        || n.contains("appdata/local/google/chrome")
        || n.contains("aliasmode")
}

fn cleanup_orphaned_broken_runtime_dirs(runtimes_root: &Path) {
    let Ok(entries) = fs::read_dir(runtimes_root) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().ok().is_some_and(|ft| ft.is_dir())
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".broken-"))
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Discovers usable Chromium runtimes, prioritizing `PatchedChromium` above `ChromeForTesting` and `StockChromium`.
pub fn discover_runtimes(data_dir: &Path, custom_path: Option<&str>) -> Vec<RuntimeInfo> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());

    // 1. Custom path (must probe as a real Chromium/Chrome executable)
    if let Some(p) = custom_path.map(str::trim).filter(|s| !s.is_empty()).and_then(|s| resolve_custom_runtime_binary(Path::new(s))) {
        if let Some(ver) = probe_verified_chromium_version(&p) {
            let kind = detect_custom_runtime_kind(&p);
            push_candidate_with_version(&mut out, &mut seen, &p, "custom".into(), None, kind, false, ver);
        }
    }

    // 2. Managed runtimes under <data_dir>/runtimes/*/
    let runtimes_root = data_dir.join("runtimes");
    cleanup_orphaned_broken_runtime_dirs(&runtimes_root);
    if let Ok(entries) = fs::read_dir(&runtimes_root) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && !p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')))
            .collect();
        dirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
        for dir in dirs {
            if let Some(bin) = find_chromium_binary_in_dir(&dir) {
                let Some(ver) = probe_verified_chromium_version(&bin) else {
                    tracing::warn!(bin = %bin.display(), "skipping managed runtime that failed version probe");
                    continue;
                };
                let folder = dir.file_name().and_then(|n| n.to_str()).unwrap_or("managed");
                let kind = detect_managed_runtime_kind(folder, &bin);
                let label = (kind == RuntimeKind::PatchedChromium).then(|| {
                    patched_display_name(folder.strip_prefix("patched-chromium-").unwrap_or(folder), Some(&ver))
                });
                push_candidate_with_version(&mut out, &mut seen, &bin, format!("managed-{folder}"), label, kind, true, ver);
            }
        }
    }

    // 3. agent-browser & 4. Playwright cache
    if let Some(home) = dirs::home_dir() {
        if let Some(ab) = find_known_app_in(&home.join(".local/share/agent-browser/current")) {
            push_candidate(&mut out, &mut seen, &ab, "agent-browser-cft".into(), Some("Chrome for Testing (agent-browser)".into()), RuntimeKind::ChromeForTesting, false);
        }
        let pw_root = if cfg!(target_os = "windows") {
            dirs::cache_dir().map(|c| c.join("ms-playwright"))
        } else {
            Some(home.join("Library/Caches/ms-playwright"))
        };
        if let Some(pw_dir) = pw_root {
            if let Ok(entries) = fs::read_dir(pw_dir) {
                let subdirs: &[&str] = if cfg!(target_os = "windows") {
                    &["chrome-win64", "chrome-win"]
                } else {
                    &["chrome-mac-arm64", "chrome-mac-x64", "chrome-mac"]
                };
                let mut revs: Vec<(u64, String, PathBuf)> = entries
                    .flatten()
                    .filter_map(|e| {
                        let path = e.path();
                        let name = path.is_dir().then(|| path.file_name()?.to_str().map(str::to_owned))??;
                        let rev = name.strip_prefix("chromium-")?.parse::<u64>().unwrap_or(0);
                        let bin = subdirs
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
    }

    // 5. /Applications CfT and Stock Chromium (macOS)
    #[cfg(target_os = "macos")]
    for (id, label, kind, rel) in [
        ("applications-cft", "Google Chrome for Testing", RuntimeKind::ChromeForTesting, KNOWN_APP_RELS[0]),
        ("applications-chromium", "Chromium", RuntimeKind::StockChromium, KNOWN_APP_RELS[1]),
    ] {
        let bin = Path::new("/Applications").join(rel);
        if bin.is_file() {
            push_candidate(&mut out, &mut seen, &bin, id.into(), Some(label.into()), kind, false);
        }
    }

    out.sort_by(|a, b| {
        let rank = |r: &RuntimeInfo| match r.kind {
            RuntimeKind::PatchedChromium => 0u8,
            RuntimeKind::ChromeForTesting if r.managed => 1,
            RuntimeKind::ChromeForTesting => 2,
            RuntimeKind::StockChromium => 3,
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| parse_version_tuple(&b.version).cmp(&parse_version_tuple(&a.version)))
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
    chunk_idle_timeout: Duration,
    max_archive_bytes: u64,
    max_unpacked_bytes: u64,
}

async fn install_runtime_archive(
    data_dir: &Path,
    spec: RuntimeInstallSpec<'_>,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    if spec.dir_name.is_empty()
        || spec.dir_name.starts_with('.')
        || spec.dir_name.contains('/')
        || spec.dir_name.contains('\\')
        || spec.dir_name.contains("..")
    {
        return Err(RuntimeError::DownloadFailed(format!("invalid runtime directory name '{}'", spec.dir_name)));
    }
    let runtime_id = format!("managed-{}", spec.dir_name);
    let runtimes_root = data_dir.join("runtimes");
    fs::create_dir_all(&runtimes_root)?;
    cleanup_orphaned_broken_runtime_dirs(&runtimes_root);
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

    // Short-circuit if already installed, SHA matches (when pinned), AND binary passes version probe.
    // Otherwise remove corrupted existing dir and reinstall fresh.
    if final_dir.exists() {
        let mut valid_existing = None;
        if let Some(bin) = find_bin(&final_dir) {
            let bin_for_check = bin.clone();
            let expected_sha = spec.expected_exec_sha.map(str::to_owned);
            let check = tokio::task::spawn_blocking(move || {
                let sha = compute_file_sha256(&bin_for_check).ok()?;
                if expected_sha.as_deref().is_some_and(|exp| !sha.eq_ignore_ascii_case(exp)) {
                    return None;
                }
                let probed = probe_verified_chromium_version(&bin_for_check)?;
                Some((sha, probed))
            })
            .await
            .ok()
            .flatten();
            if let Some((sha, probed)) = check {
                valid_existing = Some((bin, sha, probed));
            }
        }
        if let Some((bin, sha, probed)) = valid_existing {
            let sz = spec.expected_archive_size.unwrap_or(0);
            emit("ready", sz, spec.expected_archive_size);
            return Ok(make_runtime_info(runtime_id, display_name(&probed), probed, spec.kind, &bin, Some(sha), true));
        }
        tracing::warn!(dir = %final_dir.display(), "existing managed runtime failed verification; downloading replacement into staging before swap");
    }

    let client = reqwest::Client::builder().connect_timeout(Duration::from_secs(30)).build().map_err(|e| RuntimeError::Http(e.to_string()))?;
    if spec.expected_archive_size.is_some() {
        emit("downloading", 0, spec.expected_archive_size);
    }

    let part_path = runtimes_root.join(format!(".{}-{}.zip.part", spec.dir_name, Uuid::new_v4().simple()));
    let mut part_guard = PartFileGuard::new(part_path.clone());
    let resp = tokio::time::timeout(spec.chunk_idle_timeout, client.get(spec.url).send())
        .await
        .map_err(|_| RuntimeError::DownloadFailed("download request timed out waiting for headers".into()))?
        .map_err(|e| RuntimeError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RuntimeError::DownloadFailed(format!("download returned HTTP {}", resp.status())));
    }
    if let Some(cl) = resp.content_length() {
        if cl > spec.max_archive_bytes {
            return Err(RuntimeError::DownloadFailed(format!(
                "archive Content-Length ({cl} bytes) exceeds maximum allowed size ({} bytes)",
                spec.max_archive_bytes
            )));
        }
    }
    let total_bytes = resp.content_length().or(spec.expected_archive_size);
    let mut downloaded = 0u64;

    let archive_sha: String = {
        let (mut out_file, mut hasher, mut stream) = (File::create(&part_path)?, Sha256::new(), resp.bytes_stream());
        let (mut last_at, mut last_bytes) = (Instant::now(), 0u64);
        loop {
            let next = tokio::time::timeout(spec.chunk_idle_timeout, stream.next())
                .await
                .map_err(|_| RuntimeError::DownloadFailed("download stalled (chunk idle timeout)".into()))?;
            let Some(chunk) = next else { break };
            let chunk = chunk.map_err(|e| RuntimeError::DownloadFailed(e.to_string()))?;
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if downloaded > spec.max_archive_bytes {
                return Err(RuntimeError::DownloadFailed(format!(
                    "archive exceeded maximum allowed size ({} bytes)",
                    spec.max_archive_bytes
                )));
            }
            out_file.write_all(&chunk)?;
            hasher.update(&chunk);
            if !spec.throttle_progress || downloaded.saturating_sub(last_bytes) >= 256 * 1024 || last_at.elapsed() >= Duration::from_millis(120) {
                (last_bytes, last_at) = (downloaded, Instant::now());
                emit("downloading", downloaded, total_bytes);
            }
        }
        out_file.sync_all()?;
        let mut hex = String::with_capacity(64);
        for b in hasher.finalize() { let _ = write!(hex, "{b:02x}"); }
        hex
    };
    if let Some(exp) = spec.expected_archive_sha {
        emit("verifying_archive", downloaded, total_bytes.or(Some(downloaded)));
        if !archive_sha.eq_ignore_ascii_case(exp) {
            return Err(RuntimeError::ChecksumMismatch { expected: exp.to_ascii_lowercase(), actual: archive_sha });
        }
    }

    emit("extracting", downloaded, total_bytes.or(Some(downloaded)));
    let stage_dir = runtimes_root.join(format!(".{}-stage-{}", spec.dir_name, Uuid::new_v4().simple()));
    fs::create_dir_all(&stage_dir)?;
    let unpack = {
        let (zp, sd, max_unpacked) = (part_path.clone(), stage_dir.clone(), spec.max_unpacked_bytes);
        tokio::task::spawn_blocking(move || -> Result<(), RuntimeError> {
            check_zip_unpacked_size_within_limit(&zp, max_unpacked)?;
            unpack_runtime_zip(&zp, &sd)?;
            check_dir_size_within_limit(&sd, max_unpacked)?;
            Ok(())
        })
        .await
        .map_err(|e| RuntimeError::UnpackFailed(format!("unpack task failed: {e}")))?
    };
    let _ = fs::remove_file(&part_path);
    part_guard.disarm();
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

    let (exec_sha, _staged_probed) = {
        let bin_for_verify = staged_bin.clone();
        let expected_sha = spec.expected_exec_sha.map(str::to_owned);
        tokio::task::spawn_blocking(move || -> Result<(String, String), RuntimeError> {
            let sha = compute_file_sha256(&bin_for_verify)?;
            if let Some(exp) = expected_sha {
                if !sha.eq_ignore_ascii_case(&exp) {
                    return Err(RuntimeError::ChecksumMismatch { expected: exp.to_ascii_lowercase(), actual: sha });
                }
            }
            let probed = probe_verified_chromium_version(&bin_for_verify)
                .ok_or_else(|| RuntimeError::UnpackFailed("extracted Chromium binary failed version probe".into()))?;
            Ok((sha, probed))
        })
        .await
        .map_err(|e| { let _ = fs::remove_dir_all(&stage_dir); RuntimeError::UnpackFailed(format!("verify task failed: {e}")) })?
        .map_err(|e| { let _ = fs::remove_dir_all(&stage_dir); e })?
    };

    let (final_bin, probed) = {
        let root_for_swap = runtimes_root.clone();
        let dir_name_owned = spec.dir_name.to_owned();
        let stage_for_swap = stage_dir.clone();
        let src_for_swap = install_src.clone();
        let final_for_swap = final_dir.clone();
        let exec_rel_owned = spec.executable_rel.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            swap_staged_runtime_dir(
                &root_for_swap,
                &dir_name_owned,
                &stage_for_swap,
                &src_for_swap,
                &final_for_swap,
                |from, to| fs::rename(from, to),
                |dir| {
                    exec_rel_owned
                        .as_deref()
                        .map(|rel| dir.join(rel))
                        .filter(|p| p.is_file())
                        .or_else(|| find_chromium_binary_in_dir(dir))
                },
                probe_verified_chromium_version,
            )
        })
        .await
        .map_err(|e| RuntimeError::UnpackFailed(format!("swap task failed: {e}")))??
    };
    emit("ready", total_bytes.unwrap_or(downloaded), total_bytes.or(Some(downloaded)));
    Ok(make_runtime_info(runtime_id, display_name(&probed), probed, spec.kind, &final_bin, Some(exec_sha), true))
}

fn swap_staged_runtime_dir<RenameFn, FindBinFn, ProbeFn>(
    runtimes_root: &Path,
    dir_name: &str,
    stage_dir: &Path,
    install_src: &Path,
    final_dir: &Path,
    rename_dir: RenameFn,
    find_bin: FindBinFn,
    probe_version: ProbeFn,
) -> Result<(PathBuf, String), RuntimeError>
where
    RenameFn: FnMut(&Path, &Path) -> io::Result<()>,
    FindBinFn: Fn(&Path) -> Option<PathBuf>,
    ProbeFn: Fn(&Path) -> Option<String>,
{
    swap_staged_runtime_dir_with_remove(
        runtimes_root,
        dir_name,
        stage_dir,
        install_src,
        final_dir,
        rename_dir,
        |p| fs::remove_dir_all(p),
        find_bin,
        probe_version,
    )
}

#[allow(clippy::too_many_arguments)]
fn swap_staged_runtime_dir_with_remove<RenameFn, RemoveFn, FindBinFn, ProbeFn>(
    runtimes_root: &Path,
    dir_name: &str,
    stage_dir: &Path,
    install_src: &Path,
    final_dir: &Path,
    mut rename_dir: RenameFn,
    mut remove_dir: RemoveFn,
    find_bin: FindBinFn,
    probe_version: ProbeFn,
) -> Result<(PathBuf, String), RuntimeError>
where
    RenameFn: FnMut(&Path, &Path) -> io::Result<()>,
    RemoveFn: FnMut(&Path) -> io::Result<()>,
    FindBinFn: Fn(&Path) -> Option<PathBuf>,
    ProbeFn: Fn(&Path) -> Option<String>,
{
    let backup = if final_dir.exists() {
        let bak = runtimes_root.join(format!(".{dir_name}-old-{}", Uuid::new_v4().simple()));
        if let Err(err) = rename_dir(final_dir, &bak) {
            let _ = fs::remove_dir_all(stage_dir);
            return Err(RuntimeError::UnpackFailed(format!(
                "не удалось заменить установленный движок Chromium '{}' (возможно, он занят запущенным профилем): {err}",
                final_dir.display()
            )));
        }
        Some(bak)
    } else {
        None
    };

    if let Err(err) = rename_dir(install_src, final_dir) {
        let _ = fs::remove_dir_all(stage_dir);
        if let Some(bak) = backup {
            if let Err(rb_err) = rename_dir(&bak, final_dir) {
                return Err(RuntimeError::UnpackFailed(format!(
                    "не удалось установить новый движок Chromium в '{}': {err}; также не удалось автоматически восстановить прежнюю версию ({rb_err}); резервная копия сохранена в '{}'",
                    final_dir.display(),
                    bak.display()
                )));
            }
        }
        return Err(RuntimeError::UnpackFailed(format!(
            "не удалось установить новый движок Chromium в '{}': {err}",
            final_dir.display()
        )));
    }
    if install_src != stage_dir {
        let _ = fs::remove_dir_all(stage_dir);
    }

    let verified = find_bin(final_dir).and_then(|bin| {
        let ver = probe_version(&bin)?;
        Some((bin, ver))
    });

    match verified {
        Some((final_bin, probed)) => {
            if let Some(bak) = backup {
                let _ = fs::remove_dir_all(&bak);
            }
            Ok((final_bin, probed))
        }
        None => {
            let cleared_res = match remove_dir(final_dir) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(rm_err) => {
                    let broken_dir = runtimes_root.join(format!(".broken-{}", Uuid::new_v4().simple()));
                    match rename_dir(final_dir, &broken_dir) {
                        Ok(()) => {
                            let _ = remove_dir(&broken_dir);
                            Ok(())
                        }
                        Err(_) => Err(rm_err),
                    }
                }
            };
            match (backup, cleared_res) {
                (None, Ok(())) => Err(RuntimeError::UnpackFailed(
                    "установленный движок Chromium не прошёл проверку после переноса; установка отменена".into(),
                )),
                (None, Err(rm_err)) => Err(RuntimeError::UnpackFailed(format!(
                    "установленный движок Chromium не прошёл проверку после переноса; не удалось удалить повреждённый каталог '{}': {rm_err}",
                    final_dir.display()
                ))),
                (Some(bak), Err(rm_err)) => Err(RuntimeError::UnpackFailed(format!(
                    "установленный движок Chromium не прошёл проверку после переноса; не удалось удалить повреждённый каталог '{}' для отката ({rm_err}); резервная копия сохранена в '{}'",
                    final_dir.display(),
                    bak.display()
                ))),
                (Some(bak), Ok(())) => match rename_dir(&bak, final_dir) {
                    Ok(()) => Err(RuntimeError::UnpackFailed(
                        "установленный движок Chromium не прошёл проверку после переноса; восстановлена предыдущая версия".into(),
                    )),
                    Err(rb_err) => Err(RuntimeError::UnpackFailed(format!(
                        "установленный движок Chromium не прошёл проверку после переноса; не удалось восстановить предыдущую версию ({rb_err}); резервная копия сохранена в '{}'",
                        bak.display()
                    ))),
                },
            }
        }
    }
}

/// Downloads, SHA-256 verifies, and atomically installs Patched Chromium 159 (macOS arm64 / Windows x64).
pub async fn download_patched_chromium(
    data_dir: &Path,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    let spec = if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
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
            chunk_idle_timeout: ARCHIVE_CHUNK_IDLE_TIMEOUT,
            max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
            max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
        }
    } else if cfg!(target_os = "windows") && cfg!(target_arch = "x86_64") {
        RuntimeInstallSpec {
            url: PATCHED_CHROMIUM_WIN_DOWNLOAD_URL,
            dir_name: PATCHED_CHROMIUM_DIR_NAME,
            version: PATCHED_CHROMIUM_VERSION,
            kind: RuntimeKind::PatchedChromium,
            expected_archive_sha: Some(PATCHED_CHROMIUM_WIN_ARCHIVE_SHA256),
            expected_archive_size: Some(PATCHED_CHROMIUM_WIN_ARCHIVE_SIZE),
            archive_root: Some(PATCHED_CHROMIUM_WIN_ARCHIVE_ROOT),
            executable_rel: Some(PATCHED_CHROMIUM_WIN_EXECUTABLE_REL),
            expected_exec_sha: Some(PATCHED_CHROMIUM_WIN_EXECUTABLE_SHA256),
            throttle_progress: true,
            chunk_idle_timeout: ARCHIVE_CHUNK_IDLE_TIMEOUT,
            max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
            max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
        }
    } else {
        return Err(RuntimeError::DownloadFailed(
            "Patched Chromium 159 currently supports macOS Apple Silicon (arm64) and Windows x64".into(),
        ));
    };
    install_runtime_archive(data_dir, spec, on_progress).await
}

/// Downloads the latest stable Chrome for Testing, unpacks with `ditto`, and installs atomically.
pub async fn download_chrome_for_testing(
    data_dir: &Path,
    on_progress: impl Fn(RuntimeDownloadProgress) + Send + 'static,
) -> Result<RuntimeInfo, RuntimeError> {
    on_progress(RuntimeDownloadProgress { runtime_id: "cft-latest".into(), downloaded_bytes: 0, total_bytes: None, stage: "fetching_manifest".into() });
    let client = reqwest::Client::builder()
        .connect_timeout(MANIFEST_REQUEST_TIMEOUT)
        .timeout(MANIFEST_REQUEST_TIMEOUT)
        .build()
        .map_err(|e| RuntimeError::Http(e.to_string()))?;
    let resp = tokio::time::timeout(MANIFEST_REQUEST_TIMEOUT, client.get(CFT_MANIFEST_URL).send())
        .await
        .map_err(|_| RuntimeError::DownloadFailed("CfT manifest request timed out".into()))?
        .map_err(|e| RuntimeError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RuntimeError::DownloadFailed(format!("manifest request returned HTTP {}", resp.status())));
    }
    let manifest: Value = tokio::time::timeout(MANIFEST_REQUEST_TIMEOUT, resp.json())
        .await
        .map_err(|_| RuntimeError::DownloadFailed("CfT manifest body read timed out".into()))?
        .map_err(|e| RuntimeError::DownloadFailed(format!("invalid CfT manifest JSON: {e}")))?;
    let platform = if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") { "mac-arm64" } else { "mac-x64" }
    } else if cfg!(target_os = "windows") { "win64" } else { "linux64" };

    let version = manifest.pointer("/channels/Stable/version").and_then(Value::as_str)
        .ok_or_else(|| RuntimeError::DownloadFailed("missing Stable version in CfT manifest".into()))?;
    if !is_valid_cft_version(version) {
        return Err(RuntimeError::DownloadFailed(format!("invalid CfT version '{version}' in manifest")));
    }
    let url = manifest.pointer("/channels/Stable/downloads/chrome").and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|d| d.get("platform").and_then(Value::as_str) == Some(platform)))
        .and_then(|d| d.get("url")?.as_str())
        .ok_or_else(|| RuntimeError::DownloadFailed(format!("platform '{platform}' not found in CfT stable downloads")))?;
    validate_cft_download_url(url)?;

    let dir_name = format!("cft-{version}");
    install_runtime_archive(
        data_dir,
        RuntimeInstallSpec {
            url, dir_name: &dir_name, version, kind: RuntimeKind::ChromeForTesting,
            expected_archive_sha: None, expected_archive_size: None, archive_root: None,
            executable_rel: None, expected_exec_sha: None, throttle_progress: false,
            chunk_idle_timeout: ARCHIVE_CHUNK_IDLE_TIMEOUT,
            max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
            max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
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
        if !active.iter().any(|bin| is_same_or_inside_dir(bin, &canon)) {
            fs::remove_dir_all(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn is_same_or_inside_dir(path: &Path, dir: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let p = path.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
        let d = dir.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
        p == d || p.strip_prefix(&d).is_some_and(|rest| rest.starts_with('\\'))
    }
    #[cfg(not(target_os = "windows"))]
    {
        path == dir || path.starts_with(dir)
    }
}

fn parse_version_tuple(version: &str) -> Vec<u32> {
    version
        .split_whitespace()
        .find_map(|tok| {
            let parts: Vec<u32> = tok
                .split('.')
                .map(|s| s.parse::<u32>().ok())
                .collect::<Option<Vec<_>>>()?;
            (parts.len() >= 2).then_some(parts)
        })
        .unwrap_or_default()
}

fn patched_display_name(hint: &str, probed: Option<&str>) -> String {
    match probed.and_then(extract_chromium_major).or_else(|| extract_chromium_major(hint)) {
        Some(159) => PATCHED_CHROMIUM_DISPLAY_NAME.to_owned(),
        Some(155) => "Patched Chromium 155 (C++ антидетект)".to_owned(),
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
    let ver = probe_binary_version(&canon).unwrap_or_else(|| "unknown".into());
    push_candidate_with_version(out, seen, &canon, id, label, kind, managed, ver);
}

fn push_candidate_with_version(
    out: &mut Vec<RuntimeInfo>,
    seen: &mut HashSet<PathBuf>,
    bin: &Path,
    id: String,
    label: Option<String>,
    kind: RuntimeKind,
    managed: bool,
    ver: String,
) {
    let canon = canonicalize_or_abs(bin);
    if is_forbidden_runtime_path(&canon) || !seen.insert(canon.clone()) {
        return;
    }
    let name = label.unwrap_or_else(|| match kind {
        RuntimeKind::ChromeForTesting => extract_chromium_major(&ver).map_or_else(|| "Chrome for Testing".into(), |m| format!("Chrome for Testing {m}")),
        RuntimeKind::StockChromium => extract_chromium_major(&ver).map_or_else(|| "Chromium".into(), |m| format!("Chromium {m}")),
        RuntimeKind::PatchedChromium => patched_display_name(&ver, Some(&ver)),
    });
    out.push(make_runtime_info(id, name, ver, kind, &canon, None, managed));
}

fn probe_verified_chromium_version(bin: &Path) -> Option<String> {
    let ver = probe_binary_version(bin)?;
    let lower = ver.to_ascii_lowercase();
    if (lower.contains("chromium") || lower.contains("chrome")) && extract_chromium_major(&ver).is_some() {
        Some(ver)
    } else {
        None
    }
}

/// Validates a user-supplied custom Chromium path (binary, `.app` bundle, or directory),
/// requiring `--version` to identify a real Chromium/Chrome executable.
pub fn validate_custom_runtime_path(custom: &Path) -> Result<RuntimeInfo, RuntimeError> {
    let canon_input = canonicalize_or_abs(custom);
    if is_forbidden_runtime_path(custom) || is_forbidden_runtime_path(&canon_input) {
        return Err(RuntimeError::InvalidBinary(format!("'{}' is a forbidden runtime path", custom.display())));
    }
    let bin = resolve_custom_runtime_binary(custom)
        .ok_or_else(|| RuntimeError::InvalidBinary(format!("'{}' is not an allowed executable or .app bundle", custom.display())))?;
    let canon = canonicalize_or_abs(&bin);
    if is_forbidden_runtime_path(&canon) {
        return Err(RuntimeError::InvalidBinary(format!("'{}' resolves to a forbidden runtime path", custom.display())));
    }
    let ver = probe_verified_chromium_version(&canon)
        .ok_or_else(|| RuntimeError::InvalidBinary(format!("'{}' did not report a Chromium/Chrome version", canon.display())))?;
    let kind = detect_custom_runtime_kind(&canon);
    let name = match kind {
        RuntimeKind::ChromeForTesting => extract_chromium_major(&ver).map_or_else(|| "Chrome for Testing".into(), |m| format!("Chrome for Testing {m}")),
        RuntimeKind::StockChromium => extract_chromium_major(&ver).map_or_else(|| "Chromium".into(), |m| format!("Chromium {m}")),
        RuntimeKind::PatchedChromium => patched_display_name(&ver, Some(&ver)),
    };
    Ok(make_runtime_info("custom".into(), name, ver, kind, &canon, None, false))
}

fn resolve_custom_runtime_binary(custom: &Path) -> Option<PathBuf> {
    if is_forbidden_runtime_path(custom) || is_forbidden_runtime_path(&canonicalize_or_abs(custom)) {
        return None;
    }
    let bin = if custom.is_file() {
        custom.to_path_buf()
    } else if custom.is_dir() {
        if custom.extension().and_then(|e| e.to_str()) == Some("app") { app_bundle_executable(custom)? } else { find_chromium_binary_in_dir(custom)? }
    } else {
        return None;
    };
    (!is_forbidden_runtime_path(&bin) && !is_forbidden_runtime_path(&canonicalize_or_abs(&bin))).then_some(bin)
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
        || run_command_with_timeout(bin, &["--help"], Duration::from_secs(2), false)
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
    let from_cli = || {
        run_command_with_timeout(bin, &["--version"], Duration::from_secs(3), true)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    #[cfg(target_os = "windows")]
    let resolved = if is_windows_chromium_exe_name(bin) {
        probe_windows_manifest_version(bin).or_else(|| probe_windows_pe_version(bin))
    } else {
        from_cli()
    };
    #[cfg(not(target_os = "windows"))]
    let resolved = from_cli();

    let trimmed = resolved?;
    if trimmed.is_empty() { return None; }
    if let Ok(mut c) = cache.lock() { c.insert(key, trimmed.clone()); }
    Some(trimmed)
}

#[cfg(any(target_os = "windows", test))]
fn is_windows_chromium_exe_name(bin: &Path) -> bool {
    bin.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("chrome.exe") || n.eq_ignore_ascii_case("chromium.exe"))
}

#[cfg(any(target_os = "windows", test))]
fn probe_windows_manifest_version(bin: &Path) -> Option<String> {
    if !is_windows_chromium_exe_name(bin) {
        return None;
    }
    let parent = bin.parent()?;
    let mut best: Option<([u32; 4], String)> = None;
    for entry in fs::read_dir(parent).ok()?.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if !path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("manifest"))
        {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let parts: Vec<&str> = stem.split('.').collect();
        if parts.len() != 4 || !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let Ok(a) = parts[0].parse::<u32>() else { continue };
        let Ok(b) = parts[1].parse::<u32>() else { continue };
        let Ok(c) = parts[2].parse::<u32>() else { continue };
        let Ok(d) = parts[3].parse::<u32>() else { continue };
        if a == 0 {
            continue;
        }
        let key = [a, b, c, d];
        if best.as_ref().is_none_or(|(prev, _)| key > *prev) {
            best = Some((key, stem.to_owned()));
        }
    }
    best.map(|(_, ver)| format!("Chromium {ver}"))
}

#[cfg(target_os = "windows")]
fn probe_windows_pe_version(bin: &Path) -> Option<String> {
    const PS_SCRIPT: &str = r#"$vi = (Get-Item -LiteralPath $env:ADB_PROBE_PATH).VersionInfo; $ver = $vi.ProductVersion; if ($ver) { $name = if ($vi.ProductName) { $vi.ProductName } elseif ($vi.FileDescription) { $vi.FileDescription } else { '' }; "$name $ver".Trim() }"#;
    let out = run_command_with_env_timeout(
        Path::new("powershell.exe"),
        &["-NoProfile", "-NonInteractive", "-Command", PS_SCRIPT],
        &[("ADB_PROBE_PATH", bin.as_os_str())],
        Duration::from_secs(4),
        true,
    )?
    .trim()
    .to_owned();
    if out.is_empty() {
        return None;
    }
    let lower = out.to_ascii_lowercase();
    if !lower.contains("chrome") && !lower.contains("chromium") && is_windows_chromium_exe_name(bin) && is_valid_cft_version(&out) {
        return Some(format!("Chromium {out}"));
    }
    Some(out)
}

fn run_command_with_timeout(bin: &Path, args: &[&str], timeout: Duration, require_success: bool) -> Option<String> {
    run_command_with_env_timeout(bin, args, &[], timeout, require_success)
}

fn run_command_with_env_timeout(
    bin: &Path,
    args: &[&str],
    envs: &[(&str, &std::ffi::OsStr)],
    timeout: Duration,
    require_success: bool,
) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let shared_buf = std::sync::Arc::new(Mutex::new(Vec::<u8>::new()));
    let reader_buf = shared_buf.clone();
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        let mut captured = 0usize;
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if captured < MAX_PROBE_OUTPUT_BYTES {
                        let take = n.min(MAX_PROBE_OUTPUT_BYTES - captured);
                        if let Ok(mut buf) = reader_buf.lock() {
                            buf.extend_from_slice(&chunk[..take]);
                        }
                        captured += take;
                    }
                }
            }
        }
        let _ = done_tx.try_send(());
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let st = status?;
    if require_success && !st.success() {
        return None;
    }
    let _ = done_rx.recv_timeout(Duration::from_millis(200));
    let bytes = shared_buf.lock().ok()?.clone();
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn check_zip_unpacked_size_within_limit(zip_path: &Path, limit: u64) -> Result<u64, RuntimeError> {
    let mut archive = zip::ZipArchive::new(io::BufReader::with_capacity(256 * 1024, File::open(zip_path)?))
        .map_err(|e| RuntimeError::UnpackFailed(format!("invalid runtime zip archive: {e}")))?;
    let mut total = 0u64;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| RuntimeError::UnpackFailed(format!("failed to read zip entry metadata: {e}")))?;
        total = total.saturating_add(entry.size());
        if total > limit {
            return Err(RuntimeError::UnpackFailed(format!(
                "runtime zip declared unpacked size exceeds maximum allowed limit ({limit} bytes)"
            )));
        }
    }
    Ok(total)
}

fn check_dir_size_within_limit(root: &Path, limit: u64) -> Result<u64, RuntimeError> {
    fn walk(dir: &Path, acc: &mut u64, limit: u64) -> Result<(), RuntimeError> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                walk(&entry.path(), acc, limit)?;
            } else if ft.is_file() {
                *acc = acc.saturating_add(entry.metadata()?.len());
                if *acc > limit {
                    return Err(RuntimeError::UnpackFailed(format!(
                        "unpacked runtime size exceeds maximum allowed limit ({limit} bytes)"
                    )));
                }
            }
        }
        Ok(())
    }
    let mut total = 0u64;
    walk(root, &mut total, limit)?;
    Ok(total)
}

fn validate_cft_download_url(url: &str) -> Result<(), RuntimeError> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://storage.googleapis.com/") {
        return Err(RuntimeError::DownloadFailed(format!(
            "disallowed CfT download URL (must start with https://storage.googleapis.com/): {trimmed}"
        )));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| RuntimeError::DownloadFailed(format!("invalid CfT download URL: {e}")))?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("storage.googleapis.com")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(RuntimeError::DownloadFailed(format!(
            "disallowed CfT download URL host/scheme: {trimmed}"
        )));
    }
    Ok(())
}

/// Validates every entry in a runtime ZIP archive against Zip-Slip (`..`, absolute paths, drive prefixes)
/// and unsafe symlinks (absolute symlink targets or relative targets escaping the extraction root).
fn validate_runtime_zip_safety(zip_path: &Path) -> Result<(), RuntimeError> {
    use std::io::Read as _;
    use std::path::Component;

    let reader = io::BufReader::with_capacity(256 * 1024, File::open(zip_path)?);
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| RuntimeError::UnpackFailed(format!("invalid runtime zip archive: {e}")))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| RuntimeError::UnpackFailed(format!("failed to read zip entry {i}: {e}")))?;
        let raw_name = entry.name().to_owned();
        let norm_name = raw_name.replace('\\', "/");
        let raw_bytes = raw_name.as_bytes();
        let has_drive = raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':';
        if raw_name.is_empty()
            || raw_name.starts_with(['/', '\\'])
            || has_drive
            || norm_name.split('/').any(|s| s == "..")
        {
            return Err(RuntimeError::UnpackFailed(format!(
                "rejected unsafe archive path (Zip Slip): {raw_name}"
            )));
        }
        let rel_path = entry.enclosed_name().ok_or_else(|| {
            RuntimeError::UnpackFailed(format!("rejected unsafe archive path (Zip Slip): {raw_name}"))
        })?;

        let is_symlink = entry.is_symlink()
            || entry.unix_mode().is_some_and(|m| (m & 0o170_000) == 0o120_000);
        if is_symlink {
            let mut target_bytes = Vec::new();
            (&mut entry)
                .take(4097)
                .read_to_end(&mut target_bytes)
                .map_err(|e| RuntimeError::UnpackFailed(format!("failed to read symlink target for '{raw_name}': {e}")))?;
            if target_bytes.is_empty() || target_bytes.len() > 4096 {
                return Err(RuntimeError::UnpackFailed(format!(
                    "rejected invalid symlink entry '{raw_name}'"
                )));
            }
            let target_str = std::str::from_utf8(&target_bytes).map_err(|_| {
                RuntimeError::UnpackFailed(format!("rejected non-UTF-8 symlink target in '{raw_name}'"))
            })?;
            let tb = target_str.as_bytes();
            let target_has_drive = tb.len() >= 2 && tb[0].is_ascii_alphabetic() && tb[1] == b':';
            if target_str.starts_with(['/', '\\']) || target_has_drive {
                return Err(RuntimeError::UnpackFailed(format!(
                    "rejected absolute symlink target '{target_str}' in '{raw_name}'"
                )));
            }
            let mut stack: Vec<std::ffi::OsString> = rel_path
                .parent()
                .map(|p| {
                    p.components()
                        .filter_map(|c| match c {
                            Component::Normal(seg) => Some(seg.to_os_string()),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let target_norm = target_str.replace('\\', "/");
            for comp in Path::new(&target_norm).components() {
                match comp {
                    Component::Normal(seg) => stack.push(seg.to_os_string()),
                    Component::CurDir => {}
                    Component::ParentDir => {
                        if stack.pop().is_none() {
                            return Err(RuntimeError::UnpackFailed(format!(
                                "rejected escaping symlink '{raw_name}' -> '{target_str}'"
                            )));
                        }
                    }
                    Component::RootDir | Component::Prefix(_) => {
                        return Err(RuntimeError::UnpackFailed(format!(
                            "rejected unsafe symlink '{raw_name}' -> '{target_str}'"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn unpack_runtime_zip(zip_path: &Path, dest_dir: &Path) -> Result<(), RuntimeError> {
    #[cfg(target_os = "macos")]
    {
        validate_runtime_zip_safety(zip_path)?;
        let st = Command::new("/usr/bin/ditto").args(["-x", "-k"]).arg(zip_path).arg(dest_dir).status()
            .map_err(|e| RuntimeError::UnpackFailed(format!("failed to invoke ditto: {e}")))?;
        if !st.success() { return Err(RuntimeError::UnpackFailed(format!("ditto exited with status {st}"))); }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let reader = io::BufReader::with_capacity(256 * 1024, File::open(zip_path)?);
        let mut archive = zip::ZipArchive::new(reader).map_err(|e| RuntimeError::UnpackFailed(e.to_string()))?;
        for i in 0..archive.len() {
            let mut e = archive.by_index(i).map_err(|e| RuntimeError::UnpackFailed(e.to_string()))?;
            let rel = e
                .enclosed_name()
                .ok_or_else(|| RuntimeError::UnpackFailed("zip slip".into()))?;
            if e.is_symlink() {
                continue;
            }
            let out = dest_dir.join(rel);
            if e.is_dir() {
                fs::create_dir_all(&out)?;
            } else {
                if let Some(p) = out.parent() {
                    fs::create_dir_all(p)?;
                }
                let mut writer = io::BufWriter::with_capacity(256 * 1024, File::create(&out)?);
                io::copy(&mut e, &mut writer)?;
                writer.flush()?;
                #[cfg(all(unix, not(target_os = "macos")))]
                if let Some(mode) = e.unix_mode() {
                    if mode & 0o111 != 0 {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o755));
                    }
                }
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
        #[cfg(unix)]
        {
            fs::write(path, format!("#!/bin/sh\necho '{ver}'\n")).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat") {
                fs::write(path, format!("@echo off\r\necho {ver}\r\n")).unwrap();
            } else {
                fs::write(path, b"MZ-fake-chrome-binary").unwrap();
                if is_windows_chromium_exe_name(path) {
                    if let Some(tok) = ver.split_whitespace().find(|t| t.split('.').count() == 4 && is_valid_cft_version(t)) {
                        fs::write(path.parent().unwrap().join(format!("{tok}.manifest")), b"<assembly/>").unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn major_version_forbidden_paths_priority_prune_and_custom_bundle() {
        assert_eq!(extract_chromium_major("Google Chrome for Testing 136.0.7103.92"), Some(136));
        assert_eq!(extract_chromium_major("Chromium 155.0.8059.85"), Some(155));
        assert_eq!((extract_chromium_major("145.0.7632.0"), extract_chromium_major("unknown")), (Some(145), None));

        for bad in [
            "/Applications/AliasMode.app/Contents/MacOS/AliasMode",
            "/Users/u/Library/Application Support/com.aliasmode.desktop/runtimes/c",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Users\Alice\AppData\Local\Google\Chrome\Application\chrome.exe",
            r"C:\Users\Alice\AppData\Local\AliasMode\chrome.exe",
        ] {
            assert!(is_forbidden_runtime_path(Path::new(bad)), "{bad}");
        }
        for ok in [
            "/Applications/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "/Users/u/Library/Caches/ms-playwright/chromium-1255/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            r"C:\Users\Alice\AppData\Roaming\com.antidebrowser.desktop\runtimes\patched-chromium-155.0.8059.85\chrome.exe",
            r"C:\Users\Alice\AppData\Local\ms-playwright\chromium-1255\chrome-win64\chrome.exe",
        ] {
            assert!(!is_forbidden_runtime_path(Path::new(ok)), "{ok}");
        }

        let tmp = TempDirGuard::new("prio");
        #[cfg(not(target_os = "windows"))]
        {
            write_fake_bin(&tmp.path().join("runtimes/cft-135.0.0.1/chrome-mac-arm64").join(KNOWN_APP_RELS[0]), "Google Chrome for Testing 135.0.0.1");
            write_fake_bin(&tmp.path().join("runtimes/cft-136.0.0.2/chrome-mac-arm64").join(KNOWN_APP_RELS[0]), "Google Chrome for Testing 136.0.0.2");
            write_fake_bin(&tmp.path().join("runtimes/patched-chromium-155.0.8059.85").join(KNOWN_APP_RELS[1]), "Chromium 155.0.8059.85");
            write_fake_bin(&tmp.path().join("runtimes/patched-chromium-159.0.8154.34").join(KNOWN_APP_RELS[1]), "Chromium 159.0.8154.34");
        }
        #[cfg(target_os = "windows")]
        {
            write_fake_bin(&tmp.path().join("runtimes/cft-135.0.0.1/chrome-win64/chrome.exe"), "Google Chrome for Testing 135.0.0.1");
            write_fake_bin(&tmp.path().join("runtimes/cft-136.0.0.2/chrome-win64/chrome.exe"), "Google Chrome for Testing 136.0.0.2");
            write_fake_bin(&tmp.path().join("runtimes/patched-chromium-155.0.8059.85/chrome.exe"), "Chromium 155.0.8059.85");
            write_fake_bin(&tmp.path().join("runtimes/patched-chromium-159.0.8154.34/chrome.exe"), "Chromium 159.0.8154.34");
        }

        let found = discover_runtimes(tmp.path(), None);
        assert_eq!((found[0].id.as_str(), found[0].kind, found[0].name.as_str()), ("managed-patched-chromium-159.0.8154.34", RuntimeKind::PatchedChromium, PATCHED_CHROMIUM_DISPLAY_NAME));
        assert_eq!((found[1].id.as_str(), found[1].kind, found[1].name.as_str()), ("managed-patched-chromium-155.0.8059.85", RuntimeKind::PatchedChromium, "Patched Chromium 155 (C++ антидетект)"));
        assert!(found[0].managed && found[0].capabilities.supports_native_fingerprint_flags && found[0].capabilities.supports_keep_alive);
        assert_eq!(resolve_active_runtime(tmp.path(), &AppSettings::default()).unwrap().id, "managed-patched-chromium-159.0.8154.34");

        assert_eq!(prune_unused_runtimes(tmp.path(), &[found[0].executable_path.clone()]).unwrap(), 3);
        assert!(tmp.path().join("runtimes/patched-chromium-159.0.8154.34").is_dir() && !tmp.path().join("runtimes/cft-135.0.0.1").exists());

        #[cfg(not(target_os = "windows"))]
        {
            let bundle = tmp.path().join("My Builds/Chromium.app");
            let bin = bundle.join("Contents/MacOS/Chromium");
            write_fake_bin(&bin, "Chromium 140.0.0.1");
            assert_eq!(resolve_custom_runtime_binary(&bundle), Some(bin.clone()));
            assert_eq!(resolve_custom_runtime_binary(bundle.parent().unwrap()), Some(bin.clone()));
            assert_eq!(resolve_custom_runtime_binary(&bin), Some(bin.clone()));
            assert_eq!(resolve_custom_runtime_binary(Path::new("/Applications/Google Chrome.app")), None);
            assert!(discover_runtimes(tmp.path(), Some(&bundle.to_string_lossy())).iter().any(|r| r.id == "custom" && Path::new(&r.executable_path) == canonicalize_or_abs(&bin)));
        }
        #[cfg(target_os = "windows")]
        {
            let custom_dir = tmp.path().join("My Builds");
            let bin = custom_dir.join("chrome.exe");
            write_fake_bin(&bin, "Chromium 140.0.0.1");
            assert_eq!(resolve_custom_runtime_binary(&custom_dir), Some(bin.clone()));
            assert_eq!(resolve_custom_runtime_binary(&bin), Some(bin.clone()));
            assert_eq!(resolve_custom_runtime_binary(Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe")), None);
            assert!(discover_runtimes(tmp.path(), Some(&custom_dir.to_string_lossy())).iter().any(|r| r.id == "custom" && crate::process_macos::paths_match(Path::new(&r.executable_path), &canonicalize_or_abs(&bin))));
        }
    }

    #[tokio::test]
    async fn download_patched_chromium_verifies_two_layer_sha256_and_caches() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tmp = TempDirGuard::new("dl-patched");
        let src = tmp.path().join("src_zip");
        let (archive_root, exec_rel) = if cfg!(target_os = "windows") {
            (PATCHED_CHROMIUM_WIN_ARCHIVE_ROOT, PATCHED_CHROMIUM_WIN_EXECUTABLE_REL)
        } else {
            (PATCHED_CHROMIUM_ARCHIVE_ROOT, PATCHED_CHROMIUM_EXECUTABLE_REL)
        };
        let fake_bin = src.join(archive_root).join(exec_rel);
        write_fake_bin(&fake_bin, "Chromium 159.0.8154.34");
        let exec_sha = compute_file_sha256(&fake_bin).unwrap();
        let zip_path = tmp.path().join("fixture.zip");
        #[cfg(target_os = "macos")]
        assert!(Command::new("/usr/bin/ditto").args(["-c", "-k", "--sequesterRsrc"]).arg(&src).arg(&zip_path).status().unwrap().success());
        #[cfg(target_os = "windows")]
        {
            let file = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            zw.start_file(format!("{archive_root}/{exec_rel}"), opts).unwrap();
            zw.write_all(&fs::read(&fake_bin).unwrap()).unwrap();
            let manifest_path = fake_bin.parent().unwrap().join("159.0.8154.34.manifest");
            zw.start_file(format!("{archive_root}/159.0.8154.34.manifest"), opts).unwrap();
            zw.write_all(&fs::read(&manifest_path).unwrap()).unwrap();
            zw.finish().unwrap();
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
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
        fn mk<'a>(
            url: &'a str,
            asha: &'a str,
            archive_size: u64,
            archive_root: &'a str,
            exec_rel: &'a str,
            exec_sha: &'a str,
        ) -> RuntimeInstallSpec<'a> {
            RuntimeInstallSpec {
                url, dir_name: PATCHED_CHROMIUM_DIR_NAME, version: PATCHED_CHROMIUM_VERSION, kind: RuntimeKind::PatchedChromium,
                expected_archive_sha: Some(asha), expected_archive_size: Some(archive_size),
                archive_root: Some(archive_root), executable_rel: Some(exec_rel),
                expected_exec_sha: Some(exec_sha), throttle_progress: true,
                chunk_idle_timeout: ARCHIVE_CHUNK_IDLE_TIMEOUT, max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
                max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
            }
        }
        let bad_sha = "0".repeat(64);
        assert!(matches!(install_runtime_archive(&data_dir, mk(&url, &bad_sha, archive_size, archive_root, exec_rel, &exec_sha), |_| {}).await, Err(RuntimeError::ChecksumMismatch { .. })));

        let info = install_runtime_archive(&data_dir, mk(&url, &archive_sha, archive_size, archive_root, exec_rel, &exec_sha), |_| {}).await.unwrap();
        assert_eq!((info.id.as_str(), info.kind, info.name.as_str(), info.sha256.as_deref()),
            ("managed-patched-chromium-159.0.8154.34", RuntimeKind::PatchedChromium, PATCHED_CHROMIUM_DISPLAY_NAME, Some(exec_sha.as_str())));
        assert!(data_dir.join("runtimes").join(PATCHED_CHROMIUM_DIR_NAME).join(exec_rel).is_file());
        srv.abort();

        let cached = install_runtime_archive(&data_dir, mk("http://127.0.0.1:1/unreachable.zip", &archive_sha, archive_size, archive_root, exec_rel, &exec_sha), |_| {}).await.unwrap();
        assert_eq!((cached.id, cached.sha256), (info.id, info.sha256));
    }

    #[test]
    fn audit2_rejects_non_browser_custom_binary() {
        let tmp = TempDirGuard::new("bad-custom");
        let txt = tmp.path().join("notes.txt");
        fs::write(&txt, b"hello world").unwrap();
        assert!(!discover_runtimes(tmp.path(), Some(&txt.to_string_lossy())).iter().any(|r| r.id == "custom"));

        let fake_tool = tmp.path().join(if cfg!(windows) { "my-tool.cmd" } else { "my-tool" });
        write_fake_bin(&fake_tool, "GNU coreutils 9.1");
        assert!(!discover_runtimes(tmp.path(), Some(&fake_tool.to_string_lossy())).iter().any(|r| r.id == "custom"));

        let good_chrome = tmp.path().join(if cfg!(windows) { "my-chromium.cmd" } else { "my-chromium" });
        write_fake_bin(&good_chrome, "Chromium 142.0.7000.1");
        assert!(discover_runtimes(tmp.path(), Some(&good_chrome.to_string_lossy())).iter().any(|r| r.id == "custom" && r.version.contains("142.0.7000.1")));
        assert!(validate_custom_runtime_path(&txt).is_err());
        assert!(validate_custom_runtime_path(&fake_tool).is_err());
        assert!(validate_custom_runtime_path(&good_chrome).is_ok());
    }

    #[tokio::test]
    async fn audit2_version_validation_download_idle_timeout_size_limit_and_part_cleanup() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        for ok in ["136.0.7103.92", "155", "1.2.3"] {
            assert!(is_valid_cft_version(ok), "expected valid version: {ok}");
        }
        for bad in ["", "../evil", "136/foo", "136..1", ".136", "136.", "136 0", "136.0-beta"] {
            assert!(!is_valid_cft_version(bad), "expected invalid version: {bad}");
        }

        let tmp = TempDirGuard::new("dl-limits");
        let data_dir = tmp.path().join("app_data");

        // 1. Oversized archive rejected and leaves no .part file
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = l1.local_addr().unwrap();
        let s1 = tokio::spawn(async move {
            if let Ok((mut s, _)) = l1.accept().await {
                let _ = s.read(&mut [0u8; 512]).await;
                let payload = vec![b'A'; 4096];
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).as_bytes()).await;
                let _ = s.write_all(&payload).await;
            }
        });
        let err1 = install_runtime_archive(&data_dir, RuntimeInstallSpec {
            url: &format!("http://{addr1}/big.zip"), dir_name: "cft-136.0.0.1", version: "136.0.0.1",
            kind: RuntimeKind::ChromeForTesting, expected_archive_sha: None, expected_archive_size: None,
            archive_root: None, executable_rel: None, expected_exec_sha: None, throttle_progress: false,
            chunk_idle_timeout: Duration::from_secs(2), max_archive_bytes: 1024,
            max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
        }, |_| {}).await;
        assert!(matches!(err1, Err(RuntimeError::DownloadFailed(_))));
        s1.abort();

        // 2. Stalled stream hits chunk idle timeout and cleans up .part file
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        let s2 = tokio::spawn(async move {
            if let Ok((mut s, _)) = l2.accept().await {
                let _ = s.read(&mut [0u8; 512]).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npart").await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
        let err2 = install_runtime_archive(&data_dir, RuntimeInstallSpec {
            url: &format!("http://{addr2}/stall.zip"), dir_name: "cft-136.0.0.2", version: "136.0.0.2",
            kind: RuntimeKind::ChromeForTesting, expected_archive_sha: None, expected_archive_size: None,
            archive_root: None, executable_rel: None, expected_exec_sha: None, throttle_progress: false,
            chunk_idle_timeout: Duration::from_millis(200), max_archive_bytes: 10_000,
            max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
        }, |_| {}).await;
        assert!(matches!(err2, Err(RuntimeError::DownloadFailed(_))));
        s2.abort();

        let leftovers: Vec<_> = fs::read_dir(data_dir.join("runtimes")).unwrap().flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part")).collect();
        assert!(leftovers.is_empty(), "leftover .part files found: {leftovers:?}");
    }

    #[tokio::test]
    async fn audit3_corrupt_cft_reinstall_symlink_forbidden_large_stdout_and_unpack_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tmp = TempDirGuard::new("audit3-rt");

        // 11b. Symlink pointing to forbidden runtime path must be rejected before probing
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let fake_forbidden = tmp.path().join("Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
            write_fake_bin(&fake_forbidden, "Google Chrome 136.0.0.1");
            let alias = tmp.path().join("innocent-browser");
            symlink(&fake_forbidden, &alias).unwrap();
            assert!(validate_custom_runtime_path(&alias).is_err(), "symlink to Google Chrome.app must be rejected");
        }

        // 11c. run_command_with_timeout must handle >64KB stdout without deadlock
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let big_out = tmp.path().join("big-stdout.sh");
            fs::write(&big_out, "#!/bin/sh\nawk 'BEGIN { for (i = 0; i < 4000; i++) print \"Chromium 136.0.0.1 line_padding_1234567890\" }'\n").unwrap();
            fs::set_permissions(&big_out, fs::Permissions::from_mode(0o755)).unwrap();
            let out = run_command_with_timeout(&big_out, &[], Duration::from_secs(3), true);
            assert!(out.as_ref().is_some_and(|s| s.len() > 100_000), "expected >100KB output without deadlock, got {:?}", out.map(|s| s.len()));

            // Timeout with a grandchild holding stdout open must still return promptly
            let hang_sh = tmp.path().join("hang-grandchild.sh");
            fs::write(&hang_sh, "#!/bin/sh\nsleep 30\n").unwrap();
            fs::set_permissions(&hang_sh, fs::Permissions::from_mode(0o755)).unwrap();
            let t_hang = Instant::now();
            assert!(run_command_with_timeout(&hang_sh, &[], Duration::from_millis(200), false).is_none());
            assert!(t_hang.elapsed() < Duration::from_secs(2), "timeout blocked waiting on grandchild stdout: {:?}", t_hang.elapsed());
        }

        // 11a. Corrupted existing CfT on disk (fails --version probe) must be deleted and reinstalled
        #[cfg(target_os = "macos")]
        {
            let data_dir = tmp.path().join("app_data");
            let broken_bin = data_dir.join("runtimes/cft-136.0.0.9/chrome-mac-arm64").join(KNOWN_APP_RELS[0]);
            fs::create_dir_all(broken_bin.parent().unwrap()).unwrap();
            fs::write(&broken_bin, "#!/bin/sh\nexit 1\n").unwrap();
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&broken_bin, fs::Permissions::from_mode(0o755)).unwrap();
            }

            let src = tmp.path().join("good_cft");
            let good_bin = src.join("chrome-mac-arm64").join(KNOWN_APP_RELS[0]);
            write_fake_bin(&good_bin, "Google Chrome for Testing 136.0.0.9");
            let zip_path = tmp.path().join("cft.zip");
            assert!(Command::new("/usr/bin/ditto").args(["-c", "-k", "--sequesterRsrc"]).arg(&src).arg(&zip_path).status().unwrap().success());
            let archive_bytes = fs::read(&zip_path).unwrap();

            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let hits_c = hits.clone();
            let srv = tokio::spawn(async move {
                if let Ok((mut s, _)) = l.accept().await {
                    hits_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = s.read(&mut [0u8; 1024]).await;
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", archive_bytes.len()).as_bytes()).await;
                    let _ = s.write_all(&archive_bytes).await;
                }
            });

            let installed = install_runtime_archive(&data_dir, RuntimeInstallSpec {
                url: &format!("http://{addr}/cft.zip"), dir_name: "cft-136.0.0.9", version: "136.0.0.9",
                kind: RuntimeKind::ChromeForTesting, expected_archive_sha: None, expected_archive_size: None,
                archive_root: None, executable_rel: None, expected_exec_sha: None, throttle_progress: false,
                chunk_idle_timeout: Duration::from_secs(5), max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
                max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
            }, |_| {}).await.unwrap();
            srv.abort();
            assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1, "corrupted CfT must trigger re-download");
            assert!(installed.version.contains("136.0.0.9"));

            // 11d. Unpacked size limit rejects oversized extracted archive and cleans stage dir
            let big_src = tmp.path().join("big_unpacked");
            let big_bin = big_src.join("chrome-mac-arm64").join(KNOWN_APP_RELS[0]);
            write_fake_bin(&big_bin, "Google Chrome for Testing 136.0.0.10");
            fs::write(big_src.join("payload.bin"), vec![b'X'; 4096]).unwrap();
            let big_zip = tmp.path().join("big_unpacked.zip");
            assert!(Command::new("/usr/bin/ditto").args(["-c", "-k", "--sequesterRsrc"]).arg(&big_src).arg(&big_zip).status().unwrap().success());
            let big_bytes = fs::read(&big_zip).unwrap();
            let l_big = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr_big = l_big.local_addr().unwrap();
            let srv_big = tokio::spawn(async move {
                if let Ok((mut s, _)) = l_big.accept().await {
                    let _ = s.read(&mut [0u8; 1024]).await;
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", big_bytes.len()).as_bytes()).await;
                    let _ = s.write_all(&big_bytes).await;
                }
            });
            let err_unpacked = install_runtime_archive(&data_dir, RuntimeInstallSpec {
                url: &format!("http://{addr_big}/big.zip"), dir_name: "cft-136.0.0.10", version: "136.0.0.10",
                kind: RuntimeKind::ChromeForTesting, expected_archive_sha: None, expected_archive_size: None,
                archive_root: None, executable_rel: None, expected_exec_sha: None, throttle_progress: false,
                chunk_idle_timeout: Duration::from_secs(5), max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
                max_unpacked_bytes: 1024,
            }, |_| {}).await;
            srv_big.abort();
            assert!(matches!(err_unpacked, Err(RuntimeError::UnpackFailed(_))), "expected UnpackFailed for oversized unpacked dir, got {err_unpacked:?}");
            assert!(!data_dir.join("runtimes/cft-136.0.0.10").exists());
        }
    }

    #[tokio::test]
    async fn audit4_preserves_existing_runtime_excludes_broken_bounded_reader_and_pre_unpack_zip_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tmp = TempDirGuard::new("audit4-rt");

        // 1. Existing managed runtime is preserved when replacement download fails (no early remove_dir_all)
        let data_dir = tmp.path().join("app_data");
        let (archive_root, exec_rel) = if cfg!(target_os = "windows") {
            (PATCHED_CHROMIUM_WIN_ARCHIVE_ROOT, PATCHED_CHROMIUM_WIN_EXECUTABLE_REL)
        } else {
            (PATCHED_CHROMIUM_ARCHIVE_ROOT, PATCHED_CHROMIUM_EXECUTABLE_REL)
        };
        let existing_dir = data_dir.join("runtimes").join(PATCHED_CHROMIUM_DIR_NAME);
        let existing_bin = existing_dir.join(exec_rel);
        write_fake_bin(&existing_bin, "Chromium 155.0.8059.85");
        let wrong_sha = "f".repeat(64);
        let dl_err = install_runtime_archive(
            &data_dir,
            RuntimeInstallSpec {
                url: "http://127.0.0.1:1/unreachable.zip",
                dir_name: PATCHED_CHROMIUM_DIR_NAME,
                version: PATCHED_CHROMIUM_VERSION,
                kind: RuntimeKind::PatchedChromium,
                expected_archive_sha: None,
                expected_archive_size: None,
                archive_root: Some(archive_root),
                executable_rel: Some(exec_rel),
                expected_exec_sha: Some(&wrong_sha),
                throttle_progress: false,
                chunk_idle_timeout: Duration::from_millis(400),
                max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
                max_unpacked_bytes: MAX_UNPACKED_RUNTIME_BYTES,
            },
            |_| {},
        )
        .await;
        assert!(dl_err.is_err(), "expected download error");
        assert!(
            existing_bin.is_file(),
            "existing managed runtime must NOT be deleted when replacement download fails"
        );

        // 2. Broken managed Patched Chromium is excluded so working CfT wins priority
        let prio_dir = tmp.path().join("prio_data");
        #[cfg(not(target_os = "windows"))]
        {
            let broken_patched = prio_dir
                .join("runtimes/patched-chromium-155.0.8059.85")
                .join(KNOWN_APP_RELS[1]);
            fs::create_dir_all(broken_patched.parent().unwrap()).unwrap();
            fs::write(&broken_patched, "#!/bin/sh\nexit 1\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&broken_patched, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let good_cft = prio_dir
                .join("runtimes/cft-136.0.0.5/chrome-mac-arm64")
                .join(KNOWN_APP_RELS[0]);
            write_fake_bin(&good_cft, "Google Chrome for Testing 136.0.0.5");
        }
        #[cfg(target_os = "windows")]
        {
            let broken_patched = prio_dir.join("runtimes/patched-chromium-155.0.8059.85/chrome.exe");
            fs::create_dir_all(broken_patched.parent().unwrap()).unwrap();
            fs::write(&broken_patched, b"not-a-valid-exe").unwrap();
            let good_cft = prio_dir.join("runtimes/cft-136.0.0.5/chrome-win64/chrome.exe");
            write_fake_bin(&good_cft, "Google Chrome for Testing 136.0.0.5");
        }
        let discovered = discover_runtimes(&prio_dir, None);
        assert!(
            !discovered.iter().any(|r| r.id == "managed-patched-chromium-155.0.8059.85"),
            "broken managed runtime must not be returned as installed: {discovered:?}"
        );
        let active = resolve_active_runtime(&prio_dir, &AppSettings::default()).unwrap();
        assert_eq!(active.id, "managed-cft-136.0.0.5");

        // 3. run_command_with_timeout must NOT hang when parent exits 0 but grandchild keeps stdout open
        #[cfg(unix)]
        {
            let gc_sh = tmp.path().join("grandchild-stdout.sh");
            fs::write(&gc_sh, "#!/bin/sh\necho 'Chromium 141.0.0.1'\nsleep 5 &\nexit 0\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&gc_sh, fs::Permissions::from_mode(0o755)).unwrap();
            let t0 = Instant::now();
            let out = run_command_with_timeout(&gc_sh, &[], Duration::from_secs(3), true);
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "run_command_with_timeout hung on grandchild holding stdout: {:?}",
                t0.elapsed()
            );
            assert!(
                out.as_deref().is_some_and(|s| s.contains("Chromium 141.0.0.1")),
                "expected captured version before grandchild timeout, got {out:?}"
            );
        }

        // 4. Zip bomb / oversized declared uncompressed size rejected BEFORE unpacking
        let bomb_zip = tmp.path().join("bomb.zip");
        {
            let file = File::create(&bomb_zip).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("payload.bin", opts).unwrap();
            // 512 KiB of zeros compresses to < 1 KiB
            zw.write_all(&vec![0u8; 512 * 1024]).unwrap();
            zw.finish().unwrap();
        }
        let bomb_bytes = fs::read(&bomb_zip).unwrap();
        assert!(bomb_bytes.len() < 4096, "fixture zip should be small compressed");
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let _ = s.read(&mut [0u8; 1024]).await;
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bomb_bytes.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = s.write_all(&bomb_bytes).await;
            }
        });
        let bomb_err = install_runtime_archive(
            &data_dir,
            RuntimeInstallSpec {
                url: &format!("http://{addr}/bomb.zip"),
                dir_name: "cft-136.0.0.99",
                version: "136.0.0.99",
                kind: RuntimeKind::ChromeForTesting,
                expected_archive_sha: None,
                expected_archive_size: None,
                archive_root: None,
                executable_rel: None,
                expected_exec_sha: None,
                throttle_progress: false,
                chunk_idle_timeout: Duration::from_secs(3),
                max_archive_bytes: MAX_RUNTIME_ARCHIVE_BYTES,
                max_unpacked_bytes: 16 * 1024,
            },
            |_| {},
        )
        .await;
        srv.abort();
        match bomb_err {
            Err(RuntimeError::UnpackFailed(msg)) => {
                assert!(
                    msg.contains("declared"),
                    "expected pre-unpack declared size rejection, got: {msg}"
                );
            }
            other => panic!("expected UnpackFailed for oversized zip, got {other:?}"),
        }
    }

    #[test]
    fn windows_manifest_version_probe_and_patched_constants() {
        assert!(PATCHED_CHROMIUM_WIN_DOWNLOAD_URL.ends_with("windows-x64.zip"));
        assert_eq!(PATCHED_CHROMIUM_WIN_ARCHIVE_SHA256.len(), 64);
        assert_eq!(PATCHED_CHROMIUM_WIN_ARCHIVE_SIZE, 214_909_917);
        assert_eq!(PATCHED_CHROMIUM_WIN_EXECUTABLE_REL, "chrome.exe");
        assert_eq!(PATCHED_CHROMIUM_WIN_EXECUTABLE_SHA256.len(), 64);

        let tmp = TempDirGuard::new("win-manifest");
        let win_dir = tmp.path().join("win-rt");
        fs::create_dir_all(&win_dir).unwrap();
        let chrome_exe = win_dir.join("chrome.exe");
        fs::write(&chrome_exe, b"MZ").unwrap();
        assert_eq!(probe_windows_manifest_version(&chrome_exe), None);

        fs::write(win_dir.join("unrelated.manifest"), b"<assembly/>").unwrap();
        fs::write(win_dir.join("155.0.8059.85.manifest"), b"<assembly/>").unwrap();
        assert_eq!(
            probe_windows_manifest_version(&chrome_exe).as_deref(),
            Some("Chromium 155.0.8059.85")
        );

        let tool_exe = win_dir.join("my-tool.exe");
        fs::write(&tool_exe, b"MZ").unwrap();
        assert_eq!(probe_windows_manifest_version(&tool_exe), None);

        let chromium_exe = win_dir.join("chromium.exe");
        fs::write(&chromium_exe, b"MZ").unwrap();
        fs::write(win_dir.join("156.0.1.2.manifest"), b"<assembly/>").unwrap();
        assert_eq!(
            probe_windows_manifest_version(&chromium_exe).as_deref(),
            Some("Chromium 156.0.1.2")
        );
    }

    #[test]
    fn audit5_windows_manifest_probe_handles_cyrillic_filenames_without_panicking() {
        let tmp = TempDirGuard::new("win-manifest-cyrillic");
        let win_dir = tmp.path().join("win-rt");
        fs::create_dir_all(&win_dir).unwrap();
        let chrome_exe = win_dir.join("chrome.exe");
        fs::write(&chrome_exe, b"MZ").unwrap();
        fs::write(win_dir.join("данные.txt"), b"cyrillic").unwrap();
        fs::write(win_dir.join("привет.MANIFEST"), b"<assembly/>").unwrap();
        fs::write(win_dir.join("155.0.8059.85.manifest"), b"<assembly/>").unwrap();

        assert_eq!(
            probe_windows_manifest_version(&chrome_exe).as_deref(),
            Some("Chromium 155.0.8059.85")
        );
    }

    #[test]
    fn audit5_swap_staged_runtime_preserves_existing_on_rename_error_and_rolls_back_on_verify_failure() {
        let tmp = TempDirGuard::new("swap-rollback");
        let root = tmp.path().join("runtimes");
        fs::create_dir_all(&root).unwrap();

        // 1. Failing rename of existing final_dir -> bak must NOT delete final_dir and must clean stage_dir
        let final_dir = root.join("patched-chromium-155.0.8059.85");
        let stage_dir = root.join(".patched-stage-1");
        let install_src = stage_dir.join("inner");
        fs::create_dir_all(&final_dir).unwrap();
        fs::create_dir_all(&install_src).unwrap();
        fs::write(final_dir.join("chrome.exe"), b"old-working-binary").unwrap();
        fs::write(install_src.join("chrome.exe"), b"new-staged-binary").unwrap();

        let err_busy = swap_staged_runtime_dir(
            &root,
            "patched-chromium-155.0.8059.85",
            &stage_dir,
            &install_src,
            &final_dir,
            |_from, _to| Err(io::Error::new(io::ErrorKind::PermissionDenied, "file locked by running chrome")),
            |dir| Some(dir.join("chrome.exe")),
            |_| Some("Chromium 155.0.8059.85".into()),
        );
        assert!(
            matches!(err_busy, Err(RuntimeError::UnpackFailed(_))),
            "expected UnpackFailed when existing runtime cannot be renamed, got: {err_busy:?}"
        );
        assert_eq!(
            fs::read(final_dir.join("chrome.exe")).unwrap(),
            b"old-working-binary",
            "existing working Chromium directory must remain completely untouched on rename error"
        );
        assert!(!stage_dir.exists(), "stage_dir must be cleaned up on rename error");

        // 2. Post-swap probe failure must roll back final_dir from backup
        let stage_dir2 = root.join(".patched-stage-2");
        let install_src2 = stage_dir2.join("inner");
        fs::create_dir_all(&install_src2).unwrap();
        fs::write(install_src2.join("chrome.exe"), b"broken-new-binary").unwrap();

        let err_verify = swap_staged_runtime_dir(
            &root,
            "patched-chromium-155.0.8059.85",
            &stage_dir2,
            &install_src2,
            &final_dir,
            |from, to| fs::rename(from, to),
            |dir| Some(dir.join("chrome.exe")),
            |_| None,
        );
        assert!(
            matches!(err_verify, Err(RuntimeError::UnpackFailed(_))),
            "expected UnpackFailed when post-swap probe fails, got: {err_verify:?}"
        );
        assert_eq!(
            fs::read(final_dir.join("chrome.exe")).unwrap(),
            b"old-working-binary",
            "final_dir must be rolled back from backup when post-swap probe fails"
        );
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("-old-"))
            .collect();
        assert!(leftovers.is_empty(), "backup dir must be moved back, found leftovers: {leftovers:?}");

        // 3. Post-swap find_bin returning None must also roll back final_dir from backup
        let stage_dir3 = root.join(".patched-stage-3");
        fs::create_dir_all(&stage_dir3).unwrap();
        fs::write(stage_dir3.join("other.bin"), b"no-chrome").unwrap();

        let err_missing = swap_staged_runtime_dir(
            &root,
            "patched-chromium-155.0.8059.85",
            &stage_dir3,
            &stage_dir3,
            &final_dir,
            |from, to| fs::rename(from, to),
            |_| None,
            |_| Some("Chromium 155.0.8059.85".into()),
        );
        assert!(matches!(err_missing, Err(RuntimeError::UnpackFailed(_))));
        assert_eq!(
            fs::read(final_dir.join("chrome.exe")).unwrap(),
            b"old-working-binary",
            "final_dir must be rolled back when find_bin fails after rename"
        );

        // 4. Successful swap replaces final_dir and cleans backup
        let stage_dir4 = root.join(".patched-stage-4");
        fs::create_dir_all(&stage_dir4).unwrap();
        fs::write(stage_dir4.join("chrome.exe"), b"good-new-binary").unwrap();

        let (bin, ver) = swap_staged_runtime_dir(
            &root,
            "patched-chromium-155.0.8059.85",
            &stage_dir4,
            &stage_dir4,
            &final_dir,
            |from, to| fs::rename(from, to),
            |dir| Some(dir.join("chrome.exe")),
            |_| Some("Chromium 155.0.8059.85".into()),
        )
        .unwrap();
        assert_eq!(bin, final_dir.join("chrome.exe"));
        assert_eq!(ver, "Chromium 155.0.8059.85");
        assert_eq!(fs::read(final_dir.join("chrome.exe")).unwrap(), b"good-new-binary");
        let leftovers4: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("-old-"))
            .collect();
        assert!(leftovers4.is_empty(), "backup dir must be removed after verified swap");
    }

    #[test]
    fn audit6_swap_staged_runtime_first_install_message_and_rollback_failure_reports_backup_path() {
        let tmp = TempDirGuard::new("swap-audit6");
        let root = tmp.path().join("runtimes");
        fs::create_dir_all(&root).unwrap();

        // 1. First install (no backup) failing verification must NOT claim previous version was restored
        let fresh_final = root.join("patched-first-install");
        let stage1 = root.join(".stage-first");
        fs::create_dir_all(&stage1).unwrap();
        fs::write(stage1.join("chrome"), b"broken").unwrap();
        let err_first = swap_staged_runtime_dir(
            &root,
            "patched-first-install",
            &stage1,
            &stage1,
            &fresh_final,
            |from, to| fs::rename(from, to),
            |dir| Some(dir.join("chrome")),
            |_| None,
        )
        .unwrap_err();
        let msg_first = err_first.to_string();
        assert!(
            !msg_first.contains("восстановлена предыдущая версия"),
            "first install failure must not claim previous version was restored: {msg_first}"
        );
        assert!(!fresh_final.exists(), "broken first-install dir must be removed");

        // 2. Rollback rename failure must report the preserved backup path in error message
        let existing_final = root.join("patched-upgrade");
        let stage2 = root.join(".stage-upgrade");
        fs::create_dir_all(&existing_final).unwrap();
        fs::write(existing_final.join("chrome"), b"old-good").unwrap();
        fs::create_dir_all(&stage2).unwrap();
        fs::write(stage2.join("chrome"), b"new-broken").unwrap();
        let mut rename_calls = 0usize;
        let err_rb = swap_staged_runtime_dir(
            &root,
            "patched-upgrade",
            &stage2,
            &stage2,
            &existing_final,
            |from, to| {
                rename_calls += 1;
                if rename_calls == 3 {
                    // 1: final->bak, 2: stage->final, 3: bak->final (fail rollback!)
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "rollback rename denied"));
                }
                fs::rename(from, to)
            },
            |dir| Some(dir.join("chrome")),
            |_| None,
        )
        .unwrap_err();
        let msg_rb = err_rb.to_string();
        assert!(
            msg_rb.contains("резервная копия сохранена") && msg_rb.contains("-old-"),
            "rollback failure must include backup path in error message: {msg_rb}"
        );
    }

    #[test]
    fn audit7_swap_rollback_moves_broken_final_dir_aside_when_remove_fails() {
        let tmp = TempDirGuard::new("swap-broken-aside");
        let root = tmp.path().join("runtimes");
        fs::create_dir_all(&root).unwrap();

        let final_dir = root.join("patched-chromium-155");
        let stage_dir = root.join(".stage-broken");
        fs::create_dir_all(&final_dir).unwrap();
        fs::write(final_dir.join("chrome"), b"old-working").unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        fs::write(stage_dir.join("chrome"), b"new-broken").unwrap();

        let err = swap_staged_runtime_dir_with_remove(
            &root,
            "patched-chromium-155",
            &stage_dir,
            &stage_dir,
            &final_dir,
            |from, to| fs::rename(from, to),
            |_dir| Err(io::Error::new(io::ErrorKind::PermissionDenied, "file locked by antivirus")),
            |dir| Some(dir.join("chrome")),
            |_| None,
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("восстановлена предыдущая версия"),
            "expected successful rollback after moving broken dir aside, got: {err}"
        );
        assert_eq!(
            fs::read(final_dir.join("chrome")).unwrap(),
            b"old-working",
            "previous working runtime must be restored to final_dir"
        );
        let broken_dirs: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".broken-"))
            .collect();
        assert_eq!(broken_dirs.len(), 1, "broken dir must be moved aside as .broken-<uuid>");
    }

    #[test]
    fn audit8_c3_discover_runtimes_cleans_orphaned_broken_dirs() {
        let tmp = TempDirGuard::new("clean-broken-dirs");
        let root = tmp.path().join("runtimes");
        let broken1 = root.join(".broken-11111111");
        let broken2 = root.join(".broken-22222222");
        let kept = root.join("patched-chromium-155");
        fs::create_dir_all(&broken1).unwrap();
        fs::write(broken1.join("junk.bin"), b"junk").unwrap();
        fs::create_dir_all(&broken2).unwrap();
        fs::create_dir_all(&kept).unwrap();
        fs::write(kept.join("keep.txt"), b"ok").unwrap();

        let _ = discover_runtimes(tmp.path(), None);

        assert!(!broken1.exists(), "discover_runtimes must remove orphaned .broken-* dirs");
        assert!(!broken2.exists(), "discover_runtimes must remove all orphaned .broken-* dirs");
        assert!(kept.exists(), "non-broken runtime dirs must not be removed");
    }

    #[test]
    fn sec_cft_download_url_allowlist_and_pre_ditto_zip_safety() {
        use std::io::Write as _;
        use zip::write::SimpleFileOptions;

        assert!(validate_cft_download_url("https://storage.googleapis.com/chrome-for-testing-public/136.0.0.0/mac-arm64/chrome.zip").is_ok());
        for bad in [
            "http://storage.googleapis.com/chrome-for-testing-public/136.0.0.0/mac-arm64/chrome.zip",
            "https://evil.example.com/chrome.zip",
            "https://storage.googleapis.com.evil.com/chrome.zip",
            "https://storage.googleapis.com@evil.com/chrome.zip",
            "file:///etc/passwd",
        ] {
            assert!(validate_cft_download_url(bad).is_err(), "must reject CfT URL: {bad}");
        }

        let tmp = TempDirGuard::new("zip-safety");
        let make_zip = |name: &str, entries: &[(&str, &[u8], bool)]| -> PathBuf {
            let p = tmp.path().join(name);
            let f = File::create(&p).unwrap();
            let mut w = zip::ZipWriter::new(f);
            for (ename, data, is_sym) in entries {
                if *is_sym {
                    let target = std::str::from_utf8(data).unwrap();
                    w.add_symlink(*ename, target, SimpleFileOptions::default()).unwrap();
                } else {
                    w.start_file(*ename, SimpleFileOptions::default().unix_permissions(0o755)).unwrap();
                    w.write_all(data).unwrap();
                }
            }
            w.finish().unwrap();
            p
        };

        // 1. Safe internal .app relative symlink passes
        let safe_zip = make_zip(
            "safe.zip",
            &[
                ("App.app/Contents/Versions/136/bin", b"bin", false),
                ("App.app/Contents/Versions/Current", b"136", true),
            ],
        );
        assert!(validate_runtime_zip_safety(&safe_zip).is_ok());

        // 2. Zip-Slip entry rejected
        let slip_zip = make_zip("slip.zip", &[("../../evil.txt", b"x", false)]);
        assert!(matches!(validate_runtime_zip_safety(&slip_zip), Err(RuntimeError::UnpackFailed(_))));

        // 3. Absolute symlink rejected
        let abs_sym = make_zip("abs_sym.zip", &[("App.app/link", b"/etc/passwd", true)]);
        assert!(matches!(validate_runtime_zip_safety(&abs_sym), Err(RuntimeError::UnpackFailed(_))));

        // 4. Escaping relative symlink rejected
        let esc_sym = make_zip("esc_sym.zip", &[("App.app/sub/link", b"../../../outside", true)]);
        assert!(matches!(validate_runtime_zip_safety(&esc_sym), Err(RuntimeError::UnpackFailed(_))));
    }
}
