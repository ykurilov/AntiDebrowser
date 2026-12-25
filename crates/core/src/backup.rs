//! Profile auto-backup and restore engine.
//!
//! Snapshots only high-value profile data (cookies, logins, web data, preferences,
//! bookmarks, sessions, web storage) into `<data_dir>/backups/<profile_id>/<backup_id>/`
//! using SQLite Online Backup API for consistent DB copies, atomic staging directory
//! renames, Unix 0700/0600 permissions, and automatic rotation.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::process_macos::strip_windows_verbatim_prefix;
use crate::profile_id::{resolve_existing_profile_dir, ProfileIdError};

pub const MAX_AUTO_BACKUPS: usize = 7;
pub const MAX_PRE_RESTORE_BACKUPS: usize = 5;
pub const AUTO_BACKUP_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;
pub const MAX_OPTIONAL_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BACKUP_ID_LEN: usize = 128;

/// Directories subject to `MAX_OPTIONAL_DIR_BYTES` in daily `Auto` backups so multi-GB
/// web apps (e.g. Telegram/WhatsApp IndexedDB) never stall profile startup.
const SIZE_LIMITED_AUTO_DIRS: &[&str] = &[
    "Default/IndexedDB",
    "Default/Local Storage",
];

/// SQLite databases copied consistently via `rusqlite::backup::Backup` (relative to profile dir).
const SQLITE_DB_PATHS: &[&str] = &[
    "Default/Cookies",
    "Default/Network/Cookies",
    "Default/Login Data",
    "Default/Login Data For Account",
    "Default/Web Data",
];

/// Regular valuable files copied verbatim (relative to profile dir).
const REGULAR_FILE_PATHS: &[&str] = &[
    "Local State",
    ".antidebrowser-pending-restore.json",
    "Default/.antidebrowser-pending-restore.json",
    "Default/Preferences",
    "Default/Secure Preferences",
    "Default/Bookmarks",
    "Default/Bookmarks.bak",
];

/// Valuable directories copied recursively (relative to profile dir).
const DIRECTORY_PATHS: &[&str] = &[
    "Default/Sessions",
    "Default/Local Storage",
    "Default/Session Storage",
    "Default/IndexedDB",
    "Default/Local Extension Settings",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    Auto,
    Manual,
    PreRestore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileBackupInfo {
    pub id: String,
    pub profile_id: String,
    pub kind: BackupKind,
    #[serde(default)]
    pub note: String,
    pub created_at: i64,
    pub size_bytes: u64,
    pub files_count: u64,
    pub has_cookies: bool,
    pub has_logins: bool,
    pub has_sessions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreBackupResult {
    pub restored_backup_id: String,
    pub safety_backup_id: Option<String>,
    pub stopped_running_profile: bool,
}

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("invalid profile id: {0}")]
    ProfileId(#[from] ProfileIdError),
    #[error("invalid backup id '{0}'")]
    InvalidBackupId(String),
    #[error("backup '{0}' not found")]
    NotFound(String),
    #[error("profile '{0}' has no data to back up")]
    EmptyProfile(String),
    #[error("backup manifest is corrupted: {0}")]
    CorruptManifest(String),
    #[error("SQLite backup error: {0}")]
    Sqlite(String),
    #[error("Файл занят запущенным браузером — закройте профиль перед снимком ({0})")]
    FileLocked(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

struct StagingCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Validates a backup ID against `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$` to prevent path traversal.
pub fn validate_backup_id(id: &str) -> Result<(), BackupError> {
    if id.is_empty() || id.len() > MAX_BACKUP_ID_LEN {
        return Err(BackupError::InvalidBackupId(id.to_owned()));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(BackupError::InvalidBackupId(id.to_owned()));
    }
    let mut comps = Path::new(id).components();
    if !matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None)) {
        return Err(BackupError::InvalidBackupId(id.to_owned()));
    }
    Ok(())
}

fn generate_backup_id(created_at_ms: i64) -> String {
    let ts = chrono::DateTime::from_timestamp_millis(created_at_ms)
        .unwrap_or_else(Utc::now)
        .format("%Y%m%d_%H%M%S_%3f");
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    format!("bk_{ts}_{suffix}")
}

fn backups_root(data_dir: &Path) -> PathBuf {
    data_dir.join("backups")
}

fn resolve_profile_backups_dir(data_dir: &Path, profile_id: &str) -> Result<PathBuf, BackupError> {
    let root = backups_root(data_dir);
    Ok(resolve_existing_profile_dir(&root, profile_id)?)
}

fn resolve_backup_dir(
    data_dir: &Path,
    profile_id: &str,
    backup_id: &str,
) -> Result<PathBuf, BackupError> {
    validate_backup_id(backup_id)?;
    let prof_backups = resolve_profile_backups_dir(data_dir, profile_id)?;
    let candidate = prof_backups.join(backup_id);

    if let Ok(meta) = fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(BackupError::InvalidBackupId(backup_id.to_owned()));
        }
        let canon_parent = strip_windows_verbatim_prefix(fs::canonicalize(&prof_backups)?);
        let canon_cand = strip_windows_verbatim_prefix(fs::canonicalize(&candidate)?);
        if !canon_cand.starts_with(&canon_parent) || canon_cand == canon_parent {
            return Err(BackupError::InvalidBackupId(backup_id.to_owned()));
        }
        return Ok(canon_cand);
    }

    if !candidate.starts_with(&prof_backups) || candidate.parent() != Some(prof_backups.as_path()) {
        return Err(BackupError::InvalidBackupId(backup_id.to_owned()));
    }
    Ok(candidate)
}

#[cfg(unix)]
fn set_dir_mode_0700(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_dir_mode_0700(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_mode_0600(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_file_mode_0600(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Ensures `dir` and all missing ancestors under `stop_at` exist with mode `0700`.
fn ensure_dir_0700(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    set_dir_mode_0700(dir)
}

fn ensure_nested_dir_0700(base: &Path, rel: &Path) -> io::Result<PathBuf> {
    let mut cur = base.to_path_buf();
    ensure_dir_0700(&cur)?;
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            ensure_dir_0700(&cur)?;
        }
    }
    Ok(cur)
}

fn remove_sqlite_sidecars(db_path: &Path) -> io::Result<()> {
    let Some(name) = db_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = db_path.with_file_name(format!("{name}{suffix}"));
        match fs::remove_file(&sidecar) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn copy_file_0600(src: &Path, dst: &Path, payload_root: &Path, rel: &Path) -> io::Result<u64> {
    if let Some(parent_rel) = rel.parent() {
        if !parent_rel.as_os_str().is_empty() {
            ensure_nested_dir_0700(payload_root, parent_rel)?;
        }
    }
    let bytes = fs::copy(src, dst)?;
    set_file_mode_0600(dst)?;
    Ok(bytes)
}

fn try_sqlite_online_backup(src: &Path, dst: &Path) -> Result<(), rusqlite::Error> {
    let src_conn = Connection::open_with_flags(
        src,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let _ = src_conn.busy_timeout(Duration::from_millis(2000));
    // Probe schema_version so non-SQLite files fail fast before creating destination.
    let _: i64 = src_conn.query_row("PRAGMA schema_version", [], |row| row.get(0))?;

    let mut dst_conn = Connection::open_with_flags(
        dst,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let backup = Backup::new(&src_conn, &mut dst_conn)?;
    backup.run_to_completion(100, Duration::from_millis(10), None)?;
    drop(backup);
    drop(dst_conn);
    drop(src_conn);
    Ok(())
}

fn is_file_locked_io_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(32 | 33))
}

fn dir_size_exceeds(dir: &Path, max_bytes: u64) -> bool {
    fn walk(dir: &Path, acc: &mut u64, max_bytes: u64) -> bool {
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if walk(&entry.path(), acc, max_bytes) {
                    return true;
                }
            } else if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    *acc = acc.saturating_add(meta.len());
                    if *acc > max_bytes {
                        return true;
                    }
                }
            }
        }
        false
    }
    let mut acc = 0u64;
    walk(dir, &mut acc, max_bytes)
}

/// Copies a SQLite database consistently via `rusqlite::backup::Backup` (read-only source),
/// falling back to a plain file copy if the source is not a valid SQLite database.
fn copy_sqlite_consistent(
    src: &Path,
    payload_root: &Path,
    rel_str: &str,
    kind: BackupKind,
) -> Result<Option<(u64, u64)>, BackupError> {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return Ok(None);
    };
    if !meta.file_type().is_file() {
        return Ok(None);
    }

    let rel = Path::new(rel_str);
    if let Some(parent_rel) = rel.parent() {
        if !parent_rel.as_os_str().is_empty() {
            ensure_nested_dir_0700(payload_root, parent_rel)?;
        }
    }
    let dst = payload_root.join(rel);

    match try_sqlite_online_backup(src, &dst) {
        Ok(()) => {
            let _ = remove_sqlite_sidecars(&dst);
            set_file_mode_0600(&dst)?;
            let size = fs::metadata(&dst)?.len();
            Ok(Some((size, 1)))
        }
        Err(err) => {
            tracing::debug!(
                src = %src.display(),
                error = %err,
                "SQLite online backup failed; falling back to direct file copy"
            );
            let _ = fs::remove_file(&dst);
            let _ = remove_sqlite_sidecars(&dst);
            match copy_file_0600(src, &dst, payload_root, rel) {
                Ok(size) => Ok(Some((size, 1))),
                Err(io_err) if is_file_locked_io_error(&io_err) => {
                    if kind == BackupKind::Auto {
                        tracing::warn!(
                            src = %src.display(),
                            error = %io_err,
                            "skipping locked SQLite file during Auto profile backup"
                        );
                        Ok(None)
                    } else {
                        Err(BackupError::FileLocked(rel_str.to_owned()))
                    }
                }
                Err(io_err) => Err(BackupError::Io(io_err)),
            }
        }
    }
}

fn copy_dir_recursive_0700(
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<(u64, u64), BackupError> {
    ensure_dir_0700(dst_dir)?;
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;

    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        if file_type.is_dir() {
            let (b, f) = copy_dir_recursive_0700(&src_path, &dst_path)?;
            total_bytes = total_bytes.saturating_add(b);
            total_files = total_files.saturating_add(f);
        } else if file_type.is_file() {
            match fs::copy(&src_path, &dst_path) {
                Ok(bytes) => {
                    set_file_mode_0600(&dst_path)?;
                    total_bytes = total_bytes.saturating_add(bytes);
                    total_files = total_files.saturating_add(1);
                }
                Err(err) => {
                    tracing::warn!(
                        src = %src_path.display(),
                        error = %err,
                        "skipping unreadable file during profile backup"
                    );
                }
            }
        }
    }
    Ok((total_bytes, total_files))
}

fn copy_dir_recursive_plain(src_dir: &Path, dst_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive_plain(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn dir_has_any_file(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Ok(ft) = entry.file_type() {
            if ft.is_file() {
                return true;
            }
            if ft.is_dir() && dir_has_any_file(&entry.path()) {
                return true;
            }
        }
    }
    false
}

/// Lists all valid backups for `profile_id`, sorted newest-first.
pub fn list_profile_backups(
    data_dir: &Path,
    profile_id: &str,
) -> Result<Vec<ProfileBackupInfo>, BackupError> {
    let prof_backups = resolve_profile_backups_dir(data_dir, profile_id)?;
    if !prof_backups.is_dir() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for entry in fs::read_dir(&prof_backups)? {
        let entry = entry?;
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        if name_str.ends_with(".staging") || validate_backup_id(name_str).is_err() {
            continue;
        }
        let manifest_path = entry.path().join("manifest.json");
        let Ok(raw) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        match serde_json::from_str::<ProfileBackupInfo>(&raw) {
            Ok(mut info) => {
                info.id = name_str.to_owned();
                info.profile_id = profile_id.to_owned();
                out.push(info);
            }
            Err(err) => {
                tracing::warn!(
                    path = %manifest_path.display(),
                    error = %err,
                    "ignoring corrupted backup manifest"
                );
            }
        }
    }

    out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id)));
    Ok(out)
}

fn rotate_backups(data_dir: &Path, profile_id: &str, kind: BackupKind) -> Result<(), BackupError> {
    let limit = match kind {
        BackupKind::Auto => MAX_AUTO_BACKUPS,
        BackupKind::PreRestore => MAX_PRE_RESTORE_BACKUPS,
        BackupKind::Manual => return Ok(()),
    };
    let backups = list_profile_backups(data_dir, profile_id)?;
    let matching: Vec<ProfileBackupInfo> = backups.into_iter().filter(|b| b.kind == kind).collect();
    if matching.len() <= limit {
        return Ok(());
    }
    for old in &matching[limit..] {
        if let Err(err) = delete_profile_backup(data_dir, profile_id, &old.id) {
            tracing::warn!(
                profile_id,
                backup_id = %old.id,
                error = %err,
                "failed to remove rotated backup"
            );
        }
    }
    Ok(())
}

/// Creates a new backup snapshot of `profile_id` with current timestamp.
pub fn create_profile_backup(
    data_dir: &Path,
    profile_id: &str,
    kind: BackupKind,
    note: Option<&str>,
) -> Result<ProfileBackupInfo, BackupError> {
    create_profile_backup_at(data_dir, profile_id, kind, note, Utc::now().timestamp_millis())
}

/// Creates a new backup snapshot of `profile_id` with an explicit timestamp (ms).
pub fn create_profile_backup_at(
    data_dir: &Path,
    profile_id: &str,
    kind: BackupKind,
    note: Option<&str>,
    created_at_ms: i64,
) -> Result<ProfileBackupInfo, BackupError> {
    create_profile_backup_with_dir_limit(
        data_dir,
        profile_id,
        kind,
        note,
        created_at_ms,
        MAX_OPTIONAL_DIR_BYTES,
    )
}

fn create_profile_backup_with_dir_limit(
    data_dir: &Path,
    profile_id: &str,
    kind: BackupKind,
    note: Option<&str>,
    created_at_ms: i64,
    max_optional_dir_bytes: u64,
) -> Result<ProfileBackupInfo, BackupError> {
    let profile_dir = resolve_existing_profile_dir(&data_dir.join("profiles"), profile_id)?;
    if !profile_dir.is_dir() {
        return Err(BackupError::EmptyProfile(profile_id.to_owned()));
    }

    let root = backups_root(data_dir);
    ensure_dir_0700(&root)?;
    let prof_backups = resolve_profile_backups_dir(data_dir, profile_id)?;
    ensure_dir_0700(&prof_backups)?;

    let backup_id = generate_backup_id(created_at_ms);
    let staging_dir = prof_backups.join(format!("{backup_id}.staging"));
    let final_dir = prof_backups.join(&backup_id);

    ensure_dir_0700(&staging_dir)?;
    let mut guard = StagingCleanupGuard::new(staging_dir.clone());

    let payload_dir = staging_dir.join("payload");
    ensure_dir_0700(&payload_dir)?;

    let mut total_bytes = 0u64;
    let mut total_files = 0u64;

    // 1. Consistent SQLite DB copies
    for rel_str in SQLITE_DB_PATHS {
        let src = profile_dir.join(rel_str);
        if let Some((bytes, files)) = copy_sqlite_consistent(&src, &payload_dir, rel_str, kind)? {
            total_bytes = total_bytes.saturating_add(bytes);
            total_files = total_files.saturating_add(files);
        }
    }

    // 2. Regular allowlisted files
    for rel_str in REGULAR_FILE_PATHS {
        let src = profile_dir.join(rel_str);
        let Ok(meta) = fs::symlink_metadata(&src) else { continue };
        if !meta.file_type().is_file() {
            continue;
        }
        let rel = Path::new(rel_str);
        let dst = payload_dir.join(rel);
        let bytes = copy_file_0600(&src, &dst, &payload_dir, rel)?;
        total_bytes = total_bytes.saturating_add(bytes);
        total_files = total_files.saturating_add(1);
    }

    // 3. Valuable directories
    for rel_str in DIRECTORY_PATHS {
        let src = profile_dir.join(rel_str);
        let Ok(meta) = fs::symlink_metadata(&src) else { continue };
        if !meta.file_type().is_dir() {
            continue;
        }
        if kind == BackupKind::Auto
            && SIZE_LIMITED_AUTO_DIRS.contains(rel_str)
            && dir_size_exceeds(&src, max_optional_dir_bytes)
        {
            tracing::warn!(
                profile_id,
                dir = rel_str,
                limit_bytes = max_optional_dir_bytes,
                "skipping oversized directory in daily Auto backup"
            );
            continue;
        }
        let rel = Path::new(rel_str);
        let dst = ensure_nested_dir_0700(&payload_dir, rel)?;
        let (bytes, files) = copy_dir_recursive_0700(&src, &dst)?;
        total_bytes = total_bytes.saturating_add(bytes);
        total_files = total_files.saturating_add(files);
    }

    if total_files == 0 {
        return Err(BackupError::EmptyProfile(profile_id.to_owned()));
    }

    let has_cookies = payload_dir.join("Default/Cookies").is_file()
        || payload_dir.join("Default/Network/Cookies").is_file();
    let has_logins = payload_dir.join("Default/Login Data").is_file()
        || payload_dir.join("Default/Login Data For Account").is_file();
    let has_sessions = dir_has_any_file(&payload_dir.join("Default/Sessions"))
        || payload_dir.join(".antidebrowser-pending-restore.json").is_file()
        || payload_dir.join("Default/.antidebrowser-pending-restore.json").is_file();

    let info = ProfileBackupInfo {
        id: backup_id,
        profile_id: profile_id.to_owned(),
        kind,
        note: note.unwrap_or_default().trim().to_owned(),
        created_at: created_at_ms,
        size_bytes: total_bytes,
        files_count: total_files,
        has_cookies,
        has_logins,
        has_sessions,
    };

    let manifest_path = staging_dir.join("manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(&info)
        .map_err(|e| BackupError::CorruptManifest(e.to_string()))?;
    fs::write(&manifest_path, manifest_bytes)?;
    set_file_mode_0600(&manifest_path)?;

    fs::rename(&staging_dir, &final_dir)?;
    guard.disarm();
    set_dir_mode_0700(&final_dir)?;

    rotate_backups(data_dir, profile_id, kind)?;

    Ok(info)
}

/// Restores `profile_id` from `backup_id`.
///
/// Automatically creates a `BackupKind::PreRestore` safety snapshot if `Default/` exists,
/// cleans stale allowlisted files/dirs and SQLite WAL/SHM/journal sidecars, and copies
/// the backup payload back without touching heavy caches or extensions.
pub fn restore_profile_backup(
    data_dir: &Path,
    profile_id: &str,
    backup_id: &str,
) -> Result<RestoreBackupResult, BackupError> {
    let backup_dir = resolve_backup_dir(data_dir, profile_id, backup_id)?;
    let manifest_path = backup_dir.join("manifest.json");
    let payload_dir = backup_dir.join("payload");
    if !backup_dir.is_dir() || !manifest_path.is_file() || !payload_dir.is_dir() {
        return Err(BackupError::NotFound(backup_id.to_owned()));
    }
    let manifest_raw = fs::read_to_string(&manifest_path)?;
    serde_json::from_str::<ProfileBackupInfo>(&manifest_raw)
        .map_err(|e| BackupError::CorruptManifest(e.to_string()))?;

    let profile_dir = resolve_existing_profile_dir(&data_dir.join("profiles"), profile_id)?;

    // Mandatory PreRestore safety backup if Default/ currently exists
    let safety_backup_id = if profile_dir.join("Default").is_dir() {
        match create_profile_backup(
            data_dir,
            profile_id,
            BackupKind::PreRestore,
            Some(&format!("Автоснимок до отката к {backup_id}")),
        ) {
            Ok(safety) => Some(safety.id),
            Err(BackupError::EmptyProfile(_)) => None,
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    fs::create_dir_all(profile_dir.join("Default"))?;

    // Clean old SQLite DBs + their -wal/-shm/-journal tails before restoring
    for rel_str in SQLITE_DB_PATHS {
        let target = profile_dir.join(rel_str);
        match fs::remove_file(&target) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(BackupError::Io(err)),
        }
        remove_sqlite_sidecars(&target)?;
    }

    // Clean old allowlisted regular files
    for rel_str in REGULAR_FILE_PATHS {
        let target = profile_dir.join(rel_str);
        match fs::remove_file(&target) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(BackupError::Io(err)),
        }
    }

    // Clean old allowlisted directories
    for rel_str in DIRECTORY_PATHS {
        let target = profile_dir.join(rel_str);
        if target.exists() {
            fs::remove_dir_all(&target)?;
        }
    }

    // Restore payload back into profile_dir
    for rel_str in SQLITE_DB_PATHS.iter().chain(REGULAR_FILE_PATHS.iter()) {
        let src = payload_dir.join(rel_str);
        if src.is_file() {
            let dst = profile_dir.join(rel_str);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&src, &dst)?;
        }
    }

    for rel_str in DIRECTORY_PATHS {
        let src = payload_dir.join(rel_str);
        if src.is_dir() {
            let dst = profile_dir.join(rel_str);
            copy_dir_recursive_plain(&src, &dst)?;
        }
    }

    Ok(RestoreBackupResult {
        restored_backup_id: backup_id.to_owned(),
        safety_backup_id,
        stopped_running_profile: false,
    })
}

/// Deletes a single backup by ID. Returns `true` if deleted, `false` if it did not exist.
pub fn delete_profile_backup(
    data_dir: &Path,
    profile_id: &str,
    backup_id: &str,
) -> Result<bool, BackupError> {
    let backup_dir = resolve_backup_dir(data_dir, profile_id, backup_id)?;
    if !backup_dir.exists() {
        return Ok(false);
    }
    fs::remove_dir_all(&backup_dir)?;
    Ok(true)
}

/// Deletes the entire `<data_dir>/backups/<profile_id>/` directory when a profile is purged.
pub fn delete_all_profile_backups(
    data_dir: &Path,
    profile_id: &str,
) -> Result<bool, BackupError> {
    let prof_backups = resolve_profile_backups_dir(data_dir, profile_id)?;
    if !prof_backups.exists() {
        return Ok(false);
    }
    fs::remove_dir_all(&prof_backups)?;
    Ok(true)
}

/// Creates a daily `Auto` backup if `profiles/<profile_id>/Default` exists and no `Auto`
/// backup was created within the last 24 hours.
pub fn maybe_create_daily_auto_backup(
    data_dir: &Path,
    profile_id: &str,
) -> Result<Option<ProfileBackupInfo>, BackupError> {
    maybe_create_daily_auto_backup_at(data_dir, profile_id, Utc::now().timestamp_millis())
}

/// Deterministic variant of `maybe_create_daily_auto_backup` accepting `now_ms`.
pub fn maybe_create_daily_auto_backup_at(
    data_dir: &Path,
    profile_id: &str,
    now_ms: i64,
) -> Result<Option<ProfileBackupInfo>, BackupError> {
    let profile_dir = resolve_existing_profile_dir(&data_dir.join("profiles"), profile_id)?;
    if !profile_dir.join("Default").is_dir() {
        return Ok(None);
    }
    let existing = list_profile_backups(data_dir, profile_id)?;
    if let Some(latest_auto) = existing.iter().find(|b| b.kind == BackupKind::Auto) {
        if now_ms.saturating_sub(latest_auto.created_at) < AUTO_BACKUP_INTERVAL_MS {
            return Ok(None);
        }
    }
    match create_profile_backup_at(data_dir, profile_id, BackupKind::Auto, None, now_ms) {
        Ok(info) => Ok(Some(info)),
        Err(BackupError::EmptyProfile(_)) => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use rusqlite::Connection;
    use uuid::Uuid;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-backup-{label}-{}",
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn seed_sqlite_wal(path: &Path, table: &str, value: &str) -> Connection {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.pragma_update(None, "wal_autocheckpoint", 0i64).unwrap();
        conn.execute(
            &format!("CREATE TABLE IF NOT EXISTS {table} (id INTEGER PRIMARY KEY, val TEXT NOT NULL)"),
            [],
        )
        .unwrap();
        conn.execute(&format!("INSERT INTO {table} (val) VALUES (?1)"), [value])
            .unwrap();
        conn
    }

    fn seed_rich_profile(data_dir: &Path, profile_id: &str) -> PathBuf {
        let prof = data_dir.join("profiles").join(profile_id);
        let def = prof.join("Default");
        std::fs::create_dir_all(def.join("Network")).unwrap();
        std::fs::create_dir_all(def.join("Sessions")).unwrap();
        std::fs::create_dir_all(def.join("Local Storage/leveldb")).unwrap();
        std::fs::create_dir_all(def.join("Session Storage")).unwrap();
        std::fs::create_dir_all(def.join("IndexedDB/https_example.com")).unwrap();
        std::fs::create_dir_all(def.join("Local Extension Settings/abcdef")).unwrap();

        // Valuable files
        std::fs::write(prof.join("Local State"), br#"{"os_crypt":{"encrypted_key":"abc"}}"#).unwrap();
        std::fs::write(prof.join(".antidebrowser-pending-restore.json"), br#"{"tabs":[]}"#).unwrap();
        std::fs::write(def.join("Preferences"), br#"{"profile":{"name":"Main"}}"#).unwrap();
        std::fs::write(def.join("Secure Preferences"), br#"{"protection":{"macs":{}}}"#).unwrap();
        std::fs::write(def.join("Bookmarks"), br#"{"roots":{}}"#).unwrap();
        std::fs::write(def.join("Bookmarks.bak"), br#"{"roots":{"old":1}}"#).unwrap();
        std::fs::write(def.join("Sessions/Session_1337"), b"SNSS-session-bytes").unwrap();
        std::fs::write(def.join("Local Storage/leveldb/000003.log"), b"ls-data").unwrap();
        std::fs::write(def.join("Session Storage/000001.log"), b"ss-data").unwrap();
        std::fs::write(def.join("IndexedDB/https_example.com/000001.ldb"), b"idb-data").unwrap();
        std::fs::write(def.join("Local Extension Settings/abcdef/000001.ldb"), b"ext-settings").unwrap();

        // Heavy caches & components that MUST be excluded
        for excluded_dir in [
            "Cache",
            "Code Cache",
            "GPUCache",
            "GrShaderCache",
            "GraphiteDawnCache",
            "ShaderCache",
            "Service Worker",
            "Extensions",
        ] {
            let d = def.join(excluded_dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("blob.bin"), vec![0xAB; 4096]).unwrap();
        }
        for root_excluded in [
            "Crashpad",
            "SODALanguagePacks",
            "SODA",
            "screen_ai",
            "WasmTtsEngine",
            "WidevineCdm",
            "OnDeviceHeadSuggestModel",
            "CertificateRevocation",
            "ShaderCache",
            "GrShaderCache",
            "GraphiteDawnCache",
        ] {
            let d = prof.join(root_excluded);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("huge.bin"), vec![0xCD; 8192]).unwrap();
        }

        prof
    }

    #[test]
    fn backup_includes_only_valuable_data_and_skips_caches_and_components() {
        let tmp = TempDir::new("allowlist");
        let prof_id = "p_allowlist001";
        let prof = seed_rich_profile(&tmp.0, prof_id);

        // Add SQLite DBs
        drop(seed_sqlite_wal(&prof.join("Default/Cookies"), "cookies", "c1"));
        drop(seed_sqlite_wal(&prof.join("Default/Network/Cookies"), "cookies", "nc1"));
        drop(seed_sqlite_wal(&prof.join("Default/Login Data"), "logins", "l1"));
        drop(seed_sqlite_wal(&prof.join("Default/Login Data For Account"), "logins", "l2"));
        drop(seed_sqlite_wal(&prof.join("Default/Web Data"), "webdata", "w1"));

        let info = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, Some("initial")).unwrap();
        assert_eq!(info.profile_id, prof_id);
        assert_eq!(info.kind, BackupKind::Manual);
        assert_eq!(info.note, "initial");
        assert!(info.has_cookies);
        assert!(info.has_logins);
        assert!(info.has_sessions);
        assert!(info.size_bytes > 0);
        assert!(info.files_count >= 14);

        let payload = tmp.0.join("backups").join(prof_id).join(&info.id).join("payload");
        assert!(payload.join("Local State").is_file());
        assert!(payload.join(".antidebrowser-pending-restore.json").is_file());
        assert!(payload.join("Default/Cookies").is_file());
        assert!(payload.join("Default/Network/Cookies").is_file());
        assert!(payload.join("Default/Login Data").is_file());
        assert!(payload.join("Default/Login Data For Account").is_file());
        assert!(payload.join("Default/Web Data").is_file());
        assert!(payload.join("Default/Preferences").is_file());
        assert!(payload.join("Default/Secure Preferences").is_file());
        assert!(payload.join("Default/Bookmarks").is_file());
        assert!(payload.join("Default/Bookmarks.bak").is_file());
        assert!(payload.join("Default/Sessions/Session_1337").is_file());
        assert!(payload.join("Default/Local Storage/leveldb/000003.log").is_file());
        assert!(payload.join("Default/Session Storage/000001.log").is_file());
        assert!(payload.join("Default/IndexedDB/https_example.com/000001.ldb").is_file());
        assert!(payload.join("Default/Local Extension Settings/abcdef/000001.ldb").is_file());

        // Excluded caches & components must NOT exist in payload
        for excluded in [
            "Default/Cache",
            "Default/Code Cache",
            "Default/GPUCache",
            "Default/GrShaderCache",
            "Default/GraphiteDawnCache",
            "Default/ShaderCache",
            "Default/Service Worker",
            "Default/Extensions",
            "Crashpad",
            "SODALanguagePacks",
            "SODA",
            "screen_ai",
            "WasmTtsEngine",
            "WidevineCdm",
            "OnDeviceHeadSuggestModel",
            "CertificateRevocation",
        ] {
            assert!(!payload.join(excluded).exists(), "excluded path copied: {excluded}");
        }
    }

    #[test]
    fn consistent_sqlite_wal_backup_and_clean_restore_without_wal_tails() {
        let tmp = TempDir::new("sqlite-wal");
        let prof_id = "p_sqlitewal01";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        let cookies_path = prof.join("Default/Cookies");

        // Keep an active WAL writer open while taking the backup!
        let writer = seed_sqlite_wal(&cookies_path, "cookies", "original_session_token");
        assert!(prof.join("Default/Cookies-wal").exists(), "expected active WAL file");

        let info = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, Some("before overwrite")).unwrap();
        let backup_cookies = tmp.0.join("backups").join(prof_id).join(&info.id).join("payload/Default/Cookies");
        assert!(backup_cookies.is_file());
        assert!(!tmp.0.join("backups").join(prof_id).join(&info.id).join("payload/Default/Cookies-wal").exists());
        assert!(!tmp.0.join("backups").join(prof_id).join(&info.id).join("payload/Default/Cookies-shm").exists());

        // Verify backed-up DB contains the WAL row cleanly
        {
            let check = Connection::open(&backup_cookies).unwrap();
            let val: String = check.query_row("SELECT val FROM cookies LIMIT 1", [], |r| r.get(0)).unwrap();
            assert_eq!(val, "original_session_token");
        }

        // Mutate live profile DB with new WAL data, then drop writer leaving WAL/SHM tails on disk
        writer.execute("UPDATE cookies SET val = 'corrupted_or_new'", []).unwrap();
        drop(writer);
        // Simulate stale WAL/SHM/journal files sitting in profile before restore
        std::fs::write(prof.join("Default/Cookies-wal"), b"stale-wal-garbage").unwrap();
        std::fs::write(prof.join("Default/Cookies-shm"), b"stale-shm-garbage").unwrap();
        std::fs::write(prof.join("Default/Cookies-journal"), b"stale-journal-garbage").unwrap();

        let res = restore_profile_backup(&tmp.0, prof_id, &info.id).unwrap();
        assert_eq!(res.restored_backup_id, info.id);
        assert!(res.safety_backup_id.is_some());
        assert!(!prof.join("Default/Cookies-wal").exists());
        assert!(!prof.join("Default/Cookies-shm").exists());
        assert!(!prof.join("Default/Cookies-journal").exists());

        // Restored DB must read cleanly as original_session_token
        let restored_conn = Connection::open(&cookies_path).unwrap();
        let val: String = restored_conn.query_row("SELECT val FROM cookies LIMIT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(val, "original_session_token");

        // Heavy caches / extensions must still be preserved after restore
        assert!(prof.join("Default/Cache/blob.bin").is_file());
        assert!(prof.join("SODALanguagePacks/huge.bin").is_file());
    }

    #[test]
    fn restore_creates_pre_restore_safety_backup_and_can_roll_back_to_it() {
        let tmp = TempDir::new("pre-restore");
        let prof_id = "p_prerestore1";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        std::fs::write(prof.join("Default/Preferences"), br#"{"version":1}"#).unwrap();

        let b1 = create_profile_backup_at(&tmp.0, prof_id, BackupKind::Manual, Some("v1"), 1_700_000_000_000).unwrap();

        // Change profile to v2
        std::fs::write(prof.join("Default/Preferences"), br#"{"version":2}"#).unwrap();

        // Restore to v1 -> must auto-create a PreRestore backup containing v2
        let res = restore_profile_backup(&tmp.0, prof_id, &b1.id).unwrap();
        let safety_id = res.safety_backup_id.expect("expected PreRestore safety backup");
        assert_eq!(std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(), r#"{"version":1}"#);

        let all = list_profile_backups(&tmp.0, prof_id).unwrap();
        assert!(all.iter().any(|b| b.id == safety_id && b.kind == BackupKind::PreRestore));

        // Roll forward/back to the PreRestore safety backup -> restores v2!
        let res2 = restore_profile_backup(&tmp.0, prof_id, &safety_id).unwrap();
        assert_eq!(res2.restored_backup_id, safety_id);
        assert_eq!(std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(), r#"{"version":2}"#);
    }

    #[test]
    fn auto_rotation_keeps_max_auto_backups_and_preserves_manual() {
        let tmp = TempDir::new("rotation");
        let prof_id = "p_rotation001";
        let _prof = seed_rich_profile(&tmp.0, prof_id);

        let m1 = create_profile_backup_at(&tmp.0, prof_id, BackupKind::Manual, Some("keep me 1"), 1_000).unwrap();
        let m2 = create_profile_backup_at(&tmp.0, prof_id, BackupKind::Manual, Some("keep me 2"), 2_000).unwrap();

        let mut auto_ids = Vec::new();
        for i in 0..(MAX_AUTO_BACKUPS + 4) {
            let ts = 10_000 + (i as i64) * 1_000;
            let info = create_profile_backup_at(&tmp.0, prof_id, BackupKind::Auto, None, ts).unwrap();
            auto_ids.push(info.id);
        }

        let listed = list_profile_backups(&tmp.0, prof_id).unwrap();
        let autos: Vec<_> = listed.iter().filter(|b| b.kind == BackupKind::Auto).collect();
        let manuals: Vec<_> = listed.iter().filter(|b| b.kind == BackupKind::Manual).collect();

        assert_eq!(autos.len(), MAX_AUTO_BACKUPS);
        assert_eq!(manuals.len(), 2);
        assert!(manuals.iter().any(|b| b.id == m1.id));
        assert!(manuals.iter().any(|b| b.id == m2.id));

        // Oldest 4 autos must be gone, newest MAX_AUTO_BACKUPS must remain
        for old_id in &auto_ids[..4] {
            assert!(!autos.iter().any(|b| &b.id == old_id), "old auto {old_id} should be rotated out");
        }
        for kept_id in &auto_ids[4..] {
            assert!(autos.iter().any(|b| &b.id == kept_id), "recent auto {kept_id} should be kept");
        }

        // Also verify PreRestore rotation cap
        for i in 0..(MAX_PRE_RESTORE_BACKUPS + 3) {
            let ts = 50_000 + (i as i64) * 1_000;
            create_profile_backup_at(&tmp.0, prof_id, BackupKind::PreRestore, None, ts).unwrap();
        }
        let listed2 = list_profile_backups(&tmp.0, prof_id).unwrap();
        let pre_restores: Vec<_> = listed2.iter().filter(|b| b.kind == BackupKind::PreRestore).collect();
        assert_eq!(pre_restores.len(), MAX_PRE_RESTORE_BACKUPS);
    }

    #[test]
    fn daily_auto_backup_creates_when_missing_or_stale_and_skips_when_fresh() {
        let tmp = TempDir::new("daily-auto");
        let prof_id = "p_dailyauto01";

        // Profile dir doesn't exist yet -> skips cleanly
        assert!(maybe_create_daily_auto_backup_at(&tmp.0, prof_id, 1_700_000_000_000).unwrap().is_none());

        let _prof = seed_rich_profile(&tmp.0, prof_id);
        let t0 = 1_700_000_000_000i64;

        // First call -> creates auto backup
        let b1 = maybe_create_daily_auto_backup_at(&tmp.0, prof_id, t0).unwrap().expect("expected first daily backup");
        assert_eq!(b1.kind, BackupKind::Auto);

        // 12 hours later -> fresh, should skip
        let t_fresh = t0 + 12 * 60 * 60 * 1000;
        assert!(maybe_create_daily_auto_backup_at(&tmp.0, prof_id, t_fresh).unwrap().is_none());

        // 24 hours + 1 second later -> stale, should create new auto backup
        let t_stale = t0 + AUTO_BACKUP_INTERVAL_MS + 1000;
        let b2 = maybe_create_daily_auto_backup_at(&tmp.0, prof_id, t_stale).unwrap().expect("expected second daily backup");
        assert_ne!(b1.id, b2.id);
        assert_eq!(list_profile_backups(&tmp.0, prof_id).unwrap().len(), 2);
    }

    #[test]
    fn rejects_path_traversal_and_enforces_unix_permissions() {
        let tmp = TempDir::new("security");
        let prof_id = "p_security001";
        let _prof = seed_rich_profile(&tmp.0, prof_id);

        for bad_pid in ["../escape", "a/b", "a\\b", "..", "", "p_ok/../../etc"] {
            assert!(list_profile_backups(&tmp.0, bad_pid).is_err(), "bad_pid={bad_pid}");
            assert!(create_profile_backup(&tmp.0, bad_pid, BackupKind::Manual, None).is_err());
            assert!(delete_all_profile_backups(&tmp.0, bad_pid).is_err());
        }
        for bad_bid in ["../escape", "a/b", "a\\b", "..", ".", "", "bk.staging"] {
            assert!(validate_backup_id(bad_bid).is_err(), "bad_bid={bad_bid}");
            assert!(restore_profile_backup(&tmp.0, prof_id, bad_bid).is_err());
            assert!(delete_profile_backup(&tmp.0, prof_id, bad_bid).is_err());
        }

        let info = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, Some("perms")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let backups_root = tmp.0.join("backups");
            let prof_backups = backups_root.join(prof_id);
            let bk_dir = prof_backups.join(&info.id);
            let payload_dir = bk_dir.join("payload");
            let manifest = bk_dir.join("manifest.json");
            let prefs = payload_dir.join("Default/Preferences");

            assert_eq!(std::fs::metadata(&backups_root).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&prof_backups).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&bk_dir).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&payload_dir).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&manifest).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&prefs).unwrap().permissions().mode() & 0o777, 0o600);
        }

        assert!(delete_profile_backup(&tmp.0, prof_id, &info.id).unwrap());
        assert!(!delete_profile_backup(&tmp.0, prof_id, &info.id).unwrap());
        assert!(list_profile_backups(&tmp.0, prof_id).unwrap().is_empty());
    }

    #[test]
    fn non_sqlite_cookies_file_falls_back_to_raw_copy() {
        let tmp = TempDir::new("fallback");
        let prof_id = "p_fallback001";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        std::fs::write(prof.join("Default/Cookies"), b"not-a-valid-sqlite-file").unwrap();

        let info = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None).unwrap();
        assert!(info.has_cookies);
        let copied = std::fs::read(
            tmp.0.join("backups").join(prof_id).join(&info.id).join("payload/Default/Cookies"),
        )
        .unwrap();
        assert_eq!(copied, b"not-a-valid-sqlite-file");
    }

    #[test]
    fn purge_profile_removes_profile_backups_directory() {
        let tmp = TempDir::new("purge-backups");
        let store = crate::store::Store::open(&tmp.0.join("store.sqlite")).unwrap();
        let created = store
            .create_profile(
                crate::models::ProfileCreateInput {
                    name: "Purge Me".into(),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        let _prof = seed_rich_profile(&tmp.0, &created.id);
        let bk = create_profile_backup(&tmp.0, &created.id, BackupKind::Manual, Some("pre-purge")).unwrap();
        let bk_root = tmp.0.join("backups").join(&created.id);
        assert!(bk_root.join(&bk.id).is_dir());

        store.trash_profile(&created.id).unwrap();
        store
            .purge_trashed_profile(&created.id, &tmp.0.join("profiles"), false)
            .unwrap();
        assert!(!bk_root.exists(), "backups/<profile_id> must be removed on purge_profile");
    }

    #[test]
    fn auto_backup_skips_oversized_indexeddb_and_local_storage_but_manual_keeps_them() {
        let tmp = TempDir::new("dir-limit");
        let prof_id = "p_dirlimit001";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        std::fs::write(
            prof.join("Default/IndexedDB/https_example.com/big.ldb"),
            vec![0x42; 2048],
        )
        .unwrap();
        std::fs::write(
            prof.join("Default/Local Storage/leveldb/big.log"),
            vec![0x43; 2048],
        )
        .unwrap();

        let auto_info = create_profile_backup_with_dir_limit(
            &tmp.0,
            prof_id,
            BackupKind::Auto,
            None,
            1_700_000_000_000,
            1024,
        )
        .unwrap();
        let auto_payload = tmp.0.join("backups").join(prof_id).join(&auto_info.id).join("payload");
        assert!(!auto_payload.join("Default/IndexedDB").exists());
        assert!(!auto_payload.join("Default/Local Storage").exists());
        assert!(auto_payload.join("Default/Sessions/Session_1337").is_file());

        let manual_info = create_profile_backup_with_dir_limit(
            &tmp.0,
            prof_id,
            BackupKind::Manual,
            Some("full"),
            1_700_000_001_000,
            1024,
        )
        .unwrap();
        let manual_payload = tmp.0.join("backups").join(prof_id).join(&manual_info.id).join("payload");
        assert!(manual_payload.join("Default/IndexedDB/https_example.com/big.ldb").is_file());
        assert!(manual_payload.join("Default/Local Storage/leveldb/big.log").is_file());
    }

    #[test]
    fn locked_sqlite_file_returns_friendly_error_on_manual_and_skips_on_auto() {
        assert!(is_file_locked_io_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied"
        )));
        assert!(is_file_locked_io_error(&io::Error::from_raw_os_error(32)));
        assert!(is_file_locked_io_error(&io::Error::from_raw_os_error(33)));
        assert!(!is_file_locked_io_error(&io::Error::new(
            io::ErrorKind::NotFound,
            "missing"
        )));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = TempDir::new("locked-cookies");
            let prof_id = "p_locked00001";
            let prof = seed_rich_profile(&tmp.0, prof_id);
            let cookies = prof.join("Default/Cookies");
            std::fs::write(&cookies, b"not-sqlite-and-locked").unwrap();
            std::fs::set_permissions(&cookies, std::fs::Permissions::from_mode(0o000)).unwrap();

            // Skip chmod-based check if running as root (uid 0 can still read 0o000 files).
            let unreadable = std::fs::read(&cookies).is_err();
            if unreadable {
                let err = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None)
                    .expect_err("manual backup must fail with friendly FileLocked error");
                let msg = err.to_string();
                assert!(
                    msg.contains("Файл занят запущенным браузером — закройте профиль перед снимком"),
                    "unexpected error message: {msg}"
                );

                let auto_info = create_profile_backup(&tmp.0, prof_id, BackupKind::Auto, None)
                    .expect("auto backup must softly skip locked Cookies file");
                assert!(!auto_info.has_cookies);
            }
            let _ = std::fs::set_permissions(&cookies, std::fs::Permissions::from_mode(0o600));
        }
    }
}
