//! Profile auto-backup and restore engine.
//!
//! Snapshots only high-value profile data (cookies, logins, web data, preferences,
//! bookmarks, sessions, web storage) into `<data_dir>/backups/<profile_id>/<backup_id>/`
//! using SQLite Online Backup API for consistent DB copies, atomic staging directory
//! renames, Unix 0700/0600 permissions, and automatic rotation.

use std::fs;
use std::io::{self, Write};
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
    ".antidebrowser-geo-blocked",
    ".antidebrowser-pending-restore.json",
    "Default/.antidebrowser-pending-restore.json",
    "Default/Preferences",
    "Default/Secure Preferences",
    "Default/Bookmarks",
    "Default/Bookmarks.bak",
];

/// Journal written atomically before moving live profile files during restore so an interrupted
/// restore (crash/power loss) can be rolled back cleanly before Chromium starts.
pub const RESTORE_JOURNAL_FILENAME: &str = ".antidebrowser-restore-in-progress.json";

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
pub struct BackupFileEntry {
    pub path: String,
    pub size_bytes: u64,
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
    #[serde(default)]
    pub skipped_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<BackupFileEntry>,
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

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Returns `Ok(true)` if `path` starts with the 16-byte SQLite database header.
/// Empty (0-byte) files or files with other headers return `Ok(false)`.
fn is_sqlite_database_file(path: &Path) -> io::Result<bool> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    let mut read_total = 0usize;
    while read_total < header.len() {
        let n = file.read(&mut header[read_total..])?;
        if n == 0 {
            break;
        }
        read_total += n;
    }
    Ok(read_total == SQLITE_HEADER_MAGIC.len() && &header == SQLITE_HEADER_MAGIC)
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

/// Copies a SQLite database consistently via `rusqlite::backup::Backup` (read-only source).
/// Falls back to a plain file copy ONLY if the source is empty (0 bytes) or not a SQLite file.
/// Real SQLite databases are NEVER copied verbatim without `-wal`.
fn copy_sqlite_consistent(
    src: &Path,
    payload_root: &Path,
    rel_str: &str,
    kind: BackupKind,
    skipped_paths: &mut Vec<String>,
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
            let _ = fs::remove_file(&dst);
            let _ = remove_sqlite_sidecars(&dst);

            match is_sqlite_database_file(src) {
                Ok(true) => {
                    // Real SQLite DB failed online backup: NEVER copy bare file without -wal.
                    if matches!(kind, BackupKind::Auto | BackupKind::PreRestore) {
                        tracing::warn!(
                            src = %src.display(),
                            kind = ?kind,
                            error = %err,
                            "skipping locked/corrupt SQLite DB during profile backup"
                        );
                        skipped_paths.push(rel_str.to_owned());
                        Ok(None)
                    } else {
                        Err(BackupError::FileLocked(rel_str.to_owned()))
                    }
                }
                Ok(false) => {
                    tracing::debug!(
                        src = %src.display(),
                        error = %err,
                        "non-SQLite or empty file; falling back to direct file copy"
                    );
                    match copy_file_0600(src, &dst, payload_root, rel) {
                        Ok(size) => Ok(Some((size, 1))),
                        Err(io_err) if is_file_locked_io_error(&io_err) => {
                            if matches!(kind, BackupKind::Auto | BackupKind::PreRestore) {
                                tracing::warn!(
                                    src = %src.display(),
                                    kind = ?kind,
                                    error = %io_err,
                                    "skipping locked non-SQLite file during profile backup"
                                );
                                skipped_paths.push(rel_str.to_owned());
                                Ok(None)
                            } else {
                                Err(BackupError::FileLocked(rel_str.to_owned()))
                            }
                        }
                        Err(io_err) => Err(BackupError::Io(io_err)),
                    }
                }
                Err(io_err) if is_file_locked_io_error(&io_err) => {
                    if matches!(kind, BackupKind::Auto | BackupKind::PreRestore) {
                        tracing::warn!(
                            src = %src.display(),
                            kind = ?kind,
                            error = %io_err,
                            "skipping unreadable SQLite file during profile backup"
                        );
                        skipped_paths.push(rel_str.to_owned());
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
    rel_prefix: &str,
    kind: BackupKind,
    skipped_paths: &mut Vec<String>,
    files_out: &mut Vec<BackupFileEntry>,
) -> Result<(u64, u64), BackupError> {
    ensure_dir_0700(dst_dir)?;
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;

    let read_dir = match fs::read_dir(src_dir) {
        Ok(rd) => rd,
        Err(err) => {
            if matches!(kind, BackupKind::Auto | BackupKind::PreRestore) {
                tracing::warn!(
                    src = %src_dir.display(),
                    kind = ?kind,
                    error = %err,
                    "skipping unreadable directory during profile backup"
                );
                skipped_paths.push(rel_prefix.to_owned());
                return Ok((0, 0));
            }
            return Err(if is_file_locked_io_error(&err) {
                BackupError::FileLocked(rel_prefix.to_owned())
            } else {
                BackupError::Io(err)
            });
        }
    };

    for entry in read_dir {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let file_name = entry.file_name();
        let child_rel = format!("{rel_prefix}/{}", file_name.to_string_lossy());
        let src_path = entry.path();
        let dst_path = dst_dir.join(&file_name);
        if file_type.is_dir() {
            let (b, f) = copy_dir_recursive_0700(
                &src_path,
                &dst_path,
                &child_rel,
                kind,
                skipped_paths,
                files_out,
            )?;
            total_bytes = total_bytes.saturating_add(b);
            total_files = total_files.saturating_add(f);
        } else if file_type.is_file() {
            match fs::copy(&src_path, &dst_path) {
                Ok(bytes) => {
                    set_file_mode_0600(&dst_path)?;
                    total_bytes = total_bytes.saturating_add(bytes);
                    total_files = total_files.saturating_add(1);
                    files_out.push(BackupFileEntry {
                        path: child_rel.replace('\\', "/"),
                        size_bytes: bytes,
                    });
                }
                Err(err) => {
                    if matches!(kind, BackupKind::Auto | BackupKind::PreRestore) {
                        tracing::warn!(
                            src = %src_path.display(),
                            kind = ?kind,
                            error = %err,
                            "skipping unreadable file during profile backup"
                        );
                        skipped_paths.push(child_rel);
                    } else {
                        return Err(if is_file_locked_io_error(&err) {
                            BackupError::FileLocked(child_rel)
                        } else {
                            BackupError::Io(err)
                        });
                    }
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

fn rotate_backups(
    data_dir: &Path,
    profile_id: &str,
    kind: BackupKind,
    exclude_id: Option<&str>,
) -> Result<(), BackupError> {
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
    let to_remove_count = matching.len() - limit;
    let mut removed = 0usize;
    // Remove oldest backups first, never deleting `exclude_id`.
    for old in matching.iter().rev() {
        if removed >= to_remove_count {
            break;
        }
        if exclude_id == Some(old.id.as_str()) {
            continue;
        }
        if let Err(err) = delete_profile_backup(data_dir, profile_id, &old.id) {
            tracing::warn!(
                profile_id,
                backup_id = %old.id,
                error = %err,
                "failed to remove rotated backup"
            );
        }
        removed += 1;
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
    create_profile_backup_inner(
        data_dir,
        profile_id,
        kind,
        note,
        created_at_ms,
        max_optional_dir_bytes,
        true,
    )
}

fn create_profile_backup_inner(
    data_dir: &Path,
    profile_id: &str,
    kind: BackupKind,
    note: Option<&str>,
    created_at_ms: i64,
    max_optional_dir_bytes: u64,
    run_rotation: bool,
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
    let mut skipped_paths: Vec<String> = Vec::new();
    let mut files: Vec<BackupFileEntry> = Vec::new();

    // 1. Consistent SQLite DB copies
    for rel_str in SQLITE_DB_PATHS {
        let src = profile_dir.join(rel_str);
        if let Some((bytes, copied_files)) =
            copy_sqlite_consistent(&src, &payload_dir, rel_str, kind, &mut skipped_paths)?
        {
            total_bytes = total_bytes.saturating_add(bytes);
            total_files = total_files.saturating_add(copied_files);
            files.push(BackupFileEntry {
                path: (*rel_str).to_owned(),
                size_bytes: bytes,
            });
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
        match copy_file_0600(&src, &dst, &payload_dir, rel) {
            Ok(bytes) => {
                total_bytes = total_bytes.saturating_add(bytes);
                total_files = total_files.saturating_add(1);
                files.push(BackupFileEntry {
                    path: (*rel_str).to_owned(),
                    size_bytes: bytes,
                });
            }
            Err(io_err) if is_file_locked_io_error(&io_err) => {
                if matches!(kind, BackupKind::Auto | BackupKind::PreRestore) {
                    tracing::warn!(
                        src = %src.display(),
                        kind = ?kind,
                        error = %io_err,
                        "skipping locked regular file during profile backup"
                    );
                    skipped_paths.push((*rel_str).to_owned());
                } else {
                    return Err(BackupError::FileLocked((*rel_str).to_owned()));
                }
            }
            Err(io_err) => return Err(BackupError::Io(io_err)),
        }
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
            skipped_paths.push((*rel_str).to_owned());
            continue;
        }
        let rel = Path::new(rel_str);
        let dst = ensure_nested_dir_0700(&payload_dir, rel)?;
        let (bytes, copied_files) = copy_dir_recursive_0700(
            &src,
            &dst,
            rel_str,
            kind,
            &mut skipped_paths,
            &mut files,
        )?;
        total_bytes = total_bytes.saturating_add(bytes);
        total_files = total_files.saturating_add(copied_files);
    }

    if total_files == 0 {
        if !skipped_paths.is_empty() {
            return Err(BackupError::FileLocked(format!(
                "all profile files were skipped (locked or corrupt), e.g. {}",
                skipped_paths[0]
            )));
        }
        return Err(BackupError::EmptyProfile(profile_id.to_owned()));
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));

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
        skipped_paths,
        files,
    };

    let manifest_path = staging_dir.join("manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(&info)
        .map_err(|e| BackupError::CorruptManifest(e.to_string()))?;
    fs::write(&manifest_path, manifest_bytes)?;
    set_file_mode_0600(&manifest_path)?;

    fs::rename(&staging_dir, &final_dir)?;
    guard.disarm();
    set_dir_mode_0700(&final_dir)?;

    if run_rotation {
        rotate_backups(data_dir, profile_id, kind, None)?;
    }

    Ok(info)
}

fn is_path_skipped(rel_str: &str, skipped_paths: &[String]) -> bool {
    skipped_paths.iter().any(|s| s == rel_str)
}

fn has_skipped_child(dir_rel: &str, skipped_paths: &[String]) -> bool {
    let prefix = format!("{dir_rel}/");
    skipped_paths.iter().any(|s| s.starts_with(&prefix))
}

fn move_into_prev(
    profile_dir: &Path,
    prev_dir: &Path,
    rel_path: &Path,
    moved: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let src = profile_dir.join(rel_path);
    if !src.exists() {
        return Ok(());
    }
    let dst = prev_dir.join(rel_path);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&src, &dst)?;
    moved.push(rel_path.to_path_buf());
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RestoreJournal {
    prev_dir_name: String,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    target_paths: Vec<String>,
}

fn write_restore_journal_atomic(profile_dir: &Path, journal: &RestoreJournal) -> io::Result<()> {
    let journal_path = profile_dir.join(RESTORE_JOURNAL_FILENAME);
    let tmp_path = profile_dir.join(format!(
        "{RESTORE_JOURNAL_FILENAME}.tmp-{}",
        Uuid::new_v4().simple()
    ));
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let write_res: io::Result<()> = (|| {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    let _ = set_file_mode_0600(&tmp_path);
    fs::rename(&tmp_path, &journal_path)?;
    if let Ok(dir_file) = fs::File::open(profile_dir) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

fn is_safe_prev_dir_name(name: &str) -> bool {
    name.starts_with(".restore-prev-")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') {
        return false;
    }
    let mut has_any = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => has_any = true,
            _ => return false,
        }
    }
    has_any
}

fn find_restore_prev_dirs(profile_dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(profile_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(err) => return Err(err),
    };
    for entry in rd {
        let entry = entry?;
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if let Some(name_str) = name.to_str() {
            if is_safe_prev_dir_name(name_str) {
                out.push(entry.path());
            }
        }
    }
    out.sort();
    Ok(out)
}

fn move_prev_tree_back(
    prev_root: &Path,
    profile_dir: &Path,
    rel_dir: &Path,
    errors: &mut Vec<String>,
) {
    let cur = if rel_dir.as_os_str().is_empty() {
        prev_root.to_path_buf()
    } else {
        prev_root.join(rel_dir)
    };
    let entries = match fs::read_dir(&cur) {
        Ok(rd) => rd,
        Err(err) => {
            errors.push(format!("read {}: {err}", cur.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                errors.push(format!("entry in {}: {err}", cur.display()));
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                errors.push(format!("stat {}: {err}", entry.path().display()));
                continue;
            }
        };
        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(entry.file_name())
        } else {
            rel_dir.join(entry.file_name())
        };
        let src = entry.path();
        let dst = profile_dir.join(&child_rel);
        if file_type.is_dir() && dst.is_dir() {
            move_prev_tree_back(prev_root, profile_dir, &child_rel, errors);
            let _ = fs::remove_dir(&src);
        } else {
            if let Some(parent) = dst.parent() {
                if let Err(err) = fs::create_dir_all(parent) {
                    errors.push(format!("mkdir {}: {err}", parent.display()));
                    continue;
                }
            }
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                let rm_res = if meta.is_dir() {
                    fs::remove_dir_all(&dst)
                } else {
                    fs::remove_file(&dst)
                };
                if let Err(err) = rm_res {
                    errors.push(format!("remove {}: {err}", dst.display()));
                    continue;
                }
            }
            if let Err(err) = fs::rename(&src, &dst) {
                errors.push(format!("rename {} -> {}: {err}", src.display(), dst.display()));
            }
        }
    }
}

/// Checks for `.antidebrowser-restore-in-progress.json` left behind by a crash/reboot mid-restore
/// and rolls `.restore-prev-*` back into place before Chromium starts or a new restore runs.
/// Returns `Ok(true)` if an interrupted restore was recovered (or a committed restore finished cleanup),
/// `Ok(false)` if no journal existed or a stray corrupt journal had no `.restore-prev-*` directory.
pub fn recover_interrupted_restore(profile_dir: &Path) -> Result<bool, BackupError> {
    let journal_path = profile_dir.join(RESTORE_JOURNAL_FILENAME);
    if !journal_path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&journal_path)?;
    let mut journal: RestoreJournal = match serde_json::from_str::<RestoreJournal>(&raw) {
        Ok(j) if !raw.trim().is_empty() => j,
        Ok(_) | Err(_) => {
            let prev_dirs = find_restore_prev_dirs(profile_dir)?;
            if prev_dirs.is_empty() {
                tracing::warn!(
                    profile_dir = %profile_dir.display(),
                    "removing empty or corrupt restore journal with no .restore-prev-* directory"
                );
                let _ = fs::remove_file(&journal_path);
                return Ok(false);
            }
            tracing::warn!(
                profile_dir = %profile_dir.display(),
                prev_dirs = ?prev_dirs,
                "corrupt restore journal with .restore-prev-* found; recovering originals without removing unknown target_paths"
            );
            let mut errors = Vec::new();
            for prev_dir in &prev_dirs {
                move_prev_tree_back(prev_dir, profile_dir, Path::new(""), &mut errors);
            }
            if !errors.is_empty() {
                return Err(BackupError::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!(
                        "failed to recover interrupted restore from corrupt journal: {}",
                        errors.join("; ")
                    ),
                )));
            }
            for prev_dir in &prev_dirs {
                let _ = fs::remove_dir_all(prev_dir);
            }
            let _ = fs::remove_file(&journal_path);
            return Ok(true);
        }
    };
    if !is_safe_prev_dir_name(&journal.prev_dir_name) {
        return Err(BackupError::CorruptManifest(format!(
            "unsafe prev_dir_name in restore journal: {}",
            journal.prev_dir_name
        )));
    }
    let prev_dir = profile_dir.join(&journal.prev_dir_name);

    // Phase "committed": payload copy already succeeded and was committed before prev_dir cleanup.
    // ONLY finish cleaning up prev_dir and remove the journal; NEVER roll back the restored profile!
    if journal.phase == "committed" {
        tracing::info!(
            profile_dir = %profile_dir.display(),
            prev_dir = %prev_dir.display(),
            "finishing cleanup for committed profile restore"
        );
        if prev_dir.is_dir() {
            fs::remove_dir_all(&prev_dir)?;
        }
        let _ = fs::remove_file(&journal_path);
        return Ok(true);
    }

    if !prev_dir.is_dir() {
        let _ = fs::remove_file(&journal_path);
        return Ok(false);
    }

    tracing::warn!(
        profile_dir = %profile_dir.display(),
        prev_dir = %prev_dir.display(),
        phase = %journal.phase,
        "recovering interrupted profile restore from journal"
    );

    // If crash happened during "copying", all original live files are already in prev_dir,
    // so remove all partially copied target paths FIRST, then atomically persist phase="rolling_back"
    // BEFORE moving the first original back. On any retry in "rolling_back", target_paths are NEVER deleted again.
    if journal.phase == "copying" {
        let mut rm_errors = Vec::new();
        for rel_str in &journal.target_paths {
            if !is_safe_rel_path(rel_str) {
                continue;
            }
            let target = profile_dir.join(rel_str);
            if let Ok(meta) = fs::symlink_metadata(&target) {
                let rm_res = if meta.is_dir() {
                    fs::remove_dir_all(&target)
                } else {
                    fs::remove_file(&target)
                };
                if let Err(err) = rm_res {
                    rm_errors.push(format!("remove {}: {err}", target.display()));
                }
            }
        }
        if !rm_errors.is_empty() {
            return Err(BackupError::Io(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "failed to clear partial target paths during restore recovery (originals preserved in {}): {}",
                    prev_dir.display(),
                    rm_errors.join("; ")
                ),
            )));
        }
        journal.phase = "rolling_back".to_owned();
        write_restore_journal_atomic(profile_dir, &journal)?;
    } else if journal.phase == "moving" {
        journal.phase = "rolling_back".to_owned();
        write_restore_journal_atomic(profile_dir, &journal)?;
    }

    let mut errors = Vec::new();
    move_prev_tree_back(&prev_dir, profile_dir, Path::new(""), &mut errors);
    if !errors.is_empty() {
        return Err(BackupError::Io(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "failed to recover interrupted restore (original files preserved in {}): {}",
                prev_dir.display(),
                errors.join("; ")
            ),
        )));
    }

    let _ = fs::remove_dir_all(&prev_dir);
    let _ = fs::remove_file(&journal_path);
    Ok(true)
}

fn rollback_restore(
    profile_dir: &Path,
    prev_dir: &Path,
    journal: &mut RestoreJournal,
    moved: &[PathBuf],
    written: &[PathBuf],
) -> Vec<String> {
    let mut errors = Vec::new();
    // 1. Remove any newly written files/dirs BEFORE moving any original back.
    for rel in written.iter().rev() {
        let target = profile_dir.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&target) {
            let rm_res = if meta.is_dir() {
                fs::remove_dir_all(&target)
            } else {
                fs::remove_file(&target)
            };
            if let Err(err) = rm_res {
                errors.push(format!("remove written {}: {err}", target.display()));
            }
        }
    }
    if journal.phase == "copying" {
        for rel_str in &journal.target_paths {
            if !is_safe_rel_path(rel_str) {
                continue;
            }
            let target = profile_dir.join(rel_str);
            if let Ok(meta) = fs::symlink_metadata(&target) {
                let rm_res = if meta.is_dir() {
                    fs::remove_dir_all(&target)
                } else {
                    fs::remove_file(&target)
                };
                if let Err(err) = rm_res {
                    errors.push(format!("remove target {}: {err}", target.display()));
                }
            }
        }
    }
    if !errors.is_empty() {
        return errors;
    }

    // Persist phase="rolling_back" atomically with sync_all() BEFORE returning the first original
    // so any crash/retry during rollback will NEVER re-delete already restored originals.
    journal.phase = "rolling_back".to_owned();
    if let Err(err) = write_restore_journal_atomic(profile_dir, journal) {
        errors.push(format!("write rolling_back journal: {err}"));
        return errors;
    }

    // 2. Move back original live files/dirs from prev_dir
    for rel in moved.iter().rev() {
        let src = prev_dir.join(rel);
        let dst = profile_dir.join(rel);
        if src.exists() {
            if let Some(parent) = dst.parent() {
                if let Err(err) = fs::create_dir_all(parent) {
                    errors.push(format!("mkdir {}: {err}", parent.display()));
                    continue;
                }
            }
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                let rm_res = if meta.is_dir() {
                    fs::remove_dir_all(&dst)
                } else {
                    fs::remove_file(&dst)
                };
                if let Err(err) = rm_res {
                    errors.push(format!("clear dst {}: {err}", dst.display()));
                    continue;
                }
            }
            if let Err(err) = fs::rename(&src, &dst) {
                errors.push(format!("restore {} -> {}: {err}", src.display(), dst.display()));
            }
        }
    }
    if errors.is_empty() {
        let _ = fs::remove_dir_all(prev_dir);
    }
    errors
}

fn count_payload_files_and_bytes(dir: &Path) -> io::Result<(u64, u64)> {
    let mut files = 0u64;
    let mut bytes = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            let (f, b) = count_payload_files_and_bytes(&entry.path())?;
            files = files.saturating_add(f);
            bytes = bytes.saturating_add(b);
        } else if ft.is_file() {
            let meta = fs::symlink_metadata(entry.path())?;
            files = files.saturating_add(1);
            bytes = bytes.saturating_add(meta.len());
        }
    }
    Ok((files, bytes))
}

fn validate_payload_against_manifest(
    payload_dir: &Path,
    manifest: &ProfileBackupInfo,
) -> Result<(), BackupError> {
    if manifest.files_count > 0 && !dir_has_any_file(payload_dir) {
        return Err(BackupError::CorruptManifest(
            "backup payload directory is empty".to_owned(),
        ));
    }
    if manifest.has_cookies
        && !payload_dir.join("Default/Cookies").is_file()
        && !payload_dir.join("Default/Network/Cookies").is_file()
    {
        return Err(BackupError::CorruptManifest(
            "manifest declares cookies but payload is missing Cookies DB".to_owned(),
        ));
    }
    if manifest.has_logins
        && !payload_dir.join("Default/Login Data").is_file()
        && !payload_dir.join("Default/Login Data For Account").is_file()
    {
        return Err(BackupError::CorruptManifest(
            "manifest declares logins but payload is missing Login Data DB".to_owned(),
        ));
    }
    if manifest.has_sessions
        && !dir_has_any_file(&payload_dir.join("Default/Sessions"))
        && !payload_dir.join(".antidebrowser-pending-restore.json").is_file()
        && !payload_dir.join("Default/.antidebrowser-pending-restore.json").is_file()
    {
        return Err(BackupError::CorruptManifest(
            "manifest declares sessions but payload is missing Sessions and pending-restore".to_owned(),
        ));
    }
    if !manifest.files.is_empty() {
        for entry in &manifest.files {
            if !is_safe_rel_path(&entry.path) {
                return Err(BackupError::CorruptManifest(format!(
                    "unsafe path '{}' in backup manifest files inventory",
                    entry.path
                )));
            }
            let full = payload_dir.join(&entry.path);
            let meta = fs::symlink_metadata(&full).map_err(|_| {
                BackupError::CorruptManifest(format!(
                    "missing payload file '{}' declared in manifest",
                    entry.path
                ))
            })?;
            if !meta.file_type().is_file() {
                return Err(BackupError::CorruptManifest(format!(
                    "payload entry '{}' is not a regular file",
                    entry.path
                )));
            }
            if meta.len() != entry.size_bytes {
                return Err(BackupError::CorruptManifest(format!(
                    "payload file '{}' size mismatch (expected {} bytes, got {} bytes)",
                    entry.path,
                    entry.size_bytes,
                    meta.len()
                )));
            }
        }
    } else {
        let (actual_files, actual_bytes) = count_payload_files_and_bytes(payload_dir)?;
        if actual_files < manifest.files_count
            || (manifest.size_bytes > 0 && actual_bytes != manifest.size_bytes)
        {
            return Err(BackupError::CorruptManifest(format!(
                "payload integrity mismatch (expected {} files / {} bytes, found {} files / {} bytes)",
                manifest.files_count, manifest.size_bytes, actual_files, actual_bytes
            )));
        }
    }
    Ok(())
}

/// Collects actual relative paths inside an overlay payload directory (excluding `skipped_paths`)
/// so `RestoreJournal.target_paths` knows exactly which new files/subdirs to clean up if a crash
/// happens mid-copy without ever touching `skipped_paths`.
fn collect_overlay_target_paths(
    payload_root: &Path,
    rel_dir: &Path,
    skipped_paths: &[String],
    out: &mut Vec<String>,
) -> io::Result<()> {
    let dir = payload_root.join(rel_dir);
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let child_rel = rel_dir.join(entry.file_name());
        let child_rel_str = child_rel.to_string_lossy().replace('\\', "/");
        if is_path_skipped(&child_rel_str, skipped_paths) {
            continue;
        }
        if ft.is_dir() {
            if has_skipped_child(&child_rel_str, skipped_paths) {
                collect_overlay_target_paths(payload_root, &child_rel, skipped_paths, out)?;
            } else {
                out.push(child_rel_str);
            }
        } else if ft.is_file() {
            out.push(child_rel_str);
        }
    }
    Ok(())
}

/// Moves all non-skipped entries inside `rel_dir` from `profile_dir` into `prev_dir`,
/// preserving paths in `skipped_paths` (and their ancestor directories) untouched.
fn move_dir_non_skipped_into_prev(
    profile_dir: &Path,
    prev_dir: &Path,
    rel_dir: &Path,
    skipped_paths: &[String],
    moved: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let live_dir = profile_dir.join(rel_dir);
    if !live_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&live_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let child_rel = rel_dir.join(entry.file_name());
        let child_rel_str = child_rel.to_string_lossy().replace('\\', "/");
        if is_path_skipped(&child_rel_str, skipped_paths) {
            continue;
        }
        if file_type.is_dir() && has_skipped_child(&child_rel_str, skipped_paths) {
            move_dir_non_skipped_into_prev(
                profile_dir,
                prev_dir,
                &child_rel,
                skipped_paths,
                moved,
            )?;
        } else {
            move_into_prev(profile_dir, prev_dir, &child_rel, moved)?;
        }
    }
    Ok(())
}

/// Restores `profile_id` from `backup_id`.
///
/// Automatically creates a `BackupKind::PreRestore` safety snapshot if `Default/` exists,
/// moves existing live files to a temporary `.restore-prev-<uuid>` directory before copying
/// payload (rolling back atomically on any failure), preserves paths listed in `skipped_paths`,
/// and runs `PreRestore` rotation only after the restore succeeds.
pub fn restore_profile_backup(
    data_dir: &Path,
    profile_id: &str,
    backup_id: &str,
) -> Result<RestoreBackupResult, BackupError> {
    restore_profile_backup_inner(data_dir, profile_id, backup_id, None)
}

fn restore_profile_backup_inner(
    data_dir: &Path,
    profile_id: &str,
    backup_id: &str,
    fail_on_restore_rel: Option<&str>,
) -> Result<RestoreBackupResult, BackupError> {
    let backup_dir = resolve_backup_dir(data_dir, profile_id, backup_id)?;
    let manifest_path = backup_dir.join("manifest.json");
    let payload_dir = backup_dir.join("payload");
    if !backup_dir.is_dir() || !manifest_path.is_file() || !payload_dir.is_dir() {
        return Err(BackupError::NotFound(backup_id.to_owned()));
    }
    let manifest_raw = fs::read_to_string(&manifest_path)?;
    let manifest: ProfileBackupInfo = serde_json::from_str(&manifest_raw)
        .map_err(|e| BackupError::CorruptManifest(e.to_string()))?;

    validate_payload_against_manifest(&payload_dir, &manifest)?;

    let profile_dir = resolve_existing_profile_dir(&data_dir.join("profiles"), profile_id)?;
    // Recover any previously interrupted restore before taking PreRestore or touching live files.
    recover_interrupted_restore(&profile_dir)?;

    // Mandatory PreRestore safety backup if Default/ currently exists.
    // Defer rotation until AFTER restore succeeds so `backup_id` can never be rotated out mid-restore.
    let safety_backup_id = if profile_dir.join("Default").is_dir() {
        match create_profile_backup_inner(
            data_dir,
            profile_id,
            BackupKind::PreRestore,
            Some(&format!("Автоснимок до отката к {backup_id}")),
            Utc::now().timestamp_millis(),
            MAX_OPTIONAL_DIR_BYTES,
            false,
        ) {
            Ok(safety) => Some(safety.id),
            Err(BackupError::EmptyProfile(_)) => None,
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    // Re-verify backup payload presence and integrity before touching any live profile files.
    if !backup_dir.is_dir() || !manifest_path.is_file() || !payload_dir.is_dir() {
        return Err(BackupError::NotFound(backup_id.to_owned()));
    }
    validate_payload_against_manifest(&payload_dir, &manifest)?;

    fs::create_dir_all(profile_dir.join("Default"))?;

    let prev_dir_name = format!(".restore-prev-{}", Uuid::new_v4().simple());
    let prev_dir = profile_dir.join(&prev_dir_name);
    ensure_dir_0700(&prev_dir)?;

    let mut target_paths: Vec<String> = Vec::new();
    for rel_str in SQLITE_DB_PATHS.iter().chain(REGULAR_FILE_PATHS.iter()) {
        if !is_path_skipped(rel_str, &manifest.skipped_paths) && payload_dir.join(rel_str).is_file() {
            target_paths.push((*rel_str).to_owned());
        }
    }
    for rel_str in DIRECTORY_PATHS {
        if is_path_skipped(rel_str, &manifest.skipped_paths) || !payload_dir.join(rel_str).is_dir() {
            continue;
        }
        if has_skipped_child(rel_str, &manifest.skipped_paths) {
            collect_overlay_target_paths(
                &payload_dir,
                Path::new(rel_str),
                &manifest.skipped_paths,
                &mut target_paths,
            )?;
        } else {
            target_paths.push((*rel_str).to_owned());
        }
    }

    let mut journal = RestoreJournal {
        prev_dir_name,
        phase: "moving".to_owned(),
        target_paths,
    };
    write_restore_journal_atomic(&profile_dir, &journal)?;

    let mut moved: Vec<PathBuf> = Vec::new();
    let mut written: Vec<PathBuf> = Vec::new();

    let apply_result: Result<(), BackupError> = (|| {
        // 1. Move old SQLite DBs + their -wal/-shm/-journal sidecars into prev_dir
        for rel_str in SQLITE_DB_PATHS {
            if is_path_skipped(rel_str, &manifest.skipped_paths) {
                continue;
            }
            let rel = Path::new(rel_str);
            move_into_prev(&profile_dir, &prev_dir, rel, &mut moved)?;
            if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
                for suffix in ["-wal", "-shm", "-journal"] {
                    let sidecar_rel = rel.with_file_name(format!("{name}{suffix}"));
                    move_into_prev(&profile_dir, &prev_dir, &sidecar_rel, &mut moved)?;
                }
            }
        }

        // 2. Move old allowlisted regular files into prev_dir
        for rel_str in REGULAR_FILE_PATHS {
            if is_path_skipped(rel_str, &manifest.skipped_paths) {
                continue;
            }
            move_into_prev(&profile_dir, &prev_dir, Path::new(rel_str), &mut moved)?;
        }

        // 3. Move old allowlisted directories into prev_dir (preserving only skipped_paths)
        for rel_str in DIRECTORY_PATHS {
            if is_path_skipped(rel_str, &manifest.skipped_paths) {
                continue;
            }
            if has_skipped_child(rel_str, &manifest.skipped_paths) {
                move_dir_non_skipped_into_prev(
                    &profile_dir,
                    &prev_dir,
                    Path::new(rel_str),
                    &manifest.skipped_paths,
                    &mut moved,
                )?;
            } else {
                move_into_prev(&profile_dir, &prev_dir, Path::new(rel_str), &mut moved)?;
            }
        }

        journal.phase = "copying".to_owned();
        write_restore_journal_atomic(&profile_dir, &journal)?;

        // 4. Copy payload files back into profile_dir
        for rel_str in SQLITE_DB_PATHS.iter().chain(REGULAR_FILE_PATHS.iter()) {
            if is_path_skipped(rel_str, &manifest.skipped_paths) {
                continue;
            }
            if fail_on_restore_rel == Some(*rel_str) {
                return Err(BackupError::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("injected restore copy failure on {rel_str}"),
                )));
            }
            let src = payload_dir.join(rel_str);
            if src.is_file() {
                let rel = Path::new(rel_str);
                let dst = profile_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                written.push(rel.to_path_buf());
                fs::copy(&src, &dst)?;
            }
        }

        // 5. Copy payload directories back into profile_dir
        for rel_str in DIRECTORY_PATHS {
            if is_path_skipped(rel_str, &manifest.skipped_paths) {
                continue;
            }
            if fail_on_restore_rel == Some(*rel_str) {
                return Err(BackupError::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("injected restore copy failure on {rel_str}"),
                )));
            }
            let src = payload_dir.join(rel_str);
            if src.is_dir() {
                let rel = Path::new(rel_str);
                let dst = profile_dir.join(rel);
                if has_skipped_child(rel_str, &manifest.skipped_paths) {
                    // Non-skipped live entries were already moved into prev_dir in step 3.
                    copy_dir_overlay_with_prev(
                        &src,
                        &profile_dir,
                        &prev_dir,
                        rel,
                        &manifest.skipped_paths,
                        &mut moved,
                        &mut written,
                    )?;
                } else {
                    written.push(rel.to_path_buf());
                    copy_dir_recursive_plain(&src, &dst)?;
                }
            }
        }

        // Atomically commit restore BEFORE deleting prev_dir so any crash during prev_dir cleanup
        // finishes removing prev_dir instead of rolling back the newly restored profile.
        journal.phase = "committed".to_owned();
        write_restore_journal_atomic(&profile_dir, &journal)?;

        Ok(())
    })();

    if let Err(err) = apply_result {
        let rollback_errors = rollback_restore(&profile_dir, &prev_dir, &mut journal, &moved, &written);
        if rollback_errors.is_empty() {
            let _ = fs::remove_file(profile_dir.join(RESTORE_JOURNAL_FILENAME));
            return Err(err);
        }
        return Err(BackupError::Io(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "{err}; rollback incomplete (original files preserved in {}): {}",
                prev_dir.display(),
                rollback_errors.join("; ")
            ),
        )));
    }

    let _ = fs::remove_dir_all(&prev_dir);
    let _ = fs::remove_file(profile_dir.join(RESTORE_JOURNAL_FILENAME));

    // Run PreRestore rotation only AFTER restore has succeeded, excluding the restored backup_id.
    if safety_backup_id.is_some() {
        let _ = rotate_backups(data_dir, profile_id, BackupKind::PreRestore, Some(backup_id));
    }

    Ok(RestoreBackupResult {
        restored_backup_id: backup_id.to_owned(),
        safety_backup_id,
        stopped_running_profile: false,
    })
}

fn copy_dir_overlay_with_prev(
    src_dir: &Path,
    profile_dir: &Path,
    prev_dir: &Path,
    rel_dir: &Path,
    skipped_paths: &[String],
    moved: &mut Vec<PathBuf>,
    written: &mut Vec<PathBuf>,
) -> io::Result<()> {
    fs::create_dir_all(profile_dir.join(rel_dir))?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let child_rel = rel_dir.join(entry.file_name());
        let child_rel_str = child_rel.to_string_lossy().replace('\\', "/");
        if is_path_skipped(&child_rel_str, skipped_paths) {
            continue;
        }
        if file_type.is_dir() {
            if !has_skipped_child(&child_rel_str, skipped_paths) {
                written.push(child_rel.clone());
            }
            copy_dir_overlay_with_prev(
                &entry.path(),
                profile_dir,
                prev_dir,
                &child_rel,
                skipped_paths,
                moved,
                written,
            )?;
        } else if file_type.is_file() {
            move_into_prev(profile_dir, prev_dir, &child_rel, moved)?;
            let dst = profile_dir.join(&child_rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            written.push(child_rel);
            fs::copy(entry.path(), &dst)?;
        }
    }
    Ok(())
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

        // Mutate live profile DB with new WAL data, snapshot live WAL/SHM tails before closing writer
        writer.execute("UPDATE cookies SET val = 'corrupted_or_new'", []).unwrap();
        let saved_wal = std::fs::read(prof.join("Default/Cookies-wal")).unwrap();
        let saved_shm = std::fs::read(prof.join("Default/Cookies-shm")).unwrap();
        drop(writer);
        // Simulate stale WAL/SHM/journal files sitting in profile before restore
        std::fs::write(prof.join("Default/Cookies-wal"), &saved_wal).unwrap();
        std::fs::write(prof.join("Default/Cookies-shm"), &saved_shm).unwrap();
        std::fs::write(prof.join("Default/Cookies-journal"), b"").unwrap();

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
                assert!(auto_info.skipped_paths.iter().any(|p| p == "Default/Cookies"));
            }
            let _ = std::fs::set_permissions(&cookies, std::fs::Permissions::from_mode(0o600));
        }
    }

    #[test]
    fn restoring_oldest_pre_restore_at_cap_does_not_rotate_itself_away() {
        let tmp = TempDir::new("pre-restore-cap");
        let prof_id = "p_prerestcap1";
        let prof = seed_rich_profile(&tmp.0, prof_id);

        // Create MAX_PRE_RESTORE_BACKUPS PreRestore backups with distinct Preferences versions.
        let mut ids = Vec::new();
        for i in 0..MAX_PRE_RESTORE_BACKUPS {
            std::fs::write(
                prof.join("Default/Preferences"),
                format!(r#"{{"v":{i}}}"#),
            )
            .unwrap();
            let info = create_profile_backup_at(
                &tmp.0,
                prof_id,
                BackupKind::PreRestore,
                Some(&format!("pre-{i}")),
                1_700_000_000_000 + (i as i64) * 10_000,
            )
            .unwrap();
            ids.push(info.id);
        }

        // Mutate live profile to a new state.
        std::fs::write(prof.join("Default/Preferences"), r#"{"v":999}"#).unwrap();

        // Restore the OLDEST PreRestore backup (ids[0]): previously rotation deleted it mid-restore!
        let oldest_id = &ids[0];
        let res = restore_profile_backup(&tmp.0, prof_id, oldest_id)
            .expect("restoring oldest PreRestore backup must succeed");
        assert_eq!(res.restored_backup_id, *oldest_id);
        assert!(res.safety_backup_id.is_some());
        assert_eq!(
            std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
            r#"{"v":0}"#
        );

        let pre_restores: Vec<_> = list_profile_backups(&tmp.0, prof_id)
            .unwrap()
            .into_iter()
            .filter(|b| b.kind == BackupKind::PreRestore)
            .collect();
        assert_eq!(pre_restores.len(), MAX_PRE_RESTORE_BACKUPS);
    }

    #[test]
    fn restore_rolls_back_atomically_on_copy_error() {
        let tmp = TempDir::new("atomic-rollback");
        let prof_id = "p_atomicrb001";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"v1"}"#).unwrap();
        std::fs::write(prof.join("Default/Bookmarks"), r#"{"bm":"v1"}"#).unwrap();

        let b1 = create_profile_backup_at(
            &tmp.0,
            prof_id,
            BackupKind::Manual,
            Some("v1"),
            1_700_000_000_000,
        )
        .unwrap();

        // Mutate live profile to v2
        std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"v2"}"#).unwrap();
        std::fs::write(prof.join("Default/Bookmarks"), r#"{"bm":"v2"}"#).unwrap();

        // Inject failure while copying Default/Bookmarks (after Preferences was already overwritten)
        let err = restore_profile_backup_inner(&tmp.0, prof_id, &b1.id, Some("Default/Bookmarks"))
            .expect_err("expected injected failure");
        assert!(err.to_string().contains("injected restore copy failure"));

        // Live profile MUST be rolled back to v2 intact!
        assert_eq!(
            std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
            r#"{"ver":"v2"}"#
        );
        assert_eq!(
            std::fs::read_to_string(prof.join("Default/Bookmarks")).unwrap(),
            r#"{"bm":"v2"}"#
        );
        // No leftover .restore-prev-* directory
        let has_prev = std::fs::read_dir(&prof)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".restore-prev-"));
        assert!(!has_prev, "temporary .restore-prev-* dir must be cleaned up after rollback");
    }

    #[test]
    fn real_sqlite_db_failing_online_backup_never_falls_back_to_raw_copy() {
        let tmp = TempDir::new("sqlite-no-raw");
        let prof_id = "p_sqlitenoraw";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        let cookies = prof.join("Default/Cookies");

        // Write a file with genuine SQLite magic header followed by corrupt bytes so online backup fails.
        let mut fake_corrupt_sqlite = b"SQLite format 3\0".to_vec();
        fake_corrupt_sqlite.extend_from_slice(&[0xFF; 200]);
        std::fs::write(&cookies, &fake_corrupt_sqlite).unwrap();

        // Manual MUST fail with FileLocked (never copy bare SQLite without -wal).
        let err_manual = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None)
            .expect_err("Manual backup must reject failed real SQLite DB");
        assert!(matches!(err_manual, BackupError::FileLocked(ref p) if p == "Default/Cookies"));

        // #14: PreRestore MUST skip corrupt/locked SQLite DB instead of blocking restore of a broken profile.
        let pre_info = create_profile_backup(&tmp.0, prof_id, BackupKind::PreRestore, None)
            .expect("PreRestore backup must skip corrupt SQLite DB");
        assert!(!pre_info.has_cookies);
        assert!(pre_info.skipped_paths.iter().any(|p| p == "Default/Cookies"));

        // Auto MUST skip it and record in skipped_paths, NOT copy raw file.
        let auto_info = create_profile_backup(&tmp.0, prof_id, BackupKind::Auto, None)
            .expect("Auto backup must skip failed SQLite DB");
        assert!(!auto_info.has_cookies);
        assert!(auto_info.skipped_paths.iter().any(|p| p == "Default/Cookies"));
        let copied_path = tmp
            .0
            .join("backups")
            .join(prof_id)
            .join(&auto_info.id)
            .join("payload/Default/Cookies");
        assert!(!copied_path.exists());

        // Empty 0-byte file IS allowed to fall back to raw copy.
        std::fs::write(&cookies, b"").unwrap();
        let empty_ok = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None)
            .expect("0-byte file may fall back to raw copy");
        assert!(empty_ok.has_cookies);
    }

    #[test]
    fn restore_preserves_skipped_paths_from_auto_backup() {
        let tmp = TempDir::new("skipped-preserve");
        let prof_id = "p_skippres001";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"v1"}"#).unwrap();
        std::fs::write(
            prof.join("Default/IndexedDB/https_example.com/big.ldb"),
            vec![0x55; 2048],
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
        assert!(auto_info.skipped_paths.iter().any(|p| p == "Default/IndexedDB"));

        // Change Preferences to v2, keep live IndexedDB data
        std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"v2"}"#).unwrap();
        std::fs::write(
            prof.join("Default/IndexedDB/https_example.com/live.ldb"),
            b"precious-live-idb",
        )
        .unwrap();

        restore_profile_backup(&tmp.0, prof_id, &auto_info.id).unwrap();

        // Preferences restored to v1, but live IndexedDB was NOT wiped!
        assert_eq!(
            std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
            r#"{"ver":"v1"}"#
        );
        assert_eq!(
            std::fs::read(prof.join("Default/IndexedDB/https_example.com/live.ldb")).unwrap(),
            b"precious-live-idb"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_dir_file_fails_manual_and_prerestore_and_records_skipped_on_auto() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new("locked-dir-file");
        let prof_id = "p_lockdir0001";
        let prof = seed_rich_profile(&tmp.0, prof_id);
        let session_file = prof.join("Default/Sessions/Session_1337");
        std::fs::set_permissions(&session_file, std::fs::Permissions::from_mode(0o000)).unwrap();

        if std::fs::read(&session_file).is_err() {
            let err_manual = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None)
                .expect_err("Manual must fail on locked dir file");
            assert!(matches!(err_manual, BackupError::FileLocked(_)));

            let pre_info = create_profile_backup(&tmp.0, prof_id, BackupKind::PreRestore, None)
                .expect("PreRestore must skip locked dir file (#14)");
            assert!(
                pre_info
                    .skipped_paths
                    .iter()
                    .any(|p| p == "Default/Sessions/Session_1337"),
                "expected Default/Sessions/Session_1337 in {:?}",
                pre_info.skipped_paths
            );

            let auto_info = create_profile_backup(&tmp.0, prof_id, BackupKind::Auto, None)
                .expect("Auto must skip locked dir file");
            assert!(
                auto_info
                    .skipped_paths
                    .iter()
                    .any(|p| p == "Default/Sessions/Session_1337"),
                "expected Default/Sessions/Session_1337 in {:?}",
                auto_info.skipped_paths
            );
        }

        let _ = std::fs::set_permissions(&session_file, std::fs::Permissions::from_mode(0o600));
    }

    #[test]
    fn audit10_backup_journal_recovery_manifest_integrity_skipped_dir_and_geo_marker() {
        let tmp = TempDir::new("audit10-backup");
        let prof_id = "p_audit10bkp";
        let prof = seed_rich_profile(&tmp.0, prof_id);

        // Seed a real SQLite Cookies DB so manifest.has_cookies == true
        {
            let conn = rusqlite::Connection::open(prof.join("Default/Cookies")).unwrap();
            conn.execute_batch("CREATE TABLE cookies (name TEXT); INSERT INTO cookies VALUES ('sid');").unwrap();
        }

        // #27: .antidebrowser-geo-blocked marker is backed up and restored alongside Preferences
        std::fs::write(prof.join(".antidebrowser-geo-blocked"), b"1").unwrap();
        let good_bkp = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None).unwrap();
        assert!(good_bkp.has_cookies);
        std::fs::remove_file(prof.join(".antidebrowser-geo-blocked")).unwrap();
        restore_profile_backup(&tmp.0, prof_id, &good_bkp.id).unwrap();
        assert!(prof.join(".antidebrowser-geo-blocked").is_file());
        assert!(!prof.join(RESTORE_JOURNAL_FILENAME).exists());

        // #14: Corrupt live SQLite DB does NOT block restoring from a healthy backup
        let mut fake_corrupt = b"SQLite format 3\0".to_vec();
        fake_corrupt.extend_from_slice(&[0xFF; 200]);
        std::fs::write(prof.join("Default/Cookies"), &fake_corrupt).unwrap();
        restore_profile_backup(&tmp.0, prof_id, &good_bkp.id)
            .expect("restore to healthy snapshot must succeed even when live Cookies DB is corrupt");

        // #17: Payload missing Cookies/Login Data/Sessions declared in manifest -> CorruptManifest before touching live files
        let bad_bkp = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None).unwrap();
        assert!(bad_bkp.has_cookies);
        let bad_payload = tmp.0.join("backups").join(prof_id).join(&bad_bkp.id).join("payload");
        std::fs::remove_file(bad_payload.join("Default/Cookies")).unwrap();
        let err_missing_cookies = restore_profile_backup(&tmp.0, prof_id, &bad_bkp.id)
            .expect_err("must reject backup when manifest.has_cookies is true but payload lacks Cookies");
        assert!(matches!(err_missing_cookies, BackupError::CorruptManifest(_)));

        // #18: Nested skipped file inside directory -> non-skipped stale live files are moved out (no LevelDB/Sessions mixing)
        let mut partial_bkp_info = good_bkp.clone();
        partial_bkp_info.id = "bkp_nested_skip_01".into();
        partial_bkp_info.skipped_paths = vec!["Default/Sessions/KeepMe".into()];
        let partial_dir = tmp.0.join("backups").join(prof_id).join(&partial_bkp_info.id);
        let partial_payload = partial_dir.join("payload");
        copy_dir_recursive_plain(
            &tmp.0.join("backups").join(prof_id).join(&good_bkp.id).join("payload"),
            &partial_payload,
        )
        .unwrap();
        std::fs::write(
            partial_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&partial_bkp_info).unwrap(),
        )
        .unwrap();

        std::fs::write(prof.join("Default/Sessions/KeepMe"), b"keep-live-skipped").unwrap();
        std::fs::write(prof.join("Default/Sessions/StaleExtra"), b"stale-must-be-removed").unwrap();
        restore_profile_backup(&tmp.0, prof_id, &partial_bkp_info.id).unwrap();
        assert_eq!(std::fs::read(prof.join("Default/Sessions/KeepMe")).unwrap(), b"keep-live-skipped");
        assert!(!prof.join("Default/Sessions/StaleExtra").exists(), "stale non-skipped file must not mix with restored payload");

        // #6: Interrupted restore journal (.antidebrowser-restore-in-progress.json) recovers prev_dir cleanly
        let prev_name = ".restore-prev-crash123";
        let prev_dir = prof.join(prev_name);
        std::fs::create_dir_all(prev_dir.join("Default")).unwrap();
        std::fs::write(prev_dir.join("Default/Preferences"), r#"{"ver":"original-before-crash"}"#).unwrap();
        std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"half-copied-corrupt"}"#).unwrap();
        std::fs::write(prof.join("Default/Bookmarks"), r#"{"ver":"orphan-from-payload"}"#).unwrap();
        write_restore_journal_atomic(
            &prof,
            &RestoreJournal {
                prev_dir_name: prev_name.into(),
                phase: "copying".into(),
                target_paths: vec!["Default/Preferences".into(), "Default/Bookmarks".into()],
            },
        )
        .unwrap();
        assert!(recover_interrupted_restore(&prof).unwrap());
        assert_eq!(
            std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
            r#"{"ver":"original-before-crash"}"#
        );
        assert!(!prof.join("Default/Bookmarks").exists(), "orphan payload file from interrupted copy must be removed");
        assert!(!prev_dir.exists());
        assert!(!prof.join(RESTORE_JOURNAL_FILENAME).exists());
    }

    #[test]
    fn audit11_journal_phases_corrupt_journal_overlay_payload_integrity_and_all_locked_prerestore() {
        let tmp = TempDir::new("audit11-backup");
        let prof_id = "p_audit11bkp";
        let prof = seed_rich_profile(&tmp.0, prof_id);

        // #2: Journal in "committed" phase (crash during remove_dir_all(prev_dir)) MUST ONLY clean prev_dir
        // and MUST NOT roll back the already-restored profile.
        {
            let prev_name = ".restore-prev-committed";
            let prev_dir = prof.join(prev_name);
            std::fs::create_dir_all(prev_dir.join("Default")).unwrap();
            std::fs::write(prev_dir.join("Default/Preferences"), r#"{"ver":"old-before-restore"}"#).unwrap();
            std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"newly-restored"}"#).unwrap();
            write_restore_journal_atomic(
                &prof,
                &RestoreJournal {
                    prev_dir_name: prev_name.into(),
                    phase: "committed".into(),
                    target_paths: vec!["Default/Preferences".into()],
                },
            )
            .unwrap();
            assert!(recover_interrupted_restore(&prof).unwrap());
            assert_eq!(
                std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
                r#"{"ver":"newly-restored"}"#,
                "committed restore must NOT be rolled back"
            );
            assert!(!prev_dir.exists());
            assert!(!prof.join(RESTORE_JOURNAL_FILENAME).exists());
        }

        // #1: Journal in "rolling_back" phase (retry after partial rollback) MUST NOT delete originals
        // already moved back to profile_dir; only moves remaining files from prev_dir.
        {
            let prev_name = ".restore-prev-rb";
            let prev_dir = prof.join(prev_name);
            std::fs::create_dir_all(prev_dir.join("Default")).unwrap();
            // Preferences was already moved back to prof; Bookmarks is still in prev_dir
            std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"already-returned-original"}"#).unwrap();
            std::fs::write(prev_dir.join("Default/Bookmarks"), r#"{"ver":"still-in-prev"}"#).unwrap();
            write_restore_journal_atomic(
                &prof,
                &RestoreJournal {
                    prev_dir_name: prev_name.into(),
                    phase: "rolling_back".into(),
                    target_paths: vec!["Default/Preferences".into(), "Default/Bookmarks".into()],
                },
            )
            .unwrap();
            assert!(recover_interrupted_restore(&prof).unwrap());
            assert_eq!(
                std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
                r#"{"ver":"already-returned-original"}"#,
                "retry in rolling_back must NOT delete already-returned original"
            );
            assert_eq!(
                std::fs::read_to_string(prof.join("Default/Bookmarks")).unwrap(),
                r#"{"ver":"still-in-prev"}"#
            );
            assert!(!prev_dir.exists());
            assert!(!prof.join(RESTORE_JOURNAL_FILENAME).exists());
        }

        // #4a: Empty or corrupt journal WITHOUT .restore-prev-* -> removes journal and returns Ok(false)
        {
            std::fs::write(prof.join(RESTORE_JOURNAL_FILENAME), "").unwrap();
            assert!(!recover_interrupted_restore(&prof).unwrap());
            assert!(!prof.join(RESTORE_JOURNAL_FILENAME).exists());

            std::fs::write(prof.join(RESTORE_JOURNAL_FILENAME), "{corrupt-json").unwrap();
            assert!(!recover_interrupted_restore(&prof).unwrap());
            assert!(!prof.join(RESTORE_JOURNAL_FILENAME).exists());
        }

        // #4b: Corrupt journal WITH .restore-prev-* -> recovers files from .restore-prev-* without deleting unrelated files
        {
            let prev_dir = prof.join(".restore-prev-orphan4");
            std::fs::create_dir_all(prev_dir.join("Default")).unwrap();
            std::fs::write(prev_dir.join("Default/Preferences"), r#"{"ver":"recovered-from-corrupt-journal"}"#).unwrap();
            std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"broken"}"#).unwrap();
            std::fs::write(prof.join("Default/ExtraUnrelated"), b"keep-me").unwrap();
            std::fs::write(prof.join(RESTORE_JOURNAL_FILENAME), "{not-valid-json").unwrap();
            assert!(recover_interrupted_restore(&prof).unwrap());
            assert_eq!(
                std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
                r#"{"ver":"recovered-from-corrupt-journal"}"#
            );
            assert_eq!(std::fs::read(prof.join("Default/ExtraUnrelated")).unwrap(), b"keep-me");
            assert!(!prev_dir.exists());
            assert!(!prof.join(RESTORE_JOURNAL_FILENAME).exists());
            let _ = std::fs::remove_file(prof.join("Default/ExtraUnrelated"));
        }

        // #7: New backup records file inventory; removing or truncating ANY file (e.g. Bookmarks)
        // is rejected with CorruptManifest BEFORE moving live files.
        {
            std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"live-v1"}"#).unwrap();
            std::fs::write(prof.join("Default/Bookmarks"), r#"{"roots":{"b":1}}"#).unwrap();
            let bkp = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None).unwrap();
            let bkp_dir = tmp.0.join("backups").join(prof_id).join(&bkp.id);
            let manifest_raw = std::fs::read_to_string(bkp_dir.join("manifest.json")).unwrap();
            let manifest_json: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
            assert!(
                manifest_json.get("files").and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty()),
                "manifest must record non-empty files inventory"
            );

            // Live profile changes
            std::fs::write(prof.join("Default/Preferences"), r#"{"ver":"live-v2"}"#).unwrap();
            // Truncate Bookmarks in payload
            std::fs::write(bkp_dir.join("payload/Default/Bookmarks"), b"x").unwrap();
            let err = restore_profile_backup(&tmp.0, prof_id, &bkp.id)
                .expect_err("truncated payload file must fail validation");
            assert!(matches!(err, BackupError::CorruptManifest(_)), "got {err:?}");
            assert_eq!(
                std::fs::read_to_string(prof.join("Default/Preferences")).unwrap(),
                r#"{"ver":"live-v2"}"#,
                "live files must be untouched when payload fails validation"
            );

            // Legacy manifest (without `files` array) with missing file -> CorruptManifest
            let mut legacy_json = manifest_json.clone();
            legacy_json.as_object_mut().unwrap().remove("files");
            std::fs::write(bkp_dir.join("manifest.json"), serde_json::to_vec_pretty(&legacy_json).unwrap()).unwrap();
            std::fs::remove_file(bkp_dir.join("payload/Default/Bookmarks")).unwrap();
            let err_legacy = restore_profile_backup(&tmp.0, prof_id, &bkp.id)
                .expect_err("legacy manifest with missing payload file must fail validation");
            assert!(matches!(err_legacy, BackupError::CorruptManifest(_)), "got {err_legacy:?}");
        }

        // #6: Overlay dir with skipped_paths -> crashing mid-copy must remove newly copied overlay files
        // while keeping skipped_paths untouched and restoring originals from prev_dir.
        {
            let bkp_ok = create_profile_backup(&tmp.0, prof_id, BackupKind::Manual, None).unwrap();
            let bkp_src_dir = tmp.0.join("backups").join(prof_id).join(&bkp_ok.id);
            let overlay_id = "bkp_audit11_overlay_01";
            let overlay_dir = tmp.0.join("backups").join(prof_id).join(overlay_id);
            let overlay_payload = overlay_dir.join("payload");
            copy_dir_recursive_plain(&bkp_src_dir.join("payload"), &overlay_payload).unwrap();
            std::fs::write(overlay_payload.join("Default/Sessions/OverlayNew"), b"new-from-bkp").unwrap();

            let mut m: ProfileBackupInfo = serde_json::from_str(
                &std::fs::read_to_string(bkp_src_dir.join("manifest.json")).unwrap(),
            ).unwrap();
            m.id = overlay_id.into();
            m.skipped_paths = vec!["Default/Sessions/KeepSkipped".into()];
            // Update counts/size in manifest by stripping files inventory or updating it:
            let mut m_val = serde_json::to_value(&m).unwrap();
            m_val.as_object_mut().unwrap().remove("files");
            m_val["files_count"] = serde_json::json!(m.files_count + 1);
            m_val["size_bytes"] = serde_json::json!(m.size_bytes + 12);
            std::fs::write(overlay_dir.join("manifest.json"), serde_json::to_vec_pretty(&m_val).unwrap()).unwrap();

            // Prepare live profile: has KeepSkipped + LiveOldSession, no OverlayNew
            std::fs::write(prof.join("Default/Sessions/KeepSkipped"), b"keep-live").unwrap();
            std::fs::write(prof.join("Default/Sessions/LiveOldSession"), b"old-live").unwrap();
            let _ = std::fs::remove_file(prof.join("Default/Sessions/OverlayNew"));

            // Inject failure after overlay copy (fail on Local Extension Settings? No, fail on Default/Bookmarks or check journal)
            // Let's inject failure on Default/Sessions? Wait: Sessions is last or first in DIRECTORY_PATHS:
            // DIRECTORY_PATHS = ["Default/Sessions", "Default/Local Storage", ...].
            // Failing on "Default/Local Storage" happens AFTER "Default/Sessions" overlay has already copied OverlayNew!
            std::fs::create_dir_all(overlay_payload.join("Default/Local Storage")).unwrap();
            std::fs::write(overlay_payload.join("Default/Local Storage/dummy"), b"abc").unwrap();
            m_val["files_count"] = serde_json::json!(m.files_count + 2);
            m_val["size_bytes"] = serde_json::json!(m.size_bytes + 15);
            std::fs::write(overlay_dir.join("manifest.json"), serde_json::to_vec_pretty(&m_val).unwrap()).unwrap();

            let err = restore_profile_backup_inner(&tmp.0, prof_id, overlay_id, Some("Default/Local Storage"))
                .expect_err("injected failure must trigger rollback");
            assert!(err.to_string().contains("injected restore copy failure"));
            assert!(!prof.join("Default/Sessions/OverlayNew").exists(), "OverlayNew must be removed on rollback");
            assert_eq!(std::fs::read(prof.join("Default/Sessions/KeepSkipped")).unwrap(), b"keep-live");
            assert_eq!(std::fs::read(prof.join("Default/Sessions/LiveOldSession")).unwrap(), b"old-live");

            // Also verify direct crash recovery in "copying" phase using collect_overlay_target_paths
            let mut overlay_targets = Vec::new();
            collect_overlay_target_paths(
                &overlay_payload,
                Path::new("Default/Sessions"),
                &m.skipped_paths,
                &mut overlay_targets,
            ).unwrap();
            assert!(overlay_targets.iter().any(|p| p == "Default/Sessions/OverlayNew"));
            assert!(overlay_targets.iter().all(|p| p != "Default/Sessions/KeepSkipped"));
            let crash_prev_name = ".restore-prev-overlay-crash";
            let crash_prev = prof.join(crash_prev_name);
            std::fs::create_dir_all(crash_prev.join("Default/Sessions")).unwrap();
            std::fs::write(crash_prev.join("Default/Sessions/LiveOldSession"), b"old-live-before-crash").unwrap();
            let _ = std::fs::remove_file(prof.join("Default/Sessions/LiveOldSession"));
            std::fs::write(prof.join("Default/Sessions/OverlayNew"), b"half-copied-overlay").unwrap();
            write_restore_journal_atomic(
                &prof,
                &RestoreJournal {
                    prev_dir_name: crash_prev_name.into(),
                    phase: "copying".into(),
                    target_paths: overlay_targets,
                },
            ).unwrap();
            assert!(recover_interrupted_restore(&prof).unwrap());
            assert!(!prof.join("Default/Sessions/OverlayNew").exists());
            assert_eq!(std::fs::read(prof.join("Default/Sessions/KeepSkipped")).unwrap(), b"keep-live");
            assert_eq!(std::fs::read(prof.join("Default/Sessions/LiveOldSession")).unwrap(), b"old-live-before-crash");
        }

        // #8: If PreRestore skips ALL valuable files (e.g. only a corrupt SQLite DB exists in profile),
        // create_profile_backup_inner MUST return FileLocked (NOT EmptyProfile) so restore aborts safely!
        {
            let prof2_id = "p_audit11locked";
            let prof2 = tmp.0.join("profiles").join(prof2_id);
            std::fs::create_dir_all(prof2.join("Default")).unwrap();
            // Create a valid backup first
            std::fs::write(prof2.join("Default/Preferences"), r#"{"ver":"good"}"#).unwrap();
            let bkp2 = create_profile_backup(&tmp.0, prof2_id, BackupKind::Manual, None).unwrap();

            // Now replace profile contents with ONLY a corrupt SQLite Cookies DB (no other valuable files)
            std::fs::remove_file(prof2.join("Default/Preferences")).unwrap();
            let mut corrupt_db = b"SQLite format 3\0".to_vec();
            corrupt_db.extend_from_slice(&[0xFF; 200]);
            std::fs::write(prof2.join("Default/Cookies"), &corrupt_db).unwrap();

            let err_pre = create_profile_backup(&tmp.0, prof2_id, BackupKind::PreRestore, None)
                .expect_err("PreRestore with all files skipped must NOT return Ok or EmptyProfile");
            assert!(
                matches!(err_pre, BackupError::FileLocked(_)),
                "expected FileLocked when all profile files were skipped, got: {err_pre:?}"
            );

            let err_restore = restore_profile_backup(&tmp.0, prof2_id, &bkp2.id)
                .expect_err("restore must abort when PreRestore cannot back up any file because all were skipped");
            assert!(
                matches!(err_restore, BackupError::FileLocked(_)),
                "expected FileLocked aborting restore, got: {err_restore:?}"
            );
            assert!(prof2.join("Default/Cookies").is_file(), "live file must remain untouched when PreRestore aborts");
        }
    }
}
