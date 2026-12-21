//! Atomic Chromium `Default/Preferences` editor, corrupt prefs repair,
//! stale `Singleton*` cleanup, session detection, and safe post-stop cache cleanup.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use serde_json::{Map, Value};
use uuid::Uuid;

use crate::models::{CloseCleanupPolicy, WebRtcPolicy};

/// Stale Chromium singleton lock artifacts removed from `user_data_dir` root before a fresh launch.
pub const STALE_LOCK_FILES: &[&str] = &["SingletonLock", "SingletonSocket", "SingletonCookie"];

/// Rebuildable Chromium cache directories removed after confirmed browser stop.
///
/// Never includes `Default/Network`, `Default/Cookies`, `Default/Local Storage`,
/// `Default/IndexedDB`, `Default/Preferences`, `Default/Secure Preferences`, or `Local State`.
pub const POST_STOP_CACHE_DIRS: &[&str] = &[
    "Default/GPUCache",
    "Default/DawnCache",
    "Default/DawnGraphiteCache",
    "Default/DawnWebGPUCache",
    "GrShaderCache",
    "ShaderCache",
    "GraphiteDawnCache",
    "component_crx_cache",
];

/// Service Worker cache storage is offline data of installed web apps: it is removed after stop
/// only when it has grown beyond [`SERVICE_WORKER_CACHE_LIMIT_BYTES`]. Registrations are kept.
pub const SERVICE_WORKER_CACHE_DIR: &str = "Default/Service Worker/CacheStorage";
pub const SERVICE_WORKER_CACHE_LIMIT_BYTES: u64 = 50 * 1024 * 1024;

const PREFS_FILES_TO_REPAIR: &[&str] = &["Default/Preferences", "Default/Secure Preferences"];

const RESTORABLE_SESSION_PATHS: &[&str] = &[
    "Default/Sessions",
    "Default/Current Session",
    "Default/Current Tabs",
    "Default/Last Session",
    "Default/Last Tabs",
];

const CLOSE_CLEANUP_HISTORY_PATHS: &[&str] = &[
    // Standard Chromium history databases (+ SQLite journal/WAL/SHM sidecars)
    "Default/History",
    "Default/History-journal",
    "Default/History-wal",
    "Default/History-shm",
    "Default/Visited Links",
    "Default/Top Sites",
    "Default/Top Sites-journal",
    "Default/Top Sites-wal",
    "Default/Top Sites-shm",
    "Default/Shortcuts",
    "Default/Shortcuts-journal",
    "Default/Shortcuts-wal",
    "Default/Shortcuts-shm",
    "Default/Favicons",
    "Default/Favicons-journal",
    "Default/Favicons-wal",
    "Default/Favicons-shm",
    "Default/Network Action Predictor",
    "Default/Network Action Predictor-journal",
    "Default/Network Action Predictor-wal",
    "Default/Network Action Predictor-shm",
    "Default/Media History",
    "Default/Media History-journal",
    "Default/Media History-wal",
    "Default/Media History-shm",
    // Hidden Chromium 155 databases & caches storing visited domains / network history
    "Default/DIPS",
    "Default/DIPS-journal",
    "Default/DIPS-wal",
    "Default/DIPS-shm",
    "Default/Network/Network Persistent State",
    "Default/Network/Reporting and NEL",
    "Default/Network/Reporting and NEL-journal",
    "Default/Network/Reporting and NEL-wal",
    "Default/Network/Reporting and NEL-shm",
    "Default/Network/TransportSecurity",
    "Default/Network/SCT Auditing Pending Reports",
    "Default/MediaDeviceSalts",
    "Default/MediaDeviceSalts-journal",
    "Default/MediaDeviceSalts-wal",
    "Default/MediaDeviceSalts-shm",
    "segmentation_platform",
    "Default/Segmentation Platform",
    "Default/Site Characteristics Database",
    "Default/shared_proto_db",
    "Default/Cache",
    "Default/Code Cache",
    "Default/annotated_page_contents_db",
    "Default/annotated_page_contents_db-journal",
    "Default/annotated_page_contents_db-wal",
    "Default/annotated_page_contents_db-shm",
    "Default/declarative_performance_observer.db",
    "Default/declarative_performance_observer.db-journal",
    "Default/declarative_performance_observer.db-wal",
    "Default/declarative_performance_observer.db-shm",
    "Default/heavy_ad_intervention_opt_out.db",
    "Default/heavy_ad_intervention_opt_out.db-journal",
    "Default/heavy_ad_intervention_opt_out.db-wal",
    "Default/heavy_ad_intervention_opt_out.db-shm",
    "Default/ServerCertificate",
    "Default/ServerCertificate-journal",
    "Default/ServerCertificate-wal",
    "Default/ServerCertificate-shm",
    "Default/PersistentOriginTrials",
    "Default/VideoDecodeStats",
    "Default/WebrtcVideoStats",
    "Default/BudgetDatabase",
    "Default/optimization_guide_hint_cache_store",
    "Default/Feature Engagement Tracker",
    "Default/chrome_cart_db",
    "Default/commerce_subscription_db",
    "Default/discount_infos_db",
    "Default/discounts_db",
    "Default/parcel_tracking_db",
];

const CLOSE_CLEANUP_COOKIES_PATHS: &[&str] = &[
    "Default/Network/Cookies",
    "Default/Network/Cookies-journal",
    "Default/Network/Cookies-wal",
    "Default/Network/Cookies-shm",
    "Default/Network/TransportSecurity",
    "Default/Network/Trust Tokens",
    "Default/Network/Trust Tokens-journal",
    "Default/Network/Trust Tokens-wal",
    "Default/Network/Trust Tokens-shm",
    "Default/Cookies",
    "Default/Cookies-journal",
    "Default/Cookies-wal",
    "Default/Cookies-shm",
];

const CLOSE_CLEANUP_SITE_STORAGE_PATHS: &[&str] = &[
    "Default/Local Storage",
    "Default/LocalStorage",
    "Default/LocalStorage-journal",
    "Default/LocalStorage-wal",
    "Default/LocalStorage-shm",
    "Default/Session Storage",
    "Default/IndexedDB",
    "Default/Service Worker",
    "Default/WebStorage",
    "Default/File System",
    "Default/databases",
    "Default/blob_storage",
    "Default/Shared Dictionary",
    "Default/Storage",
    "Default/Platform Notifications",
    "Default/GCM Store",
];

const PREFS_HISTORY_EXCEPTION_KEYS: &[&str] = &[
    "site_engagement",
    "media_engagement",
    "app_banner",
    "client_hints",
    "important_site_info",
    "https_enforced",
    "installed_web_app_metadata",
    "permission_autoblocking_data",
    "ssl_cert_decisions",
];

const PREFS_HISTORY_ROOT_KEYS: &[&str] = &[
    "zerosuggest",
    "https_upgrade_navigations",
    "domain_diversity",
];

const PREFS_COOKIES_EXCEPTION_KEYS: &[&str] = &[
    "fedcm_idp_signin",
    "storage_access",
    "top_level_storage_access",
];

/// Atomically writes `bytes` to `path` via a unique temporary file in the same directory,
/// followed by `sync_all()` and `rename()`.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Checks `Default/Preferences` and `Default/Secure Preferences`.
///
/// If either file exists on disk but is empty, invalid JSON, or not a JSON object,
/// a copy is kept as `<name>.corrupt-<unix_ms>` and the file is atomically overwritten with `"{}"`.
/// The file is NEVER deleted because missing preferences cause Chromium to treat the profile
/// as new and drop session cookies.
pub fn repair_corrupt_prefs(user_data_dir: &Path) -> io::Result<()> {
    for rel in PREFS_FILES_TO_REPAIR {
        let path = user_data_dir.join(rel);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let raw = fs::read(&path)?;
                let is_valid_object = !raw.is_empty()
                    && serde_json::from_slice::<Value>(&raw)
                        .map(|v| v.is_object())
                        .unwrap_or(false);
                if !is_valid_object {
                    if !raw.is_empty() {
                        let backup = corrupt_backup_path(&path);
                        fs::write(&backup, &raw)?;
                        tracing::warn!(
                            backup = %backup.display(),
                            "corrupt Chromium preferences replaced; original kept as backup"
                        );
                    }
                    write_file_atomic(&path, b"{}")?;
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Removes stale `Singleton*` lock files (including dangling symlinks) from `user_data_dir` root
/// and marks `profile.exit_type = "Normal"` + `profile.exited_cleanly = true` inside
/// `Default/Preferences` (strictly without touching `Default/Secure Preferences`).
pub fn clear_stale_profile_state(user_data_dir: &Path) -> io::Result<()> {
    for name in STALE_LOCK_FILES {
        let lock_path = user_data_dir.join(name);
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                let ft = meta.file_type();
                let res = if ft.is_dir() && !ft.is_symlink() {
                    fs::remove_dir_all(&lock_path)
                } else {
                    fs::remove_file(&lock_path)
                };
                if let Err(err) = res {
                    if err.kind() != io::ErrorKind::NotFound {
                        return Err(err);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }

    let prefs_path = user_data_dir.join("Default/Preferences");
    match fs::symlink_metadata(&prefs_path) {
        Ok(meta) if meta.is_file() => {
            let mut root = read_prefs_object_or_empty(&prefs_path)?;
            set_clean_exit_fields(&mut root);
            let encoded = serialize_prefs(&root)?;
            write_file_atomic(&prefs_path, &encoded)?;
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    Ok(())
}

/// Prepares `Default/Preferences` atomically before launching Chromium:
/// 1. Repairs corrupt `Default/Preferences` and `Default/Secure Preferences` (never deletes them).
/// 2. Cleans stale `Singleton*` locks and resets crash exit flags in `Default/Preferences`.
/// 3. Preserves all unrelated keys while setting:
///    - `profile.exit_type = "Normal"`, `profile.exited_cleanly = true`
///    - `webrtc.ip_handling_policy = webrtc_policy.as_chromium_flag_value()`
///    - `intl.accept_languages = languages.join(",")` (when non-empty)
///    - `signin.allowed_on_next_startup = false` (when `disable_browser_signin == true`).
pub fn prepare_profile_preferences(
    user_data_dir: &Path,
    webrtc_policy: WebRtcPolicy,
    languages: &[String],
    disable_browser_signin: bool,
) -> io::Result<()> {
    repair_corrupt_prefs(user_data_dir)?;
    clear_stale_profile_state(user_data_dir)?;

    let prefs_path = user_data_dir.join("Default/Preferences");
    let mut root = if prefs_path.is_file() {
        read_prefs_object_or_empty(&prefs_path)?
    } else {
        Map::new()
    };

    set_clean_exit_fields(&mut root);

    let webrtc_obj = ensure_nested_object(&mut root, "webrtc");
    webrtc_obj.insert(
        "ip_handling_policy".to_owned(),
        Value::String(webrtc_policy.as_chromium_flag_value().to_owned()),
    );

    let cleaned_langs: Vec<&str> = languages
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !cleaned_langs.is_empty() {
        let intl_obj = ensure_nested_object(&mut root, "intl");
        intl_obj.insert(
            "accept_languages".to_owned(),
            Value::String(cleaned_langs.join(",")),
        );
    }

    if disable_browser_signin {
        let signin_obj = ensure_nested_object(&mut root, "signin");
        signin_obj.insert("allowed_on_next_startup".to_owned(), Value::Bool(false));
    }

    let encoded = serialize_prefs(&root)?;
    write_file_atomic(&prefs_path, &encoded)
}

/// Returns `true` if `user_data_dir` already contains Chromium session artifacts
/// suitable for `--restore-last-session`.
pub fn has_restorable_session(user_data_dir: &Path) -> bool {
    RESTORABLE_SESSION_PATHS
        .iter()
        .any(|rel| user_data_dir.join(rel).exists())
}

/// Deletes ONLY rebuildable cache directories after a profile has stopped.
///
/// Strictly preserves `Default/Network`, `Default/Cookies`, `Default/Local Storage`,
/// `Default/IndexedDB`, `Default/Preferences`, `Default/Secure Preferences`, and `Local State`.
pub fn clean_post_stop_caches(user_data_dir: &Path) {
    for rel in POST_STOP_CACHE_DIRS {
        remove_path_best_effort(&user_data_dir.join(rel), "rebuildable post-stop cache");
    }

    let sw_cache = user_data_dir.join(SERVICE_WORKER_CACHE_DIR);
    let is_real_dir = fs::symlink_metadata(&sw_cache).is_ok_and(|m| m.file_type().is_dir());
    if is_real_dir && dir_size_bytes(&sw_cache) > SERVICE_WORKER_CACHE_LIMIT_BYTES {
        if let Err(err) = fs::remove_dir_all(&sw_cache) {
            tracing::debug!(
                path = %sw_cache.display(),
                error = %err,
                "failed to remove oversized Service Worker cache"
            );
        }
    }
}

/// Applies the profile's optional post-close cleanup policy after Chromium has stopped.
///
/// Surgically prunes only selected domain-tracking keys inside `Default/Preferences` (via atomic
/// write, never deleting the file). Never touches `Default/Secure Preferences`, `Local State`,
/// or `_antidebrowser_stealth`.
pub fn apply_close_cleanup_policy(user_data_dir: &Path, policy: &CloseCleanupPolicy) {
    if !policy.is_any_enabled() {
        return;
    }

    if policy.clear_history {
        for rel in CLOSE_CLEANUP_HISTORY_PATHS {
            remove_path_best_effort(&user_data_dir.join(rel), "close cleanup history");
        }
    }

    if policy.clear_tabs {
        for rel in RESTORABLE_SESSION_PATHS {
            remove_path_best_effort(&user_data_dir.join(rel), "close cleanup tabs");
        }
    }

    if policy.clear_cookies {
        for rel in CLOSE_CLEANUP_COOKIES_PATHS {
            remove_path_best_effort(&user_data_dir.join(rel), "close cleanup cookies");
        }
    }

    if policy.clear_site_storage {
        for rel in CLOSE_CLEANUP_SITE_STORAGE_PATHS {
            remove_path_best_effort(&user_data_dir.join(rel), "close cleanup site storage");
        }
    }

    prune_preferences_for_close_cleanup(user_data_dir, policy);
}

fn prune_preferences_for_close_cleanup(user_data_dir: &Path, policy: &CloseCleanupPolicy) {
    if !(policy.clear_history || policy.clear_cookies || policy.clear_tabs) {
        return;
    }

    let prefs_path = user_data_dir.join("Default/Preferences");
    let Ok(meta) = fs::symlink_metadata(&prefs_path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }

    let Ok(raw) = fs::read(&prefs_path) else {
        return;
    };
    let Ok(Value::Object(mut root)) = serde_json::from_slice::<Value>(&raw) else {
        return;
    };

    let mut changed = false;

    if policy.clear_history {
        for key in PREFS_HISTORY_ROOT_KEYS {
            if root.remove(*key).is_some() {
                changed = true;
            }
        }
        if let Some(profile_obj) = root.get_mut("profile").and_then(Value::as_object_mut) {
            if profile_obj.remove("last_engagement_time").is_some() {
                changed = true;
            }
            if let Some(exceptions) = profile_obj
                .get_mut("content_settings")
                .and_then(Value::as_object_mut)
                .and_then(|cs| cs.get_mut("exceptions"))
                .and_then(Value::as_object_mut)
            {
                for key in PREFS_HISTORY_EXCEPTION_KEYS {
                    if exceptions.remove(*key).is_some() {
                        changed = true;
                    }
                }
            }
        }
    }

    if policy.clear_cookies {
        if let Some(exceptions) = root
            .get_mut("profile")
            .and_then(Value::as_object_mut)
            .and_then(|p| p.get_mut("content_settings"))
            .and_then(Value::as_object_mut)
            .and_then(|cs| cs.get_mut("exceptions"))
            .and_then(Value::as_object_mut)
        {
            for key in PREFS_COOKIES_EXCEPTION_KEYS {
                if exceptions.remove(*key).is_some() {
                    changed = true;
                }
            }
        }
    }

    if policy.clear_tabs && root.remove("sessions").is_some() {
        changed = true;
    }

    if !changed {
        return;
    }

    match serialize_prefs(&root) {
        Ok(encoded) => {
            if let Err(err) = write_file_atomic(&prefs_path, &encoded) {
                tracing::debug!(
                    path = %prefs_path.display(),
                    error = %err,
                    "failed to write pruned Preferences during post-stop cleanup"
                );
            }
        }
        Err(err) => {
            tracing::debug!(
                path = %prefs_path.display(),
                error = %err,
                "failed to serialize pruned Preferences during post-stop cleanup"
            );
        }
    }
}

fn remove_path_best_effort(target: &Path, context: &str) {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            let ft = meta.file_type();
            let res = if ft.is_dir() && !ft.is_symlink() {
                fs::remove_dir_all(target)
            } else {
                fs::remove_file(target)
            };
            if let Err(err) = res {
                if err.kind() != io::ErrorKind::NotFound {
                    tracing::debug!(
                        path = %target.display(),
                        context,
                        error = %err,
                        "failed to remove path during post-stop cleanup"
                    );
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::debug!(
                path = %target.display(),
                context,
                error = %err,
                "failed to stat path during post-stop cleanup"
            );
        }
    }
}

fn corrupt_backup_path(path: &Path) -> std::path::PathBuf {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Preferences");
    let stamp = chrono::Utc::now().timestamp_millis();
    path.with_file_name(format!("{file_name}.corrupt-{stamp}"))
}

/// Total size of regular files under `dir` (symlinks are not followed).
fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(ft) if ft.is_dir() => dir_size_bytes(&entry.path()),
            Ok(ft) if ft.is_file() => entry.metadata().map(|m| m.len()).unwrap_or(0),
            _ => 0,
        })
        .sum()
}

fn read_prefs_object_or_empty(path: &Path) -> io::Result<Map<String, Value>> {
    let raw = fs::read(path)?;
    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Ok(Map::new()),
    }
}

fn ensure_nested_object<'a>(root: &'a mut Map<String, Value>, key: &str) -> &'a mut Map<String, Value> {
    let needs_object = !root.get(key).is_some_and(Value::is_object);
    if needs_object {
        root.insert(key.to_owned(), Value::Object(Map::new()));
    }
    root.get_mut(key)
        .and_then(Value::as_object_mut)
        .expect("inserted JSON object")
}

fn set_clean_exit_fields(root: &mut Map<String, Value>) {
    let profile_obj = ensure_nested_object(root, "profile");
    profile_obj.insert("exit_type".to_owned(), Value::String("Normal".to_owned()));
    profile_obj.insert("exited_cleanly".to_owned(), Value::Bool(true));
}

fn serialize_prefs(root: &Map<String, Value>) -> io::Result<Vec<u8>> {
    serde_json::to_vec(root).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-prefs-{prefix}-{}",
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
    fn write_file_atomic_creates_parent_and_replaces_content_without_leftover_tmp() {
        let tmp = TempDirGuard::new("atomic");
        let target = tmp.path().join("Default/Preferences");

        write_file_atomic(&target, br#"{"a":1}"#).expect("first write");
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"a":1}"#);

        write_file_atomic(&target, br#"{"a":2,"b":3}"#).expect("overwrite");
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"a":2,"b":3}"#);

        let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["Preferences".to_owned()]);
    }

    #[test]
    fn repair_corrupt_prefs_rewrites_invalid_files_to_empty_object_without_deleting() {
        let tmp = TempDirGuard::new("repair");
        let default_dir = tmp.path().join("Default");
        fs::create_dir_all(&default_dir).unwrap();

        let prefs = default_dir.join("Preferences");
        let secure = default_dir.join("Secure Preferences");

        // Empty file and truncated JSON array/corrupt JSON must become "{}" and stay present.
        fs::write(&prefs, b"").unwrap();
        fs::write(&secure, b"[1, 2, 3]").unwrap();

        repair_corrupt_prefs(tmp.path()).expect("repair");

        assert!(prefs.is_file(), "Preferences must never be deleted");
        assert!(secure.is_file(), "Secure Preferences must never be deleted");
        assert_eq!(fs::read_to_string(&prefs).unwrap(), "{}");
        assert_eq!(fs::read_to_string(&secure).unwrap(), "{}");

        // Corrupt syntax also repairs to "{}", keeping the original bytes in a backup copy.
        fs::write(&prefs, b"{broken json").unwrap();
        repair_corrupt_prefs(tmp.path()).expect("repair corrupt json");
        assert_eq!(fs::read_to_string(&prefs).unwrap(), "{}");
        let backups: Vec<_> = fs::read_dir(&default_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("Preferences.corrupt-"))
            .collect();
        assert_eq!(backups.len(), 1, "corrupt Preferences must be backed up once");
        assert_eq!(fs::read(backups[0].path()).unwrap(), b"{broken json");

        // Valid JSON object is untouched.
        fs::write(&prefs, br#"{"keep":"me"}"#).unwrap();
        fs::write(&secure, br#"{"protection":{"macs":{}}}"#).unwrap();
        repair_corrupt_prefs(tmp.path()).expect("keep valid json");
        assert_eq!(fs::read_to_string(&prefs).unwrap(), r#"{"keep":"me"}"#);
        assert_eq!(
            fs::read_to_string(&secure).unwrap(),
            r#"{"protection":{"macs":{}}}"#
        );
    }

    #[cfg(unix)]
    #[test]
    fn clear_stale_profile_state_removes_dangling_singleton_symlinks_and_resets_exit_type() {
        use std::os::unix::fs::symlink;

        let tmp = TempDirGuard::new("stale");
        let default_dir = tmp.path().join("Default");
        fs::create_dir_all(&default_dir).unwrap();

        // Dangling symlink (how macOS Chromium SingletonLock looks after crash/SIGKILL)
        let lock = tmp.path().join("SingletonLock");
        symlink("iMac.local-99999", &lock).unwrap();
        fs::write(tmp.path().join("SingletonSocket"), b"").unwrap();
        fs::write(tmp.path().join("SingletonCookie"), b"1234").unwrap();

        let prefs = default_dir.join("Preferences");
        let secure = default_dir.join("Secure Preferences");
        fs::write(
            &prefs,
            br#"{"profile":{"name":"Work","exit_type":"Crashed","exited_cleanly":false},"custom":42}"#,
        )
        .unwrap();
        let secure_raw = r#"{"profile":{"exit_type":"Crashed"},"hmac":"do-not-touch"}"#;
        fs::write(&secure, secure_raw).unwrap();

        clear_stale_profile_state(tmp.path()).expect("clear stale state");

        assert!(fs::symlink_metadata(&lock).is_err(), "dangling SingletonLock must be removed");
        assert!(fs::symlink_metadata(tmp.path().join("SingletonSocket")).is_err());
        assert!(fs::symlink_metadata(tmp.path().join("SingletonCookie")).is_err());

        let parsed: Value = serde_json::from_str(&fs::read_to_string(&prefs).unwrap()).unwrap();
        assert_eq!(parsed["profile"]["exit_type"], "Normal");
        assert_eq!(parsed["profile"]["exited_cleanly"], true);
        assert_eq!(parsed["profile"]["name"], "Work");
        assert_eq!(parsed["custom"], 42);

        // Secure Preferences MUST remain byte-for-byte untouched!
        assert_eq!(fs::read_to_string(&secure).unwrap(), secure_raw);
    }

    #[test]
    fn prepare_profile_preferences_preserves_keys_and_sets_webrtc_langs_and_signin() {
        let tmp = TempDirGuard::new("prepare");
        let default_dir = tmp.path().join("Default");
        fs::create_dir_all(&default_dir).unwrap();

        let prefs = default_dir.join("Preferences");
        fs::write(
            &prefs,
            br#"{"extensions":{"settings":{"abc":{}}},"intl":{"selected_languages":"fr"},"profile":{"exit_type":"Crashed"}}"#,
        )
        .unwrap();

        prepare_profile_preferences(
            tmp.path(),
            WebRtcPolicy::DisableNonProxiedUdp,
            &["en-US".to_owned(), "en".to_owned()],
            true,
        )
        .expect("prepare prefs");

        let parsed: Value = serde_json::from_str(&fs::read_to_string(&prefs).unwrap()).unwrap();
        assert_eq!(parsed["extensions"]["settings"]["abc"], serde_json::json!({}));
        assert_eq!(parsed["intl"]["selected_languages"], "fr");
        assert_eq!(parsed["intl"]["accept_languages"], "en-US,en");
        assert_eq!(parsed["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp");
        assert_eq!(parsed["signin"]["allowed_on_next_startup"], false);
        assert_eq!(parsed["profile"]["exit_type"], "Normal");
        assert_eq!(parsed["profile"]["exited_cleanly"], true);
    }

    #[test]
    fn has_restorable_session_detects_session_artifacts() {
        let tmp = TempDirGuard::new("session");
        assert!(!has_restorable_session(tmp.path()));

        fs::create_dir_all(tmp.path().join("Default/Sessions")).unwrap();
        assert!(has_restorable_session(tmp.path()));

        fs::remove_dir_all(tmp.path().join("Default/Sessions")).unwrap();
        assert!(!has_restorable_session(tmp.path()));

        fs::write(tmp.path().join("Default/Last Tabs"), b"SNSS").unwrap();
        assert!(has_restorable_session(tmp.path()));
    }

    #[test]
    fn clean_post_stop_caches_removes_only_rebuildable_caches_and_preserves_session_data() {
        let tmp = TempDirGuard::new("caches");
        let root = tmp.path();

        // Create rebuildable caches
        for rel in POST_STOP_CACHE_DIRS {
            let dir = root.join(rel);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("data.bin"), b"cache").unwrap();
        }

        // Create critical user/session state that must NEVER be deleted
        let protected_files = [
            "Local State",
            "Default/Preferences",
            "Default/Secure Preferences",
            "Default/Cookies",
            "Default/Network/Cookies",
            "Default/Local Storage/leveldb/000001.ldb",
            "Default/IndexedDB/https_example.com_0.indexeddb.leveldb/CURRENT",
        ];
        for rel in protected_files {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"keep").unwrap();
        }

        clean_post_stop_caches(root);

        for rel in POST_STOP_CACHE_DIRS {
            assert!(
                !root.join(rel).exists(),
                "expected rebuildable cache '{rel}' to be removed"
            );
        }

        for rel in protected_files {
            assert!(
                root.join(rel).is_file(),
                "expected critical file '{rel}' to be preserved"
            );
        }
    }

    #[test]
    fn clean_post_stop_caches_keeps_service_worker_unless_cache_storage_is_oversized() {
        let tmp = TempDirGuard::new("sw-cache");
        let root = tmp.path();
        let registration = root.join("Default/Service Worker/Database/CURRENT");
        let small_cache = root.join(SERVICE_WORKER_CACHE_DIR).join("small.bin");
        fs::create_dir_all(registration.parent().unwrap()).unwrap();
        fs::create_dir_all(small_cache.parent().unwrap()).unwrap();
        fs::write(&registration, b"sw").unwrap();
        fs::write(&small_cache, b"offline").unwrap();

        clean_post_stop_caches(root);
        assert!(registration.is_file(), "SW registrations must survive cleanup");
        assert!(small_cache.is_file(), "small SW cache storage must survive cleanup");

        let big = fs::File::create(root.join(SERVICE_WORKER_CACHE_DIR).join("big.bin")).unwrap();
        big.set_len(SERVICE_WORKER_CACHE_LIMIT_BYTES + 1).unwrap();
        drop(big);

        clean_post_stop_caches(root);
        assert!(!root.join(SERVICE_WORKER_CACHE_DIR).exists(), "oversized SW cache must be removed");
        assert!(registration.is_file(), "SW registrations must survive oversized cache cleanup");
    }

    fn seed_full_profile_fixture(root: &Path) {
        let files = [
            // Protected files that must NEVER be removed
            "Local State",
            "Default/Preferences",
            "Default/Secure Preferences",
            "_antidebrowser_stealth/manifest.json",
            // History artifacts (+ SQLite sidecars and hidden Chromium 155 domain stores)
            "Default/History",
            "Default/History-journal",
            "Default/History-wal",
            "Default/History-shm",
            "Default/Visited Links",
            "Default/Top Sites",
            "Default/Top Sites-journal",
            "Default/Top Sites-wal",
            "Default/Top Sites-shm",
            "Default/Shortcuts",
            "Default/Shortcuts-journal",
            "Default/Shortcuts-wal",
            "Default/Shortcuts-shm",
            "Default/Favicons",
            "Default/Favicons-journal",
            "Default/Favicons-wal",
            "Default/Favicons-shm",
            "Default/Network Action Predictor",
            "Default/Network Action Predictor-journal",
            "Default/Network Action Predictor-wal",
            "Default/Network Action Predictor-shm",
            "Default/Media History",
            "Default/Media History-journal",
            "Default/Media History-wal",
            "Default/Media History-shm",
            "Default/DIPS",
            "Default/DIPS-journal",
            "Default/DIPS-wal",
            "Default/DIPS-shm",
            "Default/Network/Network Persistent State",
            "Default/Network/Reporting and NEL",
            "Default/Network/Reporting and NEL-journal",
            "Default/Network/Reporting and NEL-wal",
            "Default/Network/Reporting and NEL-shm",
            "Default/Network/SCT Auditing Pending Reports",
            "Default/MediaDeviceSalts",
            "Default/MediaDeviceSalts-journal",
            "Default/MediaDeviceSalts-wal",
            "Default/MediaDeviceSalts-shm",
            "segmentation_platform/ukm_db",
            "Default/Segmentation Platform/SegmentInfoDB/CURRENT",
            "Default/Site Characteristics Database/CURRENT",
            "Default/shared_proto_db/CURRENT",
            "Default/Cache/Cache_Data/index",
            "Default/Code Cache/js/index",
            "Default/annotated_page_contents_db",
            "Default/annotated_page_contents_db-wal",
            "Default/declarative_performance_observer.db",
            "Default/declarative_performance_observer.db-wal",
            "Default/heavy_ad_intervention_opt_out.db",
            "Default/heavy_ad_intervention_opt_out.db-wal",
            "Default/ServerCertificate",
            "Default/ServerCertificate-wal",
            "Default/PersistentOriginTrials/CURRENT",
            "Default/VideoDecodeStats/CURRENT",
            "Default/WebrtcVideoStats/CURRENT",
            "Default/BudgetDatabase/CURRENT",
            "Default/optimization_guide_hint_cache_store/CURRENT",
            "Default/Feature Engagement Tracker/EventDB/CURRENT",
            "Default/chrome_cart_db/CURRENT",
            "Default/commerce_subscription_db/CURRENT",
            "Default/discount_infos_db/CURRENT",
            "Default/discounts_db/CURRENT",
            "Default/parcel_tracking_db/CURRENT",
            // Tab/session artifacts
            "Default/Sessions/Session_1",
            "Default/Current Session",
            "Default/Current Tabs",
            "Default/Last Session",
            "Default/Last Tabs",
            // Cookies & auth artifacts
            "Default/Network/Cookies",
            "Default/Network/Cookies-journal",
            "Default/Network/Cookies-wal",
            "Default/Network/Cookies-shm",
            "Default/Network/TransportSecurity",
            "Default/Network/Trust Tokens",
            "Default/Network/Trust Tokens-journal",
            "Default/Network/Trust Tokens-wal",
            "Default/Network/Trust Tokens-shm",
            "Default/Cookies",
            "Default/Cookies-journal",
            "Default/Cookies-wal",
            "Default/Cookies-shm",
            // Site storage artifacts
            "Default/Local Storage/leveldb/000001.ldb",
            "Default/LocalStorage",
            "Default/LocalStorage-journal",
            "Default/LocalStorage-wal",
            "Default/LocalStorage-shm",
            "Default/Session Storage/000001.ldb",
            "Default/IndexedDB/https_example.com_0.indexeddb.leveldb/CURRENT",
            "Default/Service Worker/Database/CURRENT",
            "Default/WebStorage/QuotaManager",
            "Default/File System/Origins/CURRENT",
            "Default/databases/Databases.db",
            "Default/blob_storage/abc",
            "Default/Shared Dictionary/db",
            "Default/Storage/ext/data",
            "Default/Platform Notifications/CURRENT",
            "Default/GCM Store/Encryption/CURRENT",
        ];

        for rel in files {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"fixture").unwrap();
        }
    }

    fn assert_protected_files_intact(root: &Path) {
        for rel in [
            "Local State",
            "Default/Preferences",
            "Default/Secure Preferences",
            "_antidebrowser_stealth/manifest.json",
        ] {
            assert!(
                root.join(rel).is_file(),
                "protected file '{rel}' must NEVER be deleted"
            );
        }
    }

    #[test]
    fn apply_close_cleanup_policy_noop_when_all_flags_disabled() {
        let tmp = TempDirGuard::new("cleanup-noop");
        let root = tmp.path();
        seed_full_profile_fixture(root);

        apply_close_cleanup_policy(root, &CloseCleanupPolicy::default());

        assert_protected_files_intact(root);
        assert!(root.join("Default/History").is_file());
        assert!(has_restorable_session(root));
        assert!(root.join("Default/Network/Cookies").is_file());
        assert!(root.join("Default/Local Storage/leveldb/000001.ldb").is_file());
        assert!(root.join("Default/LocalStorage").is_file());
    }

    #[test]
    fn apply_close_cleanup_policy_clear_history_only() {
        let tmp = TempDirGuard::new("cleanup-history");
        let root = tmp.path();
        seed_full_profile_fixture(root);

        apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy {
                clear_history: true,
                ..CloseCleanupPolicy::default()
            },
        );

        for rel in CLOSE_CLEANUP_HISTORY_PATHS {
            assert!(
                !root.join(rel).exists(),
                "history artifact '{rel}' should be deleted"
            );
        }
        assert!(!root.join("segmentation_platform/ukm_db").exists());
        assert_protected_files_intact(root);
        assert!(has_restorable_session(root), "sessions must remain intact");
        assert!(root.join("Default/Network/Cookies").is_file(), "cookies must remain intact");
        assert!(root.join("Default/Cookies").is_file(), "legacy cookies must remain intact");
        assert!(
            root.join("Default/Local Storage/leveldb/000001.ldb").is_file(),
            "legacy Local Storage must remain intact"
        );
        assert!(
            root.join("Default/LocalStorage").is_file(),
            "SQLite LocalStorage must remain intact"
        );
    }

    #[test]
    fn apply_close_cleanup_policy_clear_tabs_only() {
        let tmp = TempDirGuard::new("cleanup-tabs");
        let root = tmp.path();
        seed_full_profile_fixture(root);
        assert!(has_restorable_session(root));

        apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy {
                clear_tabs: true,
                ..CloseCleanupPolicy::default()
            },
        );

        assert!(!has_restorable_session(root), "restorable session must be cleared");
        for rel in RESTORABLE_SESSION_PATHS {
            assert!(!root.join(rel).exists(), "tab artifact '{rel}' should be deleted");
        }
        assert_protected_files_intact(root);
        assert!(root.join("Default/History").is_file());
        assert!(root.join("Default/Network/Cookies").is_file());
        assert!(root.join("Default/Local Storage/leveldb/000001.ldb").is_file());
    }

    #[test]
    fn apply_close_cleanup_policy_clear_cookies_only() {
        let tmp = TempDirGuard::new("cleanup-cookies");
        let root = tmp.path();
        seed_full_profile_fixture(root);

        apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy {
                clear_cookies: true,
                ..CloseCleanupPolicy::default()
            },
        );

        for rel in CLOSE_CLEANUP_COOKIES_PATHS {
            assert!(!root.join(rel).exists(), "cookie artifact '{rel}' should be deleted");
        }
        assert_protected_files_intact(root);
        assert!(root.join("Default/History").is_file());
        assert!(has_restorable_session(root));
        assert!(root.join("Default/Local Storage/leveldb/000001.ldb").is_file());
        assert!(root.join("Default/LocalStorage").is_file());
    }

    #[test]
    fn apply_close_cleanup_policy_clear_site_storage_only() {
        let tmp = TempDirGuard::new("cleanup-storage");
        let root = tmp.path();
        seed_full_profile_fixture(root);

        apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy {
                clear_site_storage: true,
                ..CloseCleanupPolicy::default()
            },
        );

        for rel in CLOSE_CLEANUP_SITE_STORAGE_PATHS {
            assert!(!root.join(rel).exists(), "site storage '{rel}' should be deleted");
        }
        assert!(!root.join("Default/LocalStorage").exists());
        assert!(!root.join("Default/LocalStorage-wal").exists());
        assert!(!root.join("Default/LocalStorage-shm").exists());
        assert!(!root.join("Default/Local Storage").exists());
        assert_protected_files_intact(root);
        assert!(root.join("Default/History").is_file());
        assert!(has_restorable_session(root));
        assert!(root.join("Default/Network/Cookies").is_file());
    }

    #[test]
    fn apply_close_cleanup_policy_prunes_preferences_surgically_and_keeps_protected_files_untouched() {
        let tmp = TempDirGuard::new("cleanup-prefs-surgical");
        let root = tmp.path();
        let default_dir = root.join("Default");
        let stealth_dir = root.join("_antidebrowser_stealth");
        fs::create_dir_all(&default_dir).unwrap();
        fs::create_dir_all(&stealth_dir).unwrap();

        let local_state_raw = r#"{"os_crypt":{"encrypted_key":"keep"}}"#;
        let secure_prefs_raw = r#"{"protection":{"macs":{"profile":"keep"}}}"#;
        let stealth_raw = r#"{"manifest_version":3,"name":"stealth"}"#;
        fs::write(root.join("Local State"), local_state_raw).unwrap();
        fs::write(default_dir.join("Secure Preferences"), secure_prefs_raw).unwrap();
        fs::write(stealth_dir.join("manifest.json"), stealth_raw).unwrap();

        let initial_prefs = serde_json::json!({
            "profile": {
                "exit_type": "Normal",
                "exited_cleanly": true,
                "last_engagement_time": "13370000000000000",
                "content_settings": {
                    "exceptions": {
                        "site_engagement": {"https://reddit.com,*": {"setting": {"rawScore": 12.0}}},
                        "media_engagement": {"https://pixelscan.net,*": {"setting": {}}},
                        "app_banner": {"https://browserscan.net,*": {"setting": {}}},
                        "client_hints": {"https://whatismyip.com,*": {"setting": {}}},
                        "important_site_info": {"https://reddit.com,*": {"setting": {}}},
                        "https_enforced": {"https://reddit.com,*": {"setting": {}}},
                        "installed_web_app_metadata": {"https://reddit.com,*": {"setting": {}}},
                        "permission_autoblocking_data": {"https://reddit.com,*": {"setting": {}}},
                        "ssl_cert_decisions": {"https://reddit.com,*": {"setting": {}}},
                        "fedcm_idp_signin": {"https://accounts.example.com,*": {"setting": 1}},
                        "storage_access": {"https://reddit.com,*": {"setting": 1}},
                        "top_level_storage_access": {"https://reddit.com,*": {"setting": 1}},
                        "notifications": {"https://keep.example.com,*": {"setting": 1}}
                    }
                }
            },
            "zerosuggest": {"cachedresults": "reddit.com"},
            "https_upgrade_navigations": {"reddit.com": 1},
            "domain_diversity": {"last_reporting_timestamp": "123"},
            "sessions": {"session_data_status": 3},
            "webrtc": {"ip_handling_policy": "disable_non_proxied_udp"},
            "intl": {"accept_languages": "en-US,en"},
            "signin": {"allowed_on_next_startup": false},
            "extensions": {"settings": {"ext1": {}}}
        });
        let prefs_path = default_dir.join("Preferences");
        fs::write(&prefs_path, serde_json::to_vec(&initial_prefs).unwrap()).unwrap();

        // 1. clear_history: true only -> prunes history keys, keeps cookie/tab/profile keys.
        apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy {
                clear_history: true,
                ..CloseCleanupPolicy::default()
            },
        );

        let after_history: Value =
            serde_json::from_str(&fs::read_to_string(&prefs_path).unwrap()).unwrap();
        let ex = after_history["profile"]["content_settings"]["exceptions"]
            .as_object()
            .expect("exceptions object must remain");
        for removed in PREFS_HISTORY_EXCEPTION_KEYS {
            assert!(!ex.contains_key(*removed), "exception '{removed}' must be removed");
        }
        assert!(after_history["profile"].get("last_engagement_time").is_none());
        for removed in PREFS_HISTORY_ROOT_KEYS {
            assert!(after_history.get(*removed).is_none(), "root key '{removed}' must be removed");
        }
        assert!(ex.contains_key("fedcm_idp_signin"), "fedcm_idp_signin must remain when clear_cookies=false");
        assert!(ex.contains_key("storage_access"), "storage_access must remain when clear_cookies=false");
        assert!(
            ex.contains_key("top_level_storage_access"),
            "top_level_storage_access must remain when clear_cookies=false"
        );
        assert!(ex.contains_key("notifications"), "unrelated exception must remain");
        assert!(after_history.get("sessions").is_some(), "sessions must remain when clear_tabs=false");
        assert_eq!(after_history["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp");
        assert_eq!(after_history["intl"]["accept_languages"], "en-US,en");
        assert_eq!(after_history["signin"]["allowed_on_next_startup"], false);
        assert_eq!(after_history["profile"]["exit_type"], "Normal");
        assert_eq!(after_history["profile"]["exited_cleanly"], true);
        assert_eq!(after_history["extensions"]["settings"]["ext1"], serde_json::json!({}));

        // 2. clear_cookies: true -> prunes cookie-related exceptions, keeps sessions & core settings.
        apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy {
                clear_cookies: true,
                ..CloseCleanupPolicy::default()
            },
        );
        let after_cookies: Value =
            serde_json::from_str(&fs::read_to_string(&prefs_path).unwrap()).unwrap();
        let ex = after_cookies["profile"]["content_settings"]["exceptions"]
            .as_object()
            .unwrap();
        for removed in PREFS_COOKIES_EXCEPTION_KEYS {
            assert!(!ex.contains_key(*removed), "cookie exception '{removed}' must be removed");
        }
        assert!(ex.contains_key("notifications"));
        assert!(after_cookies.get("sessions").is_some());

        // 3. All flags enabled -> also prunes sessions, never deletes Preferences or touches protected files.
        apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy {
                clear_history: true,
                clear_tabs: true,
                clear_cookies: true,
                clear_site_storage: true,
            },
        );
        assert!(prefs_path.is_file(), "Default/Preferences must NEVER be deleted");
        let after_all: Value =
            serde_json::from_str(&fs::read_to_string(&prefs_path).unwrap()).unwrap();
        assert!(after_all.get("sessions").is_none(), "sessions must be removed when clear_tabs=true");
        assert_eq!(after_all["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp");
        assert_eq!(after_all["intl"]["accept_languages"], "en-US,en");
        assert_eq!(after_all["signin"]["allowed_on_next_startup"], false);
        assert_eq!(after_all["profile"]["exit_type"], "Normal");

        // Protected files must remain byte-for-byte untouched under every flag combination.
        assert_eq!(fs::read_to_string(root.join("Local State")).unwrap(), local_state_raw);
        assert_eq!(
            fs::read_to_string(default_dir.join("Secure Preferences")).unwrap(),
            secure_prefs_raw
        );
        assert_eq!(
            fs::read_to_string(stealth_dir.join("manifest.json")).unwrap(),
            stealth_raw
        );
    }
}
