//! Atomic Chromium `Default/Preferences` editor, corrupt prefs repair,
//! stale `Singleton*` cleanup, session detection, and safe post-stop cache/privacy cleanup.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use serde_json::{Map, Value};
use uuid::Uuid;

use crate::models::{CloseCleanupPolicy, WebRtcPolicy};

pub const STALE_LOCK_FILES: &[&str] = &["SingletonLock", "SingletonSocket", "SingletonCookie", "lockfile"];

/// Rebuildable Chromium cache directories removed after confirmed browser stop.
/// Never includes `Default/Network`, `Default/Cookies`, `Default/Local Storage`,
/// `Default/IndexedDB`, `Default/Preferences`, `Default/Secure Preferences`, or `Local State`.
pub const POST_STOP_CACHE_DIRS: &[&str] = &[
    "Default/GPUCache", "Default/DawnCache", "Default/DawnGraphiteCache",
    "Default/DawnWebGPUCache", "GrShaderCache", "ShaderCache",
    "GraphiteDawnCache", "component_crx_cache",
];

pub const SERVICE_WORKER_CACHE_DIR: &str = "Default/Service Worker/CacheStorage";
pub const SERVICE_WORKER_CACHE_LIMIT_BYTES: u64 = 50 * 1024 * 1024;

const PREFS_FILES_TO_REPAIR: &[&str] = &["Default/Preferences", "Default/Secure Preferences"];
const SQLITE_SIDECARS: &[&str] = &["", "-journal", "-wal", "-shm"];
const RESTORABLE_SESSION_PATHS: &[&str] = &[
    "Default/Sessions", "Default/Current Session", "Default/Current Tabs",
    "Default/Last Session", "Default/Last Tabs",
];

const CLOSE_CLEANUP_HISTORY_SQLITE: &[&str] = &[
    "Default/History", "Default/Top Sites", "Default/Shortcuts", "Default/Favicons",
    "Default/Network Action Predictor", "Default/Media History", "Default/DIPS",
    "Default/Network/Reporting and NEL", "Default/MediaDeviceSalts",
    "Default/annotated_page_contents_db", "Default/declarative_performance_observer.db",
    "Default/heavy_ad_intervention_opt_out.db", "Default/ServerCertificate",
];

const CLOSE_CLEANUP_HISTORY_PATHS: &[&str] = &[
    "Default/Visited Links", "Default/Network/Network Persistent State",
    "Default/Network/TransportSecurity", "Default/Network/SCT Auditing Pending Reports",
    "segmentation_platform", "Default/Segmentation Platform",
    "Default/Site Characteristics Database", "Default/shared_proto_db",
    "Default/Cache", "Default/Code Cache", "Default/PersistentOriginTrials",
    "Default/VideoDecodeStats", "Default/WebrtcVideoStats", "Default/BudgetDatabase",
    "Default/optimization_guide_hint_cache_store", "Default/Feature Engagement Tracker",
    "Default/chrome_cart_db", "Default/commerce_subscription_db",
    "Default/discount_infos_db", "Default/discounts_db", "Default/parcel_tracking_db",
];

const CLOSE_CLEANUP_COOKIES_SQLITE: &[&str] = &[
    "Default/Network/Cookies", "Default/Network/Trust Tokens", "Default/Cookies",
];
const CLOSE_CLEANUP_COOKIES_PATHS: &[&str] = &["Default/Network/TransportSecurity"];

const CLOSE_CLEANUP_SITE_STORAGE_SQLITE: &[&str] = &["Default/LocalStorage"];
const CLOSE_CLEANUP_SITE_STORAGE_PATHS: &[&str] = &[
    "Default/Local Storage", "Default/Session Storage", "Default/IndexedDB",
    "Default/Service Worker", "Default/WebStorage", "Default/File System",
    "Default/databases", "Default/blob_storage", "Default/Shared Dictionary",
    "Default/Storage", "Default/Platform Notifications", "Default/GCM Store",
];

const CLOSE_CLEANUP_PRIVACY_SQLITE: &[&str] = &[
    "Default/SharedStorage", "Default/InterestGroups", "Default/PrivateAggregation",
    "Default/Attribution", "Default/BrowsingTopicsSiteData",
];
const CLOSE_CLEANUP_PRIVACY_DEFAULT_PREFIXES: &[&str] = &[
    "SharedStorage", "InterestGroups",
    "PrivateAggregation", "Attribution", "BrowsingTopicsSiteData",
];
const CLOSE_CLEANUP_PRIVACY_PATHS: &[&str] = &["Crashpad"];
pub const GEO_BLOCKED_MARKER_FILENAME: &str = ".antidebrowser-geo-blocked";

const PREFS_HISTORY_EXCEPTION_KEYS: &[&str] = &[
    "site_engagement", "media_engagement", "app_banner", "client_hints",
    "important_site_info", "https_enforced", "installed_web_app_metadata",
    "permission_autoblocking_data", "ssl_cert_decisions",
    "notifications", "geolocation", "media_stream_mic", "media_stream_camera",
    "popups", "clipboard",
];
const PREFS_HISTORY_ROOT_KEYS: &[&str] = &["zerosuggest", "https_upgrade_navigations", "domain_diversity"];
const PREFS_COOKIES_EXCEPTION_KEYS: &[&str] = &["fedcm_idp_signin", "storage_access", "top_level_storage_access"];

/// Atomically writes `bytes` to `path` via a sibling temp file, `sync_all()`, and `rename()`
/// using mode `0o600` on Unix (without a `0644` window).
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_file_atomic_with_mode(path, bytes, 0o600)
}

/// Atomically writes `bytes` to `path` via a sibling temp file created with `mode` on Unix
/// (avoiding any `0644` umask window before `rename`), `sync_all()`, and `rename()`.
pub fn write_file_atomic_with_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{}", std::process::id(), Uuid::new_v4().simple()));

    let res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    })()
    .and_then(|()| fs::rename(&tmp_path, path));

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Repairs empty/corrupt `Default/Preferences` and `Default/Secure Preferences` to `"{}"`,
/// keeping a `<name>.corrupt-<unix_ms>` backup when non-empty. Never deletes either file.
pub fn repair_corrupt_prefs(user_data_dir: &Path) -> io::Result<()> {
    for rel in PREFS_FILES_TO_REPAIR {
        let path = user_data_dir.join(rel);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let raw = fs::read(&path)?;
                let valid = !raw.is_empty() && serde_json::from_slice::<Value>(&raw).is_ok_and(|v| v.is_object());
                if !valid {
                    if !raw.is_empty() {
                        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("Preferences");
                        let backup = path.with_file_name(format!("{name}.corrupt-{}", chrono::Utc::now().timestamp_millis()));
                        write_file_atomic(&backup, &raw)?;
                        tracing::warn!(backup = %backup.display(), "corrupt Chromium preferences backed up and repaired");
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

/// Removes stale `Singleton*` locks and resets crash exit flags in `Default/Preferences`
/// without touching `Default/Secure Preferences`.
pub fn clear_stale_profile_state(user_data_dir: &Path) -> io::Result<()> {
    for name in STALE_LOCK_FILES {
        remove_path_strict(&user_data_dir.join(name))?;
    }
    let prefs_path = user_data_dir.join("Default/Preferences");
    match fs::symlink_metadata(&prefs_path) {
        Ok(meta) if meta.is_file() => {
            let mut root = read_prefs_object_or_empty(&prefs_path)?;
            set_clean_exit_fields(&mut root);
            write_file_atomic(&prefs_path, &serialize_prefs(&root)?)?;
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    Ok(())
}

/// Atomically prepares `Default/Preferences` before launching Chromium.
pub fn prepare_profile_preferences(
    user_data_dir: &Path,
    webrtc_policy: WebRtcPolicy,
    languages: &[String],
    disable_browser_signin: bool,
    has_proxy: bool,
    block_geolocation: bool,
) -> io::Result<()> {
    repair_corrupt_prefs(user_data_dir)?;
    clear_stale_profile_state(user_data_dir)?;

    let prefs_path = user_data_dir.join("Default/Preferences");
    let mut root = if prefs_path.is_file() { read_prefs_object_or_empty(&prefs_path)? } else { Map::new() };
    set_clean_exit_fields(&mut root);
    ensure_nested_object(&mut root, "webrtc").insert(
        "ip_handling_policy".to_owned(),
        Value::String(webrtc_policy.as_chromium_flag_value().to_owned()),
    );

    let cleaned: Vec<&str> = languages.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if !cleaned.is_empty() {
        ensure_nested_object(&mut root, "intl")
            .insert("accept_languages".to_owned(), Value::String(cleaned.join(",")));
    }
    if disable_browser_signin {
        ensure_nested_object(&mut root, "signin")
            .insert("allowed_on_next_startup".to_owned(), Value::Bool(false));
    }
    if has_proxy {
        ensure_nested_object(&mut root, "dns_prefetching")
            .insert("enabled".to_owned(), Value::Bool(false));
        ensure_nested_object(&mut root, "dns_over_https")
            .insert("mode".to_owned(), Value::String("off".to_owned()));
    }
    let geo_marker = user_data_dir.join(GEO_BLOCKED_MARKER_FILENAME);
    let mut remove_geo_marker_after_write = false;
    if block_geolocation {
        let profile_obj = ensure_nested_object(&mut root, "profile");
        let defaults = ensure_nested_object(profile_obj, "default_content_setting_values");
        let already_blocked = defaults.get("geolocation").and_then(Value::as_i64) == Some(2);
        if !already_blocked {
            defaults.insert("geolocation".to_owned(), Value::Number(2.into()));
            write_file_atomic(&geo_marker, b"1")?;
        }
    } else if geo_marker.is_file() {
        if let Some(defaults) = root
            .get_mut("profile")
            .and_then(Value::as_object_mut)
            .and_then(|p| p.get_mut("default_content_setting_values"))
            .and_then(Value::as_object_mut)
        {
            if defaults.get("geolocation").and_then(Value::as_i64) == Some(2) {
                defaults.remove("geolocation");
            }
        }
        remove_geo_marker_after_write = true;
    }
    write_file_atomic(&prefs_path, &serialize_prefs(&root)?)?;
    if remove_geo_marker_after_write {
        remove_path_strict(&geo_marker)?;
    }
    Ok(())
}

pub fn has_restorable_session(user_data_dir: &Path) -> bool {
    RESTORABLE_SESSION_PATHS.iter().any(|rel| user_data_dir.join(rel).exists())
}

/// Deletes rebuildable GPU/shader caches after stop, preserving all session/auth/prefs/SW data.
pub fn clean_post_stop_caches(user_data_dir: &Path) {
    let mut ignored = Vec::new();
    remove_paths(user_data_dir, POST_STOP_CACHE_DIRS, false, "rebuildable post-stop cache", &mut ignored);
}

/// Applies optional post-close cleanup policy after Chromium stops.
/// Surgically prunes `Default/Preferences` without deleting it; never touches
/// `Default/Secure Preferences`, `Local State`, or `_antidebrowser_stealth`.
///
/// Returns a list of per-path errors encountered during cleanup (`Vec::new()` on full success).
pub fn apply_close_cleanup_policy(user_data_dir: &Path, policy: &CloseCleanupPolicy) -> Vec<String> {
    if !policy.is_any_enabled() {
        return Vec::new();
    }
    let mut errors = Vec::new();
    if policy.clear_history {
        remove_paths(user_data_dir, CLOSE_CLEANUP_HISTORY_SQLITE, true, "close cleanup history", &mut errors);
        remove_paths(user_data_dir, CLOSE_CLEANUP_HISTORY_PATHS, false, "close cleanup history", &mut errors);
    }
    if policy.clear_tabs {
        remove_paths(user_data_dir, RESTORABLE_SESSION_PATHS, false, "close cleanup tabs", &mut errors);
    }
    if policy.clear_tabs || policy.clear_history {
        let pending_path = user_data_dir.join(crate::session_restore::PENDING_RESTORE_FILENAME);
        if let Err(err) = remove_path_strict(&pending_path) {
            tracing::debug!(
                path = %pending_path.display(),
                context = "close cleanup pending restore",
                error = %err,
                "post-stop cleanup failed"
            );
            errors.push(format!("close cleanup pending restore ({}): {err}", pending_path.display()));
        }
    }
    if policy.clear_cookies {
        remove_paths(user_data_dir, CLOSE_CLEANUP_COOKIES_SQLITE, true, "close cleanup cookies", &mut errors);
        remove_paths(user_data_dir, CLOSE_CLEANUP_COOKIES_PATHS, false, "close cleanup cookies", &mut errors);
    }
    if policy.clear_site_storage {
        remove_paths(user_data_dir, CLOSE_CLEANUP_SITE_STORAGE_SQLITE, true, "close cleanup site storage", &mut errors);
        remove_paths(user_data_dir, CLOSE_CLEANUP_SITE_STORAGE_PATHS, false, "close cleanup site storage", &mut errors);
    }
    if policy.clear_site_storage || policy.clear_cookies || policy.clear_history {
        remove_paths(user_data_dir, CLOSE_CLEANUP_PRIVACY_SQLITE, true, "close cleanup privacy databases", &mut errors);
        remove_default_entries_by_prefix(user_data_dir, CLOSE_CLEANUP_PRIVACY_DEFAULT_PREFIXES, "close cleanup privacy databases", &mut errors);
        remove_paths(user_data_dir, CLOSE_CLEANUP_PRIVACY_PATHS, false, "close cleanup crashpad", &mut errors);
    }
    prune_preferences_for_close_cleanup(user_data_dir, policy, &mut errors);
    errors
}

fn remove_default_entries_by_prefix(dir: &Path, prefixes: &[&str], context: &str, errors: &mut Vec<String>) {
    let default_dir = dir.join("Default");
    let entries = match fs::read_dir(&default_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return,
        Err(err) => {
            errors.push(format!("{context} ({}): {err}", default_dir.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        if prefixes.iter().any(|prefix| name_str.starts_with(prefix)) {
            let path = entry.path();
            if let Err(err) = remove_path_strict(&path) {
                tracing::debug!(path = %path.display(), context, error = %err, "post-stop cleanup failed");
                errors.push(format!("{context} ({}): {err}", path.display()));
            }
        }
    }
}

fn prune_preferences_for_close_cleanup(
    user_data_dir: &Path,
    policy: &CloseCleanupPolicy,
    errors: &mut Vec<String>,
) {
    if !(policy.clear_history || policy.clear_cookies || policy.clear_tabs) {
        return;
    }
    let prefs_path = user_data_dir.join("Default/Preferences");
    if !fs::symlink_metadata(&prefs_path).is_ok_and(|m| m.is_file()) {
        return;
    }
    let raw = match fs::read(&prefs_path) {
        Ok(b) => b,
        Err(err) => {
            tracing::debug!(path = %prefs_path.display(), error = %err, "failed to read Preferences for cleanup");
            errors.push(format!("close cleanup preferences ({}): {err}", prefs_path.display()));
            return;
        }
    };
    let Ok(Value::Object(mut root)) = serde_json::from_slice(&raw) else {
        return;
    };

    let mut changed = false;
    if policy.clear_history {
        for key in PREFS_HISTORY_ROOT_KEYS {
            changed |= root.remove(*key).is_some();
        }
        if let Some(p) = root.get_mut("profile").and_then(Value::as_object_mut) {
            changed |= p.remove("last_engagement_time").is_some();
        }
        changed |= remove_exception_keys(&mut root, PREFS_HISTORY_EXCEPTION_KEYS);
    }
    if policy.clear_cookies {
        changed |= remove_exception_keys(&mut root, PREFS_COOKIES_EXCEPTION_KEYS);
    }
    if policy.clear_tabs {
        changed |= root.remove("sessions").is_some();
    }
    if changed {
        if let Err(err) = serialize_prefs(&root).and_then(|enc| write_file_atomic(&prefs_path, &enc)) {
            tracing::debug!(path = %prefs_path.display(), error = %err, "failed to write pruned Preferences");
            errors.push(format!("close cleanup preferences ({}): {err}", prefs_path.display()));
        }
    }
}

fn remove_exception_keys(root: &mut Map<String, Value>, keys: &[&str]) -> bool {
    let Some(ex) = root
        .get_mut("profile").and_then(Value::as_object_mut)
        .and_then(|p| p.get_mut("content_settings")).and_then(Value::as_object_mut)
        .and_then(|cs| cs.get_mut("exceptions")).and_then(Value::as_object_mut)
    else {
        return false;
    };
    keys.iter().fold(false, |acc, k| acc | ex.remove(*k).is_some())
}

fn remove_sqlite_with_sidecars(dir: &Path, rel: &str, context: &str, errors: &mut Vec<String>) {
    for suffix in SQLITE_SIDECARS {
        let p = if suffix.is_empty() { dir.join(rel) } else { dir.join(format!("{rel}{suffix}")) };
        if let Err(err) = remove_path_strict(&p) {
            tracing::debug!(path = %p.display(), context, error = %err, "post-stop cleanup failed");
            errors.push(format!("{context} ({}): {err}", p.display()));
        }
    }
}

fn remove_paths(dir: &Path, list: &[&str], sqlite: bool, context: &str, errors: &mut Vec<String>) {
    for rel in list {
        if sqlite {
            remove_sqlite_with_sidecars(dir, rel, context, errors);
        } else {
            let p = dir.join(rel);
            if let Err(err) = remove_path_strict(&p) {
                tracing::debug!(path = %p.display(), context, error = %err, "post-stop cleanup failed");
                errors.push(format!("{context} ({}): {err}", p.display()));
            }
        }
    }
}

fn remove_path_strict(target: &Path) -> io::Result<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            let ft = meta.file_type();
            let res = if ft.is_dir() && !ft.is_symlink() { fs::remove_dir_all(target) } else { fs::remove_file(target) };
            match res {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn read_prefs_object_or_empty(path: &Path) -> io::Result<Map<String, Value>> {
    match serde_json::from_slice::<Value>(&fs::read(path)?) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Ok(Map::new()),
    }
}

fn ensure_nested_object<'a>(root: &'a mut Map<String, Value>, key: &str) -> &'a mut Map<String, Value> {
    if !root.get(key).is_some_and(Value::is_object) {
        root.insert(key.to_owned(), Value::Object(Map::new()));
    }
    root.get_mut(key).and_then(Value::as_object_mut).expect("inserted JSON object")
}

fn set_clean_exit_fields(root: &mut Map<String, Value>) {
    let p = ensure_nested_object(root, "profile");
    p.insert("exit_type".to_owned(), Value::String("Normal".to_owned()));
    p.insert("exited_cleanly".to_owned(), Value::Bool(true));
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
            let dir = std::env::temp_dir().join(format!("antidebrowser-prefs-{prefix}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    const PROTECTED_FILES: &[&str] = &[
        "Local State", "Default/Preferences", "Default/Secure Preferences",
        "_antidebrowser_stealth/manifest.json",
    ];

    fn touch(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    fn seed_full_profile_fixture(root: &Path) {
        for rel in PROTECTED_FILES {
            touch(root, rel, b"fixture");
        }
        for group in [CLOSE_CLEANUP_HISTORY_SQLITE, CLOSE_CLEANUP_COOKIES_SQLITE, CLOSE_CLEANUP_SITE_STORAGE_SQLITE] {
            for rel in group {
                for sfx in SQLITE_SIDECARS {
                    touch(root, &format!("{rel}{sfx}"), b"fixture");
                }
            }
        }
        for rel in [
            "Default/Visited Links", "Default/Network/Network Persistent State",
            "Default/Network/TransportSecurity", "Default/Network/SCT Auditing Pending Reports",
            "segmentation_platform/ukm_db", "Default/Segmentation Platform/SegmentInfoDB/CURRENT",
            "Default/Site Characteristics Database/CURRENT", "Default/shared_proto_db/CURRENT",
            "Default/Cache/Cache_Data/index", "Default/Code Cache/js/index",
            "Default/PersistentOriginTrials/CURRENT", "Default/VideoDecodeStats/CURRENT",
            "Default/WebrtcVideoStats/CURRENT", "Default/BudgetDatabase/CURRENT",
            "Default/optimization_guide_hint_cache_store/CURRENT",
            "Default/Feature Engagement Tracker/EventDB/CURRENT",
            "Default/chrome_cart_db/CURRENT", "Default/commerce_subscription_db/CURRENT",
            "Default/discount_infos_db/CURRENT", "Default/discounts_db/CURRENT",
            "Default/parcel_tracking_db/CURRENT",
            "Default/Sessions/Session_1", "Default/Current Session", "Default/Current Tabs",
            "Default/Last Session", "Default/Last Tabs",
            "Default/Local Storage/leveldb/000001.ldb", "Default/Session Storage/000001.ldb",
            "Default/IndexedDB/https_example.com_0.indexeddb.leveldb/CURRENT",
            "Default/Service Worker/Database/CURRENT", "Default/WebStorage/QuotaManager",
            "Default/File System/Origins/CURRENT", "Default/databases/Databases.db",
            "Default/blob_storage/abc", "Default/Shared Dictionary/db",
            "Default/Storage/ext/data", "Default/Platform Notifications/CURRENT",
            "Default/GCM Store/Encryption/CURRENT",
        ] {
            touch(root, rel, b"fixture");
        }
    }

    #[test]
    fn atomic_write_repair_stale_locks_and_prepare_preferences() {
        let tmp = TempDirGuard::new("atomic-repair");
        let target = tmp.path().join("Default/Preferences");
        write_file_atomic(&target, br#"{"a":1}"#).unwrap();
        write_file_atomic(&target, br#"{"a":2,"b":3}"#).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"a":2,"b":3}"#);
        let names: Vec<_> = fs::read_dir(target.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["Preferences"]);

        // Empty, non-object, and corrupt JSON repair cleanly with backup & without deleting
        let secure = tmp.path().join("Default/Secure Preferences");
        fs::write(&target, b"").unwrap();
        fs::write(&secure, b"[1, 2, 3]").unwrap();
        repair_corrupt_prefs(tmp.path()).unwrap();
        assert!(target.is_file() && secure.is_file());
        assert_eq!((fs::read_to_string(&target).unwrap().as_str(), fs::read_to_string(&secure).unwrap().as_str()), ("{}", "{}"));

        fs::write(&target, b"{broken json").unwrap();
        repair_corrupt_prefs(tmp.path()).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{}");
        let backups: Vec<_> = fs::read_dir(target.parent().unwrap()).unwrap().flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("Preferences.corrupt-")).collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(backups[0].path()).unwrap(), b"{broken json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(backups[0].path()).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Stale Singleton* (incl. dangling symlink) & prepare_profile_preferences keep Secure Preferences untouched
        #[cfg(unix)]
        std::os::unix::fs::symlink("iMac.local-99999", tmp.path().join("SingletonLock")).unwrap();
        touch(tmp.path(), "SingletonSocket", b"");
        touch(tmp.path(), "SingletonCookie", b"1234");
        touch(tmp.path(), "lockfile", b"");
        let secure_raw = r#"{"profile":{"exit_type":"Crashed"},"hmac":"do-not-touch"}"#;
        fs::write(&secure, secure_raw).unwrap();
        fs::write(&target, br#"{"extensions":{"settings":{"abc":{}}},"intl":{"selected_languages":"fr"},"profile":{"name":"Work","exit_type":"Crashed","exited_cleanly":false}}"#).unwrap();

        prepare_profile_preferences(tmp.path(), WebRtcPolicy::DisableNonProxiedUdp, &["en-US".into(), "en".into()], true, true, false).unwrap();
        for name in STALE_LOCK_FILES {
            assert!(fs::symlink_metadata(tmp.path().join(name)).is_err());
        }
        let parsed = read_json(&target);
        assert_eq!(parsed["extensions"]["settings"]["abc"], serde_json::json!({}));
        assert_eq!(parsed["intl"]["selected_languages"], "fr");
        assert_eq!(parsed["intl"]["accept_languages"], "en-US,en");
        assert_eq!(parsed["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp");
        assert_eq!(parsed["signin"]["allowed_on_next_startup"], false);
        assert_eq!(parsed["dns_prefetching"]["enabled"], false);
        assert_eq!(parsed["dns_over_https"]["mode"], "off");
        assert!(parsed["profile"].get("default_content_setting_values").is_none());
        assert_eq!((&parsed["profile"]["exit_type"], &parsed["profile"]["exited_cleanly"]), (&serde_json::json!("Normal"), &serde_json::json!(true)));
        assert_eq!(fs::read_to_string(&secure).unwrap(), secure_raw);

        // Blocking real geolocation writes profile.default_content_setting_values.geolocation = 2
        // plus marker file, and clears it back when block_geolocation becomes false.
        prepare_profile_preferences(tmp.path(), WebRtcPolicy::DisableNonProxiedUdp, &["en-US".into(), "en".into()], true, true, true).unwrap();
        let blocked = read_json(&target);
        assert_eq!(blocked["profile"]["default_content_setting_values"]["geolocation"], serde_json::json!(2));
        assert!(tmp.path().join(GEO_BLOCKED_MARKER_FILENAME).is_file());
        prepare_profile_preferences(tmp.path(), WebRtcPolicy::DisableNonProxiedUdp, &["en-US".into(), "en".into()], true, true, false).unwrap();
        let unblocked = read_json(&target);
        assert!(unblocked["profile"]["default_content_setting_values"].get("geolocation").is_none());
        assert!(!tmp.path().join(GEO_BLOCKED_MARKER_FILENAME).exists());

        // User-set geolocation = 2 (without AntiDebrowser marker) must NEVER be cleared,
        // even if block_geolocation is toggled true and then false again (#26)!
        let mut manual_prefs = read_json(&target);
        manual_prefs["profile"]["default_content_setting_values"]["geolocation"] = serde_json::json!(2);
        fs::write(&target, serde_json::to_vec(&manual_prefs).unwrap()).unwrap();
        prepare_profile_preferences(tmp.path(), WebRtcPolicy::DisableNonProxiedUdp, &["en-US".into(), "en".into()], true, true, true).unwrap();
        assert!(!tmp.path().join(GEO_BLOCKED_MARKER_FILENAME).exists(), "must not create marker when user already set geolocation=2");
        prepare_profile_preferences(tmp.path(), WebRtcPolicy::DisableNonProxiedUdp, &["en-US".into(), "en".into()], true, true, false).unwrap();
        let preserved = read_json(&target);
        assert_eq!(
            preserved["profile"]["default_content_setting_values"]["geolocation"],
            serde_json::json!(2),
            "manual user geolocation=2 must be preserved when marker file is absent"
        );
    }

    #[test]
    fn restorable_session_and_post_stop_caches_with_sw_limit() {
        let tmp = TempDirGuard::new("session-caches");
        let root = tmp.path();
        assert!(!has_restorable_session(root));
        fs::create_dir_all(root.join("Default/Sessions")).unwrap();
        assert!(has_restorable_session(root));
        fs::remove_dir_all(root.join("Default/Sessions")).unwrap();
        touch(root, "Default/Last Tabs", b"SNSS");
        assert!(has_restorable_session(root));

        for rel in POST_STOP_CACHE_DIRS {
            touch(root, &format!("{rel}/data.bin"), b"cache");
        }
        let protected = [
            "Local State", "Default/Preferences", "Default/Secure Preferences",
            "Default/Cookies", "Default/Network/Cookies",
            "Default/Local Storage/leveldb/000001.ldb",
            "Default/IndexedDB/https_example.com_0.indexeddb.leveldb/CURRENT",
            "Default/Service Worker/Database/CURRENT",
        ];
        for rel in protected {
            touch(root, rel, b"keep");
        }
        touch(root, &format!("{SERVICE_WORKER_CACHE_DIR}/small.bin"), b"offline");

        clean_post_stop_caches(root);
        for rel in POST_STOP_CACHE_DIRS {
            assert!(!root.join(rel).exists());
        }
        for rel in protected {
            assert!(root.join(rel).is_file());
        }
        assert!(root.join(SERVICE_WORKER_CACHE_DIR).join("small.bin").is_file());

        let big = fs::File::create(root.join(SERVICE_WORKER_CACHE_DIR).join("big.bin")).unwrap();
        big.set_len(SERVICE_WORKER_CACHE_LIMIT_BYTES + 1).unwrap();
        drop(big);
        clean_post_stop_caches(root);
        assert!(root.join(SERVICE_WORKER_CACHE_DIR).join("big.bin").is_file(), "clean_post_stop_caches must preserve Service Worker CacheStorage when CloseCleanupPolicy is off");
        assert!(root.join("Default/Service Worker/Database/CURRENT").is_file());
        apply_close_cleanup_policy(root, &CloseCleanupPolicy { clear_site_storage: true, ..Default::default() });
        assert!(!root.join(SERVICE_WORKER_CACHE_DIR).exists(), "CloseCleanupPolicy clear_site_storage must clean Service Worker CacheStorage");
    }

    #[test]
    fn apply_close_cleanup_policy_categories_are_isolated_and_preserve_protected_files() {
        let cases: &[(&str, CloseCleanupPolicy, &[&str], &[&str], &[&str])] = &[
            ("noop", CloseCleanupPolicy::default(), &[], &[], &["Default/History", "Default/Network/Cookies", "Default/LocalStorage", "Default/Sessions/Session_1"]),
            ("history", CloseCleanupPolicy { clear_history: true, ..Default::default() }, CLOSE_CLEANUP_HISTORY_SQLITE, CLOSE_CLEANUP_HISTORY_PATHS, &["Default/Network/Cookies", "Default/Cookies", "Default/Local Storage/leveldb/000001.ldb", "Default/LocalStorage", "Default/Sessions/Session_1"]),
            ("tabs", CloseCleanupPolicy { clear_tabs: true, ..Default::default() }, &[], RESTORABLE_SESSION_PATHS, &["Default/History", "Default/Network/Cookies", "Default/Local Storage/leveldb/000001.ldb"]),
            ("cookies", CloseCleanupPolicy { clear_cookies: true, ..Default::default() }, CLOSE_CLEANUP_COOKIES_SQLITE, CLOSE_CLEANUP_COOKIES_PATHS, &["Default/History", "Default/Local Storage/leveldb/000001.ldb", "Default/LocalStorage", "Default/Sessions/Session_1"]),
            ("storage", CloseCleanupPolicy { clear_site_storage: true, ..Default::default() }, CLOSE_CLEANUP_SITE_STORAGE_SQLITE, CLOSE_CLEANUP_SITE_STORAGE_PATHS, &["Default/History", "Default/Network/Cookies", "Default/Sessions/Session_1"]),
        ];
        for (label, policy, rm_sqlite, rm_paths, kept) in cases {
            let tmp = TempDirGuard::new(label);
            seed_full_profile_fixture(tmp.path());
            apply_close_cleanup_policy(tmp.path(), policy);
            for rel in *rm_sqlite {
                for sfx in SQLITE_SIDECARS {
                    assert!(!tmp.path().join(format!("{rel}{sfx}")).exists(), "{label}: {rel}{sfx}");
                }
            }
            for rel in *rm_paths {
                assert!(!tmp.path().join(rel).exists(), "{label}: {rel}");
            }
            for rel in PROTECTED_FILES.iter().chain(*kept) {
                assert!(tmp.path().join(rel).is_file(), "{label}: kept {rel}");
            }
        }
    }

    #[test]
    fn apply_close_cleanup_policy_prunes_preferences_surgically_and_keeps_protected_files_untouched() {
        let tmp = TempDirGuard::new("cleanup-prefs-surgical");
        let root = tmp.path();
        let (local_state, secure_prefs, stealth) = (
            r#"{"os_crypt":{"encrypted_key":"keep"}}"#,
            r#"{"protection":{"macs":{"profile":"keep"}}}"#,
            r#"{"manifest_version":3,"name":"stealth"}"#,
        );
        touch(root, "Local State", local_state.as_bytes());
        touch(root, "Default/Secure Preferences", secure_prefs.as_bytes());
        touch(root, "_antidebrowser_stealth/manifest.json", stealth.as_bytes());

        let mut exceptions = Map::new();
        for k in PREFS_HISTORY_EXCEPTION_KEYS.iter().chain(PREFS_COOKIES_EXCEPTION_KEYS) {
            exceptions.insert((*k).to_owned(), serde_json::json!({"https://reddit.com,*": {"setting": 1}}));
        }
        exceptions.insert("images".to_owned(), serde_json::json!({"https://keep.example.com,*": {"setting": 1}}));
        let prefs_path = root.join("Default/Preferences");
        touch(root, "Default/Preferences", &serde_json::to_vec(&serde_json::json!({
            "profile": { "exit_type": "Normal", "exited_cleanly": true, "last_engagement_time": "1337", "content_settings": { "exceptions": exceptions } },
            "zerosuggest": {"cachedresults": "reddit.com"}, "https_upgrade_navigations": {"reddit.com": 1},
            "domain_diversity": {"last_reporting_timestamp": "123"}, "sessions": {"session_data_status": 3},
            "webrtc": {"ip_handling_policy": "disable_non_proxied_udp"}, "intl": {"accept_languages": "en-US,en"},
            "signin": {"allowed_on_next_startup": false}, "extensions": {"settings": {"ext1": {}}}
        })).unwrap());

        apply_close_cleanup_policy(root, &CloseCleanupPolicy { clear_history: true, ..Default::default() });
        let after_hist = read_json(&prefs_path);
        let ex = after_hist["profile"]["content_settings"]["exceptions"].as_object().unwrap();
        assert!(PREFS_HISTORY_EXCEPTION_KEYS.iter().all(|k| !ex.contains_key(*k)));
        assert!(PREFS_HISTORY_ROOT_KEYS.iter().all(|k| after_hist.get(*k).is_none()));
        assert!(after_hist["profile"].get("last_engagement_time").is_none());
        assert!(PREFS_COOKIES_EXCEPTION_KEYS.iter().all(|k| ex.contains_key(*k)) && ex.contains_key("images"));
        assert!(after_hist.get("sessions").is_some() && after_hist["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp");

        apply_close_cleanup_policy(root, &CloseCleanupPolicy { clear_cookies: true, ..Default::default() });
        let after_cookies = read_json(&prefs_path);
        let ex = after_cookies["profile"]["content_settings"]["exceptions"].as_object().unwrap();
        assert!(PREFS_COOKIES_EXCEPTION_KEYS.iter().all(|k| !ex.contains_key(*k)) && ex.contains_key("images"));

        apply_close_cleanup_policy(root, &CloseCleanupPolicy { clear_history: true, clear_tabs: true, clear_cookies: true, clear_site_storage: true });
        let after_all = read_json(&prefs_path);
        assert!(prefs_path.is_file() && after_all.get("sessions").is_none() && after_all["profile"]["exit_type"] == "Normal");
        assert_eq!(fs::read_to_string(root.join("Local State")).unwrap(), local_state);
        assert_eq!(fs::read_to_string(root.join("Default/Secure Preferences")).unwrap(), secure_prefs);
        assert_eq!(fs::read_to_string(root.join("_antidebrowser_stealth/manifest.json")).unwrap(), stealth);
    }

    #[test]
    fn audit2_write_file_atomic_with_mode_sets_exact_permissions() {
        let tmp = TempDirGuard::new("atomic-mode");
        let secret = tmp.path().join("secret.json");
        write_file_atomic_with_mode(&secret, br#"{"token":"x"}"#, 0o600).unwrap();
        assert_eq!(fs::read_to_string(&secret).unwrap(), r#"{"token":"x"}"#);
        let group = tmp.path().join("group.json");
        write_file_atomic_with_mode(&group, b"ok", 0o640).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&secret).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&group).unwrap().permissions().mode() & 0o777, 0o640);
        }
    }

    #[test]
    fn audit5_clear_tabs_removes_pending_restore_file() {
        let tmp = TempDirGuard::new("clear-tabs-pending");
        let root = tmp.path();
        let pending_rel = crate::session_restore::PENDING_RESTORE_FILENAME;
        touch(root, pending_rel, br#"{"windows":[{"tabs":["https://example.com/"]}]}"#);
        touch(root, "Default/Sessions/Session_1", b"SNSS");

        // Unrelated cleanup category (cookies) keeps pending restore file intact
        apply_close_cleanup_policy(root, &CloseCleanupPolicy { clear_cookies: true, ..Default::default() });
        assert!(root.join(pending_rel).is_file());

        // clear_history also removes pending restore file (prevents URL leakage)
        let errs_hist = apply_close_cleanup_policy(root, &CloseCleanupPolicy { clear_history: true, ..Default::default() });
        assert!(errs_hist.is_empty());
        assert!(!root.join(pending_rel).exists());

        // clear_tabs removes pending restore file along with Chromium sessions
        touch(root, pending_rel, br#"{"windows":[{"tabs":["https://example.com/"]}]}"#);
        let errs = apply_close_cleanup_policy(root, &CloseCleanupPolicy { clear_tabs: true, ..Default::default() });
        assert!(errs.is_empty());
        assert!(!root.join(pending_rel).exists());
        assert!(!root.join("Default/Sessions").exists());
    }

    #[test]
    fn sec_close_cleanup_removes_privacy_sandbox_and_crashpad_but_preserves_passwords_and_web_data() {
        for (label, policy) in [
            ("history", CloseCleanupPolicy { clear_history: true, ..Default::default() }),
            ("cookies", CloseCleanupPolicy { clear_cookies: true, ..Default::default() }),
            ("storage", CloseCleanupPolicy { clear_site_storage: true, ..Default::default() }),
        ] {
            let tmp = TempDirGuard::new(&format!("sec-privacy-{label}"));
            let root = tmp.path();
            let preserved_passwords = [
                "Default/Login Data", "Default/Login Data-journal",
                "Default/Login Data For Account", "Default/Web Data", "Default/Web Data-wal",
            ];
            let targets = [
                "Default/SharedStorage", "Default/SharedStorage-shm",
                "Default/InterestGroups", "Default/PrivateAggregation",
                "Default/Attribution", "Default/Attribution Reporting",
                "Default/BrowsingTopicsSiteData", "Crashpad/completed/dump.dmp",
            ];
            for rel in preserved_passwords.iter().chain(targets.iter()) {
                touch(root, rel, b"sensitive");
            }
            touch(root, "Default/Preferences", b"{}");
            let errs = apply_close_cleanup_policy(root, &policy);
            assert!(errs.is_empty(), "{label}: {errs:?}");
            for rel in targets {
                assert!(!root.join(rel).exists(), "{label}: expected {rel} to be removed");
            }
            for rel in preserved_passwords {
                assert!(
                    root.join(rel).is_file(),
                    "{label}: expected saved passwords / autofill file {rel} to be PRESERVED"
                );
            }
            assert!(!root.join("Crashpad").exists(), "{label}: Crashpad dir must be removed");
            assert!(root.join("Default/Preferences").is_file());
        }
    }

    #[cfg(unix)]
    #[test]
    fn audit6_apply_close_cleanup_policy_reports_removal_errors() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = TempDirGuard::new("cleanup-errors");
        let root = tmp.path();
        touch(root, "Default/Network/Cookies", b"cookie-bytes");
        let net_dir = root.join("Default/Network");
        fs::set_permissions(&net_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let errs = apply_close_cleanup_policy(
            root,
            &CloseCleanupPolicy { clear_cookies: true, ..Default::default() },
        );
        fs::set_permissions(&net_dir, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(!errs.is_empty(), "expected cleanup error when Cookies parent directory is read-only");
        assert!(errs.iter().any(|e| e.contains("close cleanup cookies") && e.contains("Cookies")));
    }

    #[cfg(unix)]
    #[test]
    fn audit11_geo_marker_is_removed_only_after_preferences_write_succeeds() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = TempDirGuard::new("geo-marker-order");
        let root = tmp.path();
        prepare_profile_preferences(root, WebRtcPolicy::DisableNonProxiedUdp, &[], false, false, true).unwrap();
        let marker = root.join(GEO_BLOCKED_MARKER_FILENAME);
        assert!(marker.is_file());

        // Remove Default/Preferences so clear_stale_profile_state succeeds and prepare_profile_preferences
        // reaches the final write_file_atomic(&prefs_path, ...) while Default/ is read-only.
        let default_dir = root.join("Default");
        fs::remove_file(default_dir.join("Preferences")).unwrap();
        fs::set_permissions(&default_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let res = prepare_profile_preferences(root, WebRtcPolicy::DisableNonProxiedUdp, &[], false, false, false);
        fs::set_permissions(&default_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(res.is_err(), "expected write_file_atomic(Preferences) to fail on read-only Default/");
        assert!(
            marker.is_file(),
            ".antidebrowser-geo-blocked must NOT be removed before Preferences is written"
        );

        // Once Default/ is writable again, Preferences is updated and marker is removed
        prepare_profile_preferences(root, WebRtcPolicy::DisableNonProxiedUdp, &[], false, false, false).unwrap();
        assert!(!marker.exists());
    }
}
