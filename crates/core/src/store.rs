//! Thread-safe SQLite (WAL) persistence for profiles, groups, launches, extensions,
//! settings, credentials, soft-delete trash, and safe profile cloning.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Params, Row};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::credentials::{normalize_domain_pattern, validate_origin_pattern};
use crate::fingerprint::{
    fnv1a_32, generate_fingerprint, geolocation_for_timezone, regenerate_fingerprint_with_seed,
};
use crate::models::{
    AppSettings, AppSettingsPatch, CloneMode, CredentialCreateInput, CredentialRecord, CredentialSummary,
    CredentialUpdateInput, DeleteSavedProxyResult, DomainPacingRule, ExtensionRecord,
    FingerprintConfig, FingerprintVerdict, GeoIpInfo, GeolocationConfig, GroupRecord, LaunchRecord,
    ObservedFingerprint, PacingConfig, PacingMode, PlatformOs, Profile, ProfileCreateInput,
    ProfileUpdateInput, ProxyCheckResult, ProxyScheme, ProxySpec, ProxyStatus, RedactedString,
    SavedProxy, SavedProxyCreateInput, SavedProxyReveal, SavedProxyUpdateInput, SavedProxyView,
    WebRtcPolicy,
};
use crate::profile_id::{
    generate_profile_id, resolve_existing_profile_dir, resolve_profile_dir, validate_profile_id,
    ProfileIdError,
};
use crate::proxy::proxy_identity_key;
use crate::vault::{Vault, VaultError};

const SETTINGS_KEY_APP: &str = "app_settings";
const SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID: &str = "default_agent_profile_id";
const SETTINGS_KEY_PACING: &str = "pacing_json";

/// Lock and rebuildable cache files/directories excluded when cloning with session data.
pub const CLONE_EXCLUDED_NAMES: &[&str] = &[
    "SingletonLock", "SingletonSocket", "SingletonCookie", "lockfile",
    "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
    "GrShaderCache", "ShaderCache", "GraphiteDawnCache",
    "component_crx_cache", "Code Cache", "Cache",
];

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid profile id: {0}")]
    ProfileId(#[from] ProfileIdError),
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("profile '{0}' already exists")]
    AlreadyExists(String),
    #[error("profile '{0}' is in trash and must be restored before modification")]
    ProfileTrashed(String),
    #[error("profile '{0}' is not in trash and cannot be purged")]
    NotTrashed(String),
    #[error("profile '{0}' is currently busy or running")]
    ProfileBusy(String),
    #[error("group '{0}' has child subgroups and cannot be deleted")]
    GroupHasChildren(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("cannot weaken pacing rule for domain '{domain}': existing mode is '{existing}', requested '{requested}'")]
    CannotWeakenPacingRule { domain: String, existing: PacingMode, requested: PacingMode },
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("store mutex was poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileListFilter {
    pub query: Option<String>,
    pub group_name: Option<String>,
    pub tag: Option<String>,
    pub keep_open_only: bool,
    pub trashed_only: bool,
    pub include_trashed: bool,
}

const DECRYPT_PASSWORD_ERROR_MSG: &str = "Не удалось расшифровать пароль — введите его заново";
const DELETED_SAVED_PROXY_ERROR_MSG: &str =
    "Привязанный прокси удалён из библиотеки — выберите новый или очистите ошибку для прямого подключения";

/// Applies proxy GeoIP metadata to auto-managed fingerprint fields (timezone, locale, languages,
/// geolocation) while respecting `timezone_manual` and `geolocation.manual`.
/// Returns `true` if any field on `fp` changed.
pub fn apply_geo_to_fingerprint(fp: &mut FingerprintConfig, geo: &GeoIpInfo) -> bool {
    let mut changed = false;
    if !fp.timezone_manual {
        if let Some(tz) = geo.timezone.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let next_locale = crate::locale::locale_for_country_or_tz(geo.country_code.as_deref(), Some(tz));
            let next_languages = crate::locale::languages_for_locale(&next_locale);
            if fp.timezone != tz || fp.locale != next_locale || fp.languages != next_languages {
                fp.timezone = tz.into();
                fp.locale = next_locale;
                fp.languages = next_languages;
                changed = true;
            }
            if !fp.geolocation.as_ref().is_some_and(|g| g.manual) {
                if let Some((latitude, longitude)) = geo
                    .latitude
                    .zip(geo.longitude)
                    .or_else(|| crate::locale::approx_coordinates_for_timezone(tz))
                {
                    let next_geo = Some(GeolocationConfig {
                        latitude,
                        longitude,
                        accuracy: 100.0,
                        manual: false,
                    });
                    if fp.geolocation != next_geo {
                        fp.geolocation = next_geo;
                        changed = true;
                    }
                }
            }
        }
    } else if !fp.geolocation.as_ref().is_some_and(|g| g.manual) {
        // Manual timezone: never pull proxy country coordinates; keep auto-geolocation aligned with manual timezone.
        if let Some(next_geo) = geolocation_for_timezone(fp.seed, &fp.timezone) {
            let next_geo = Some(next_geo);
            if fp.geolocation != next_geo {
                fp.geolocation = next_geo;
                changed = true;
            }
        }
    }
    changed
}

fn check_geo_for_sync(check: &ProxyCheckResult) -> Option<&GeoIpInfo> {
    if matches!(check.status, ProxyStatus::Working | ProxyStatus::Unstable) {
        check.geo.as_ref()
    } else {
        None
    }
}

/// Replaces occurrences of `proxy_host` (case-insensitive) in diagnostic strings with `<proxy>`
/// so hidden proxy addresses never leak into WebView via DNS/connection error messages.
pub fn redact_proxy_host_in_check(check: &mut ProxyCheckResult, proxy_host: &str) {
    let host = proxy_host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return;
    }
    check.diagnostic_message = replace_case_insensitive(&check.diagnostic_message, host, "<proxy>");
    for attempt in &mut check.attempts {
        if let Some(ref detail) = attempt.error_detail {
            attempt.error_detail = Some(replace_case_insensitive(detail, host, "<proxy>"));
        }
    }
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_owned();
    }
    let lower_hay = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if !lower_hay.contains(&lower_needle) {
        return haystack.to_owned();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut start = 0usize;
    while let Some(pos) = lower_hay[start..].find(&lower_needle) {
        let abs = start + pos;
        out.push_str(&haystack[start..abs]);
        out.push_str(replacement);
        start = abs + lower_needle.len();
    }
    out.push_str(&haystack[start..]);
    out
}

pub struct Store {
    conn: Mutex<Connection>,
    vault: Vault,
}

impl Store {
    pub fn open(db_path: &Path) -> Result<Self, StoreError> {
        let parent = db_path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(dir) = parent {
            std::fs::create_dir_all(dir)?;
            enforce_dir_mode_0700(dir)?;
            enforce_windows_owner_dacl(dir, true);
        }
        precreate_file_mode_0600(db_path)?;
        let vault = Vault::open(parent)?;
        let store = Self::init(
            Connection::open(db_path)?,
            "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
            vault,
        )?;
        enforce_sqlite_permissions(db_path)?;
        enforce_windows_sqlite_dacls(db_path);
        if let Some(dir) = parent {
            store.cleanup_orphaned_deleting_dirs(&dir.join("profiles"));
        }
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(
            Connection::open_in_memory()?,
            "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
            Vault::open(None)?,
        )
    }

    fn init(conn: Connection, pragmas: &str, vault: Vault) -> Result<Self, StoreError> {
        conn.execute_batch(pragmas)?;
        let store = Self { conn: Mutex::new(conn), vault };
        store.migrate()?;
        Ok(store)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }

    fn migrate(&self) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS groups (
                name TEXT PRIMARY KEY, parent_name TEXT, label TEXT NOT NULL DEFAULT '',
                extension_defaults_json TEXT NOT NULL DEFAULT '[]', created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_groups_parent ON groups(parent_name);
            CREATE TABLE IF NOT EXISTS profiles (
                id TEXT PRIMARY KEY, custom_no TEXT, name TEXT NOT NULL,
                group_name TEXT NOT NULL DEFAULT '', tags_json TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '', proxy_json TEXT, proxy_error TEXT,
                last_proxy_check_json TEXT, fingerprint_seed INTEGER NOT NULL,
                platform_os TEXT NOT NULL, screen_width INTEGER NOT NULL,
                screen_height INTEGER NOT NULL, hardware_concurrency INTEGER NOT NULL,
                locale TEXT NOT NULL, timezone TEXT NOT NULL,
                timezone_manual INTEGER NOT NULL DEFAULT 0,
                stealth_ext_enabled INTEGER NOT NULL DEFAULT 1,
                fingerprint_json TEXT NOT NULL, fp_expected_json TEXT,
                fp_observed_json TEXT, fp_verdict_json TEXT,
                webrtc_policy TEXT NOT NULL DEFAULT 'disable_non_proxied_udp',
                keep_open INTEGER NOT NULL DEFAULT 0,
                block_agent_access INTEGER NOT NULL DEFAULT 0,
                close_cleanup_json TEXT NOT NULL DEFAULT '{}',
                extensions_json TEXT NOT NULL DEFAULT '[]',
                trashed_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_open_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_profiles_trashed_group ON profiles(trashed_at, group_name);
            CREATE INDEX IF NOT EXISTS idx_profiles_keep_open ON profiles(keep_open, trashed_at);
            CREATE INDEX IF NOT EXISTS idx_profiles_name ON profiles(name);
            CREATE INDEX IF NOT EXISTS idx_profiles_id_lower ON profiles(LOWER(id));
            CREATE TABLE IF NOT EXISTS launches (
                profile_id TEXT PRIMARY KEY, pid INTEGER NOT NULL, debug_port INTEGER NOT NULL,
                relay_port INTEGER, ws_url TEXT NOT NULL, started_at INTEGER NOT NULL,
                binary_path TEXT NOT NULL, binary_sha256 TEXT NOT NULL,
                user_data_dir TEXT NOT NULL, persona_digest TEXT NOT NULL,
                persona_json TEXT NOT NULL, headless INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS extensions (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, extension_id TEXT NOT NULL,
                load_dir TEXT NOT NULL, source TEXT NOT NULL, created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS profile_credentials (
                id TEXT PRIMARY KEY,
                profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
                label TEXT NOT NULL, origin_pattern TEXT NOT NULL, username TEXT NOT NULL,
                password TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_profile_credentials_profile_id ON profile_credentials(profile_id);
            CREATE TABLE IF NOT EXISTS saved_proxies (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                last_check_json TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_saved_proxies_name ON saved_proxies(name);",
        )?;
        ensure_column(&conn, "profiles", "close_cleanup_json", "TEXT NOT NULL DEFAULT '{}'")?;
        ensure_column(&conn, "profiles", "block_agent_access", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "profiles", "proxy_id", "TEXT")?;
        conn.execute("CREATE INDEX IF NOT EXISTS idx_profiles_proxy_id ON profiles(proxy_id)", [])?;
        migrate_plaintext_secrets(&mut conn, &self.vault)?;
        let collisions = find_case_insensitive_id_collisions_with_conn(&conn)?;
        if !collisions.is_empty() {
            tracing::error!(?collisions, "detected case-insensitive profile ID collisions in database; affected profiles will be blocked from launch and deletion");
        }
        Ok(())
    }

    // ========================================================================
    // Profiles
    // ========================================================================

    pub fn create_profile(
        &self,
        input: ProfileCreateInput,
        chromium_major: u32,
        host_cores: u32,
    ) -> Result<Profile, StoreError> {
        let id = match input.id {
            Some(ref raw) => { validate_profile_id(raw)?; raw.clone() }
            None => generate_profile_id(),
        };
        let name = require_non_empty(&input.name, "profile name")?;
        let group_name = input.group_name.trim().to_owned();
        let custom_no = clean_opt_string(input.custom_no);
        let proxy_id = clean_opt_string(input.proxy_id);
        let tags = clean_string_list(input.tags);
        let extensions = clean_string_list(input.extensions);
        let mut fingerprint = input.fingerprint.unwrap_or_else(|| {
            generate_fingerprint(&id, input.platform_os.unwrap_or_else(PlatformOs::host), chromium_major, host_cores, None, None)
        });
        let webrtc_policy = input.webrtc_policy.unwrap_or_default();
        let close_cleanup = input.close_cleanup.unwrap_or_default();
        let now = now_ms();

        let conn = self.lock()?;
        if conn.query_row("SELECT 1 FROM profiles WHERE LOWER(id) = LOWER(?1)", params![&id], |_| Ok(())).optional()?.is_some() {
            return Err(StoreError::AlreadyExists(id));
        }
        let saved_proxy_geo = if let Some(ref spid) = proxy_id {
            let lsp = fetch_saved_proxy_by_id_lenient(&conn, &self.vault, spid)?
                .ok_or_else(|| StoreError::NotFound(format!("saved proxy '{spid}'")))?;
            lsp.proxy.last_check.as_ref().and_then(check_geo_for_sync).cloned()
        } else {
            None
        };
        if !group_name.is_empty() {
            ensure_group_exists(&conn, &group_name, now)?;
        }
        let inline_proxy = if proxy_id.is_some() { None } else { input.proxy.as_ref() };
        let last_check = inline_proxy.and(input.last_proxy_check.as_ref()).map(sanitize_proxy_check_for_storage);
        if let Some(ref geo) = saved_proxy_geo.as_ref().or_else(|| last_check.as_ref().and_then(check_geo_for_sync)) {
            apply_geo_to_fingerprint(&mut fingerprint, geo);
        }
        let proxy_error = last_check.as_ref().and_then(proxy_error_from_check);
        let proxy_json = serialize_proxy_encrypted(&self.vault, inline_proxy)?;
        conn.execute(
            "INSERT INTO profiles (
                id, custom_no, name, group_name, tags_json, notes, proxy_id, proxy_json, proxy_error,
                last_proxy_check_json, fingerprint_seed, platform_os, screen_width, screen_height,
                hardware_concurrency, locale, timezone, timezone_manual, stealth_ext_enabled,
                fingerprint_json, fp_expected_json, fp_observed_json, fp_verdict_json,
                webrtc_policy, keep_open, block_agent_access, close_cleanup_json, extensions_json,
                trashed_at, created_at, updated_at, last_open_at
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,NULL,NULL,NULL,?21,?22,?23,?24,?25,0,?26,?26,NULL)",
            params![
                &id, &custom_no, &name, &group_name, serde_json::to_string(&tags)?, &input.notes,
                &proxy_id, proxy_json, &proxy_error, to_json_opt(last_check.as_ref())?,
                i64::from(fingerprint.seed), fingerprint.platform_os.as_str(),
                i64::from(fingerprint.screen_width), i64::from(fingerprint.screen_height),
                i64::from(fingerprint.hardware_concurrency), &fingerprint.locale, &fingerprint.timezone,
                i64::from(fingerprint.timezone_manual), i64::from(fingerprint.stealth_extension_enabled),
                serde_json::to_string(&fingerprint)?, serialize_webrtc_policy(webrtc_policy)?,
                i64::from(input.keep_open), i64::from(input.block_agent_access),
                serde_json::to_string(&close_cleanup)?, serde_json::to_string(&extensions)?, now,
            ],
        )?;
        require_profile(&conn, &self.vault, &id)
    }

    pub fn get_profile(&self, id: &str) -> Result<Option<Profile>, StoreError> {
        let conn = self.lock()?;
        fetch_profile_by_id(&conn, &self.vault, id)
    }

    /// Loads a profile without failing on an unreadable encrypted proxy password.
    /// When decryption fails, returns the degraded profile (cleared password, `proxy_error` set).
    pub fn get_profile_lenient(&self, id: &str) -> Result<Option<Profile>, StoreError> {
        let conn = self.lock()?;
        Ok(fetch_profile_by_id_lenient(&conn, &self.vault, id)?.map(|lp| lp.profile))
    }

    pub fn list_profiles(&self, filter: &ProfileListFilter) -> Result<Vec<Profile>, StoreError> {
        let conn = self.lock()?;
        let mut sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles WHERE 1=1");
        let mut bound = Vec::new();
        if filter.trashed_only {
            sql.push_str(" AND trashed_at > 0");
        } else if !filter.include_trashed {
            sql.push_str(" AND trashed_at = 0");
        }
        if filter.keep_open_only { sql.push_str(" AND keep_open = 1"); }
        if let Some(ref group) = filter.group_name {
            bound.push(group.clone());
            sql.push_str(&format!(" AND group_name = ?{}", bound.len()));
        }
        sql.push_str(" ORDER BY rowid ASC");

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bound.iter()), row_to_profile)?;
        let query_lower = clean_opt_string(filter.query.clone()).map(|q| q.to_lowercase());
        let tag_lower = clean_opt_string(filter.tag.clone()).map(|t| t.to_lowercase());

        let mut results = Vec::new();
        for row in rows {
            let mut p = match row {
                Ok(p) => p,
                Err(err @ rusqlite::Error::FromSqlConversionFailure(..)) => {
                    tracing::warn!(error = %err, "skipping profile row with unreadable data");
                    continue;
                }
                Err(err) => return Err(StoreError::Sqlite(err)),
            };
            if let Err(err) = decrypt_profile_proxy(&self.vault, &mut p) {
                tracing::warn!(
                    profile_id = %p.id,
                    error = %err,
                    "failed to decrypt profile proxy password; returning degraded profile"
                );
                if let Some(ref mut px) = p.proxy {
                    px.password = RedactedString::default();
                    px.has_password = false;
                }
                p.proxy_error = Some(DECRYPT_PASSWORD_ERROR_MSG.to_owned());
            }
            if tag_lower.as_ref().is_some_and(|tag| !p.tags.iter().any(|t| t.to_lowercase() == *tag)) {
                continue;
            }
            if let Some(ref q) = query_lower {
                let matched = p.name.to_lowercase().contains(q)
                    || p.notes.to_lowercase().contains(q)
                    || p.group_name.to_lowercase().contains(q)
                    || p.custom_no.as_deref().is_some_and(|c| c.to_lowercase().contains(q))
                    || p.tags.iter().any(|t| t.to_lowercase().contains(q))
                    || p.proxy.as_ref().is_some_and(|px| px.host.to_lowercase().contains(q));
                if !matched { continue; }
            }
            results.push(p);
        }
        Ok(results)
    }

    /// Updates an active profile in place without changing its `rowid` (`serial`).
    pub fn update_profile(&self, id: &str, patch: ProfileUpdateInput) -> Result<Profile, StoreError> {
        let mut conn = self.lock()?;
        let LenientProfile {
            profile: mut p,
            secret_unreadable,
            raw_proxy_json,
            raw_proxy_error,
        } = require_profile_lenient(&conn, &self.vault, id)?;
        if p.trashed_at > 0 {
            return Err(StoreError::ProfileTrashed(id.to_owned()));
        }
        let now = now_ms();
        let explicit_proxy_error_change = patch.clear_proxy_error || patch.proxy_error.is_some();
        if let Some(name) = patch.name { p.name = require_non_empty(&name, "profile name")?; }
        if patch.clear_custom_no { p.custom_no = None; } else if let Some(c) = patch.custom_no { p.custom_no = clean_opt_string(Some(c)); }
        if let Some(group) = patch.group_name {
            let trimmed = group.trim().to_owned();
            if !trimmed.is_empty() { ensure_group_exists(&conn, &trimmed, now)?; }
            p.group_name = trimmed;
        }
        if let Some(tags) = patch.tags { p.tags = clean_string_list(tags); }
        if let Some(notes) = patch.notes { p.notes = notes; }

        let had_any_proxy = p.proxy.is_some() || p.proxy_id.is_some();
        let prev_proxy_id = p.proxy_id.clone();
        let has_patch_proxy_id = patch.proxy_id.is_some();
        let mut preserve_raw_proxy = secret_unreadable;
        if patch.clear_proxy_id {
            p.proxy_id = None;
        } else if let Some(raw_pid) = patch.proxy_id {
            let cleaned = clean_opt_string(Some(raw_pid));
            if let Some(ref spid) = cleaned {
                ensure_saved_proxy_exists(&conn, spid)?;
                if p.proxy_id.as_deref() != Some(spid.as_str()) {
                    p.last_proxy_check = None;
                    if patch.proxy_error.is_none() { p.proxy_error = None; }
                }
                p.proxy_id = Some(spid.clone());
                // Switching to a library proxy clears any inline proxy spec unless explicitly supplied.
                if patch.proxy.is_none() {
                    p.proxy = None;
                    preserve_raw_proxy = false;
                }
            } else {
                p.proxy_id = None;
            }
        }

        if patch.clear_proxy {
            p.proxy = None;
            preserve_raw_proxy = false;
            if p.proxy_id.is_none() {
                p.last_proxy_check = None;
                if patch.proxy_error.is_none() { p.proxy_error = None; }
            }
        } else if let Some(mut proxy) = patch.proxy {
            if secret_unreadable && proxy.password.is_empty() && proxy.has_password {
                return Err(StoreError::Vault(VaultError::Crypto(
                    "Не удалось расшифровать прежний пароль прокси; введите новый пароль или очистите пароль".to_owned(),
                )));
            }
            preserve_raw_proxy = false;
            if !has_patch_proxy_id {
                p.proxy_id = None;
            }
            proxy.has_password = !proxy.password.is_empty() || proxy.has_password;
            let new_key = proxy_identity_key(&proxy);
            if p.proxy.as_ref().map(proxy_identity_key).as_deref() != Some(new_key.as_str())
                || (secret_unreadable && p.proxy_error.as_deref() == Some(DECRYPT_PASSWORD_ERROR_MSG))
            {
                p.last_proxy_check = None;
                if patch.proxy_error.is_none() { p.proxy_error = None; }
            }
            p.proxy = Some(proxy);
        }

        if had_any_proxy && p.proxy.is_none() && p.proxy_id.is_none() {
            p.last_proxy_check = None;
            if patch.proxy_error.is_none() { p.proxy_error = None; }
            if patch.fingerprint.is_none() {
                if !p.fingerprint.timezone_manual {
                    let sys_tz = crate::locale::system_timezone();
                    p.fingerprint.timezone = sys_tz.clone();
                    p.fingerprint.locale = crate::locale::locale_for_country_or_tz(None, Some(&sys_tz));
                    p.fingerprint.languages = crate::locale::languages_for_locale(&p.fingerprint.locale);
                    if !p.fingerprint.geolocation.as_ref().is_some_and(|g| g.manual) {
                        p.fingerprint.geolocation = geolocation_for_timezone(p.fingerprint.seed, &sys_tz);
                    }
                } else if !p.fingerprint.geolocation.as_ref().is_some_and(|g| g.manual) {
                    p.fingerprint.geolocation = geolocation_for_timezone(p.fingerprint.seed, &p.fingerprint.timezone);
                }
            }
        }

        if patch.clear_proxy_error { p.proxy_error = None; } else if let Some(e) = patch.proxy_error { p.proxy_error = Some(e); }
        let has_patch_last_check = patch.last_proxy_check.is_some();
        if let Some(check) = patch.last_proxy_check { if p.proxy.is_some() || p.proxy_id.is_some() { p.last_proxy_check = Some(sanitize_proxy_check_for_storage(&check)); } }
        if let Some(fp) = patch.fingerprint {
            if fp != p.fingerprint {
                p.fp_expected = None;
                p.fp_observed = None;
                p.fp_verdict = None;
            }
            p.fingerprint = fp;
        }
        let geo_to_sync = if has_patch_last_check {
            p.last_proxy_check.as_ref().and_then(check_geo_for_sync).cloned()
        } else if p.proxy_id != prev_proxy_id {
            if let Some(ref spid) = p.proxy_id {
                fetch_saved_proxy_by_id_lenient(&conn, &self.vault, spid)?
                    .and_then(|lsp| lsp.proxy.last_check.as_ref().and_then(check_geo_for_sync).cloned())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(ref geo) = geo_to_sync {
            if apply_geo_to_fingerprint(&mut p.fingerprint, geo) {
                p.fp_expected = None;
                p.fp_observed = None;
                p.fp_verdict = None;
            }
        }
        if let Some(w) = patch.webrtc_policy { p.webrtc_policy = w; }
        if let Some(k) = patch.keep_open { p.keep_open = k; }
        if let Some(b) = patch.block_agent_access { p.block_agent_access = b; }
        if let Some(c) = patch.close_cleanup { p.close_cleanup = c; }
        let validate_extensions = patch.extensions.is_some();
        if let Some(e) = patch.extensions { p.extensions = clean_string_list(e); }
        p.updated_at = now;

        let proxy_json = if preserve_raw_proxy {
            raw_proxy_json
        } else {
            serialize_proxy_encrypted(&self.vault, p.proxy.as_ref())?
        };
        let persisted_proxy_error = if preserve_raw_proxy && !explicit_proxy_error_change {
            &raw_proxy_error
        } else {
            &p.proxy_error
        };
        let tx = conn.transaction()?;
        if validate_extensions {
            ensure_extensions_exist(&tx, &p.extensions)?;
        }
        tx.execute(
            "UPDATE profiles SET
                custom_no=?2, name=?3, group_name=?4, tags_json=?5, notes=?6, proxy_json=?7,
                proxy_error=?8, last_proxy_check_json=?9, fingerprint_seed=?10, platform_os=?11,
                screen_width=?12, screen_height=?13, hardware_concurrency=?14, locale=?15,
                timezone=?16, timezone_manual=?17, stealth_ext_enabled=?18, fingerprint_json=?19,
                webrtc_policy=?20, keep_open=?21, extensions_json=?22, updated_at=?23,
                fp_expected_json=?24, fp_observed_json=?25, fp_verdict_json=?26,
                close_cleanup_json=?27, block_agent_access=?28, proxy_id=?29
            WHERE id=?1",
            params![
                &p.id, &p.custom_no, &p.name, &p.group_name, serde_json::to_string(&p.tags)?, &p.notes,
                proxy_json, persisted_proxy_error, to_json_opt(p.last_proxy_check.as_ref())?,
                i64::from(p.fingerprint.seed), p.fingerprint.platform_os.as_str(),
                i64::from(p.fingerprint.screen_width), i64::from(p.fingerprint.screen_height),
                i64::from(p.fingerprint.hardware_concurrency), &p.fingerprint.locale, &p.fingerprint.timezone,
                i64::from(p.fingerprint.timezone_manual), i64::from(p.fingerprint.stealth_extension_enabled),
                serde_json::to_string(&p.fingerprint)?, serialize_webrtc_policy(p.webrtc_policy)?,
                i64::from(p.keep_open), serde_json::to_string(&p.extensions)?, p.updated_at,
                to_json_opt(p.fp_expected.as_ref())?, to_json_opt(p.fp_observed.as_ref())?,
                to_json_opt(p.fp_verdict.as_ref())?, serde_json::to_string(&p.close_cleanup)?,
                i64::from(p.block_agent_access), &p.proxy_id,
            ],
        )?;
        if p.block_agent_access {
            clear_default_agent_profile_if_matches(&tx, &p.id)?;
        }
        tx.commit()?;
        Ok(p)
    }

    pub fn trash_profile(&self, id: &str) -> Result<Profile, StoreError> {
        let mut conn = self.lock()?;
        require_profile_lenient(&conn, &self.vault, id)?;
        let now = now_ms();
        let tx = conn.transaction()?;
        tx.execute("UPDATE profiles SET trashed_at = ?2, keep_open = 0, updated_at = ?2 WHERE id = ?1", params![id, now])?;
        clear_default_agent_profile_if_matches(&tx, id)?;
        tx.commit()?;
        Ok(require_profile_lenient(&conn, &self.vault, id)?.profile)
    }

    pub fn restore_profile(&self, id: &str) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        let existing = require_profile_lenient(&conn, &self.vault, id)?.profile;
        let now = now_ms();
        if !existing.group_name.is_empty() {
            ensure_group_exists(&conn, &existing.group_name, now)?;
        }
        conn.execute("UPDATE profiles SET trashed_at = 0, updated_at = ?2 WHERE id = ?1", params![id, now])?;
        Ok(require_profile_lenient(&conn, &self.vault, id)?.profile)
    }

    pub fn purge_trashed_profile(&self, id: &str, profiles_root: &Path, is_blocked: bool) -> Result<(), StoreError> {
        self.purge_profile_inner(id, profiles_root, is_blocked, true)
    }

    pub fn conflicting_profile_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        conflicting_profile_ids_with_conn(&conn, id)
    }

    pub fn find_case_insensitive_id_collisions(&self) -> Result<Vec<Vec<String>>, StoreError> {
        let conn = self.lock()?;
        find_case_insensitive_id_collisions_with_conn(&conn)
    }

    pub fn purge_profile(&self, id: &str, profiles_root: &Path, is_blocked: bool) -> Result<(), StoreError> {
        self.purge_profile_inner(id, profiles_root, is_blocked, false)
    }

    fn purge_profile_inner(
        &self,
        id: &str,
        profiles_root: &Path,
        is_blocked: bool,
        require_trashed: bool,
    ) -> Result<(), StoreError> {
        if is_blocked {
            return Err(StoreError::ProfileBusy(id.to_owned()));
        }
        let dir = resolve_existing_profile_dir(profiles_root, id)?;
        let mut conn = self.lock()?;
        let profile = require_profile_lenient(&conn, &self.vault, id)?.profile;
        if require_trashed && profile.trashed_at <= 0 {
            return Err(StoreError::NotTrashed(id.to_owned()));
        }
        let conflicts = conflicting_profile_ids_with_conn(&conn, id)?;
        if !conflicts.is_empty() {
            return Err(StoreError::InvalidInput(format!(
                "profile '{id}' shares a case-insensitive directory name with existing profile(s) {}; resolve the ID collision before deleting",
                conflicts.join(", ")
            )));
        }

        let doomed = dir.with_file_name(format!("{id}.deleting-{}", Uuid::new_v4().simple()));
        let has_dir = std::fs::symlink_metadata(&dir).is_ok();
        if has_dir {
            remove_path_any(&doomed)?;
            std::fs::rename(&dir, &doomed)?;
        }
        let res = (|| -> Result<(), StoreError> {
            let tx = conn.transaction()?;
            clear_default_agent_profile_if_matches(&tx, id)?;
            tx.execute("DELETE FROM launches WHERE profile_id = ?1", params![id])?;
            tx.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
            tx.commit()?;
            Ok(())
        })();
        if let Err(err) = res {
            if has_dir { let _ = std::fs::rename(&doomed, &dir); }
            return Err(err);
        }
        drop(conn);
        if has_dir {
            remove_purged_dir_with_retries(doomed);
        }
        if profiles_root.file_name().and_then(|n| n.to_str()) == Some("profiles") {
            if let Some(data_dir) = profiles_root.parent() {
                if let Err(err) = crate::backup::delete_all_profile_backups(data_dir, id) {
                    tracing::warn!(profile_id = id, error = %err, "failed to remove profile backups on purge");
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn clone_profile(
        &self,
        source_id: &str,
        new_name: Option<String>,
        mode: CloneMode,
        profiles_root: &Path,
        is_running: bool,
        chromium_major: u32,
        host_cores: u32,
    ) -> Result<Profile, StoreError> {
        if mode == CloneMode::WithSessionData && is_running {
            return Err(StoreError::ProfileBusy(source_id.to_owned()));
        }
        let source = self.get_profile(source_id)?.ok_or_else(|| StoreError::NotFound(format!("profile '{source_id}'")))?;
        let new_id = generate_profile_id();
        let mut new_seed = fnv1a_32(&new_id);
        if new_seed == source.fingerprint.seed {
            new_seed = new_seed.wrapping_add(1).max(1);
        }

        let mut fp = regenerate_fingerprint_with_seed(
            new_seed, source.fingerprint.platform_os, chromium_major, host_cores,
            Some(&source.fingerprint.timezone), Some(&source.fingerprint.locale),
        );
        fp.timezone_manual = source.fingerprint.timezone_manual;
        fp.canvas_noise = source.fingerprint.canvas_noise;
        fp.audio_noise = source.fingerprint.audio_noise;
        fp.webgl_noise = source.fingerprint.webgl_noise;
        fp.stealth_extension_enabled = source.fingerprint.stealth_extension_enabled;
        if source.fingerprint.geolocation.as_ref().is_some_and(|g| g.manual) {
            fp.geolocation = source.fingerprint.geolocation.clone();
        }

        let mut copied_dir = None;
        if mode == CloneMode::WithSessionData {
            let (src_dir, dst_dir) = (resolve_profile_dir(profiles_root, source_id)?, resolve_profile_dir(profiles_root, &new_id)?);
            if src_dir.exists() {
                if let Err(err) = copy_profile_dir_excluding(&src_dir, &dst_dir) {
                    let _ = std::fs::remove_dir_all(&dst_dir);
                    return Err(StoreError::Io(err));
                }
                copied_dir = Some(dst_dir);
            }
        }

        let created = self.create_profile(
            ProfileCreateInput {
                id: Some(new_id.clone()), custom_no: None,
                name: clean_opt_string(new_name).unwrap_or_else(|| format!("{} (Copy)", source.name)),
                group_name: source.group_name, tags: source.tags, notes: source.notes,
                proxy_id: source.proxy_id, proxy: source.proxy,
                platform_os: Some(fp.platform_os), fingerprint: Some(fp),
                webrtc_policy: Some(source.webrtc_policy), keep_open: false,
                block_agent_access: source.block_agent_access, close_cleanup: Some(source.close_cleanup),
                extensions: source.extensions, last_proxy_check: None,
            },
            chromium_major,
            host_cores,
        );
        let profile = match created {
            Ok(p) => p,
            Err(err) => {
                if let Some(dir) = copied_dir { let _ = std::fs::remove_dir_all(dir); }
                return Err(err);
            }
        };

        // Intentionally NEVER copy profile_credentials automatically on clone (including WithSessionData)
        // to avoid creating hidden unmanaged duplicates of vault passwords across profiles.
        Ok(profile)
    }

    pub fn set_keep_open(&self, id: &str, keep_open: bool) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        if require_profile_lenient(&conn, &self.vault, id)?.profile.trashed_at > 0 {
            return Err(StoreError::ProfileTrashed(id.to_owned()));
        }
        conn.execute("UPDATE profiles SET keep_open = ?2, updated_at = ?3 WHERE id = ?1", params![id, i64::from(keep_open), now_ms()])?;
        Ok(require_profile_lenient(&conn, &self.vault, id)?.profile)
    }

    pub fn list_keep_open_profiles(&self) -> Result<Vec<Profile>, StoreError> {
        self.list_profiles(&ProfileListFilter { keep_open_only: true, ..Default::default() })
    }

    pub fn save_proxy_check(&self, id: &str, result: &ProxyCheckResult) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        let mut existing = require_profile(&conn, &self.vault, id)?;
        let sanitized = prepare_proxy_check_for_storage(existing.last_proxy_check.as_ref(), result);
        let proxy_error = proxy_error_from_check(&sanitized);
        let fp_changed = check_geo_for_sync(&sanitized)
            .is_some_and(|geo| apply_geo_to_fingerprint(&mut existing.fingerprint, geo));
        if fp_changed {
            conn.execute(
                "UPDATE profiles SET
                    last_proxy_check_json = ?2, proxy_error = ?3, updated_at = ?4,
                    locale = ?5, timezone = ?6, fingerprint_json = ?7,
                    fp_expected_json = NULL, fp_observed_json = NULL, fp_verdict_json = NULL
                WHERE id = ?1",
                params![
                    id, serde_json::to_string(&sanitized)?, &proxy_error, now_ms(),
                    &existing.fingerprint.locale, &existing.fingerprint.timezone,
                    serde_json::to_string(&existing.fingerprint)?,
                ],
            )?;
        } else {
            conn.execute(
                "UPDATE profiles SET last_proxy_check_json = ?2, proxy_error = ?3, updated_at = ?4 WHERE id = ?1",
                params![id, serde_json::to_string(&sanitized)?, &proxy_error, now_ms()],
            )?;
        }
        require_profile(&conn, &self.vault, id)
    }

    /// Saves `result` (and updates/clears `proxy_error`) only if the profile's current proxy
    /// still matches `expected_proxy` by identity key under the store lock.
    pub fn save_proxy_check_if_matching(
        &self,
        profile_id: &str,
        expected_proxy: &ProxySpec,
        result: &ProxyCheckResult,
    ) -> Result<bool, StoreError> {
        let expected_key = proxy_identity_key(expected_proxy);
        let conn = self.lock()?;
        let Some(mut profile) = fetch_profile_by_id(&conn, &self.vault, profile_id)? else {
            return Ok(false);
        };
        if profile.trashed_at > 0 {
            return Ok(false);
        }
        if profile.proxy.as_ref().map(proxy_identity_key).as_deref() != Some(expected_key.as_str()) {
            return Ok(false);
        }
        let sanitized = prepare_proxy_check_for_storage(profile.last_proxy_check.as_ref(), result);
        let proxy_error = proxy_error_from_check(&sanitized);
        let fp_changed = check_geo_for_sync(&sanitized)
            .is_some_and(|geo| apply_geo_to_fingerprint(&mut profile.fingerprint, geo));
        if fp_changed {
            conn.execute(
                "UPDATE profiles SET
                    last_proxy_check_json = ?2, proxy_error = ?3, updated_at = ?4,
                    locale = ?5, timezone = ?6, fingerprint_json = ?7,
                    fp_expected_json = NULL, fp_observed_json = NULL, fp_verdict_json = NULL
                WHERE id = ?1",
                params![
                    profile_id, serde_json::to_string(&sanitized)?, &proxy_error, now_ms(),
                    &profile.fingerprint.locale, &profile.fingerprint.timezone,
                    serde_json::to_string(&profile.fingerprint)?,
                ],
            )?;
        } else {
            conn.execute(
                "UPDATE profiles SET last_proxy_check_json = ?2, proxy_error = ?3, updated_at = ?4 WHERE id = ?1",
                params![profile_id, serde_json::to_string(&sanitized)?, &proxy_error, now_ms()],
            )?;
        }
        Ok(true)
    }

    pub fn save_fingerprint_attestation(
        &self,
        id: &str,
        expected: Option<&ObservedFingerprint>,
        observed: Option<&ObservedFingerprint>,
        verdict: Option<&FingerprintVerdict>,
    ) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        require_profile(&conn, &self.vault, id)?;
        conn.execute(
            "UPDATE profiles SET fp_expected_json = ?2, fp_observed_json = ?3, fp_verdict_json = ?4, updated_at = ?5 WHERE id = ?1",
            params![id, to_json_opt(expected)?, to_json_opt(observed)?, to_json_opt(verdict)?, now_ms()],
        )?;
        require_profile(&conn, &self.vault, id)
    }

    // ========================================================================
    // Groups, Launches & Extensions
    // ========================================================================

    pub fn list_groups(&self) -> Result<Vec<GroupRecord>, StoreError> {
        let conn = self.lock()?;
        query_all(&conn, "SELECT name, parent_name, label, extension_defaults_json, created_at FROM groups ORDER BY created_at ASC, name ASC", [], row_to_group)
    }

    pub fn create_group(
        &self,
        name: &str,
        parent_name: Option<&str>,
        label: Option<&str>,
        extension_defaults: Vec<String>,
    ) -> Result<GroupRecord, StoreError> {
        let trimmed = require_non_empty(name, "group name")?;
        let clean_parent = clean_opt_string(parent_name.map(str::to_owned));
        if clean_parent.as_deref() == Some(trimmed.as_str()) {
            return Err(StoreError::InvalidInput("group cannot be its own parent".to_owned()));
        }
        let resolved_label = clean_opt_string(label.map(str::to_owned)).unwrap_or_else(|| trimmed.clone());
        let clean_exts = clean_string_list(extension_defaults);
        let now = now_ms();
        let conn = self.lock()?;
        if group_exists(&conn, &trimmed)? {
            return Err(StoreError::InvalidInput(format!("group '{trimmed}' already exists")));
        }
        if let Some(ref parent) = clean_parent {
            if !group_exists(&conn, parent)? {
                return Err(StoreError::NotFound(format!("parent group '{parent}'")));
            }
        }
        conn.execute(
            "INSERT INTO groups (name, parent_name, label, extension_defaults_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&trimmed, &clean_parent, &resolved_label, serde_json::to_string(&clean_exts)?, now],
        )?;
        Ok(GroupRecord { name: trimmed, parent_name: clean_parent, label: resolved_label, extension_defaults: clean_exts, created_at: now })
    }

    pub fn rename_group(&self, old_name: &str, new_name: &str, new_label: Option<&str>) -> Result<GroupRecord, StoreError> {
        let (old_t, new_t) = (old_name.trim(), require_non_empty(new_name, "new group name")?);
        let mut conn = self.lock()?;
        let existing: GroupRecord = conn
            .query_row("SELECT name, parent_name, label, extension_defaults_json, created_at FROM groups WHERE name = ?1", params![old_t], row_to_group)
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("group '{old_t}'")))?;
        if old_t != new_t && group_exists(&conn, &new_t)? {
            return Err(StoreError::InvalidInput(format!("group '{new_t}' already exists")));
        }
        let resolved_label = match new_label.map(str::trim).filter(|l| !l.is_empty()) {
            Some(l) => l.to_owned(),
            None if existing.label == old_t => new_t.clone(),
            None => existing.label.clone(),
        };
        let tx = conn.transaction()?;
        tx.execute("UPDATE groups SET name = ?2, label = ?3 WHERE name = ?1", params![old_t, &new_t, &resolved_label])?;
        if old_t != new_t {
            tx.execute("UPDATE groups SET parent_name = ?2 WHERE parent_name = ?1", params![old_t, &new_t])?;
            tx.execute("UPDATE profiles SET group_name = ?2 WHERE group_name = ?1", params![old_t, &new_t])?;
        }
        tx.commit()?;
        Ok(GroupRecord { name: new_t, label: resolved_label, ..existing })
    }

    pub fn delete_group(&self, name: &str) -> Result<(), StoreError> {
        let trimmed = name.trim();
        let mut conn = self.lock()?;
        if !group_exists(&conn, trimmed)? {
            return Err(StoreError::NotFound(format!("group '{trimmed}'")));
        }
        let children: i64 = conn.query_row("SELECT COUNT(*) FROM groups WHERE parent_name = ?1", params![trimmed], |r| r.get(0))?;
        if children > 0 {
            return Err(StoreError::GroupHasChildren(trimmed.to_owned()));
        }
        let tx = conn.transaction()?;
        tx.execute("UPDATE profiles SET group_name = '' WHERE group_name = ?1 AND trashed_at = 0", params![trimmed])?;
        tx.execute("DELETE FROM groups WHERE name = ?1", params![trimmed])?;
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_launch(&self, r: &LaunchRecord) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO launches (profile_id, pid, debug_port, relay_port, ws_url, started_at, binary_path, binary_sha256, user_data_dir, persona_digest, persona_json, headless)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(profile_id) DO UPDATE SET
                pid=excluded.pid, debug_port=excluded.debug_port, relay_port=excluded.relay_port,
                ws_url=excluded.ws_url, started_at=excluded.started_at, binary_path=excluded.binary_path,
                binary_sha256=excluded.binary_sha256, user_data_dir=excluded.user_data_dir,
                persona_digest=excluded.persona_digest, persona_json=excluded.persona_json, headless=excluded.headless",
            params![&r.profile_id, i64::from(r.pid), i64::from(r.debug_port), r.relay_port.map(i64::from), &r.ws_url, r.started_at, &r.binary_path, &r.binary_sha256, &r.user_data_dir, &r.persona_digest, &r.persona_json, i64::from(r.headless)],
        )?;
        Ok(())
    }

    pub fn get_launch(&self, profile_id: &str) -> Result<Option<LaunchRecord>, StoreError> {
        let sql = format!("SELECT {LAUNCH_COLS} FROM launches WHERE profile_id = ?1");
        self.lock()?.query_row(&sql, params![profile_id], row_to_launch).optional().map_err(StoreError::Sqlite)
    }

    pub fn list_launches(&self) -> Result<Vec<LaunchRecord>, StoreError> {
        let conn = self.lock()?;
        query_all(&conn, &format!("SELECT {LAUNCH_COLS} FROM launches ORDER BY started_at ASC"), [], row_to_launch)
    }

    pub fn delete_launch(&self, profile_id: &str) -> Result<(), StoreError> {
        self.lock()?.execute("DELETE FROM launches WHERE profile_id = ?1", params![profile_id])?;
        Ok(())
    }

    pub fn touch_last_open(&self, profile_id: &str) -> Result<i64, StoreError> {
        let now = now_ms();
        if self.lock()?.execute("UPDATE profiles SET last_open_at = ?2 WHERE id = ?1", params![profile_id, now])? == 0 {
            return Err(StoreError::NotFound(format!("profile '{profile_id}'")));
        }
        Ok(now)
    }

    pub fn list_extensions(&self) -> Result<Vec<ExtensionRecord>, StoreError> {
        let conn = self.lock()?;
        query_all(&conn, "SELECT id, name, extension_id, load_dir, source, created_at FROM extensions ORDER BY created_at ASC, id ASC", [], |r| {
            Ok(ExtensionRecord { id: r.get(0)?, name: r.get(1)?, extension_id: r.get(2)?, load_dir: r.get(3)?, source: r.get(4)?, created_at: r.get(5)? })
        })
    }

    pub fn upsert_extension(&self, ext: &ExtensionRecord) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO extensions (id, name, extension_id, load_dir, source, created_at) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, extension_id=excluded.extension_id, load_dir=excluded.load_dir, source=excluded.source",
            params![&ext.id, &ext.name, &ext.extension_id, &ext.load_dir, &ext.source, ext.created_at],
        )?;
        Ok(())
    }

    pub fn delete_extension(&self, id: &str) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let now = now_ms();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM extensions WHERE id = ?1", params![id])?;
        prune_extension_refs(&tx, "profiles", "id", "extensions_json", id, Some(now))?;
        prune_extension_refs(&tx, "groups", "name", "extension_defaults_json", id, None)?;
        tx.commit()?;
        Ok(())
    }

    // ========================================================================
    // Profile Credentials & Settings
    // ========================================================================

    pub fn list_credentials(&self, profile_id: &str) -> Result<Vec<CredentialSummary>, StoreError> {
        let conn = self.lock()?;
        query_all(
            &conn,
            "SELECT id, profile_id, label, origin_pattern, username, notes, created_at, updated_at FROM profile_credentials WHERE profile_id = ?1 ORDER BY created_at ASC, id ASC",
            params![profile_id],
            |r| Ok(CredentialSummary { id: r.get(0)?, profile_id: r.get(1)?, label: r.get(2)?, origin_pattern: r.get(3)?, username: r.get(4)?, notes: r.get(5)?, created_at: r.get(6)?, updated_at: r.get(7)? }),
        )
    }

    pub fn get_credential_secret(&self, credential_id: &str) -> Result<Option<CredentialRecord>, StoreError> {
        let conn = self.lock()?;
        fetch_credential_secret(&conn, &self.vault, credential_id)
    }

    pub fn create_credential(&self, profile_id: &str, input: CredentialCreateInput) -> Result<CredentialSummary, StoreError> {
        let label = require_non_empty(&input.label, "credential label")?;
        let origin_pattern = require_non_empty(&input.origin_pattern, "credential origin_pattern")?;
        validate_origin_pattern(&origin_pattern).map_err(StoreError::InvalidInput)?;
        let username = require_non_empty(&input.username, "credential username")?;
        if input.password.is_empty() {
            return Err(StoreError::InvalidInput("credential password must not be empty".to_owned()));
        }
        let enc_password = self.vault.encrypt(input.password.expose())?;
        let conn = self.lock()?;
        if require_profile_lenient(&conn, &self.vault, profile_id)?.profile.trashed_at > 0 {
            return Err(StoreError::ProfileTrashed(profile_id.to_owned()));
        }
        let (id, now) = (format!("c_{}", &Uuid::new_v4().simple().to_string()[..12]), now_ms());
        conn.execute(
            "INSERT INTO profile_credentials (id, profile_id, label, origin_pattern, username, password, notes, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?8)",
            params![&id, profile_id, &label, &origin_pattern, &username, &enc_password, &input.notes, now],
        )?;
        Ok(CredentialSummary { id, profile_id: profile_id.to_owned(), label, origin_pattern, username, notes: input.notes, created_at: now, updated_at: now })
    }

    pub fn update_credential(&self, credential_id: &str, input: CredentialUpdateInput) -> Result<CredentialSummary, StoreError> {
        let conn = self.lock()?;
        let mut ex = fetch_credential_secret(&conn, &self.vault, credential_id)?
            .ok_or_else(|| StoreError::NotFound(format!("credential '{credential_id}'")))?;
        if let Some(l) = input.label { ex.label = require_non_empty(&l, "credential label")?; }
        if let Some(o) = input.origin_pattern {
            let trimmed = require_non_empty(&o, "credential origin_pattern")?;
            validate_origin_pattern(&trimmed).map_err(StoreError::InvalidInput)?;
            ex.origin_pattern = trimmed;
        }
        if let Some(u) = input.username { ex.username = require_non_empty(&u, "credential username")?; }
        if let Some(pw) = input.password.filter(|p| !p.is_empty()) { ex.password = pw; }
        if let Some(n) = input.notes { ex.notes = n; }
        ex.updated_at = now_ms();
        let enc_password = self.vault.encrypt(ex.password.expose())?;
        conn.execute(
            "UPDATE profile_credentials SET label=?2, origin_pattern=?3, username=?4, password=?5, notes=?6, updated_at=?7 WHERE id=?1",
            params![&ex.id, &ex.label, &ex.origin_pattern, &ex.username, &enc_password, &ex.notes, ex.updated_at],
        )?;
        Ok(ex.to_summary())
    }

    pub fn delete_credential(&self, credential_id: &str) -> Result<bool, StoreError> {
        Ok(self.lock()?.execute("DELETE FROM profile_credentials WHERE id = ?1", params![credential_id])? > 0)
    }

    // ========================================================================
    // Shared Saved Proxies Library
    // ========================================================================

    pub fn list_saved_proxies(&self) -> Result<Vec<SavedProxyView>, StoreError> {
        let conn = self.lock()?;
        let rows = query_all(
            &conn,
            "SELECT
                sp.id, sp.name, sp.scheme, sp.host, sp.port, sp.username, sp.password,
                sp.note, sp.last_check_json, sp.created_at, sp.updated_at,
                (SELECT COUNT(*) FROM profiles p WHERE p.proxy_id = sp.id AND p.trashed_at = 0) AS usage_count
             FROM saved_proxies sp
             ORDER BY sp.created_at ASC, sp.id ASC",
            [],
            |r| {
                let raw_proxy = row_to_saved_proxy_raw(r)?;
                let usage_count = usize::try_from(r.get::<_, i64>(11)?).unwrap_or(0);
                Ok((raw_proxy, usage_count))
            },
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for (mut proxy, usage_count) in rows {
            if let Err(err) = decrypt_saved_proxy(&self.vault, &mut proxy) {
                tracing::warn!(
                    proxy_id = %proxy.id,
                    error = %err,
                    "failed to decrypt saved proxy password; returning degraded proxy"
                );
                mark_saved_proxy_unreadable(&mut proxy);
            }
            out.push(proxy.to_view(usage_count));
        }
        Ok(out)
    }

    pub fn get_saved_proxy(&self, id: &str) -> Result<Option<SavedProxy>, StoreError> {
        let conn = self.lock()?;
        fetch_saved_proxy_by_id(&conn, &self.vault, id)
    }

    pub fn get_saved_proxy_view(&self, id: &str) -> Result<Option<SavedProxyView>, StoreError> {
        let conn = self.lock()?;
        let Some(lsp) = fetch_saved_proxy_by_id_lenient(&conn, &self.vault, id)? else {
            return Ok(None);
        };
        let usage = saved_proxy_usage_count(&conn, &lsp.proxy.id)?;
        Ok(Some(lsp.proxy.to_view(usage)))
    }

    /// Reads revealable fields (`scheme`, `host`, `port`, `username`, `has_password`) of a saved proxy
    /// WITHOUT decrypting the password, so the edit modal can still open and replace an unreadable password.
    pub fn get_saved_proxy_reveal(&self, id: &str) -> Result<Option<SavedProxyReveal>, StoreError> {
        let conn = self.lock()?;
        let raw = conn
            .query_row(
                "SELECT id, name, scheme, host, port, username, password, note, last_check_json, created_at, updated_at
                 FROM saved_proxies WHERE id = ?1",
                params![id],
                row_to_saved_proxy_raw,
            )
            .optional()
            .map_err(StoreError::Sqlite)?;
        Ok(raw.map(|sp| sp.to_reveal()))
    }

    pub fn create_saved_proxy(&self, input: SavedProxyCreateInput) -> Result<SavedProxyView, StoreError> {
        let name = require_non_empty(&input.name, "saved proxy name")?;
        let host = require_non_empty(&input.spec.host, "proxy host")?;
        if input.spec.port == 0 {
            return Err(StoreError::InvalidInput("proxy port must be in 1..=65535".to_owned()));
        }
        let enc_password = if input.spec.password.is_empty() {
            String::new()
        } else {
            self.vault.encrypt(input.spec.password.expose())?
        };
        let id = format!("px_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let now = now_ms();
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO saved_proxies (
                id, name, scheme, host, port, username, password, note, last_check_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?9)",
            params![
                &id,
                &name,
                input.spec.scheme.as_str(),
                &host,
                i64::from(input.spec.port),
                &input.spec.username,
                &enc_password,
                &input.note,
                now,
            ],
        )?;
        let saved = fetch_saved_proxy_by_id(&conn, &self.vault, &id)?
            .ok_or_else(|| StoreError::NotFound(format!("saved proxy '{id}'")))?;
        Ok(saved.to_view(0))
    }

    pub fn update_saved_proxy(&self, id: &str, input: SavedProxyUpdateInput) -> Result<SavedProxyView, StoreError> {
        let conn = self.lock()?;
        let LenientSavedProxy {
            proxy: mut existing,
            secret_unreadable,
            raw_enc_password,
            raw_last_check_json,
        } = fetch_saved_proxy_by_id_lenient(&conn, &self.vault, id)?
            .ok_or_else(|| StoreError::NotFound(format!("saved proxy '{id}'")))?;
        let prev_key = proxy_identity_key(&existing.spec);

        if let Some(name) = input.name {
            existing.name = require_non_empty(&name, "saved proxy name")?;
        }
        if let Some(note) = input.note {
            existing.note = note;
        }
        let mut preserve_raw_password = secret_unreadable;
        if let Some(mut spec) = input.spec {
            spec.host = require_non_empty(&spec.host, "proxy host")?;
            if spec.port == 0 {
                return Err(StoreError::InvalidInput("proxy port must be in 1..=65535".to_owned()));
            }
            if spec.username.trim().is_empty() {
                spec.username.clear();
                spec.password = RedactedString::default();
                spec.has_password = false;
            } else {
                if spec.password.is_empty() && (input.keep_existing_password || spec.has_password) {
                    if secret_unreadable {
                        return Err(StoreError::Vault(VaultError::Crypto(
                            "Не удалось расшифровать прежний пароль прокси; введите новый пароль или очистите пароль".to_owned(),
                        )));
                    }
                    spec.password = existing.spec.password.clone();
                }
                spec.has_password = !spec.password.is_empty();
            }
            if secret_unreadable {
                existing.last_check = None;
            }
            existing.spec = spec;
            preserve_raw_password = false;
        }

        let new_key = proxy_identity_key(&existing.spec);
        if new_key != prev_key {
            existing.last_check = None;
        }
        existing.updated_at = now_ms();

        let enc_password = if preserve_raw_password {
            raw_enc_password
        } else if existing.spec.password.is_empty() {
            String::new()
        } else {
            self.vault.encrypt(existing.spec.password.expose())?
        };
        let persisted_last_check_json = if preserve_raw_password && new_key == prev_key {
            raw_last_check_json
        } else {
            to_json_opt(existing.last_check.as_ref())?
        };

        conn.execute(
            "UPDATE saved_proxies SET
                name = ?2, scheme = ?3, host = ?4, port = ?5, username = ?6,
                password = ?7, note = ?8, last_check_json = ?9, updated_at = ?10
             WHERE id = ?1",
            params![
                &existing.id,
                &existing.name,
                existing.spec.scheme.as_str(),
                &existing.spec.host,
                i64::from(existing.spec.port),
                &existing.spec.username,
                &enc_password,
                &existing.note,
                persisted_last_check_json,
                existing.updated_at,
            ],
        )?;
        let usage = saved_proxy_usage_count(&conn, &existing.id)?;
        Ok(existing.to_view(usage))
    }

    pub fn delete_saved_proxy(&self, id: &str) -> Result<DeleteSavedProxyResult, StoreError> {
        let mut conn = self.lock()?;
        let now = now_ms();
        let tx = conn.transaction()?;

        let affected_profiles: Vec<Profile> = {
            let sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles WHERE proxy_id = ?1");
            let mut stmt = tx.prepare(&sql)?;
            let rows = stmt.query_map(params![id], row_to_profile)?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row?);
            }
            list
        };

        let sys_tz = crate::locale::system_timezone();
        let sys_locale = crate::locale::locale_for_country_or_tz(None, Some(&sys_tz));
        let sys_languages = crate::locale::languages_for_locale(&sys_locale);

        for mut p in affected_profiles.iter().cloned() {
            if !p.fingerprint.timezone_manual {
                p.fingerprint.timezone = sys_tz.clone();
                p.fingerprint.locale = sys_locale.clone();
                p.fingerprint.languages = sys_languages.clone();
            }
            if !p.fingerprint.geolocation.as_ref().is_some_and(|g| g.manual) {
                p.fingerprint.geolocation = geolocation_for_timezone(p.fingerprint.seed, &p.fingerprint.timezone);
            }
            tx.execute(
                "UPDATE profiles SET
                    proxy_id = NULL,
                    last_proxy_check_json = NULL,
                    proxy_error = ?2,
                    locale = ?3,
                    timezone = ?4,
                    fingerprint_json = ?5,
                    fp_expected_json = NULL,
                    fp_observed_json = NULL,
                    fp_verdict_json = NULL,
                    updated_at = ?6
                 WHERE id = ?1",
                params![
                    &p.id,
                    DELETED_SAVED_PROXY_ERROR_MSG,
                    &p.fingerprint.locale,
                    &p.fingerprint.timezone,
                    serde_json::to_string(&p.fingerprint)?,
                    now,
                ],
            )?;
        }

        let affected = affected_profiles.len();
        let deleted = tx.execute("DELETE FROM saved_proxies WHERE id = ?1", params![id])? > 0;
        tx.commit()?;
        Ok(DeleteSavedProxyResult { deleted, affected_profiles: affected })
    }

    pub fn save_saved_proxy_check(&self, id: &str, result: &ProxyCheckResult) -> Result<SavedProxyView, StoreError> {
        let conn = self.lock()?;
        let mut existing = fetch_saved_proxy_by_id(&conn, &self.vault, id)?
            .ok_or_else(|| StoreError::NotFound(format!("saved proxy '{id}'")))?;
        let mut sanitized = prepare_proxy_check_for_storage(existing.last_check.as_ref(), result);
        redact_proxy_host_in_check(&mut sanitized, &existing.spec.host);
        let now = now_ms();
        conn.execute(
            "UPDATE saved_proxies SET last_check_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, serde_json::to_string(&sanitized)?, now],
        )?;
        existing.last_check = Some(sanitized);
        existing.updated_at = now;
        let usage = saved_proxy_usage_count(&conn, &existing.id)?;
        Ok(existing.to_view(usage))
    }

    /// Saves `result` for saved proxy `id` ONLY if its current `ProxySpec` still matches `expected_spec`
    /// (preventing stale background GeoIP checks from overwriting a newly edited proxy).
    pub fn save_saved_proxy_check_if_matching(
        &self,
        id: &str,
        expected_spec: &ProxySpec,
        result: &ProxyCheckResult,
    ) -> Result<Option<SavedProxyView>, StoreError> {
        let expected_key = proxy_identity_key(expected_spec);
        let conn = self.lock()?;
        let Some(mut existing) = fetch_saved_proxy_by_id(&conn, &self.vault, id)? else {
            return Ok(None);
        };
        if proxy_identity_key(&existing.spec) != expected_key {
            return Ok(None);
        }
        let mut sanitized = prepare_proxy_check_for_storage(existing.last_check.as_ref(), result);
        redact_proxy_host_in_check(&mut sanitized, &existing.spec.host);
        let now = now_ms();
        conn.execute(
            "UPDATE saved_proxies SET last_check_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, serde_json::to_string(&sanitized)?, now],
        )?;
        existing.last_check = Some(sanitized);
        existing.updated_at = now;
        let usage = saved_proxy_usage_count(&conn, &existing.id)?;
        Ok(Some(existing.to_view(usage)))
    }

    pub fn resolve_effective_proxy(&self, profile: &Profile) -> Result<Option<ProxySpec>, StoreError> {
        resolve_effective_proxy(self, profile)
    }

    pub fn get_settings(&self, default_data_dir: &str) -> Result<AppSettings, StoreError> {
        let conn = self.lock()?;
        read_settings_with_conn(&conn, default_data_dir)
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        self.update_settings(settings)
    }

    pub fn patch_settings(&self, default_data_dir: &str, patch: &AppSettingsPatch) -> Result<AppSettings, StoreError> {
        let mut conn = self.lock()?;
        let mut settings = read_settings_with_conn(&conn, default_data_dir)?;
        if let Some(theme) = patch.theme { settings.theme = theme; }
        if let Some(ref rt) = patch.active_runtime_id { settings.active_runtime_id = clean_opt_string(rt.clone()); }
        if let Some(ref cp) = patch.custom_chromium_path { settings.custom_chromium_path = clean_opt_string(cp.clone()); }
        if let Some(auto) = patch.auto_start_keep_open { settings.auto_start_keep_open = auto; }
        if let Some(webrtc) = patch.default_webrtc_policy { settings.default_webrtc_policy = webrtc; }
        if let Some(ref dd) = patch.data_dir { settings.data_dir = dd.clone(); }
        if let Some(ref dp) = patch.default_agent_profile_id {
            let normalized = clean_opt_string(dp.clone());
            if let Some(ref pid) = normalized {
                validate_default_agent_profile(&conn, &self.vault, pid)?;
            }
            settings.default_agent_profile_id = normalized;
        }
        if let Some(ref pacing) = patch.pacing {
            settings.pacing = normalize_pacing_config(pacing)?;
        }
        let tx = conn.transaction()?;
        set_setting_json(&tx, SETTINGS_KEY_APP, &settings)?;
        write_default_agent_profile_key(&tx, settings.default_agent_profile_id.as_deref())?;
        set_setting_json(&tx, SETTINGS_KEY_PACING, &settings.pacing)?;
        tx.commit()?;
        Ok(settings)
    }

    fn cleanup_orphaned_deleting_dirs(&self, profiles_root: &Path) {
        let Ok(entries) = std::fs::read_dir(profiles_root) else { return };
        let Ok(conn) = self.lock() else { return };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            let profile_id = if let Some((id, _)) = s.split_once(".deleting-") {
                id
            } else if let Some(id) = s.strip_suffix(".deleting") {
                id
            } else {
                continue;
            };
            if profile_id.is_empty()
                || !matches!(validate_profile_id(profile_id), Ok(()) | Err(ProfileIdError::ReservedId(_)))
            {
                continue;
            }
            let canonical_id: Option<String> = match conn
                .query_row(
                    "SELECT id FROM profiles WHERE LOWER(id) = LOWER(?1) ORDER BY rowid ASC LIMIT 1",
                    params![profile_id],
                    |r| r.get(0),
                )
                .optional()
            {
                Ok(id) => id,
                Err(err) => {
                    tracing::warn!(profile_id, error = %err, "skipping .deleting dir recovery due to DB error");
                    continue;
                }
            };
            if let Some(db_id) = canonical_id {
                if let Ok(orig_dir) = resolve_existing_profile_dir(profiles_root, &db_id) {
                    if std::fs::symlink_metadata(&orig_dir).is_err() {
                        if let Err(err) = std::fs::rename(entry.path(), &orig_dir) {
                            tracing::warn!(src = %entry.path().display(), dst = %orig_dir.display(), error = %err, "failed to restore interrupted purge dir");
                        } else {
                            tracing::warn!(profile_id = %db_id, dst = %orig_dir.display(), "restored profile directory after interrupted purge");
                        }
                    } else {
                        tracing::warn!(path = %entry.path().display(), profile_id = %db_id, "leaving .deleting dir intact because active profile directory also exists");
                    }
                }
            } else if let Err(err) = remove_path_any(&entry.path()) {
                tracing::warn!(path = %entry.path().display(), error = %err, "failed to clean orphaned .deleting dir");
            }
        }
    }

    pub fn update_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        let normalized_default = clean_opt_string(settings.default_agent_profile_id.clone());
        let normalized_pacing = normalize_pacing_config(&settings.pacing)?;
        let mut conn = self.lock()?;
        if let Some(ref pid) = normalized_default {
            validate_default_agent_profile(&conn, &self.vault, pid)?;
        }
        let mut normalized = settings.clone();
        normalized.default_agent_profile_id = normalized_default.clone();
        normalized.pacing = normalized_pacing;
        let tx = conn.transaction()?;
        set_setting_json(&tx, SETTINGS_KEY_APP, &normalized)?;
        write_default_agent_profile_key(&tx, normalized_default.as_deref())?;
        set_setting_json(&tx, SETTINGS_KEY_PACING, &normalized.pacing)?;
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_domain_pacing_rule(
        &self,
        data_dir: &str,
        domain: &str,
        mode: PacingMode,
        allow_weaken: bool,
    ) -> Result<PacingConfig, StoreError> {
        let norm = normalize_domain_pattern(domain).map_err(StoreError::InvalidInput)?;
        let mut conn = self.lock()?;
        let mut settings = read_settings_with_conn(&conn, data_dir)?;
        let mut pacing = normalize_pacing_config(&settings.pacing)?;
        if !allow_weaken {
            let probe_url = format!("https://{norm}/");
            let current_effective = pacing.effective_mode_for_url(Some(&probe_url), None);
            if mode < current_effective {
                return Err(StoreError::CannotWeakenPacingRule {
                    domain: norm,
                    existing: current_effective,
                    requested: mode,
                });
            }
        }
        if let Some(existing) = pacing.domain_rules.iter_mut().find(|r| r.domain == norm) {
            existing.mode = mode;
        } else {
            pacing.domain_rules.push(DomainPacingRule { domain: norm, mode });
        }
        settings.pacing = pacing.clone();
        let tx = conn.transaction()?;
        set_setting_json(&tx, SETTINGS_KEY_PACING, &pacing)?;
        if !sync_app_settings_if_present(&tx, |s| { if s.pacing != pacing { s.pacing = pacing.clone(); true } else { false } })? {
            set_setting_json(&tx, SETTINGS_KEY_APP, &settings)?;
        }
        tx.commit()?;
        Ok(pacing)
    }

    pub fn set_default_agent_profile_id(&self, profile_id: Option<&str>) -> Result<(), StoreError> {
        let normalized = clean_opt_string(profile_id.map(str::to_owned));
        let mut conn = self.lock()?;
        if let Some(ref id) = normalized {
            validate_default_agent_profile(&conn, &self.vault, id)?;
        }
        let tx = conn.transaction()?;
        write_default_agent_profile_key(&tx, normalized.as_deref())?;
        sync_app_settings_if_present(&tx, |s| {
            if s.default_agent_profile_id != normalized { s.default_agent_profile_id = normalized.clone(); true } else { false }
        })?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn force_block_agent_access_for_test(&self, profile_id: &str) {
        let conn = self.lock().unwrap();
        conn.execute("UPDATE profiles SET block_agent_access = 1 WHERE id = ?1", params![profile_id]).unwrap();
    }

    #[cfg(test)]
    pub(crate) fn insert_raw_profile_for_collision_test(&self, id: &str) {
        let fp = generate_fingerprint(id, crate::models::PlatformOs::MacOs, 136, 8, None, None);
        let conn = self.lock().unwrap();
        conn.execute(
            "INSERT INTO profiles (id, name, fingerprint_seed, platform_os, screen_width, screen_height, hardware_concurrency, locale, timezone, fingerprint_json, created_at, updated_at) VALUES (?1, 'Collision', ?2, 'macos', 1440, 900, 8, 'en-US', 'UTC', ?3, 1, 1)",
            params![id, i64::from(fp.seed), serde_json::to_string(&fp).unwrap()],
        ).unwrap();
    }
}

// ============================================================================
// Internal SQL & Filesystem Helpers
// ============================================================================

const PROFILE_SELECT_COLS: &str = "
    rowid, id, custom_no, name, group_name, tags_json, notes, proxy_json, proxy_error,
    last_proxy_check_json, fingerprint_json, fp_expected_json, fp_observed_json, fp_verdict_json,
    webrtc_policy, keep_open, close_cleanup_json, extensions_json, trashed_at, created_at,
    updated_at, last_open_at, block_agent_access, proxy_id
";

/// Resolves the effective `ProxySpec` for a profile: if `profile.proxy_id` is set,
/// loads the up-to-date proxy from `saved_proxies`; otherwise falls back to inline `profile.proxy`.
pub fn resolve_effective_proxy(store: &Store, profile: &Profile) -> Result<Option<ProxySpec>, StoreError> {
    if let Some(ref pid) = profile.proxy_id {
        let trimmed = pid.trim();
        if !trimmed.is_empty() {
            return match store.get_saved_proxy(trimmed)? {
                Some(saved) => Ok(Some(saved.spec)),
                None => Err(StoreError::NotFound(format!("saved proxy '{trimmed}'"))),
            };
        }
    }
    Ok(profile.proxy.clone())
}

const LAUNCH_COLS: &str = "
    profile_id, pid, debug_port, relay_port, ws_url, started_at,
    binary_path, binary_sha256, user_data_dir, persona_digest, persona_json, headless
";

fn ensure_column(conn: &Connection, table: &str, column: &str, spec: &str) -> Result<(), StoreError> {
    let cols = query_all(conn, &format!("PRAGMA table_info({table})"), [], |r| r.get::<_, String>(1))?;
    if !cols.iter().any(|c| c == column) {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {spec}"), [])?;
    }
    Ok(())
}

fn query_all<T, P: Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let out = stmt.query_map(params, map)?.collect::<Result<Vec<_>, _>>()?;
    Ok(out)
}

fn get_setting_json<T: DeserializeOwned>(conn: &Connection, key: &str) -> Result<Option<T>, StoreError> {
    let raw: Option<String> = conn
        .query_row("SELECT value_json FROM settings WHERE key = ?1", params![key], |r| r.get(0))
        .optional()?;
    raw.map(|j| serde_json::from_str(&j)).transpose().map_err(StoreError::Json)
}

fn set_setting_json<T: Serialize>(conn: &Connection, key: &str, value: &T) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO settings (key, value_json) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        params![key, serde_json::to_string(value)?],
    )?;
    Ok(())
}

/// Loads `app_settings` if present, applies `mutate`, and persists if changed. Returns whether a row existed.
fn sync_app_settings_if_present(conn: &Connection, mutate: impl FnOnce(&mut AppSettings) -> bool) -> Result<bool, StoreError> {
    let Some(mut stored) = get_setting_json::<AppSettings>(conn, SETTINGS_KEY_APP)? else { return Ok(false) };
    if mutate(&mut stored) {
        set_setting_json(conn, SETTINGS_KEY_APP, &stored)?;
    }
    Ok(true)
}

fn to_json_opt<T: Serialize>(opt: Option<&T>) -> Result<Option<String>, StoreError> {
    opt.map(serde_json::to_string).transpose().map_err(StoreError::Json)
}

fn serialize_proxy_encrypted(vault: &Vault, proxy: Option<&ProxySpec>) -> Result<Option<String>, StoreError> {
    let Some(px) = proxy else { return Ok(None) };
    let mut stored = px.clone();
    stored.has_password = !stored.password.is_empty() || stored.has_password;
    if !stored.password.is_empty() {
        stored.password = RedactedString::new(vault.encrypt(stored.password.expose())?);
    }
    Ok(Some(serde_json::to_string(&stored)?))
}

fn decrypt_profile_proxy(vault: &Vault, profile: &mut Profile) -> Result<(), StoreError> {
    if let Some(ref mut px) = profile.proxy {
        if Vault::is_encrypted(px.password.expose()) {
            let plain = vault.decrypt(px.password.expose())?;
            px.password = RedactedString::new(plain);
        }
        px.has_password = !px.password.is_empty() || px.has_password;
    }
    Ok(())
}

fn sanitize_proxy_check_for_storage(check: &ProxyCheckResult) -> ProxyCheckResult {
    let mut sanitized = check.clone();
    sanitized.direct_ip = None;
    sanitized
}

fn normalized_country_code(check: &ProxyCheckResult) -> Option<String> {
    check
        .geo
        .as_ref()
        .and_then(|g| g.country_code.as_deref())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
}

fn prepare_proxy_check_for_storage(
    prev: Option<&ProxyCheckResult>,
    next: &ProxyCheckResult,
) -> ProxyCheckResult {
    let mut sanitized = sanitize_proxy_check_for_storage(next);
    let prev_last_cc = prev.and_then(|p| {
        p.last_known_country_code
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .or_else(|| normalized_country_code(p))
    });
    let next_cc = normalized_country_code(&sanitized);
    match next_cc {
        Some(new_cc) => {
            sanitized.region_changed_from = match prev_last_cc {
                Some(old_cc) if old_cc != new_cc => Some(old_cc),
                _ => None,
            };
            sanitized.last_known_country_code = Some(new_cc);
        }
        None => {
            sanitized.region_changed_from = None;
            sanitized.last_known_country_code = prev_last_cc;
        }
    }
    sanitized
}

fn migrate_plaintext_secrets(conn: &mut Connection, vault: &Vault) -> Result<(), StoreError> {
    let cred_rows: Vec<(String, String)> = query_all(
        conn,
        "SELECT id, password FROM profile_credentials",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let proxy_rows: Vec<(String, String)> = query_all(
        conn,
        "SELECT id, proxy_json FROM profiles WHERE proxy_json IS NOT NULL",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let saved_proxy_rows: Vec<(String, String)> = query_all(
        conn,
        "SELECT id, password FROM saved_proxies WHERE password != ''",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let mut cred_updates: Vec<(String, String)> = Vec::new();
    for (id, raw_pw) in cred_rows {
        if !raw_pw.is_empty() && !Vault::is_encrypted(&raw_pw) {
            cred_updates.push((id, vault.encrypt(&raw_pw)?));
        }
    }

    let mut proxy_updates: Vec<(String, String)> = Vec::new();
    for (id, raw_json) in proxy_rows {
        let Ok(mut spec) = serde_json::from_str::<ProxySpec>(&raw_json) else { continue };
        let pw = spec.password.expose();
        if !pw.is_empty() && !Vault::is_encrypted(pw) {
            spec.has_password = true;
            spec.password = RedactedString::new(vault.encrypt(pw)?);
            proxy_updates.push((id, serde_json::to_string(&spec)?));
        }
    }

    let mut saved_proxy_updates: Vec<(String, String)> = Vec::new();
    for (id, raw_pw) in saved_proxy_rows {
        if !raw_pw.is_empty() && !Vault::is_encrypted(&raw_pw) {
            saved_proxy_updates.push((id, vault.encrypt(&raw_pw)?));
        }
    }

    if cred_updates.is_empty() && proxy_updates.is_empty() && saved_proxy_updates.is_empty() {
        return Ok(());
    }

    let tx = conn.transaction()?;
    for (id, enc_pw) in cred_updates {
        tx.execute("UPDATE profile_credentials SET password = ?2 WHERE id = ?1", params![&id, &enc_pw])?;
    }
    for (id, enc_json) in proxy_updates {
        tx.execute("UPDATE profiles SET proxy_json = ?2 WHERE id = ?1", params![&id, &enc_json])?;
    }
    for (id, enc_pw) in saved_proxy_updates {
        tx.execute("UPDATE saved_proxies SET password = ?2 WHERE id = ?1", params![&id, &enc_pw])?;
    }
    tx.commit()?;
    Ok(())
}

fn fetch_profile_by_id(conn: &Connection, vault: &Vault, id: &str) -> Result<Option<Profile>, StoreError> {
    let mut opt = conn
        .query_row(&format!("SELECT {PROFILE_SELECT_COLS} FROM profiles WHERE id = ?1"), params![id], row_to_profile)
        .optional()
        .map_err(StoreError::Sqlite)?;
    if let Some(ref mut p) = opt {
        decrypt_profile_proxy(vault, p)?;
    }
    Ok(opt)
}

struct LenientProfile {
    profile: Profile,
    secret_unreadable: bool,
    raw_proxy_json: Option<String>,
    raw_proxy_error: Option<String>,
}

fn fetch_profile_by_id_lenient(
    conn: &Connection,
    vault: &Vault,
    id: &str,
) -> Result<Option<LenientProfile>, StoreError> {
    let raw = conn
        .query_row(
            &format!("SELECT {PROFILE_SELECT_COLS} FROM profiles WHERE id = ?1"),
            params![id],
            |row| {
                Ok((
                    row_to_profile(row)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            },
        )
        .optional()
        .map_err(StoreError::Sqlite)?;
    let Some((mut p, raw_proxy_json, raw_proxy_error)) = raw else {
        return Ok(None);
    };
    let secret_unreadable = match decrypt_profile_proxy(vault, &mut p) {
        Ok(()) => false,
        Err(StoreError::Vault(err)) => {
            tracing::warn!(
                profile_id = %p.id,
                error = %err,
                "failed to decrypt profile proxy password; returning degraded profile"
            );
            if let Some(ref mut px) = p.proxy {
                px.password = RedactedString::default();
                px.has_password = false;
            }
            p.proxy_error = Some(DECRYPT_PASSWORD_ERROR_MSG.to_owned());
            true
        }
        Err(err) => return Err(err),
    };
    Ok(Some(LenientProfile {
        profile: p,
        secret_unreadable,
        raw_proxy_json,
        raw_proxy_error,
    }))
}

fn require_profile(conn: &Connection, vault: &Vault, id: &str) -> Result<Profile, StoreError> {
    fetch_profile_by_id(conn, vault, id)?.ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
}

fn require_profile_lenient(
    conn: &Connection,
    vault: &Vault,
    id: &str,
) -> Result<LenientProfile, StoreError> {
    fetch_profile_by_id_lenient(conn, vault, id)?.ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
}

fn row_to_profile(row: &Row<'_>) -> rusqlite::Result<Profile> {
    Ok(Profile {
        serial: row.get(0)?, id: row.get(1)?, custom_no: row.get(2)?, name: row.get(3)?,
        group_name: row.get(4)?, tags: parse_json_col(&row.get::<_, String>(5)?, 5)?,
        notes: row.get(6)?, proxy_id: row.get(23)?, proxy: parse_opt_json_col(row.get(7)?, 7)?, proxy_error: row.get(8)?,
        last_proxy_check: parse_opt_json_col(row.get(9)?, 9)?,
        fingerprint: parse_json_col(&row.get::<_, String>(10)?, 10)?,
        fp_expected: parse_opt_json_col(row.get(11)?, 11)?,
        fp_observed: parse_opt_json_col(row.get(12)?, 12)?,
        fp_verdict: parse_opt_json_col(row.get(13)?, 13)?,
        webrtc_policy: deserialize_webrtc_policy(&row.get::<_, String>(14)?),
        keep_open: row.get::<_, i64>(15)? != 0,
        close_cleanup: parse_json_col(&row.get::<_, String>(16)?, 16)?,
        extensions: parse_json_col(&row.get::<_, String>(17)?, 17)?,
        trashed_at: row.get(18)?, created_at: row.get(19)?, updated_at: row.get(20)?,
        last_open_at: row.get(21)?, block_agent_access: row.get::<_, i64>(22)? != 0,
    })
}

fn parse_proxy_scheme_col(raw: &str, col_idx: usize) -> rusqlite::Result<ProxyScheme> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "http" => Ok(ProxyScheme::Http),
        "https" => Ok(ProxyScheme::Https),
        "socks5" => Ok(ProxyScheme::Socks5),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            col_idx,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown proxy scheme '{other}'"),
            )),
        )),
    }
}

fn row_to_saved_proxy_raw(row: &Row<'_>) -> rusqlite::Result<SavedProxy> {
    let scheme_raw: String = row.get(2)?;
    let scheme = parse_proxy_scheme_col(&scheme_raw, 2)?;
    let port_i64: i64 = row.get(4)?;
    let port = u16::try_from(port_i64).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Integer, Box::new(err))
    })?;
    let raw_pw: String = row.get(6)?;
    let has_password = !raw_pw.is_empty();
    Ok(SavedProxy {
        id: row.get(0)?,
        name: row.get(1)?,
        spec: ProxySpec {
            scheme,
            host: row.get(3)?,
            port,
            username: row.get(5)?,
            password: RedactedString::new(raw_pw),
            has_password,
        },
        note: row.get(7)?,
        last_check: parse_opt_json_col(row.get(8)?, 8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

fn decrypt_saved_proxy(vault: &Vault, proxy: &mut SavedProxy) -> Result<(), StoreError> {
    let raw = proxy.spec.password.expose();
    if !raw.is_empty() {
        let plain = if Vault::is_encrypted(raw) {
            vault.decrypt(raw)?
        } else {
            raw.to_owned()
        };
        proxy.spec.password = RedactedString::new(plain);
    }
    proxy.spec.has_password = !proxy.spec.password.is_empty();
    Ok(())
}

fn mark_saved_proxy_unreadable(proxy: &mut SavedProxy) {
    proxy.spec.password = RedactedString::default();
    proxy.spec.has_password = false;
    if let Some(ref mut chk) = proxy.last_check {
        chk.status = ProxyStatus::Failed;
        chk.failure_reason = Some(crate::models::ProxyFailureReason::AuthenticationFailed);
        chk.diagnostic_message = DECRYPT_PASSWORD_ERROR_MSG.to_owned();
    } else {
        proxy.last_check = Some(ProxyCheckResult {
            status: ProxyStatus::Failed,
            failure_reason: Some(crate::models::ProxyFailureReason::AuthenticationFailed),
            diagnostic_message: DECRYPT_PASSWORD_ERROR_MSG.to_owned(),
            exit_ip: None,
            direct_ip: None,
            rotating: false,
            latency_ms: None,
            geo: None,
            attempts: Vec::new(),
            checked_at: 0,
            udp_supported: None,
            region_changed_from: None,
            last_known_country_code: None,
        });
    }
}

fn fetch_saved_proxy_by_id(conn: &Connection, vault: &Vault, id: &str) -> Result<Option<SavedProxy>, StoreError> {
    let mut opt = conn
        .query_row(
            "SELECT id, name, scheme, host, port, username, password, note, last_check_json, created_at, updated_at
             FROM saved_proxies WHERE id = ?1",
            params![id],
            row_to_saved_proxy_raw,
        )
        .optional()
        .map_err(StoreError::Sqlite)?;
    if let Some(ref mut sp) = opt {
        decrypt_saved_proxy(vault, sp)?;
    }
    Ok(opt)
}

struct LenientSavedProxy {
    proxy: SavedProxy,
    secret_unreadable: bool,
    raw_enc_password: String,
    raw_last_check_json: Option<String>,
}

fn fetch_saved_proxy_by_id_lenient(
    conn: &Connection,
    vault: &Vault,
    id: &str,
) -> Result<Option<LenientSavedProxy>, StoreError> {
    let raw = conn
        .query_row(
            "SELECT id, name, scheme, host, port, username, password, note, last_check_json, created_at, updated_at
             FROM saved_proxies WHERE id = ?1",
            params![id],
            |row| Ok((row_to_saved_proxy_raw(row)?, row.get::<_, Option<String>>(8)?)),
        )
        .optional()
        .map_err(StoreError::Sqlite)?;
    let Some((mut sp, raw_last_check_json)) = raw else {
        return Ok(None);
    };
    let raw_enc_password = sp.spec.password.expose().to_owned();
    let secret_unreadable = match decrypt_saved_proxy(vault, &mut sp) {
        Ok(()) => false,
        Err(StoreError::Vault(err)) => {
            tracing::warn!(
                proxy_id = %sp.id,
                error = %err,
                "failed to decrypt saved proxy password; returning degraded proxy"
            );
            mark_saved_proxy_unreadable(&mut sp);
            true
        }
        Err(err) => return Err(err),
    };
    Ok(Some(LenientSavedProxy {
        proxy: sp,
        secret_unreadable,
        raw_enc_password,
        raw_last_check_json,
    }))
}

fn ensure_saved_proxy_exists(conn: &Connection, id: &str) -> Result<(), StoreError> {
    let exists = conn
        .query_row("SELECT 1 FROM saved_proxies WHERE id = ?1", params![id], |_| Ok(()))
        .optional()?
        .is_some();
    if !exists {
        return Err(StoreError::NotFound(format!("saved proxy '{id}'")));
    }
    Ok(())
}

fn saved_proxy_usage_count(conn: &Connection, id: &str) -> Result<usize, StoreError> {
    let cnt: i64 = conn.query_row(
        "SELECT COUNT(*) FROM profiles WHERE proxy_id = ?1 AND trashed_at = 0",
        params![id],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(cnt).unwrap_or(0))
}

fn fetch_credential_secret(conn: &Connection, vault: &Vault, id: &str) -> Result<Option<CredentialRecord>, StoreError> {
    let row = conn.query_row(
        "SELECT id, profile_id, label, origin_pattern, username, password, notes, created_at, updated_at FROM profile_credentials WHERE id = ?1",
        params![id],
        |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?,
            r.get::<_, String>(4)?, r.get::<_, String>(5)?,
            r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, i64>(8)?,
        )),
    )
    .optional()
    .map_err(StoreError::Sqlite)?;
    let Some((id, profile_id, label, origin_pattern, username, raw_pw, notes, created_at, updated_at)) = row else {
        return Ok(None);
    };
    let plain_pw = if raw_pw.is_empty() {
        String::new()
    } else {
        vault.decrypt(&raw_pw)?
    };
    Ok(Some(CredentialRecord {
        id, profile_id, label, origin_pattern, username,
        password: RedactedString::new(plain_pw),
        notes, created_at, updated_at,
    }))
}

fn read_settings_with_conn(conn: &Connection, default_data_dir: &str) -> Result<AppSettings, StoreError> {
    let mut settings = get_setting_json::<AppSettings>(conn, SETTINGS_KEY_APP)?.unwrap_or_default();
    if let Some(explicit_default) = get_setting_json::<Option<String>>(conn, SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID)? {
        settings.default_agent_profile_id = clean_opt_string(explicit_default);
    } else {
        settings.default_agent_profile_id = clean_opt_string(settings.default_agent_profile_id);
    }
    if let Some(pacing) = get_setting_json::<PacingConfig>(conn, SETTINGS_KEY_PACING)? {
        settings.pacing = pacing;
    }
    if settings.data_dir.trim().is_empty() {
        settings.data_dir = default_data_dir.to_owned();
    }
    Ok(settings)
}

fn normalize_pacing_config(config: &PacingConfig) -> Result<PacingConfig, StoreError> {
    let mut rules: Vec<DomainPacingRule> = Vec::with_capacity(config.domain_rules.len());
    for rule in &config.domain_rules {
        let domain = normalize_domain_pattern(&rule.domain).map_err(StoreError::InvalidInput)?;
        if let Some(ex) = rules.iter_mut().find(|r| r.domain == domain) {
            ex.mode = rule.mode;
        } else {
            rules.push(DomainPacingRule { domain, mode: rule.mode });
        }
    }
    Ok(PacingConfig { default_mode: config.default_mode, domain_rules: rules })
}

fn validate_default_agent_profile(conn: &Connection, vault: &Vault, profile_id: &str) -> Result<(), StoreError> {
    let p = fetch_profile_by_id(conn, vault, profile_id)?
        .ok_or_else(|| StoreError::InvalidInput(format!("default agent profile '{profile_id}' does not exist")))?;
    if p.trashed_at > 0 {
        return Err(StoreError::InvalidInput(format!("default agent profile '{profile_id}' is in trash")));
    }
    if p.block_agent_access {
        return Err(StoreError::InvalidInput(format!("default agent profile '{profile_id}' has agent access blocked")));
    }
    Ok(())
}

fn write_default_agent_profile_key(conn: &Connection, profile_id: Option<&str>) -> Result<(), StoreError> {
    match profile_id {
        Some(id) => set_setting_json(conn, SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID, &id),
        None => { conn.execute("DELETE FROM settings WHERE key = ?1", params![SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID])?; Ok(()) }
    }
}

fn clear_default_agent_profile_if_matches(conn: &Connection, profile_id: &str) -> Result<(), StoreError> {
    if matches!(get_setting_json::<Option<String>>(conn, SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID)?, Some(Some(ref cur)) if cur.trim() == profile_id) {
        write_default_agent_profile_key(conn, None)?;
    }
    sync_app_settings_if_present(conn, |s| {
        if s.default_agent_profile_id.as_deref() == Some(profile_id) { s.default_agent_profile_id = None; true } else { false }
    })?;
    Ok(())
}

fn ensure_extensions_exist(conn: &Connection, ext_ids: &[String]) -> Result<(), StoreError> {
    for ext_id in ext_ids {
        let exists = conn
            .query_row("SELECT 1 FROM extensions WHERE id = ?1", params![ext_id], |_| Ok(()))
            .optional()?
            .is_some();
        if !exists {
            return Err(StoreError::InvalidInput(format!("extension '{ext_id}' does not exist")));
        }
    }
    Ok(())
}

fn prune_extension_refs(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    key_col: &str,
    json_col: &str,
    ext_id: &str,
    updated_at: Option<i64>,
) -> Result<(), StoreError> {
    let pairs = query_all(tx, &format!("SELECT {key_col}, {json_col} FROM {table}"), [], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for (key, raw_json) in pairs {
        let mut exts: Vec<String> = serde_json::from_str(&raw_json)?;
        let before = exts.len();
        exts.retain(|e| e != ext_id);
        if exts.len() != before {
            let updated = serde_json::to_string(&exts)?;
            if let Some(ts) = updated_at {
                tx.execute(&format!("UPDATE {table} SET {json_col} = ?2, updated_at = ?3 WHERE {key_col} = ?1"), params![&key, &updated, ts])?;
            } else {
                tx.execute(&format!("UPDATE {table} SET {json_col} = ?2 WHERE {key_col} = ?1"), params![&key, &updated])?;
            }
        }
    }
    Ok(())
}

fn group_exists(conn: &Connection, name: &str) -> Result<bool, StoreError> {
    Ok(conn.query_row("SELECT 1 FROM groups WHERE name = ?1", params![name], |_| Ok(())).optional()?.is_some())
}

fn ensure_group_exists(conn: &Connection, name: &str, now: i64) -> Result<(), StoreError> {
    conn.execute("INSERT OR IGNORE INTO groups (name, parent_name, label, extension_defaults_json, created_at) VALUES (?1, NULL, ?1, '[]', ?2)", params![name, now])?;
    Ok(())
}

fn row_to_group(row: &Row<'_>) -> rusqlite::Result<GroupRecord> {
    Ok(GroupRecord {
        name: row.get(0)?, parent_name: row.get(1)?, label: row.get(2)?,
        extension_defaults: parse_json_col(&row.get::<_, String>(3)?, 3)?, created_at: row.get(4)?,
    })
}

fn row_to_launch(row: &Row<'_>) -> rusqlite::Result<LaunchRecord> {
    Ok(LaunchRecord {
        profile_id: row.get(0)?,
        pid: u32::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
        debug_port: u16::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
        relay_port: row.get::<_, Option<i64>>(3)?.and_then(|v| u16::try_from(v).ok()),
        ws_url: row.get(4)?, started_at: row.get(5)?, binary_path: row.get(6)?,
        binary_sha256: row.get(7)?, user_data_dir: row.get(8)?, persona_digest: row.get(9)?,
        persona_json: row.get(10)?, headless: row.get::<_, i64>(11)? != 0,
    })
}

fn parse_json_col<T: DeserializeOwned>(raw: &str, col_idx: usize) -> rusqlite::Result<T> {
    serde_json::from_str(raw)
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(col_idx, rusqlite::types::Type::Text, Box::new(err)))
}

fn parse_opt_json_col<T: DeserializeOwned>(raw: Option<String>, col_idx: usize) -> rusqlite::Result<Option<T>> {
    raw.as_deref().map(|s| parse_json_col(s, col_idx)).transpose()
}

fn copy_profile_dir_excluding(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| CLONE_EXCLUDED_NAMES.contains(&s)) {
            continue;
        }
        let ft = entry.file_type()?; // lstat: never follows symlinks
        let dst_path = dst.join(&name);
        if ft.is_dir() {
            copy_profile_dir_excluding(&entry.path(), &dst_path)?;
        } else if ft.is_file() {
            std::fs::copy(entry.path(), &dst_path)?;
        }
    }
    Ok(())
}

fn remove_path_any(path: &Path) -> Result<(), std::io::Error> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_purged_dir_with_retries(path: PathBuf) {
    remove_purged_dir_with_retries_custom(
        path,
        3,
        std::time::Duration::from_millis(150),
        5,
        std::time::Duration::from_secs(2),
        remove_path_any,
    );
}

fn remove_purged_dir_with_retries_custom<F>(
    path: PathBuf,
    sync_attempts: usize,
    sync_delay: std::time::Duration,
    bg_attempts: usize,
    bg_delay: std::time::Duration,
    remover: F,
) where
    F: Fn(&Path) -> Result<(), std::io::Error> + Send + 'static,
{
    let mut last_err = None;
    for attempt in 0..sync_attempts.max(1) {
        match remover(&path) {
            Ok(()) => return,
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < sync_attempts {
                    std::thread::sleep(sync_delay);
                }
            }
        }
    }
    if let Some(err) = last_err {
        eprintln!("[antidebrowser] warning: failed to remove purged profile dir '{}': {err}", path.display());
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed to remove purged profile directory after DB commit; scheduling background retries"
        );
    }
    if bg_attempts == 0 {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("purge-dir-retry".into())
        .spawn(move || {
            for attempt in 0..bg_attempts {
                std::thread::sleep(bg_delay);
                match remover(&path) {
                    Ok(()) => return,
                    Err(err) if attempt + 1 == bg_attempts => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "purged profile directory remained locked after background retries"
                        );
                    }
                    Err(_) => {}
                }
            }
        });
}

fn proxy_error_from_check(result: &ProxyCheckResult) -> Option<String> {
    if result.status == ProxyStatus::Failed
        && crate::models::is_fatal_proxy_failure(result.failure_reason)
    {
        let msg = result.diagnostic_message.trim();
        if !msg.is_empty() {
            Some(msg.to_owned())
        } else {
            Some(
                result
                    .failure_reason
                    .map_or_else(|| "Ошибка проверки прокси".to_owned(), |r| r.user_message_ru().to_owned()),
            )
        }
    } else {
        None
    }
}

fn conflicting_profile_ids_with_conn(conn: &Connection, id: &str) -> Result<Vec<String>, StoreError> {
    query_all(
        conn,
        "SELECT id FROM profiles WHERE LOWER(id) = LOWER(?1) AND id != ?1 ORDER BY rowid ASC",
        params![id],
        |r| r.get::<_, String>(0),
    )
}

fn find_case_insensitive_id_collisions_with_conn(conn: &Connection) -> Result<Vec<Vec<String>>, StoreError> {
    let lowers = query_all(
        conn,
        "SELECT LOWER(id) FROM profiles GROUP BY LOWER(id) HAVING COUNT(*) > 1 ORDER BY LOWER(id) ASC",
        [],
        |r| r.get::<_, String>(0),
    )?;
    let mut groups = Vec::with_capacity(lowers.len());
    for lower in lowers {
        let ids = query_all(
            conn,
            "SELECT id FROM profiles WHERE LOWER(id) = ?1 ORDER BY rowid ASC",
            params![lower],
            |r| r.get::<_, String>(0),
        )?;
        if ids.len() > 1 {
            groups.push(ids);
        }
    }
    Ok(groups)
}

fn enforce_dir_mode_0700(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir();
        if dir == Path::new("/tmp") || dir == Path::new("/private/tmp") || dir == tmp.as_path() {
            return Ok(());
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn precreate_file_mode_0600(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn enforce_sqlite_permissions(db_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(db_path, mode.clone())?;
        let raw = db_path.as_os_str();
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = raw.to_os_string();
            sidecar.push(suffix);
            let p = Path::new(&sidecar);
            if std::fs::symlink_metadata(p).is_ok() {
                std::fs::set_permissions(p, mode.clone())?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
    Ok(())
}

fn enforce_windows_owner_dacl(path: &Path, is_dir: bool) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let Ok(user) = std::env::var("USERNAME") else { return };
        let user = user.trim();
        if user.is_empty() {
            return;
        }
        let principal = match std::env::var("USERDOMAIN") {
            Ok(dom) if !dom.trim().is_empty() => format!("{}\\{user}", dom.trim()),
            _ => user.to_owned(),
        };
        let grant = if is_dir {
            format!("{principal}:(OI)(CI)F")
        } else {
            format!("{principal}:F")
        };
        let res = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if let Err(err) = res {
            tracing::debug!(path = %path.display(), error = %err, "best-effort icacls DACL tightening failed");
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (path, is_dir);
}

fn enforce_windows_sqlite_dacls(db_path: &Path) {
    enforce_windows_owner_dacl(db_path, false);
    let raw = db_path.as_os_str();
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = raw.to_os_string();
        sidecar.push(suffix);
        let p = Path::new(&sidecar);
        if std::fs::symlink_metadata(p).is_ok() {
            enforce_windows_owner_dacl(p, false);
        }
    }
}

fn serialize_webrtc_policy(policy: WebRtcPolicy) -> Result<String, StoreError> {
    Ok(serde_json::to_string(&policy)?.trim_matches('"').to_owned())
}

fn deserialize_webrtc_policy(raw: &str) -> WebRtcPolicy {
    match raw {
        "default_public_interface_only" => WebRtcPolicy::DefaultPublicInterfaceOnly,
        "disabled" => WebRtcPolicy::Disabled,
        _ => WebRtcPolicy::DisableNonProxiedUdp,
    }
}

fn require_non_empty(val: &str, label: &str) -> Result<String, StoreError> {
    let trimmed = val.trim();
    if trimmed.is_empty() { Err(StoreError::InvalidInput(format!("{label} must not be empty"))) } else { Ok(trimmed.to_owned()) }
}

fn clean_opt_string(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn clean_string_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let t = item.trim();
        if !t.is_empty() && !out.iter().any(|e| e == t) {
            out.push(t.to_owned());
        }
    }
    out
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CloseCleanupPolicy, PlatformOs, ProxyScheme, ProxySpec, ProxyStatus, ThemePreference};
    use std::path::PathBuf;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("antidebrowser-{prefix}-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    fn mk_profile(store: &Store, name: &str) -> Profile {
        store.create_profile(ProfileCreateInput { name: name.into(), ..Default::default() }, 136, 8).unwrap()
    }
    fn sample_proxy() -> ProxySpec {
        ProxySpec { scheme: ProxyScheme::Socks5, host: "de-proxy.example.com".into(), port: 1080, username: "user1".into(), password: RedactedString::new("pass1"), has_password: true }
    }
    fn sample_check(exit_ip: &str) -> ProxyCheckResult {
        ProxyCheckResult { status: ProxyStatus::Working, failure_reason: None, diagnostic_message: "OK".into(), exit_ip: Some(exit_ip.into()), direct_ip: None, rotating: false, latency_ms: Some(70), geo: None, attempts: vec![], checked_at: 1_700_000_000_000, udp_supported: None, region_changed_from: None, last_known_country_code: None }
    }

    #[test]
    fn send_sync_wal_reopen_and_legacy_migrations() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Store>();

        let tmp = TempDirGuard::new("store-wal");
        let db_path = tmp.path().join("nested/antidebrowser.sqlite");
        {
            let store = Store::open(&db_path).unwrap();
            let mode: String = store.lock().unwrap().query_row("PRAGMA journal_mode;", [], |r| r.get(0)).unwrap();
            assert_eq!(mode.to_lowercase(), "wal");
            store.create_profile(ProfileCreateInput { id: Some("p_aabbccddeeff".into()), name: "Persisted".into(), ..Default::default() }, 136, 8).unwrap();
        }
        let p = Store::open(&db_path).unwrap().get_profile("p_aabbccddeeff").unwrap().unwrap();
        assert_eq!((p.name.as_str(), p.serial), ("Persisted", 1));

        for (file, extra_col, id) in [
            ("legacy_no_cleanup.sqlite", "", "legacy_prof"),
            ("legacy_no_block.sqlite", "close_cleanup_json TEXT NOT NULL DEFAULT '{}',", "legacy_agent_prof"),
        ] {
            let path = tmp.path().join(file);
            let fp = generate_fingerprint(id, PlatformOs::MacOs, 136, 8, None, None);
            {
                let conn = Connection::open(&path).unwrap();
                conn.execute_batch(&format!(
                    "CREATE TABLE profiles (id TEXT PRIMARY KEY, custom_no TEXT, name TEXT NOT NULL, group_name TEXT NOT NULL DEFAULT '', tags_json TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '', proxy_json TEXT, proxy_error TEXT, last_proxy_check_json TEXT, fingerprint_seed INTEGER NOT NULL, platform_os TEXT NOT NULL, screen_width INTEGER NOT NULL, screen_height INTEGER NOT NULL, hardware_concurrency INTEGER NOT NULL, locale TEXT NOT NULL, timezone TEXT NOT NULL, timezone_manual INTEGER NOT NULL DEFAULT 0, stealth_ext_enabled INTEGER NOT NULL DEFAULT 1, fingerprint_json TEXT NOT NULL, fp_expected_json TEXT, fp_observed_json TEXT, fp_verdict_json TEXT, webrtc_policy TEXT NOT NULL DEFAULT 'disable_non_proxied_udp', keep_open INTEGER NOT NULL DEFAULT 0, {extra_col} extensions_json TEXT NOT NULL DEFAULT '[]', trashed_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_open_at INTEGER);"
                )).unwrap();
                conn.execute(
                    "INSERT INTO profiles (id, name, fingerprint_seed, platform_os, screen_width, screen_height, hardware_concurrency, locale, timezone, fingerprint_json, created_at, updated_at) VALUES (?1, 'Legacy', ?2, 'macos', 1440, 900, 8, 'en-US', 'UTC', ?3, 1, 1)",
                    params![id, i64::from(fp.seed), serde_json::to_string(&fp).unwrap()],
                ).unwrap();
            }
            for _ in 0..2 {
                let loaded = Store::open(&path).unwrap().get_profile(id).unwrap().unwrap();
                assert_eq!((&loaded.close_cleanup, loaded.block_agent_access), (&CloseCleanupPolicy::default(), false));
            }
        }
    }

    #[test]
    fn profile_crud_rowid_stability_filtering_and_corrupt_row_resilience() {
        let store = Store::open_in_memory().unwrap();
        let p1 = store.create_profile(ProfileCreateInput {
            id: Some("p_111111111111".into()), custom_no: Some("ACC-01".into()), name: "Alpha Ads".into(),
            group_name: "Clients".into(), tags: vec!["google".into(), "warm".into(), "google".into()],
            notes: "High trust".into(), proxy: Some(sample_proxy()), platform_os: Some(PlatformOs::MacOs),
            keep_open: true, ..Default::default()
        }, 136, 8).unwrap();
        assert_eq!(p1.tags, vec!["google", "warm"]);

        assert!(matches!(
            store.create_profile(ProfileCreateInput { id: Some(p1.id.clone()), name: "Dup".into(), ..Default::default() }, 136, 8),
            Err(StoreError::AlreadyExists(ref id)) if id == "p_111111111111"
        ));
        assert_eq!(store.update_profile(&p1.id, ProfileUpdateInput { notes: Some("Updated notes".into()), ..Default::default() }).unwrap().serial, p1.serial);

        let _p2 = store.create_profile(ProfileCreateInput { name: "Beta Social".into(), group_name: "Personal".into(), tags: vec!["meta".into()], ..Default::default() }, 136, 8).unwrap();
        for q in ["alpha", "updated notes", "warm", "clients", "de-proxy.example.com", "acc-01"] {
            let found = store.list_profiles(&ProfileListFilter { query: Some(q.into()), ..Default::default() }).unwrap();
            assert_eq!((found.len(), found[0].id.as_str()), (1, p1.id.as_str()));
        }
        assert_eq!(store.list_keep_open_profiles().unwrap().len(), 1);
        assert_eq!(store.list_profiles(&ProfileListFilter { tag: Some("META".into()), ..Default::default() }).unwrap()[0].name, "Beta Social");

        let broken = mk_profile(&store, "Broken");
        store.lock().unwrap().execute("UPDATE profiles SET fingerprint_json = '{bad' WHERE id = ?1", params![&broken.id]).unwrap();
        let listed = store.list_profiles(&ProfileListFilter::default()).unwrap();
        assert_eq!(listed.len(), 2);
        assert!(!listed.iter().any(|p| p.id == broken.id));
    }

    #[test]
    fn trash_restore_purge_and_clone_both_modes() {
        let tmp = TempDirGuard::new("store-lifecycle");
        let root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();
        let policy = CloseCleanupPolicy { clear_history: true, clear_tabs: true, clear_cookies: true, clear_site_storage: false };
        let p = store.create_profile(ProfileCreateInput {
            name: "Master".into(), group_name: "TempGroup".into(), tags: vec!["vip".into()],
            keep_open: true, block_agent_access: true, close_cleanup: Some(policy.clone()), ..Default::default()
        }, 136, 8).unwrap();

        let pdir = resolve_profile_dir(&root, &p.id).unwrap();
        for (rel, data) in [
            ("Default/Network/Cookies", b"session".as_slice()), ("Default/Preferences", b"{}"),
            ("SingletonCookie", b"c"), ("Default/GPUCache/d", b"g"),
            ("Default/Service Worker/CacheStorage/blob", b"sw"), ("Default/Code Cache/js", b"cc"),
            ("Default/Cache/http", b"c"), ("GrShaderCache/s", b"s"), ("component_crx_cache/x", b"x"),
        ] {
            let f = pdir.join(rel);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, data).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("host-99999", pdir.join("SingletonLock")).unwrap();

        // Clone SettingsOnly (even while running) & WithSessionData (blocked while running, skips caches/locks when stopped)
        let c1 = store.clone_profile(&p.id, None, CloneMode::SettingsOnly, &root, true, 136, 8).unwrap();
        assert!(c1.id != p.id && c1.fingerprint.seed != p.fingerprint.seed && c1.name == "Master (Copy)");
        assert!(!c1.keep_open && c1.block_agent_access && c1.close_cleanup == policy && !resolve_profile_dir(&root, &c1.id).unwrap().exists());
        assert!(matches!(store.clone_profile(&p.id, Some("Busy".into()), CloneMode::WithSessionData, &root, true, 136, 8), Err(StoreError::ProfileBusy(_))));

        let c2 = store.clone_profile(&p.id, Some("Full".into()), CloneMode::WithSessionData, &root, false, 136, 8).unwrap();
        let dst = resolve_profile_dir(&root, &c2.id).unwrap();
        assert_eq!(std::fs::read(dst.join("Default/Network/Cookies")).unwrap(), b"session");
        assert!(dst.join("Default/Service Worker/CacheStorage/blob").exists());
        for ex in ["SingletonLock", "SingletonCookie", "Default/GPUCache", "Default/Code Cache", "Default/Cache", "GrShaderCache", "component_crx_cache"] {
            assert!(!dst.join(ex).exists());
        }

        // Trash -> preserves disk, blocks edit; restore -> re-registers deleted group; purge -> respects is_blocked
        let trashed = store.trash_profile(&p.id).unwrap();
        assert!(trashed.trashed_at > 0 && !trashed.keep_open && pdir.join("Default/Network/Cookies").exists());
        assert_eq!(store.list_profiles(&ProfileListFilter { trashed_only: true, ..Default::default() }).unwrap().len(), 1);
        assert!(matches!(store.update_profile(&p.id, ProfileUpdateInput { name: Some("Fail".into()), ..Default::default() }), Err(StoreError::ProfileTrashed(_))));

        store.delete_group("TempGroup").unwrap();
        assert_eq!(store.restore_profile(&p.id).unwrap().trashed_at, 0);
        assert!(store.list_groups().unwrap().iter().any(|g| g.name == "TempGroup"));

        store.upsert_launch(&LaunchRecord {
            profile_id: p.id.clone(), pid: 1234, debug_port: 9333, relay_port: Some(18080),
            ws_url: "ws://127.0.0.1:9333/devtools/browser/1".into(), started_at: 1000,
            binary_path: "/bin/chromium".into(), binary_sha256: "abc".into(),
            user_data_dir: pdir.to_string_lossy().into_owned(), persona_digest: "d".into(), persona_json: "{}".into(), headless: false,
        }).unwrap();
        assert!(matches!(store.purge_profile(&p.id, &root, true), Err(StoreError::ProfileBusy(_))));
        store.purge_profile(&p.id, &root, false).unwrap();
        assert!(!pdir.exists() && !pdir.with_file_name(format!("{}.deleting", p.id)).exists());
        assert!(store.get_profile(&p.id).unwrap().is_none() && store.get_launch(&p.id).unwrap().is_none());
    }

    #[test]
    fn groups_extensions_proxy_check_timezone_reset_and_attestation() {
        let store = Store::open_in_memory().unwrap();
        store.create_group("Work", None, Some("Work Folder"), vec!["ext_a".into(), "ext_b".into()]).unwrap();
        store.create_group("Work/Ads", Some("Work"), None, vec![]).unwrap();
        let prof = store.create_profile(ProfileCreateInput { name: "Ad".into(), group_name: "Work".into(), extensions: vec!["ext_a".into(), "ext_b".into()], ..Default::default() }, 136, 8).unwrap();
        let trashed_p = store.create_profile(ProfileCreateInput { name: "T".into(), extensions: vec!["ext_a".into(), "ext_b".into()], ..Default::default() }, 136, 8).unwrap();
        store.trash_profile(&trashed_p.id).unwrap();

        assert!(matches!(store.delete_group("Work"), Err(StoreError::GroupHasChildren(_))));
        store.rename_group("Work", "Agency", Some("Agency Root")).unwrap();
        assert_eq!(store.list_groups().unwrap().iter().find(|g| g.name == "Work/Ads").unwrap().parent_name.as_deref(), Some("Agency"));

        for id in ["ext_a", "ext_b"] {
            store.upsert_extension(&ExtensionRecord { id: id.into(), name: id.into(), extension_id: "a".repeat(32), load_dir: format!("/tmp/{id}"), source: "cws".into(), created_at: 100 }).unwrap();
        }
        store.delete_extension("ext_a").unwrap();
        assert_eq!(store.list_extensions().unwrap().len(), 1);
        assert_eq!(store.get_profile(&prof.id).unwrap().unwrap().extensions, vec!["ext_b"]);
        assert_eq!(store.get_profile(&trashed_p.id).unwrap().unwrap().extensions, vec!["ext_b"]);
        assert_eq!(store.list_groups().unwrap().iter().find(|g| g.name == "Agency").unwrap().extension_defaults, vec!["ext_b"]);

        store.delete_group("Work/Ads").unwrap();
        store.delete_group("Agency").unwrap();
        assert_eq!(store.get_profile(&prof.id).unwrap().unwrap().group_name, "");

        let (check_a, check_b) = (sample_check("91.64.218.73"), sample_check("203.0.113.7"));
        assert!(store.create_profile(ProfileCreateInput { name: "Direct".into(), last_proxy_check: Some(check_a.clone()), ..Default::default() }, 136, 8).unwrap().last_proxy_check.is_none());

        let px = store.create_profile(ProfileCreateInput { name: "Px".into(), proxy: Some(sample_proxy()), last_proxy_check: Some(check_a.clone()), ..Default::default() }, 136, 8).unwrap();
        assert_eq!(px.last_proxy_check.as_ref(), Some(&check_a));
        assert_eq!(store.update_profile(&px.id, ProfileUpdateInput { notes: Some("n".into()), ..Default::default() }).unwrap().last_proxy_check.as_ref(), Some(&check_a));
        assert_eq!(store.update_profile(&px.id, ProfileUpdateInput { proxy: Some(ProxySpec { host: "DE-PROXY.EXAMPLE.COM".into(), ..sample_proxy() }), ..Default::default() }).unwrap().last_proxy_check.as_ref(), Some(&check_a));
        assert!(store.update_profile(&px.id, ProfileUpdateInput { proxy: Some(ProxySpec { password: RedactedString::new("pass2"), ..sample_proxy() }), ..Default::default() }).unwrap().last_proxy_check.is_none());
        assert_eq!(store.update_profile(&px.id, ProfileUpdateInput { proxy: Some(ProxySpec { host: "nl.example.com".into(), ..sample_proxy() }), last_proxy_check: Some(check_b.clone()), ..Default::default() }).unwrap().last_proxy_check.as_ref(), Some(&check_b));

        // clear_proxy resets auto timezone & geo to system, preserves manual timezone
        let sys_tz = crate::locale::system_timezone();
        let foreign_tz = if sys_tz == "Europe/Berlin" { "America/New_York" } else { "Europe/Berlin" };
        for (manual, expected_tz) in [(false, sys_tz.as_str()), (true, foreign_tz)] {
            let mut fp = generate_fingerprint(&format!("p_tz_{manual}"), PlatformOs::MacOs, 136, 8, Some(foreign_tz), None);
            fp.timezone_manual = manual;
            let orig_geo = fp.geolocation.clone();
            let p = store.create_profile(ProfileCreateInput { name: format!("TZ {manual}"), proxy: Some(sample_proxy()), fingerprint: Some(fp), ..Default::default() }, 136, 8).unwrap();
            let cleared = store.update_profile(&p.id, ProfileUpdateInput { clear_proxy: true, ..Default::default() }).unwrap();
            assert!(cleared.proxy.is_none() && cleared.last_proxy_check.is_none() && cleared.fingerprint.timezone == expected_tz);
            assert_eq!(cleared.fingerprint.geolocation, if manual { orig_geo } else { geolocation_for_timezone(cleared.fingerprint.seed, &sys_tz) });
        }

        let obs = ObservedFingerprint { timezone: Some("Europe/Berlin".into()), ..Default::default() };
        let verdict = FingerprintVerdict { matched: true, mismatches: vec![], checked_at: 1 };
        store.save_fingerprint_attestation(&prof.id, Some(&obs), Some(&obs), Some(&verdict)).unwrap();
        assert!(store.update_profile(&prof.id, ProfileUpdateInput { fingerprint: Some(prof.fingerprint.clone()), ..Default::default() }).unwrap().fp_verdict.is_some());
        let mut changed_fp = prof.fingerprint.clone();
        changed_fp.timezone = "Asia/Tokyo".into();
        let after = store.update_profile(&prof.id, ProfileUpdateInput { fingerprint: Some(changed_fp), ..Default::default() }).unwrap();
        assert!(after.fp_expected.is_none() && after.fp_observed.is_none() && after.fp_verdict.is_none());
        let ts = store.touch_last_open(&prof.id).unwrap();
        assert_eq!(store.get_profile(&prof.id).unwrap().unwrap().last_open_at, Some(ts));
    }

    #[test]
    fn default_agent_profile_credentials_and_pacing_rules() {
        let tmp = TempDirGuard::new("store-sec");
        let root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();
        let p1 = mk_profile(&store, "Agent Default");
        let blocked = store.create_profile(ProfileCreateInput { name: "Blocked".into(), block_agent_access: true, ..Default::default() }, 136, 8).unwrap();
        let trashed = mk_profile(&store, "Trashed");
        store.trash_profile(&trashed.id).unwrap();

        for bad in ["p_missing000000", blocked.id.as_str(), trashed.id.as_str()] {
            assert!(matches!(store.update_settings(&AppSettings { default_agent_profile_id: Some(bad.into()), ..Default::default() }), Err(StoreError::InvalidInput(_))));
        }

        let saved = AppSettings {
            theme: ThemePreference::Dark, active_runtime_id: Some("cft-136".into()), auto_start_keep_open: false,
            default_webrtc_policy: WebRtcPolicy::DefaultPublicInterfaceOnly, data_dir: "/tmp/custom".into(),
            default_agent_profile_id: Some(p1.id.clone()), ..Default::default()
        };
        store.save_settings(&saved).unwrap();
        assert_eq!(store.get_settings("/tmp/fallback").unwrap(), saved);

        store.update_profile(&p1.id, ProfileUpdateInput { block_agent_access: Some(true), ..Default::default() }).unwrap();
        assert_eq!(store.get_settings("/tmp").unwrap().default_agent_profile_id, None);
        store.update_profile(&p1.id, ProfileUpdateInput { block_agent_access: Some(false), ..Default::default() }).unwrap();
        store.set_default_agent_profile_id(Some(&p1.id)).unwrap();
        store.trash_profile(&p1.id).unwrap();
        assert_eq!(store.get_settings("/tmp").unwrap().default_agent_profile_id, None);
        store.restore_profile(&p1.id).unwrap();
        store.set_default_agent_profile_id(Some(&p1.id)).unwrap();

        for bad in [
            CredentialCreateInput { label: " ".into(), origin_pattern: "suno.com".into(), username: "a".into(), password: RedactedString::new("pw"), notes: String::new() },
            CredentialCreateInput { label: "Bad".into(), origin_pattern: "com".into(), username: "a".into(), password: RedactedString::new("pw"), notes: String::new() },
            CredentialCreateInput { label: "NoPw".into(), origin_pattern: "suno.com".into(), username: "a".into(), password: RedactedString::new(""), notes: String::new() },
        ] {
            assert!(matches!(store.create_credential(&p1.id, bad), Err(StoreError::InvalidInput(_))));
        }

        let c1 = store.create_credential(&p1.id, CredentialCreateInput {
            label: "Suno".into(), origin_pattern: "suno.com".into(), username: "m@example.com".into(),
            password: RedactedString::new("init_s3cr3t"), notes: "Primary".into(),
        }).unwrap();
        assert!(c1.id.starts_with("c_") && c1.id.len() == 14);
        let listed_json = serde_json::to_string(&store.list_credentials(&p1.id).unwrap()).unwrap();
        assert!(!listed_json.contains("init_s3cr3t") && !listed_json.contains("\"password\""));

        store.update_credential(&c1.id, CredentialUpdateInput { label: Some("Suno Pro".into()), ..Default::default() }).unwrap();
        assert_eq!(store.get_credential_secret(&c1.id).unwrap().unwrap().password.expose(), "init_s3cr3t");
        store.update_credential(&c1.id, CredentialUpdateInput { password: Some(RedactedString::new("")), ..Default::default() }).unwrap();
        assert_eq!(store.get_credential_secret(&c1.id).unwrap().unwrap().password.expose(), "init_s3cr3t");
        store.update_credential(&c1.id, CredentialUpdateInput { password: Some(RedactedString::new("rotated")), ..Default::default() }).unwrap();
        assert_eq!(store.get_credential_secret(&c1.id).unwrap().unwrap().password.expose(), "rotated");

        let c2 = store.create_credential(&p1.id, CredentialCreateInput {
            label: "GH".into(), origin_pattern: "https://github.com/login".into(), username: "dev".into(),
            password: RedactedString::new("gh"), notes: String::new(),
        }).unwrap();
        assert!(store.delete_credential(&c1.id).unwrap() && !store.delete_credential(&c1.id).unwrap());

        store.purge_profile(&p1.id, &root, false).unwrap();
        assert_eq!(store.get_settings("/tmp").unwrap().default_agent_profile_id, None);
        assert!(store.get_credential_secret(&c2.id).unwrap().is_none());

        let mut s = store.get_settings("/tmp").unwrap();
        s.pacing = PacingConfig {
            default_mode: PacingMode::Fast,
            domain_rules: vec![
                DomainPacingRule { domain: "https://*.Suno.COM/create".into(), mode: PacingMode::Normal },
                DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful },
                DomainPacingRule { domain: "  *.Instagram.com  ".into(), mode: PacingMode::Careful },
            ],
        };
        store.update_settings(&s).unwrap();
        let reloaded = store.get_settings("/tmp").unwrap();
        assert_eq!(reloaded.pacing.domain_rules, vec![
            DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful },
            DomainPacingRule { domain: "instagram.com".into(), mode: PacingMode::Careful },
        ]);
        let mut bad_s = reloaded.clone();
        bad_s.pacing.domain_rules.push(DomainPacingRule { domain: "com".into(), mode: PacingMode::Careful });
        assert!(matches!(store.update_settings(&bad_s), Err(StoreError::InvalidInput(_))));
        assert!(matches!(
            store.upsert_domain_pacing_rule("/tmp", "https://SUNO.com/home", PacingMode::Fast, false),
            Err(StoreError::CannotWeakenPacingRule { ref domain, existing: PacingMode::Careful, requested: PacingMode::Fast }) if domain == "suno.com"
        ));
        assert!(store.upsert_domain_pacing_rule("/tmp", "https://x.com/home", PacingMode::Normal, false).unwrap().domain_rules.iter().any(|r| r.domain == "x.com" && r.mode == PacingMode::Normal));
        assert!(store.upsert_domain_pacing_rule("/tmp", "*.X.COM", PacingMode::Careful, false).unwrap().domain_rules.iter().any(|r| r.domain == "x.com" && r.mode == PacingMode::Careful));
        assert!(store.upsert_domain_pacing_rule("/tmp", "x.com", PacingMode::Fast, true).unwrap().domain_rules.iter().any(|r| r.domain == "x.com" && r.mode == PacingMode::Fast));
    }

    #[test]
    fn audit2_pacing_no_weaken_proxy_error_consistency_purge_and_permissions() {
        let tmp = TempDirGuard::new("audit2-store");
        let data_dir = tmp.path().join("secure_data");
        let db_path = data_dir.join("antidebrowser.sqlite");
        let store = Store::open(&db_path).unwrap();

        // Item 14: permissions 0700 on data_dir and 0600 on sqlite file
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Item 9: cannot weaken global Careful or parent Careful rule via new domain rule
        let mut s = store.get_settings("/tmp").unwrap();
        s.pacing = PacingConfig {
            default_mode: PacingMode::Careful,
            domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }],
        };
        store.update_settings(&s).unwrap();
        assert!(matches!(
            store.upsert_domain_pacing_rule("/tmp", "example.com", PacingMode::Fast, false),
            Err(StoreError::CannotWeakenPacingRule { existing: PacingMode::Careful, requested: PacingMode::Fast, .. })
        ));
        assert!(matches!(
            store.upsert_domain_pacing_rule("/tmp", "example.com", PacingMode::Normal, false),
            Err(StoreError::CannotWeakenPacingRule { existing: PacingMode::Careful, requested: PacingMode::Normal, .. })
        ));
        s.pacing.default_mode = PacingMode::Fast;
        store.update_settings(&s).unwrap();
        assert!(matches!(
            store.upsert_domain_pacing_rule("/tmp", "app.suno.com", PacingMode::Normal, false),
            Err(StoreError::CannotWeakenPacingRule { existing: PacingMode::Careful, requested: PacingMode::Normal, .. })
        ));

        // Item 12: create_profile with failed check sets proxy_error; save_proxy_check clears/sets proxy_error
        let failed_check = ProxyCheckResult {
            status: ProxyStatus::Failed,
            failure_reason: Some(crate::models::ProxyFailureReason::AuthenticationFailed),
            diagnostic_message: "Auth failed 407".into(),
            exit_ip: None, direct_ip: None, rotating: false, latency_ms: None, geo: None, attempts: vec![], checked_at: 100,
            udp_supported: None, region_changed_from: None, last_known_country_code: None,
        };
        let created = store.create_profile(ProfileCreateInput {
            name: "BadProxy".into(), proxy: Some(sample_proxy()), last_proxy_check: Some(failed_check.clone()), ..Default::default()
        }, 136, 8).unwrap();
        assert_eq!(created.proxy_error.as_deref(), Some("Auth failed 407"));
        let fixed = store.save_proxy_check(&created.id, &sample_check("1.2.3.4")).unwrap();
        assert_eq!(fixed.proxy_error, None);
        let broken_again = store.save_proxy_check(&created.id, &failed_check).unwrap();
        assert_eq!(broken_again.proxy_error.as_deref(), Some("Auth failed 407"));

        // save_proxy_check_if_matching: rejects stale proxy, applies matching proxy & clears proxy_error
        let other_proxy = ProxySpec { host: "other.example.com".into(), ..sample_proxy() };
        assert!(!store.save_proxy_check_if_matching(&created.id, &other_proxy, &sample_check("9.9.9.9")).unwrap());
        assert_eq!(store.get_profile(&created.id).unwrap().unwrap().proxy_error.as_deref(), Some("Auth failed 407"));
        let same_ci = ProxySpec { host: "DE-PROXY.EXAMPLE.COM".into(), ..sample_proxy() };
        assert!(store.save_proxy_check_if_matching(&created.id, &same_ci, &sample_check("5.6.7.8")).unwrap());
        let after_match = store.get_profile(&created.id).unwrap().unwrap();
        assert_eq!(after_match.proxy_error, None);
        assert_eq!(after_match.last_proxy_check.unwrap().exit_ip.as_deref(), Some("5.6.7.8"));

        // Item 11: purge_profile succeeds after DB commit even if .deleting dir removal fails, and Store::open cleans orphans
        let root = data_dir.join("profiles");
        let orphan = root.join("p_orphan000001.deleting-old");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("stale"), b"x").unwrap();
        drop(Store::open(&db_path).unwrap());
        assert!(!orphan.exists(), "Store::open should clean orphaned .deleting-* dirs");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked_p = mk_profile(&store, "LockedDir");
            let pdir = resolve_profile_dir(&root, &locked_p.id).unwrap();
            let sub = pdir.join("sub");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("file"), b"data").unwrap();
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).unwrap();
            let purge_res = store.purge_profile(&locked_p.id, &root, false);
            // Restore perms immediately so TempDirGuard can clean up
            if let Ok(entries) = std::fs::read_dir(&root) {
                for e in entries.flatten() {
                    let s = e.path().join("sub");
                    if s.exists() { let _ = std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o755)); }
                }
            }
            assert!(purge_res.is_ok(), "purge_profile must succeed after DB commit even if remove_dir_all fails: {purge_res:?}");
            assert!(store.get_profile(&locked_p.id).unwrap().is_none());
        }
    }

    #[test]
    fn audit3_case_insensitive_ids_safe_purge_crash_recovery_locale_reset_and_patch_settings() {
        let tmp = TempDirGuard::new("audit3-store");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("antidebrowser.sqlite");
        let root = data_dir.join("profiles");
        let store = Store::open(&db_path).unwrap();

        // 1. Reserved "default" rejected; case-insensitive duplicate rejected
        assert!(matches!(
            store.create_profile(ProfileCreateInput { id: Some("default".into()), name: "Def".into(), ..Default::default() }, 136, 8),
            Err(StoreError::ProfileId(ProfileIdError::ReservedId(_)))
        ));
        assert!(matches!(
            store.create_profile(ProfileCreateInput { id: Some("DEFAULT".into()), name: "Def2".into(), ..Default::default() }, 136, 8),
            Err(StoreError::ProfileId(ProfileIdError::ReservedId(_)))
        ));
        store.create_profile(ProfileCreateInput { id: Some("abc".into()), name: "Lower".into(), ..Default::default() }, 136, 8).unwrap();
        assert!(matches!(
            store.create_profile(ProfileCreateInput { id: Some("AbC".into()), name: "Mixed".into(), ..Default::default() }, 136, 8),
            Err(StoreError::AlreadyExists(_))
        ));

        // Legacy collision injected directly in SQLite: detected and purge blocked
        let fp_col = generate_fingerprint("AbC", PlatformOs::MacOs, 136, 8, None, None);
        store.lock().unwrap().execute(
            "INSERT INTO profiles (id, name, fingerprint_seed, platform_os, screen_width, screen_height, hardware_concurrency, locale, timezone, fingerprint_json, created_at, updated_at) VALUES ('AbC', 'LegacyCol', ?1, 'macos', 1440, 900, 8, 'en-US', 'UTC', ?2, 1, 1)",
            params![i64::from(fp_col.seed), serde_json::to_string(&fp_col).unwrap()],
        ).unwrap();
        assert_eq!(store.conflicting_profile_ids("abc").unwrap(), vec!["AbC".to_owned()]);
        assert!(!store.find_case_insensitive_id_collisions().unwrap().is_empty());
        assert!(matches!(store.purge_profile("abc", &root, false), Err(StoreError::InvalidInput(_))));
        store.lock().unwrap().execute("DELETE FROM profiles WHERE id = 'AbC'", []).unwrap();

        // 4a. purge_trashed_profile rejects restored/active profile without touching disk
        let p_safe = mk_profile(&store, "RestoredSafe");
        let p_safe_dir = resolve_profile_dir(&root, &p_safe.id).unwrap();
        std::fs::create_dir_all(&p_safe_dir).unwrap();
        std::fs::write(p_safe_dir.join("keep.txt"), b"ok").unwrap();
        store.trash_profile(&p_safe.id).unwrap();
        store.restore_profile(&p_safe.id).unwrap();
        assert!(matches!(store.purge_trashed_profile(&p_safe.id, &root, false), Err(StoreError::NotTrashed(_))));
        assert!(store.get_profile(&p_safe.id).unwrap().is_some());
        assert!(p_safe_dir.join("keep.txt").is_file());
        store.trash_profile(&p_safe.id).unwrap();
        store.purge_trashed_profile(&p_safe.id, &root, false).unwrap();
        assert!(store.get_profile(&p_safe.id).unwrap().is_none() && !p_safe_dir.exists());

        // 4b. Crash recovery: .deleting-* dir for a profile still in DB is restored on Store::open
        let p_rec = mk_profile(&store, "CrashRecover");
        let doomed_dir = root.join(format!("{}.deleting-crash999", p_rec.id));
        std::fs::create_dir_all(doomed_dir.join("Default/Network")).unwrap();
        std::fs::write(doomed_dir.join("Default/Network/Cookies"), b"precious").unwrap();
        drop(store);
        let store = Store::open(&db_path).unwrap();
        let restored_dir = resolve_profile_dir(&root, &p_rec.id).unwrap();
        assert!(!doomed_dir.exists(), "doomed dir should have been moved back");
        assert_eq!(std::fs::read(restored_dir.join("Default/Network/Cookies")).unwrap(), b"precious");

        // 8a. clear_proxy = true resets locale & languages alongside timezone when !timezone_manual
        let sys_tz = crate::locale::system_timezone();
        let exp_locale = crate::locale::locale_for_country_or_tz(None, Some(&sys_tz));
        let exp_langs = crate::locale::languages_for_locale(&exp_locale);
        let (foreign_tz, foreign_loc) = if exp_locale == "ja-JP" { ("Europe/Berlin", "de-DE") } else { ("Asia/Tokyo", "ja-JP") };
        let mut fp_auto = generate_fingerprint("p_loc_reset_auto", PlatformOs::MacOs, 136, 8, Some(foreign_tz), Some(foreign_loc));
        fp_auto.timezone_manual = false;
        let p_auto = store.create_profile(ProfileCreateInput {
            name: "AutoLoc".into(), proxy: Some(sample_proxy()), fingerprint: Some(fp_auto), ..Default::default()
        }, 136, 8).unwrap();
        let cleared = store.update_profile(&p_auto.id, ProfileUpdateInput { clear_proxy: true, ..Default::default() }).unwrap();
        assert_eq!(cleared.fingerprint.timezone, sys_tz);
        assert_eq!(cleared.fingerprint.locale, exp_locale);
        assert_eq!(cleared.fingerprint.languages, exp_langs);

        // 8b. patch_settings updates only specified fields atomically without clobbering pacing
        let p_def = mk_profile(&store, "PatchDefault");
        store.set_default_agent_profile_id(Some(&p_def.id)).unwrap();
        store.upsert_domain_pacing_rule("/tmp", "instagram.com", PacingMode::Careful, false).unwrap();
        let patched = store.patch_settings("/tmp", &AppSettingsPatch {
            theme: Some(ThemePreference::Dark),
            ..Default::default()
        }).unwrap();
        assert_eq!(patched.theme, ThemePreference::Dark);
        assert_eq!(patched.default_agent_profile_id.as_deref(), Some(p_def.id.as_str()));
        assert!(patched.pacing.domain_rules.iter().any(|r| r.domain == "instagram.com" && r.mode == PacingMode::Careful));
        // Clearing nullable field via JSON null works while omitting leaves it intact
        let clear_patch: AppSettingsPatch = serde_json::from_str(r#"{"default_agent_profile_id": null}"#).unwrap();
        let after_clear = store.patch_settings("/tmp", &clear_patch).unwrap();
        assert_eq!(after_clear.default_agent_profile_id, None);
        assert_eq!(after_clear.theme, ThemePreference::Dark);
    }

    #[test]
    fn audit4_extension_validation_legacy_default_purge_and_canonical_deleting_recovery() {
        let tmp = TempDirGuard::new("audit4-store");
        let data_dir = tmp.path().join("data");
        let db_path = data_dir.join("antidebrowser.sqlite");
        let root = data_dir.join("profiles");
        let store = Store::open(&db_path).unwrap();

        // 1. update_profile validates that all extension IDs exist in extensions table
        let p = mk_profile(&store, "ExtValidation");
        let err = store.update_profile(
            &p.id,
            ProfileUpdateInput { extensions: Some(vec!["ext_missing_1".into()]), ..Default::default() },
        );
        assert!(
            matches!(err, Err(StoreError::InvalidInput(_))),
            "expected InvalidInput for non-existent extension ID, got {err:?}"
        );
        store
            .upsert_extension(&ExtensionRecord {
                id: "ext_real_1".into(),
                name: "Real".into(),
                extension_id: "b".repeat(32),
                load_dir: "/tmp/ext_real_1".into(),
                source: "local".into(),
                created_at: 100,
            })
            .unwrap();
        let updated = store
            .update_profile(
                &p.id,
                ProfileUpdateInput { extensions: Some(vec!["ext_real_1".into()]), ..Default::default() },
            )
            .unwrap();
        assert_eq!(updated.extensions, vec!["ext_real_1"]);
        // Clearing extensions to empty list succeeds
        let cleared = store
            .update_profile(&p.id, ProfileUpdateInput { extensions: Some(vec![]), ..Default::default() })
            .unwrap();
        assert!(cleared.extensions.is_empty());

        // 2. Legacy profile with ID "default" in DB can be purged cleanly (both DB row and disk dir)
        store.insert_raw_profile_for_collision_test("default");
        let legacy_dir = root.join("default");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        std::fs::write(legacy_dir.join("marker.txt"), b"legacy").unwrap();
        store.trash_profile("default").unwrap();
        store.purge_trashed_profile("default", &root, false).unwrap();
        assert!(store.get_profile("default").unwrap().is_none());
        assert!(!legacy_dir.exists());

        // 3. Crash recovery of .deleting-* restores under canonical DB id casing
        let p_mixed = store
            .create_profile(
                ProfileCreateInput { id: Some("MixedCase_01".into()), name: "Mixed".into(), ..Default::default() },
                136,
                8,
            )
            .unwrap();
        let doomed_lower = root.join("mixedcase_01.deleting-crash42");
        std::fs::create_dir_all(&doomed_lower).unwrap();
        std::fs::write(doomed_lower.join("state.bin"), b"keep").unwrap();
        drop(store);
        let _reopened = Store::open(&db_path).unwrap();
        assert!(!doomed_lower.exists(), "doomed dir should have been moved back");
        let actual_names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            actual_names.contains(&p_mixed.id),
            "expected restored dir with canonical DB id '{}', got {:?}",
            p_mixed.id,
            actual_names
        );
    }

    #[test]
    fn audit6_clone_with_session_copies_credentials_and_purge_retries_locked_dir() {
        let tmp = std::env::temp_dir().join(format!("antidebrowser-store-audit6-{}", Uuid::new_v4().simple()));
        let profiles_root = tmp.join("profiles");
        std::fs::create_dir_all(&profiles_root).unwrap();
        let store = Store::open_in_memory().unwrap();

        let src = store
            .create_profile(
                ProfileCreateInput { id: Some("p_src_cred0001".into()), name: "CredSource".into(), ..Default::default() },
                136,
                8,
            )
            .unwrap();
        let c1 = store
            .create_credential(
                &src.id,
                CredentialCreateInput {
                    label: "Suno".into(),
                    origin_pattern: "suno.com".into(),
                    username: "user1@example.com".into(),
                    password: RedactedString::new("SUPER_SECRET_1"),
                    notes: "Main account".into(),
                },
            )
            .unwrap();
        let c2 = store
            .create_credential(
                &src.id,
                CredentialCreateInput {
                    label: "GitHub".into(),
                    origin_pattern: "https://github.com".into(),
                    username: "octocat".into(),
                    password: RedactedString::new("SUPER_SECRET_2"),
                    notes: "".into(),
                },
            )
            .unwrap();

        // CloneMode::SettingsOnly must NOT copy credentials
        let cfg_clone = store
            .clone_profile(&src.id, Some("CfgOnly".into()), CloneMode::SettingsOnly, &profiles_root, false, 136, 8)
            .unwrap();
        assert!(store.list_credentials(&cfg_clone.id).unwrap().is_empty());

        // CloneMode::WithSessionData MUST NOT copy credentials automatically (prevents hidden password copies)
        let sess_clone = store
            .clone_profile(&src.id, Some("WithSess".into()), CloneMode::WithSessionData, &profiles_root, false, 136, 8)
            .unwrap();
        assert!(store.list_credentials(&sess_clone.id).unwrap().is_empty());
        assert_eq!(store.list_credentials(&src.id).unwrap().len(), 2);
        assert_eq!(store.get_credential_secret(&c1.id).unwrap().unwrap().password.expose(), "SUPER_SECRET_1");
        assert_eq!(store.get_credential_secret(&c2.id).unwrap().unwrap().password.expose(), "SUPER_SECRET_2");

        // Purge retry helper: succeeds on sync retry 2
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let sync_calls = Arc::new(AtomicUsize::new(0));
        let sc = sync_calls.clone();
        remove_purged_dir_with_retries_custom(
            tmp.join("sync_retry"),
            3,
            std::time::Duration::from_millis(5),
            0,
            std::time::Duration::from_millis(5),
            move |_| {
                if sc.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "locked"))
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(sync_calls.load(Ordering::SeqCst), 2);

        // Purge retry helper: falls back to background thread and cleans up when lock clears
        let bg_calls = Arc::new(AtomicUsize::new(0));
        let bc = bg_calls.clone();
        remove_purged_dir_with_retries_custom(
            tmp.join("bg_retry"),
            2,
            std::time::Duration::from_millis(5),
            5,
            std::time::Duration::from_millis(15),
            move |_| {
                if bc.fetch_add(1, Ordering::SeqCst) < 3 {
                    Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "still locked"))
                } else {
                    Ok(())
                }
            },
        );
        let dl = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while bg_calls.load(Ordering::SeqCst) < 4 && std::time::Instant::now() < dl {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(bg_calls.load(Ordering::SeqCst), 4, "background thread must retry until removal succeeds");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sec_vault_encrypts_secrets_migrates_legacy_plaintext_and_strips_direct_ip() {
        let tmp = TempDirGuard::new("sec-vault-store");
        let db_path = tmp.path().join("vault_data/antidebrowser.sqlite");

        // 1. Fresh writes encrypt both proxy password and credential password at rest
        {
            let store = Store::open(&db_path).unwrap();
            let mut check_with_direct = sample_check("198.51.100.11");
            check_with_direct.direct_ip = Some("203.0.113.99".into());
            let prof = store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_enc_01".into()),
                        name: "Encrypted".into(),
                        proxy: Some(ProxySpec {
                            scheme: ProxyScheme::Socks5,
                            host: "proxy.example.net".into(),
                            port: 1080,
                            username: "px_user".into(),
                            password: RedactedString::new("SUPER_SECRET_PROXY_PW"),
                            has_password: false,
                        }),
                        last_proxy_check: Some(check_with_direct.clone()),
                        ..Default::default()
                    },
                    136,
                    8,
                )
                .unwrap();
            assert_eq!(prof.proxy.as_ref().unwrap().password.expose(), "SUPER_SECRET_PROXY_PW");
            assert!(prof.proxy.as_ref().unwrap().has_password);
            assert_eq!(prof.last_proxy_check.as_ref().unwrap().direct_ip, None);

            // save_proxy_check & save_proxy_check_if_matching also strip direct_ip
            let saved = store.save_proxy_check(&prof.id, &check_with_direct).unwrap();
            assert_eq!(saved.last_proxy_check.as_ref().unwrap().direct_ip, None);
            assert!(store.save_proxy_check_if_matching(&prof.id, prof.proxy.as_ref().unwrap(), &check_with_direct).unwrap());
            assert_eq!(store.get_profile(&prof.id).unwrap().unwrap().last_proxy_check.unwrap().direct_ip, None);

            let cred = store
                .create_credential(
                    &prof.id,
                    CredentialCreateInput {
                        label: "VaultItem".into(),
                        origin_pattern: "example.com".into(),
                        username: "alice".into(),
                        password: RedactedString::new("SUPER_SECRET_CRED_PW"),
                        notes: String::new(),
                    },
                )
                .unwrap();
            assert_eq!(store.get_credential_secret(&cred.id).unwrap().unwrap().password.expose(), "SUPER_SECRET_CRED_PW");

            // Raw SQLite inspection: zero plaintext secrets, both carry enc:v1:, direct_ip is null
            let conn = store.lock().unwrap();
            let raw_proxy: String = conn.query_row("SELECT proxy_json FROM profiles WHERE id = 'p_enc_01'", [], |r| r.get(0)).unwrap();
            assert!(!raw_proxy.contains("SUPER_SECRET_PROXY_PW") && raw_proxy.contains("enc:v1:") && raw_proxy.contains("\"has_password\":true"));
            let raw_cred_pw: String = conn.query_row("SELECT password FROM profile_credentials WHERE id = ?1", params![&cred.id], |r| r.get(0)).unwrap();
            assert!(Vault::is_encrypted(&raw_cred_pw) && !raw_cred_pw.contains("SUPER_SECRET_CRED_PW"));
            let raw_check: String = conn.query_row("SELECT last_proxy_check_json FROM profiles WHERE id = 'p_enc_01'", [], |r| r.get(0)).unwrap();
            assert!(!raw_check.contains("203.0.113.99"));
        }

        // 2. Inject legacy plaintext rows directly into SQLite, reopen Store -> automatic migration in place
        {
            let raw_conn = Connection::open(&db_path).unwrap();
            let legacy_proxy_json = r#"{"scheme":"http","host":"legacy.proxy.test","port":8080,"username":"old_u","password":"LEGACY_PLAIN_PROXY_PW"}"#;
            raw_conn.execute("UPDATE profiles SET proxy_json = ?1 WHERE id = 'p_enc_01'", params![legacy_proxy_json]).unwrap();
            raw_conn.execute(
                "INSERT INTO profile_credentials (id, profile_id, label, origin_pattern, username, password, notes, created_at, updated_at) VALUES ('c_legacy000001', 'p_enc_01', 'Legacy', 'legacy.test', 'bob', 'LEGACY_PLAIN_CRED_PW', '', 1, 1)",
                [],
            ).unwrap();
        }

        let reopened = Store::open(&db_path).unwrap();
        let prof = reopened.get_profile("p_enc_01").unwrap().unwrap();
        assert_eq!(prof.proxy.as_ref().unwrap().password.expose(), "LEGACY_PLAIN_PROXY_PW");
        assert!(prof.proxy.as_ref().unwrap().has_password);
        let cred = reopened.get_credential_secret("c_legacy000001").unwrap().unwrap();
        assert_eq!(cred.password.expose(), "LEGACY_PLAIN_CRED_PW");

        // Verify rows on disk are now encrypted
        let conn = reopened.lock().unwrap();
        let migrated_proxy: String = conn.query_row("SELECT proxy_json FROM profiles WHERE id = 'p_enc_01'", [], |r| r.get(0)).unwrap();
        assert!(!migrated_proxy.contains("LEGACY_PLAIN_PROXY_PW") && migrated_proxy.contains("enc:v1:"));
        let migrated_cred: String = conn.query_row("SELECT password FROM profile_credentials WHERE id = 'c_legacy000001'", [], |r| r.get(0)).unwrap();
        assert!(Vault::is_encrypted(&migrated_cred) && !migrated_cred.contains("LEGACY_PLAIN_CRED_PW"));
    }

    #[test]
    fn saved_proxies_crud_encryption_migration_unlink_and_resolve() {
        let dir = TempDirGuard::new("saved-proxies");
        let db_path = dir.path().join("antidebrowser.db");

        // 1. Create a legacy DB without `proxy_id` column on `profiles` and without `saved_proxies`
        {
            let raw = Connection::open(&db_path).unwrap();
            raw.execute_batch(
                "CREATE TABLE profiles (
                    id TEXT PRIMARY KEY, custom_no TEXT, name TEXT NOT NULL,
                    group_name TEXT NOT NULL DEFAULT '', tags_json TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '', proxy_json TEXT, proxy_error TEXT,
                    last_proxy_check_json TEXT, fingerprint_seed INTEGER NOT NULL,
                    platform_os TEXT NOT NULL, screen_width INTEGER NOT NULL,
                    screen_height INTEGER NOT NULL, hardware_concurrency INTEGER NOT NULL,
                    locale TEXT NOT NULL, timezone TEXT NOT NULL,
                    timezone_manual INTEGER NOT NULL DEFAULT 0,
                    stealth_ext_enabled INTEGER NOT NULL DEFAULT 1,
                    fingerprint_json TEXT NOT NULL, fp_expected_json TEXT,
                    fp_observed_json TEXT, fp_verdict_json TEXT,
                    webrtc_policy TEXT NOT NULL DEFAULT 'disable_non_proxied_udp',
                    keep_open INTEGER NOT NULL DEFAULT 0,
                    block_agent_access INTEGER NOT NULL DEFAULT 0,
                    close_cleanup_json TEXT NOT NULL DEFAULT '{}',
                    extensions_json TEXT NOT NULL DEFAULT '[]',
                    trashed_at INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_open_at INTEGER
                );",
            )
            .unwrap();
        }

        // Opening Store runs soft migration adding `proxy_id` and `saved_proxies`
        let store = Store::open(&db_path).unwrap();

        // 2. Create saved proxy with secret password -> encrypted in SQLite, masked in view
        let created_view = store
            .create_saved_proxy(SavedProxyCreateInput {
                name: "Нидерланды — основной".into(),
                spec: ProxySpec {
                    scheme: ProxyScheme::Socks5,
                    host: "198.51.100.77".into(),
                    port: 1080,
                    username: "nl_user".into(),
                    password: RedactedString::new("SUPER_SECRET_SAVED_PW"),
                    has_password: true,
                },
                note: "Основной для эфиров".into(),
            })
            .unwrap();
        assert!(created_view.id.starts_with("px_") && created_view.id.len() == 15);
        assert_eq!(created_view.masked_endpoint, "socks5://•••");
        assert!(created_view.has_auth && created_view.has_password);
        assert_eq!(created_view.usage_count, 0);
        let view_json = serde_json::to_string(&created_view).unwrap();
        assert!(!view_json.contains("198.51.100.77"));
        assert!(!view_json.contains("nl_user"));
        assert!(!view_json.contains("SUPER_SECRET_SAVED_PW"));

        // Verify password is encrypted with enc:v1: in raw SQLite
        {
            let conn = store.lock().unwrap();
            let raw_pw: String = conn
                .query_row("SELECT password FROM saved_proxies WHERE id = ?1", params![&created_view.id], |r| r.get(0))
                .unwrap();
            assert!(Vault::is_encrypted(&raw_pw) && !raw_pw.contains("SUPER_SECRET_SAVED_PW"));
        }

        // get_saved_proxy decrypts password internally
        let full = store.get_saved_proxy(&created_view.id).unwrap().unwrap();
        assert_eq!(full.spec.password.expose(), "SUPER_SECRET_SAVED_PW");

        // 3. Save proxy check strips direct_ip
        let mut chk = sample_check("198.51.100.77");
        chk.direct_ip = Some("203.0.113.55".into());
        let checked_view = store.save_saved_proxy_check(&created_view.id, &chk).unwrap();
        assert_eq!(checked_view.last_check.as_ref().unwrap().direct_ip, None);
        {
            let conn = store.lock().unwrap();
            let raw_chk: String = conn
                .query_row("SELECT last_check_json FROM saved_proxies WHERE id = ?1", params![&created_view.id], |r| r.get(0))
                .unwrap();
            assert!(!raw_chk.contains("203.0.113.55"));
        }

        // 4. Update saved proxy keeping existing password when new password is empty
        let updated_view = store
            .update_saved_proxy(
                &created_view.id,
                SavedProxyUpdateInput {
                    name: Some("Нидерланды — обновлённый".into()),
                    spec: Some(ProxySpec {
                        scheme: ProxyScheme::Socks5,
                        host: "198.51.100.88".into(),
                        port: 1081,
                        username: "nl_user".into(),
                        password: RedactedString::default(),
                        has_password: true,
                    }),
                    keep_existing_password: true,
                    note: Some("Новая заметка".into()),
                },
            )
            .unwrap();
        assert_eq!(updated_view.name, "Нидерланды — обновлённый");
        assert!(updated_view.has_password);
        // Host changed -> last_check invalidated
        assert!(updated_view.last_check.is_none());
        let after_update = store.get_saved_proxy(&created_view.id).unwrap().unwrap();
        assert_eq!(after_update.spec.host, "198.51.100.88");
        assert_eq!(after_update.spec.port, 1081);
        assert_eq!(after_update.spec.password.expose(), "SUPER_SECRET_SAVED_PW");

        // 5. Link two profiles to saved proxy & check usage_count + resolve_effective_proxy
        let p1 = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_lib_01".into()),
                    name: "Lib Profile 1".into(),
                    proxy_id: Some(created_view.id.clone()),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        let p2 = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_lib_02".into()),
                    name: "Lib Profile 2".into(),
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Http,
                        host: "inline.example.com".into(),
                        port: 8080,
                        username: String::new(),
                        password: RedactedString::default(),
                        has_password: false,
                    }),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        assert_eq!(p1.proxy_id.as_deref(), Some(created_view.id.as_str()));
        assert!(p1.proxy.is_none());
        assert_eq!(resolve_effective_proxy(&store, &p1).unwrap().unwrap().host, "198.51.100.88");
        assert_eq!(resolve_effective_proxy(&store, &p2).unwrap().unwrap().host, "inline.example.com");

        // Switch p2 to library proxy via update_profile
        let p2_updated = store
            .update_profile(
                &p2.id,
                ProfileUpdateInput {
                    proxy_id: Some(created_view.id.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(p2_updated.proxy_id.as_deref(), Some(created_view.id.as_str()));
        assert!(p2_updated.proxy.is_none());

        // Switch p2 back to inline proxy via update_profile without setting proxy_id -> clears proxy_id
        let p2_inline = store
            .update_profile(
                &p2.id,
                ProfileUpdateInput {
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Http,
                        host: "inline-override.example.com".into(),
                        port: 8888,
                        username: String::new(),
                        password: RedactedString::default(),
                        has_password: false,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(p2_inline.proxy_id, None, "setting inline proxy without proxy_id must clear stale proxy_id");
        assert_eq!(
            resolve_effective_proxy(&store, &p2_inline).unwrap().unwrap().host,
            "inline-override.example.com"
        );

        // Switch p2 back to library proxy so usage_count test below sees both profiles
        let p2_relinked = store
            .update_profile(
                &p2.id,
                ProfileUpdateInput {
                    proxy_id: Some(created_view.id.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(p2_relinked.proxy_id.as_deref(), Some(created_view.id.as_str()));

        // Clearing username in update_saved_proxy resets password & has_password even with keep_existing_password=true
        let cleared_auth_view = store
            .update_saved_proxy(
                &created_view.id,
                SavedProxyUpdateInput {
                    spec: Some(ProxySpec {
                        scheme: ProxyScheme::Socks5,
                        host: "198.51.100.88".into(),
                        port: 1081,
                        username: "   ".into(),
                        password: RedactedString::default(),
                        has_password: true,
                    }),
                    keep_existing_password: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!cleared_auth_view.has_password);
        let cleared_full = store.get_saved_proxy(&created_view.id).unwrap().unwrap();
        assert!(cleared_full.spec.username.is_empty());
        assert!(cleared_full.spec.password.is_empty());
        assert!(!cleared_full.spec.has_password);

        let list = store.list_saved_proxies().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].usage_count, 2);

        // 6. Delete saved proxy -> transactionally unlinks both profiles and reports affected_profiles = 2
        let del = store.delete_saved_proxy(&created_view.id).unwrap();
        assert!(del.deleted);
        assert_eq!(del.affected_profiles, 2);
        assert!(store.list_saved_proxies().unwrap().is_empty());
        assert_eq!(store.get_profile(&p1.id).unwrap().unwrap().proxy_id, None);
        assert_eq!(store.get_profile(&p2.id).unwrap().unwrap().proxy_id, None);
        assert!(resolve_effective_proxy(&store, &store.get_profile(&p1.id).unwrap().unwrap()).unwrap().is_none());
    }

    #[test]
    fn region_changed_from_tracks_country_change_and_clears_on_same_country() {
        let store = Store::open_in_memory().unwrap();
        let make_geo_check = |ip: &str, cc: &str| ProxyCheckResult {
            geo: Some(crate::models::GeoIpInfo {
                ip: ip.into(),
                country_code: Some(cc.into()),
                country_name: Some(cc.into()),
                region: None,
                city: None,
                timezone: Some("Europe/Berlin".into()),
                locale: Some("de".into()),
                isp: None,
                latitude: None,
                longitude: None,
                source: "test".into(),
            }),
            ..sample_check(ip)
        };

        // 1. Saved proxy: first check DE -> None; second check NL -> Some("DE"); third check NL -> None
        let saved = store.create_saved_proxy(SavedProxyCreateInput {
            name: "EU Proxy".into(),
            spec: sample_proxy(),
            note: String::new(),
        }).unwrap();
        let c1 = store.save_saved_proxy_check(&saved.id, &make_geo_check("1.1.1.1", "de")).unwrap();
        assert_eq!(c1.last_check.as_ref().unwrap().region_changed_from, None);
        let c2 = store.save_saved_proxy_check(&saved.id, &make_geo_check("2.2.2.2", "nl")).unwrap();
        assert_eq!(c2.last_check.as_ref().unwrap().region_changed_from.as_deref(), Some("DE"));
        let c3 = store.save_saved_proxy_check(&saved.id, &make_geo_check("2.2.2.3", "NL")).unwrap();
        assert_eq!(c3.last_check.as_ref().unwrap().region_changed_from, None);

        // 2. Inline profile proxy via save_proxy_check_if_matching
        let prof = store.create_profile(ProfileCreateInput {
            name: "Inline Geo".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();
        assert!(store.save_proxy_check_if_matching(&prof.id, &sample_proxy(), &make_geo_check("3.3.3.3", "US")).unwrap());
        assert_eq!(store.get_profile(&prof.id).unwrap().unwrap().last_proxy_check.unwrap().region_changed_from, None);
        assert!(store.save_proxy_check_if_matching(&prof.id, &sample_proxy(), &make_geo_check("4.4.4.4", "GB")).unwrap());
        assert_eq!(store.get_profile(&prof.id).unwrap().unwrap().last_proxy_check.unwrap().region_changed_from.as_deref(), Some("US"));
    }

    #[test]
    fn audit9_resilient_list_on_vault_error_and_delete_saved_proxy_and_country_survival() {
        let store = Store::open_in_memory().unwrap();

        // #4: Corrupted encrypted password on one profile and one saved proxy must NOT break list_profiles / list_saved_proxies
        let good_prof = store.create_profile(ProfileCreateInput {
            name: "Good Profile".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();
        let bad_prof = store.create_profile(ProfileCreateInput {
            name: "Bad Vault Profile".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();
        let good_sp = store.create_saved_proxy(SavedProxyCreateInput {
            name: "Good Proxy".into(),
            spec: sample_proxy(),
            note: String::new(),
        }).unwrap();
        let bad_sp = store.create_saved_proxy(SavedProxyCreateInput {
            name: "Bad Vault Proxy".into(),
            spec: sample_proxy(),
            note: String::new(),
        }).unwrap();

        // Corrupt ciphertext in DB directly for bad_prof and bad_sp
        {
            let conn = store.lock().unwrap();
            let corrupt_proxy_json = serde_json::to_string(&ProxySpec {
                password: RedactedString::new("enc:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                ..sample_proxy()
            }).unwrap();
            conn.execute("UPDATE profiles SET proxy_json = ?2 WHERE id = ?1", params![&bad_prof.id, &corrupt_proxy_json]).unwrap();
            conn.execute("UPDATE saved_proxies SET password = ?2 WHERE id = ?1", params![&bad_sp.id, "enc:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]).unwrap();
        }

        let profiles = store.list_profiles(&ProfileListFilter::default()).unwrap();
        assert_eq!(profiles.len(), 2);
        let p_bad = profiles.iter().find(|p| p.id == bad_prof.id).unwrap();
        assert_eq!(p_bad.proxy_error.as_deref(), Some(DECRYPT_PASSWORD_ERROR_MSG));
        assert!(!p_bad.proxy.as_ref().unwrap().has_password);
        assert!(p_bad.proxy.as_ref().unwrap().password.is_empty());
        assert!(profiles.iter().any(|p| p.id == good_prof.id && p.proxy_error.is_none()));

        let proxies = store.list_saved_proxies().unwrap();
        assert_eq!(proxies.len(), 2);
        let sp_bad = proxies.iter().find(|p| p.id == bad_sp.id).unwrap();
        assert_eq!(sp_bad.last_check.as_ref().unwrap().diagnostic_message, DECRYPT_PASSWORD_ERROR_MSG);

        // #19 + #15 + #14: last_known_country_code survives a failed check without geo,
        // host is redacted in saved diagnostic_message/error_detail, and save_saved_proxy_check_if_matching checks spec identity.
        let de_check = ProxyCheckResult {
            geo: Some(crate::models::GeoIpInfo {
                ip: "1.1.1.1".into(), country_code: Some("DE".into()), country_name: Some("Germany".into()),
                region: None, city: None, timezone: Some("Europe/Berlin".into()), locale: Some("de".into()),
                isp: None, latitude: None, longitude: None, source: "test".into(),
            }),
            ..sample_check("1.1.1.1")
        };
        let _ = store.save_saved_proxy_check_if_matching(&good_sp.id, &sample_proxy(), &de_check).unwrap().unwrap();
        let wrong_spec = ProxySpec { host: "different.example.com".into(), ..sample_proxy() };
        assert!(store.save_saved_proxy_check_if_matching(&good_sp.id, &wrong_spec, &de_check).unwrap().is_none());

        let failed_with_host = ProxyCheckResult {
            status: ProxyStatus::Failed,
            failure_reason: Some(crate::models::ProxyFailureReason::DnsFailed),
            diagnostic_message: "DNS failed for de-proxy.example.com:1080".into(),
            exit_ip: None, direct_ip: None, rotating: false, latency_ms: None, geo: None,
            attempts: vec![crate::models::ProxyCheckAttempt {
                ok: false, exit_ip: None, latency_ms: None,
                failure_reason: Some(crate::models::ProxyFailureReason::DnsFailed),
                http_status: None,
                error_detail: Some("lookup DE-PROXY.EXAMPLE.COM failed".into()),
            }],
            checked_at: 200, udp_supported: None, region_changed_from: None, last_known_country_code: None,
        };
        let after_fail = store.save_saved_proxy_check(&good_sp.id, &failed_with_host).unwrap();
        let fail_chk = after_fail.last_check.as_ref().unwrap();
        assert_eq!(fail_chk.last_known_country_code.as_deref(), Some("DE"));
        assert!(!fail_chk.diagnostic_message.to_lowercase().contains("de-proxy.example.com"));
        assert!(fail_chk.diagnostic_message.contains("<proxy>"));
        assert!(!fail_chk.attempts[0].error_detail.as_ref().unwrap().to_lowercase().contains("de-proxy.example.com"));

        let nl_check = ProxyCheckResult {
            geo: Some(crate::models::GeoIpInfo {
                ip: "2.2.2.2".into(), country_code: Some("NL".into()), country_name: Some("Netherlands".into()),
                region: None, city: None, timezone: Some("Europe/Amsterdam".into()), locale: Some("nl".into()),
                isp: None, latitude: None, longitude: None, source: "test".into(),
            }),
            ..sample_check("2.2.2.2")
        };
        let after_nl = store.save_saved_proxy_check(&good_sp.id, &nl_check).unwrap();
        assert_eq!(after_nl.last_check.as_ref().unwrap().region_changed_from.as_deref(), Some("DE"));
        assert_eq!(after_nl.last_check.as_ref().unwrap().last_known_country_code.as_deref(), Some("NL"));

        // #12: delete_saved_proxy clears proxy_id & last_proxy_check, resets non-manual tz/locale/geo, and sets proxy_error
        let mut linked = store.create_profile(ProfileCreateInput {
            name: "Linked Proxy Profile".into(),
            proxy_id: Some(good_sp.id.clone()),
            ..Default::default()
        }, 136, 8).unwrap();
        linked.fingerprint.timezone = "Asia/Tokyo".into();
        linked.fingerprint.timezone_manual = false;
        linked.fingerprint.locale = "ja-JP".into();
        store.update_profile(&linked.id, ProfileUpdateInput {
            fingerprint: Some(linked.fingerprint.clone()),
            ..Default::default()
        }).unwrap();

        let del = store.delete_saved_proxy(&good_sp.id).unwrap();
        assert!(del.deleted && del.affected_profiles == 1);
        let after_del = store.get_profile(&linked.id).unwrap().unwrap();
        assert_eq!(after_del.proxy_id, None);
        assert_eq!(after_del.last_proxy_check, None);
        assert_eq!(after_del.proxy_error.as_deref(), Some(DELETED_SAVED_PROXY_ERROR_MSG));
        assert_eq!(after_del.fingerprint.timezone, crate::locale::system_timezone());
    }

    #[test]
    fn audit10_vault_degraded_recovery_and_delete_saved_proxy_cleanup() {
        let store = Store::open_in_memory().unwrap();
        let profiles_root = std::env::temp_dir().join(format!("adb-a10-store-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&profiles_root).unwrap();

        let bad_prof = store.create_profile(ProfileCreateInput {
            name: "Corrupt Inline".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();
        let bad_prof_trash = store.create_profile(ProfileCreateInput {
            name: "Corrupt For Trash".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();
        let bad_sp = store.create_saved_proxy(SavedProxyCreateInput {
            name: "Corrupt Saved Proxy".into(),
            spec: sample_proxy(),
            note: "initial".into(),
        }).unwrap();
        // Give saved proxy a Working last_check before corrupting its ciphertext
        store.save_saved_proxy_check(&bad_sp.id, &sample_check("1.2.3.4")).unwrap();

        {
            let conn = store.lock().unwrap();
            let corrupt_proxy_json = serde_json::to_string(&ProxySpec {
                password: RedactedString::new("enc:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                ..sample_proxy()
            }).unwrap();
            conn.execute("UPDATE profiles SET proxy_json = ?2 WHERE id = ?1", params![&bad_prof.id, &corrupt_proxy_json]).unwrap();
            conn.execute("UPDATE profiles SET proxy_json = ?2 WHERE id = ?1", params![&bad_prof_trash.id, &corrupt_proxy_json]).unwrap();
            conn.execute("UPDATE saved_proxies SET password = ?2 WHERE id = ?1", params![&bad_sp.id, "enc:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]).unwrap();
        }

        // #1: list_saved_proxies marks previously Working proxy as Failed when password cannot be decrypted
        let listed_sp = store.list_saved_proxies().unwrap();
        let sp_view = listed_sp.iter().find(|p| p.id == bad_sp.id).unwrap();
        assert_eq!(sp_view.last_check.as_ref().unwrap().status, ProxyStatus::Failed);
        assert_eq!(sp_view.last_check.as_ref().unwrap().diagnostic_message, DECRYPT_PASSWORD_ERROR_MSG);

        // #9: get_saved_proxy_reveal works without decrypting password
        let reveal = store.get_saved_proxy_reveal(&bad_sp.id).unwrap().unwrap();
        assert_eq!(reveal.host, "de-proxy.example.com");
        assert_eq!(reveal.port, 1080);
        assert_eq!(reveal.username, "user1");
        assert!(reveal.has_password);

        // Strict get_profile / get_saved_proxy still return VaultError
        assert!(matches!(store.get_profile(&bad_prof.id), Err(StoreError::Vault(_))));
        assert!(matches!(store.get_saved_proxy(&bad_sp.id), Err(StoreError::Vault(_))));

        // #9: update_saved_proxy allows renaming while keeping corrupt ciphertext, rejects keeping unreadable password, allows setting new password
        let renamed_sp = store.update_saved_proxy(&bad_sp.id, SavedProxyUpdateInput {
            name: Some("Renamed Corrupt".into()),
            ..Default::default()
        }).unwrap();
        assert_eq!(renamed_sp.name, "Renamed Corrupt");
        assert!(matches!(store.get_saved_proxy(&bad_sp.id), Err(StoreError::Vault(_))));

        let keep_err = store.update_saved_proxy(&bad_sp.id, SavedProxyUpdateInput {
            spec: Some(ProxySpec {
                password: RedactedString::default(),
                has_password: true,
                ..sample_proxy()
            }),
            keep_existing_password: true,
            ..Default::default()
        });
        assert!(matches!(keep_err, Err(StoreError::Vault(_))));

        let fixed_sp = store.update_saved_proxy(&bad_sp.id, SavedProxyUpdateInput {
            spec: Some(ProxySpec {
                password: RedactedString::new("new-secret"),
                has_password: true,
                ..sample_proxy()
            }),
            ..Default::default()
        }).unwrap();
        assert!(fixed_sp.has_password);
        assert_eq!(store.get_saved_proxy(&bad_sp.id).unwrap().unwrap().spec.password.expose(), "new-secret");

        // #9: update_profile allows rename/notes/set_keep_open/trash/restore/purge/clear_proxy/new_password, rejects keeping unreadable password
        let renamed_p = store.update_profile(&bad_prof.id, ProfileUpdateInput {
            name: Some("Renamed Profile".into()),
            notes: Some("Updated note".into()),
            ..Default::default()
        }).unwrap();
        assert_eq!(renamed_p.name, "Renamed Profile");
        assert!(matches!(store.get_profile(&bad_prof.id), Err(StoreError::Vault(_))));

        let kept_open = store.set_keep_open(&bad_prof.id, true).unwrap();
        assert!(kept_open.keep_open);

        let keep_p_err = store.update_profile(&bad_prof.id, ProfileUpdateInput {
            proxy: Some(ProxySpec {
                password: RedactedString::default(),
                has_password: true,
                ..sample_proxy()
            }),
            ..Default::default()
        });
        assert!(matches!(keep_p_err, Err(StoreError::Vault(_))));

        let fixed_p = store.update_profile(&bad_prof.id, ProfileUpdateInput {
            proxy: Some(ProxySpec {
                password: RedactedString::new("fixed-pass"),
                has_password: true,
                ..sample_proxy()
            }),
            ..Default::default()
        }).unwrap();
        assert_eq!(fixed_p.proxy_error, None);
        assert_eq!(store.get_profile(&bad_prof.id).unwrap().unwrap().proxy.unwrap().password.expose(), "fixed-pass");

        // trash -> restore -> trash -> purge on unreadable profile
        let trashed = store.trash_profile(&bad_prof_trash.id).unwrap();
        assert!(trashed.trashed_at > 0);
        let restored = store.restore_profile(&bad_prof_trash.id).unwrap();
        assert_eq!(restored.trashed_at, 0);
        store.trash_profile(&bad_prof_trash.id).unwrap();
        store.purge_trashed_profile(&bad_prof_trash.id, &profiles_root, false).unwrap();
        assert!(store.get_profile(&bad_prof_trash.id).unwrap().is_none());

        // #34: delete_saved_proxy clears fp_expected/fp_observed/fp_verdict and resets auto-geolocation even when timezone_manual == true
        let mut linked = store.create_profile(ProfileCreateInput {
            name: "Manual TZ Auto Geo".into(),
            proxy_id: Some(bad_sp.id.clone()),
            ..Default::default()
        }, 136, 8).unwrap();
        linked.fingerprint.timezone = "America/New_York".into();
        linked.fingerprint.timezone_manual = true;
        linked.fingerprint.geolocation = Some(crate::models::GeolocationConfig {
            latitude: 52.52,
            longitude: 13.405,
            accuracy: 50.0,
            manual: false,
        });
        store.update_profile(&linked.id, ProfileUpdateInput {
            fingerprint: Some(linked.fingerprint.clone()),
            ..Default::default()
        }).unwrap();
        {
            let conn = store.lock().unwrap();
            let obs_json = serde_json::to_string(&ObservedFingerprint::default()).unwrap();
            let verdict_json = serde_json::to_string(&FingerprintVerdict {
                matched: true,
                mismatches: vec![],
                checked_at: 123,
            }).unwrap();
            conn.execute(
                "UPDATE profiles SET fp_expected_json = ?2, fp_observed_json = ?3, fp_verdict_json = ?4 WHERE id = ?1",
                params![&linked.id, &obs_json, &obs_json, &verdict_json],
            ).unwrap();
        }

        let del = store.delete_saved_proxy(&bad_sp.id).unwrap();
        assert!(del.deleted && del.affected_profiles == 1);
        let after = store.get_profile(&linked.id).unwrap().unwrap();
        assert_eq!(after.fp_expected, None);
        assert_eq!(after.fp_observed, None);
        assert_eq!(after.fp_verdict, None);
        assert_eq!(after.fingerprint.timezone, "America/New_York");
        assert_eq!(
            after.fingerprint.geolocation,
            geolocation_for_timezone(after.fingerprint.seed, "America/New_York")
        );
    }

    #[test]
    fn audit11_inline_proxy_quarantine_unreadable_vault_preserve_manual_tz_geo_and_create_cred() {
        let store = Store::open_in_memory().unwrap();

        // #5 + #9: Inline proxy transient failures (Timeout, DnsFailed) must NOT set proxy_error;
        // fatal failures (ProxyBypassed, AuthenticationFailed) MUST set proxy_error.
        let p_inline = store.create_profile(ProfileCreateInput {
            name: "Inline Proxy".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();

        for transient in [
            crate::models::ProxyFailureReason::Timeout,
            crate::models::ProxyFailureReason::DnsFailed,
            crate::models::ProxyFailureReason::ConnectionFailed,
            crate::models::ProxyFailureReason::NetworkUnreachable,
        ] {
            let updated = store.save_proxy_check(&p_inline.id, &ProxyCheckResult {
                status: ProxyStatus::Failed,
                failure_reason: Some(transient),
                diagnostic_message: "temporary network error".into(),
                exit_ip: None, direct_ip: None, rotating: false, latency_ms: None, geo: None,
                attempts: vec![], checked_at: 100, udp_supported: None,
                region_changed_from: None, last_known_country_code: None,
            }).unwrap();
            assert_eq!(
                updated.proxy_error, None,
                "transient failure {transient:?} on inline proxy must NOT set proxy_error"
            );
        }

        let bypassed = store.save_proxy_check(&p_inline.id, &ProxyCheckResult {
            status: ProxyStatus::Failed,
            failure_reason: Some(crate::models::ProxyFailureReason::ProxyBypassed),
            diagnostic_message: "IP leak detected".into(),
            exit_ip: Some("1.2.3.4".into()), direct_ip: Some("1.2.3.4".into()),
            rotating: false, latency_ms: Some(10), geo: None, attempts: vec![], checked_at: 101,
            udp_supported: None, region_changed_from: None, last_known_country_code: None,
        }).unwrap();
        assert_eq!(bypassed.proxy_error.as_deref(), Some("IP leak detected"));

        // #24: Removing proxy (clear_proxy / clear_proxy_id) when timezone_manual == true
        // resets auto-geolocation to match manual timezone instead of keeping removed proxy coordinates.
        let mut p_tz = store.create_profile(ProfileCreateInput {
            name: "ManualTZ RemoveProxy".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();
        p_tz.fingerprint.timezone = "America/New_York".into();
        p_tz.fingerprint.timezone_manual = true;
        p_tz.fingerprint.geolocation = Some(crate::models::GeolocationConfig {
            latitude: 52.52,
            longitude: 13.405,
            accuracy: 100.0,
            manual: false,
        });
        store.update_profile(&p_tz.id, ProfileUpdateInput {
            fingerprint: Some(p_tz.fingerprint.clone()),
            ..Default::default()
        }).unwrap();
        let after_clear = store.update_profile(&p_tz.id, ProfileUpdateInput {
            clear_proxy: true,
            ..Default::default()
        }).unwrap();
        assert_eq!(after_clear.fingerprint.timezone, "America/New_York");
        assert_eq!(
            after_clear.fingerprint.geolocation,
            geolocation_for_timezone(after_clear.fingerprint.seed, "America/New_York"),
            "clearing proxy with timezone_manual=true must reset auto-geo to manual timezone"
        );

        // #10 + #16 + #23: Unreadable Vault password on profile & saved proxy:
        // - renaming preserves raw DB last_check_json / proxy_error (no synthetic corruption written to SQLite!)
        // - keeping unreadable password returns Russian error message
        // - create_credential succeeds on profile with unreadable proxy password
        let working_chk = sample_check("198.51.100.55");
        let sp = store.create_saved_proxy(SavedProxyCreateInput {
            name: "VaultTest Proxy".into(),
            spec: sample_proxy(),
            note: "init".into(),
        }).unwrap();
        store.save_saved_proxy_check(&sp.id, &working_chk).unwrap();

        let prof_v = store.create_profile(ProfileCreateInput {
            name: "VaultTest Profile".into(),
            proxy: Some(sample_proxy()),
            ..Default::default()
        }, 136, 8).unwrap();

        // Save original encrypted blobs so we can simulate temporary Keychain failure then recovery
        let (orig_sp_pw, orig_prof_proxy_json): (String, String) = {
            let conn = store.lock().unwrap();
            let sp_pw: String = conn.query_row("SELECT password FROM saved_proxies WHERE id = ?1", params![&sp.id], |r| r.get(0)).unwrap();
            let p_json: String = conn.query_row("SELECT proxy_json FROM profiles WHERE id = ?1", params![&prof_v.id], |r| r.get(0)).unwrap();
            conn.execute("UPDATE saved_proxies SET password = 'enc:v1:corrupted_temp' WHERE id = ?1", params![&sp.id]).unwrap();
            let mut pj: serde_json::Value = serde_json::from_str(&p_json).unwrap();
            pj["password"] = serde_json::Value::String("enc:v1:corrupted_temp".into());
            conn.execute("UPDATE profiles SET proxy_json = ?2 WHERE id = ?1", params![&prof_v.id, pj.to_string()]).unwrap();
            (sp_pw, p_json)
        };

        // Rename saved proxy while unreadable -> returned view is degraded, but DB still keeps Working last_check_json!
        let renamed_sp = store.update_saved_proxy(&sp.id, SavedProxyUpdateInput {
            name: Some("VaultTest Proxy Renamed".into()),
            ..Default::default()
        }).unwrap();
        assert_eq!(renamed_sp.last_check.as_ref().unwrap().status, ProxyStatus::Failed);

        // Rename profile while unreadable -> returned profile shows DECRYPT_PASSWORD_ERROR_MSG, but DB proxy_error stays NULL!
        let renamed_p = store.update_profile(&prof_v.id, ProfileUpdateInput {
            name: Some("VaultTest Profile Renamed".into()),
            ..Default::default()
        }).unwrap();
        assert_eq!(renamed_p.proxy_error.as_deref(), Some(DECRYPT_PASSWORD_ERROR_MSG));

        // #16: Russian Vault error messages when attempting to keep unreadable password
        let err_sp = store.update_saved_proxy(&sp.id, SavedProxyUpdateInput {
            spec: Some(ProxySpec { password: RedactedString::default(), has_password: true, ..sample_proxy() }),
            keep_existing_password: true,
            ..Default::default()
        }).unwrap_err();
        assert!(
            err_sp.to_string().contains("Не удалось расшифровать прежний пароль прокси"),
            "expected Russian Vault error for saved proxy, got: {err_sp}"
        );
        let err_p = store.update_profile(&prof_v.id, ProfileUpdateInput {
            proxy: Some(ProxySpec { password: RedactedString::default(), has_password: true, ..sample_proxy() }),
            ..Default::default()
        }).unwrap_err();
        assert!(
            err_p.to_string().contains("Не удалось расшифровать прежний пароль прокси"),
            "expected Russian Vault error for profile proxy, got: {err_p}"
        );

        // #23: create_credential succeeds on profile with unreadable proxy password
        let cred = store.create_credential(&prof_v.id, CredentialCreateInput {
            label: "GitHub".into(),
            origin_pattern: "github.com".into(),
            username: "dev@example.com".into(),
            password: RedactedString::new("s3cr3t"),
            notes: String::new(),
        }).expect("create_credential must succeed when profile proxy password is temporarily unreadable");
        assert_eq!(cred.label, "GitHub");

        // Now simulate Keychain recovery by restoring the original encrypted blobs (without touching last_check_json / proxy_error!)
        {
            let conn = store.lock().unwrap();
            conn.execute("UPDATE saved_proxies SET password = ?2 WHERE id = ?1", params![&sp.id, &orig_sp_pw]).unwrap();
            conn.execute("UPDATE profiles SET proxy_json = ?2 WHERE id = ?1", params![&prof_v.id, &orig_prof_proxy_json]).unwrap();
        }
        let recovered_sp = store.get_saved_proxy(&sp.id).unwrap().unwrap();
        assert_eq!(
            recovered_sp.last_check.as_ref().map(|c| c.status),
            Some(ProxyStatus::Working),
            "renaming unreadable saved proxy must NOT overwrite raw last_check_json in DB"
        );
        let recovered_p = store.get_profile(&prof_v.id).unwrap().unwrap();
        assert_eq!(
            recovered_p.proxy_error, None,
            "renaming unreadable profile must NOT persist synthetic DECRYPT_PASSWORD_ERROR_MSG in DB"
        );
    }

    #[test]
    fn create_profile_defaults_platform_os_to_host() {
        let store = Store::open_in_memory().unwrap();
        let profile = store
            .create_profile(
                ProfileCreateInput {
                    name: "Host OS Default".into(),
                    ..Default::default()
                },
                136,
                8,
            )
            .unwrap();
        assert_eq!(profile.fingerprint.platform_os, PlatformOs::host());
    }

    #[test]
    fn auto_syncs_fingerprint_from_proxy_geo_across_create_update_and_save_check() {
        let store = Store::open_in_memory().unwrap();
        let uk_geo = GeoIpInfo {
            ip: "87.81.17.130".into(),
            country_code: Some("GB".into()),
            country_name: Some("United Kingdom".into()),
            region: Some("England".into()),
            city: Some("London".into()),
            timezone: Some("Europe/London".into()),
            locale: Some("en-GB".into()),
            isp: Some("TalkTalk".into()),
            latitude: Some(51.5074),
            longitude: Some(-0.1278),
            source: "test".into(),
        };
        let uk_check = ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "ok".into(),
            exit_ip: Some("87.81.17.130".into()),
            direct_ip: None,
            rotating: false,
            latency_ms: Some(40),
            geo: Some(uk_geo.clone()),
            attempts: vec![],
            checked_at: 1000,
            udp_supported: Some(true),
            region_changed_from: None,
            last_known_country_code: None,
        };
        let de_geo = GeoIpInfo {
            ip: "185.220.101.1".into(),
            country_code: Some("DE".into()),
            country_name: Some("Germany".into()),
            region: None,
            city: Some("Berlin".into()),
            timezone: Some("Europe/Berlin".into()),
            locale: Some("de-DE".into()),
            isp: None,
            latitude: Some(52.52),
            longitude: Some(13.405),
            source: "test".into(),
        };
        let de_check = ProxyCheckResult {
            exit_ip: Some("185.220.101.1".into()),
            geo: Some(de_geo.clone()),
            checked_at: 2000,
            ..uk_check.clone()
        };

        // 1. create_profile with inline proxy + last_proxy_check.geo
        let mut initial_fp = generate_fingerprint("p-inline-geo", PlatformOs::host(), 136, 8, Some("Asia/Makassar"), Some("en-US"));
        initial_fp.timezone_manual = false;
        let p_inline = store.create_profile(ProfileCreateInput {
            name: "Inline UK".into(),
            proxy: Some(sample_proxy()),
            last_proxy_check: Some(uk_check.clone()),
            fingerprint: Some(initial_fp.clone()),
            ..Default::default()
        }, 136, 8).unwrap();
        assert_eq!(p_inline.fingerprint.timezone, "Europe/London");
        assert_eq!(p_inline.fingerprint.locale, "en-GB");
        assert_eq!(p_inline.fingerprint.languages, crate::locale::languages_for_locale("en-GB"));
        let g = p_inline.fingerprint.geolocation.as_ref().unwrap();
        assert!((g.latitude - 51.5074).abs() < 0.001 && (g.longitude - (-0.1278)).abs() < 0.001);

        // 2. create_profile with library proxy_id whose saved_proxies.last_check has geo
        let sp_uk = store.create_saved_proxy(SavedProxyCreateInput {
            name: "UK Library".into(),
            spec: sample_proxy(),
            note: String::new(),
        }).unwrap();
        store.save_saved_proxy_check(&sp_uk.id, &uk_check).unwrap();

        let p_lib = store.create_profile(ProfileCreateInput {
            name: "Library UK".into(),
            proxy_id: Some(sp_uk.id.clone()),
            fingerprint: Some(initial_fp.clone()),
            ..Default::default()
        }, 136, 8).unwrap();
        assert_eq!(p_lib.fingerprint.timezone, "Europe/London");
        assert_eq!(p_lib.fingerprint.locale, "en-GB");
        let g_lib = p_lib.fingerprint.geolocation.as_ref().unwrap();
        assert!((g_lib.latitude - 51.5074).abs() < 0.001 && (g_lib.longitude - (-0.1278)).abs() < 0.001);

        // 3. update_profile with last_proxy_check.geo AND switching proxy_id clears stale attestation
        let obs = ObservedFingerprint {
            ua: Some("ua".into()), chrome: None, platform: None, language: Some("en-GB".into()),
            languages: vec!["en-GB".into()], timezone: Some("Europe/London".into()),
            hardware_concurrency: Some(8), device_memory: Some(8.0), webgl_vendor: None,
            webgl_renderer: None, canvas: None, audio: None, screen: None, available_screen: None,
            color_depth: None, device_pixel_ratio: None, ua_ch_platform: None,
            ua_ch_platform_version: None, ua_ch_brands: vec![], ua_ch_full_version_list: vec![],
            webrtc: None, webdriver: Some(false), geolocation: None, captured_at: 100, errors: vec![],
        };
        let verd = FingerprintVerdict { matched: true, mismatches: vec![], checked_at: 100 };
        store.save_fingerprint_attestation(&p_inline.id, Some(&obs), Some(&obs), Some(&verd)).unwrap();

        let expected_de_locale = crate::locale::locale_for_country_or_tz(Some("DE"), Some("Europe/Berlin"));
        let updated_inline = store.update_profile(&p_inline.id, ProfileUpdateInput {
            last_proxy_check: Some(de_check.clone()),
            ..Default::default()
        }).unwrap();
        assert_eq!(updated_inline.fingerprint.timezone, "Europe/Berlin");
        assert_eq!(updated_inline.fingerprint.locale, expected_de_locale);
        assert_eq!(updated_inline.fp_expected, None);
        assert_eq!(updated_inline.fp_observed, None);
        assert_eq!(updated_inline.fp_verdict, None);

        let sp_de = store.create_saved_proxy(SavedProxyCreateInput {
            name: "DE Library".into(),
            spec: ProxySpec { host: "185.220.101.1".into(), ..sample_proxy() },
            note: String::new(),
        }).unwrap();
        store.save_saved_proxy_check(&sp_de.id, &de_check).unwrap();
        store.save_fingerprint_attestation(&p_lib.id, Some(&obs), Some(&obs), Some(&verd)).unwrap();

        let switched_lib = store.update_profile(&p_lib.id, ProfileUpdateInput {
            proxy_id: Some(sp_de.id.clone()),
            ..Default::default()
        }).unwrap();
        assert_eq!(switched_lib.fingerprint.timezone, "Europe/Berlin");
        assert_eq!(switched_lib.fingerprint.locale, expected_de_locale);
        assert_eq!(switched_lib.fp_expected, None);
        assert_eq!(switched_lib.fp_observed, None);
        assert_eq!(switched_lib.fp_verdict, None);

        // 4. save_proxy_check and save_proxy_check_if_matching update timezone/locale/fingerprint_json
        store.save_fingerprint_attestation(&p_inline.id, Some(&obs), Some(&obs), Some(&verd)).unwrap();
        let after_save = store.save_proxy_check(&p_inline.id, &uk_check).unwrap();
        assert_eq!(after_save.fingerprint.timezone, "Europe/London");
        assert_eq!(after_save.fingerprint.locale, "en-GB");
        assert_eq!(after_save.fp_expected, None);
        assert_eq!(after_save.fp_observed, None);
        assert_eq!(after_save.fp_verdict, None);

        store.save_fingerprint_attestation(&p_inline.id, Some(&obs), Some(&obs), Some(&verd)).unwrap();
        assert!(store.save_proxy_check_if_matching(&p_inline.id, &sample_proxy(), &de_check).unwrap());
        let after_matching = store.get_profile(&p_inline.id).unwrap().unwrap();
        assert_eq!(after_matching.fingerprint.timezone, "Europe/Berlin");
        assert_eq!(after_matching.fingerprint.locale, expected_de_locale);
        assert_eq!(after_matching.fp_expected, None);
        assert_eq!(after_matching.fp_observed, None);
        assert_eq!(after_matching.fp_verdict, None);

        // 5. timezone_manual = true and geolocation.manual = true are strictly respected
        let mut manual_fp = generate_fingerprint("p-manual-tz", PlatformOs::host(), 136, 8, Some("America/New_York"), Some("en-US"));
        manual_fp.timezone_manual = true;
        manual_fp.geolocation = Some(GeolocationConfig {
            latitude: 35.6762,
            longitude: 139.6503,
            accuracy: 25.0,
            manual: true,
        });
        let p_manual = store.create_profile(ProfileCreateInput {
            name: "Manual TZ".into(),
            proxy: Some(sample_proxy()),
            last_proxy_check: Some(uk_check.clone()),
            fingerprint: Some(manual_fp.clone()),
            ..Default::default()
        }, 136, 8).unwrap();
        assert_eq!(p_manual.fingerprint.timezone, "America/New_York");
        assert_eq!(p_manual.fingerprint.locale, "en-US");
        assert_eq!(p_manual.fingerprint.geolocation, manual_fp.geolocation);

        let p_manual_after = store.save_proxy_check(&p_manual.id, &de_check).unwrap();
        assert_eq!(p_manual_after.fingerprint.timezone, "America/New_York");
        assert_eq!(p_manual_after.fingerprint.locale, "en-US");
        assert_eq!(p_manual_after.fingerprint.geolocation, manual_fp.geolocation);
    }
}
