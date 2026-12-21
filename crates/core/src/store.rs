//! Thread-safe SQLite (WAL) persistence for profiles, groups, launches, extensions,
//! settings, soft-delete trash, and safe profile cloning.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::credentials::{normalize_domain_pattern, validate_origin_pattern};
use crate::fingerprint::{
    fnv1a_32, generate_fingerprint, geolocation_for_timezone, regenerate_fingerprint_with_seed,
};
use crate::models::{
    AppSettings, CloneMode, CloseCleanupPolicy, CredentialCreateInput, CredentialRecord,
    CredentialSummary, CredentialUpdateInput, DomainPacingRule, ExtensionRecord, FingerprintConfig,
    FingerprintVerdict, GroupRecord, LaunchRecord, ObservedFingerprint, PacingConfig, PacingMode,
    Profile, ProfileCreateInput, ProfileUpdateInput, ProxyCheckResult, ProxySpec, RedactedString,
    WebRtcPolicy,
};
use crate::profile_id::{
    generate_profile_id, resolve_profile_dir, validate_profile_id, ProfileIdError,
};
use crate::proxy::proxy_identity_key;

const SETTINGS_KEY_APP: &str = "app_settings";
const SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID: &str = "default_agent_profile_id";
const SETTINGS_KEY_PACING: &str = "pacing_json";

/// Lock and rebuildable cache files/directories excluded when cloning a profile with session data.
pub const CLONE_EXCLUDED_NAMES: &[&str] = &[
    "SingletonLock",
    "SingletonSocket",
    "SingletonCookie",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GrShaderCache",
    "ShaderCache",
    "GraphiteDawnCache",
    "component_crx_cache",
    "Code Cache",
    "Cache",
];

/// Errors returned by SQLite store operations.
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
    #[error("profile '{0}' is currently busy or running")]
    ProfileBusy(String),
    #[error("group '{0}' has child subgroups and cannot be deleted")]
    GroupHasChildren(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("cannot weaken pacing rule for domain '{domain}': existing mode is '{existing}', requested '{requested}'")]
    CannotWeakenPacingRule {
        domain: String,
        existing: PacingMode,
        requested: PacingMode,
    },
    #[error("store mutex was poisoned")]
    LockPoisoned,
}

/// Filtering criteria for [`Store::list_profiles`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileListFilter {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub keep_open_only: bool,
    #[serde(default)]
    pub trashed_only: bool,
    #[serde(default)]
    pub include_trashed: bool,
}

/// Thread-safe SQLite store for AntiDebrowser (safe to wrap in Tauri `State<Store>`).
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Opens or creates a file-backed SQLite database with WAL mode, foreign keys,
    /// busy timeout, and idempotent schema migrations.
    pub fn open(db_path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite database (ideal for tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        Ok(store)
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }

    fn migrate(&self) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS groups (
                name TEXT PRIMARY KEY,
                parent_name TEXT,
                label TEXT NOT NULL DEFAULT '',
                extension_defaults_json TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_groups_parent ON groups(parent_name);

            CREATE TABLE IF NOT EXISTS profiles (
                id TEXT PRIMARY KEY,
                custom_no TEXT,
                name TEXT NOT NULL,
                group_name TEXT NOT NULL DEFAULT '',
                tags_json TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '',
                proxy_json TEXT,
                proxy_error TEXT,
                last_proxy_check_json TEXT,
                fingerprint_seed INTEGER NOT NULL,
                platform_os TEXT NOT NULL,
                screen_width INTEGER NOT NULL,
                screen_height INTEGER NOT NULL,
                hardware_concurrency INTEGER NOT NULL,
                locale TEXT NOT NULL,
                timezone TEXT NOT NULL,
                timezone_manual INTEGER NOT NULL DEFAULT 0,
                stealth_ext_enabled INTEGER NOT NULL DEFAULT 1,
                fingerprint_json TEXT NOT NULL,
                fp_expected_json TEXT,
                fp_observed_json TEXT,
                fp_verdict_json TEXT,
                webrtc_policy TEXT NOT NULL DEFAULT 'disable_non_proxied_udp',
                keep_open INTEGER NOT NULL DEFAULT 0,
                block_agent_access INTEGER NOT NULL DEFAULT 0,
                close_cleanup_json TEXT NOT NULL DEFAULT '{}',
                extensions_json TEXT NOT NULL DEFAULT '[]',
                trashed_at INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_open_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_profiles_trashed_group ON profiles(trashed_at, group_name);
            CREATE INDEX IF NOT EXISTS idx_profiles_keep_open ON profiles(keep_open, trashed_at);
            CREATE INDEX IF NOT EXISTS idx_profiles_name ON profiles(name);

            CREATE TABLE IF NOT EXISTS launches (
                profile_id TEXT PRIMARY KEY,
                pid INTEGER NOT NULL,
                debug_port INTEGER NOT NULL,
                relay_port INTEGER,
                ws_url TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                binary_path TEXT NOT NULL,
                binary_sha256 TEXT NOT NULL,
                user_data_dir TEXT NOT NULL,
                persona_digest TEXT NOT NULL,
                persona_json TEXT NOT NULL,
                headless INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS extensions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                extension_id TEXT NOT NULL,
                load_dir TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS profile_credentials (
                id TEXT PRIMARY KEY,
                profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
                label TEXT NOT NULL,
                origin_pattern TEXT NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_profile_credentials_profile_id
                ON profile_credentials(profile_id);",
        )?;
        let (has_close_cleanup_col, has_block_agent_access_col) = {
            let mut stmt = conn.prepare("PRAGMA table_info(profiles)")?;
            let mut rows = stmt.query([])?;
            let mut found_close_cleanup = false;
            let mut found_block_agent_access = false;
            while let Some(row) = rows.next()? {
                let col_name: String = row.get(1)?;
                if col_name == "close_cleanup_json" {
                    found_close_cleanup = true;
                } else if col_name == "block_agent_access" {
                    found_block_agent_access = true;
                }
            }
            (found_close_cleanup, found_block_agent_access)
        };
        if !has_close_cleanup_col {
            conn.execute(
                "ALTER TABLE profiles ADD COLUMN close_cleanup_json TEXT NOT NULL DEFAULT '{}'",
                [],
            )?;
        }
        if !has_block_agent_access_col {
            conn.execute(
                "ALTER TABLE profiles ADD COLUMN block_agent_access INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        Ok(())
    }

    // ========================================================================
    // Profiles
    // ========================================================================

    /// Creates a new profile. An explicit `id` that already exists (active or trashed) is rejected
    /// with [`StoreError::AlreadyExists`] so a create can never silently overwrite another profile.
    pub fn create_profile(
        &self,
        input: ProfileCreateInput,
        chromium_major: u32,
        host_cores: u32,
    ) -> Result<Profile, StoreError> {
        let id = match input.id {
            Some(ref raw) => {
                validate_profile_id(raw)?;
                raw.clone()
            }
            None => generate_profile_id(),
        };

        let name = input.name.trim().to_owned();
        if name.is_empty() {
            return Err(StoreError::InvalidInput(
                "profile name must not be empty".to_owned(),
            ));
        }

        let group_name = input.group_name.trim().to_owned();
        let custom_no = clean_opt_string(input.custom_no);
        let tags = clean_string_list(input.tags);
        let extensions = clean_string_list(input.extensions);
        let platform_os = input.platform_os.unwrap_or_default();
        let fingerprint = input.fingerprint.unwrap_or_else(|| {
            generate_fingerprint(&id, platform_os, chromium_major, host_cores, None, None)
        });
        let webrtc_policy = input.webrtc_policy.unwrap_or_default();
        let now = now_ms();

        let conn = self.lock()?;

        let already_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?1",
                params![&id],
                |row| row.get(0),
            )
            .optional()?;
        if already_exists.is_some() {
            return Err(StoreError::AlreadyExists(id));
        }

        if !group_name.is_empty() {
            ensure_group_exists(&conn, &group_name, now)?;
        }

        let tags_json = serde_json::to_string(&tags)?;
        let proxy_json = input.proxy.as_ref().map(serde_json::to_string).transpose()?;
        let fp_json = serde_json::to_string(&fingerprint)?;
        let webrtc_str = serialize_webrtc_policy(webrtc_policy)?;
        let close_cleanup = input.close_cleanup.unwrap_or_default();
        let close_cleanup_json = serde_json::to_string(&close_cleanup)?;
        let ext_json = serde_json::to_string(&extensions)?;
        let last_proxy_check_json = match (&input.proxy, &input.last_proxy_check) {
            (Some(_), Some(check)) => Some(serde_json::to_string(check)?),
            _ => None,
        };

        conn.execute(
            "INSERT INTO profiles (
                id, custom_no, name, group_name, tags_json, notes,
                proxy_json, proxy_error, last_proxy_check_json,
                fingerprint_seed, platform_os, screen_width, screen_height,
                hardware_concurrency, locale, timezone, timezone_manual,
                stealth_ext_enabled, fingerprint_json,
                fp_expected_json, fp_observed_json, fp_verdict_json,
                webrtc_policy, keep_open, block_agent_access, close_cleanup_json, extensions_json,
                trashed_at, created_at, updated_at, last_open_at
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, NULL, ?22,
                ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15,
                ?16, ?17,
                NULL, NULL, NULL,
                ?18, ?19, ?24, ?23, ?20,
                0, ?21, ?21, NULL
            )",
            params![
                &id,
                &custom_no,
                &name,
                &group_name,
                &tags_json,
                &input.notes,
                &proxy_json,
                i64::from(fingerprint.seed),
                fingerprint.platform_os.as_str(),
                i64::from(fingerprint.screen_width),
                i64::from(fingerprint.screen_height),
                i64::from(fingerprint.hardware_concurrency),
                &fingerprint.locale,
                &fingerprint.timezone,
                bool_to_int(fingerprint.timezone_manual),
                bool_to_int(fingerprint.stealth_extension_enabled),
                &fp_json,
                &webrtc_str,
                bool_to_int(input.keep_open),
                &ext_json,
                now,
                &last_proxy_check_json,
                &close_cleanup_json,
                bool_to_int(input.block_agent_access),
            ],
        )?;

        fetch_profile_by_id(&conn, &id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
    }

    /// Fetches a profile by ID (including trashed profiles).
    pub fn get_profile(&self, id: &str) -> Result<Option<Profile>, StoreError> {
        let conn = self.lock()?;
        fetch_profile_by_id(&conn, id)
    }

    /// Lists profiles matching the supplied filter.
    /// Query searches across `name`, `notes`, `tags`, `group_name`, `proxy host`, and `custom_no`.
    pub fn list_profiles(&self, filter: &ProfileListFilter) -> Result<Vec<Profile>, StoreError> {
        let conn = self.lock()?;

        let mut sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles WHERE 1=1");
        let mut bound_params: Vec<String> = Vec::new();

        if filter.trashed_only {
            sql.push_str(" AND trashed_at > 0");
        } else if !filter.include_trashed {
            sql.push_str(" AND trashed_at = 0");
        }

        if filter.keep_open_only {
            sql.push_str(" AND keep_open = 1");
        }

        if let Some(ref group) = filter.group_name {
            bound_params.push(group.clone());
            sql.push_str(&format!(" AND group_name = ?{}", bound_params.len()));
        }

        sql.push_str(" ORDER BY rowid ASC");

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bound_params.iter()), row_to_profile)?;

        let query_lower = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let tag_lower = filter
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_lowercase);

        let mut results = Vec::new();
        for row in rows {
            let profile = match row {
                Ok(profile) => profile,
                Err(err @ rusqlite::Error::FromSqlConversionFailure(..)) => {
                    // One corrupt JSON column must not hide every other profile from the list.
                    tracing::warn!(error = %err, "skipping profile row with unreadable data");
                    continue;
                }
                Err(err) => return Err(StoreError::Sqlite(err)),
            };

            if let Some(ref tag) = tag_lower {
                if !profile.tags.iter().any(|t| t.to_lowercase() == *tag) {
                    continue;
                }
            }

            if let Some(ref q) = query_lower {
                let matched = profile.name.to_lowercase().contains(q)
                    || profile.notes.to_lowercase().contains(q)
                    || profile.group_name.to_lowercase().contains(q)
                    || profile
                        .custom_no
                        .as_deref()
                        .is_some_and(|c| c.to_lowercase().contains(q))
                    || profile.tags.iter().any(|t| t.to_lowercase().contains(q))
                    || profile
                        .proxy
                        .as_ref()
                        .is_some_and(|p| p.host.to_lowercase().contains(q));
                if !matched {
                    continue;
                }
            }

            results.push(profile);
        }

        Ok(results)
    }

    /// Updates an active (non-trashed) profile in place without changing its `rowid` (`serial`).
    pub fn update_profile(
        &self,
        id: &str,
        patch: ProfileUpdateInput,
    ) -> Result<Profile, StoreError> {
        let mut conn = self.lock()?;
        let mut profile = fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))?;

        if profile.trashed_at > 0 {
            return Err(StoreError::ProfileTrashed(id.to_owned()));
        }

        if let Some(name) = patch.name {
            let trimmed = name.trim().to_owned();
            if trimmed.is_empty() {
                return Err(StoreError::InvalidInput(
                    "profile name must not be empty".to_owned(),
                ));
            }
            profile.name = trimmed;
        }

        if patch.clear_custom_no {
            profile.custom_no = None;
        } else if let Some(custom_no) = patch.custom_no {
            profile.custom_no = clean_opt_string(Some(custom_no));
        }

        let now = now_ms();

        if let Some(group_name) = patch.group_name {
            let trimmed = group_name.trim().to_owned();
            if !trimmed.is_empty() {
                ensure_group_exists(&conn, &trimmed, now)?;
            }
            profile.group_name = trimmed;
        }

        if let Some(tags) = patch.tags {
            profile.tags = clean_string_list(tags);
        }

        if let Some(notes) = patch.notes {
            profile.notes = notes;
        }

        if patch.clear_proxy {
            profile.proxy = None;
            profile.last_proxy_check = None;
            if patch.proxy_error.is_none() {
                profile.proxy_error = None;
            }
            if patch.fingerprint.is_none() && !profile.fingerprint.timezone_manual {
                let sys_tz = crate::locale::system_timezone();
                profile.fingerprint.timezone = sys_tz.clone();
                if !profile
                    .fingerprint
                    .geolocation
                    .as_ref()
                    .is_some_and(|g| g.manual)
                {
                    profile.fingerprint.geolocation =
                        geolocation_for_timezone(profile.fingerprint.seed, &sys_tz);
                }
            }
        } else if let Some(proxy) = patch.proxy {
            let new_key = proxy_identity_key(&proxy);
            let proxy_changed = profile
                .proxy
                .as_ref()
                .map(proxy_identity_key)
                .as_deref()
                != Some(new_key.as_str());
            if proxy_changed {
                profile.last_proxy_check = None;
                if patch.proxy_error.is_none() {
                    profile.proxy_error = None;
                }
            }
            profile.proxy = Some(proxy);
        }

        if patch.clear_proxy_error {
            profile.proxy_error = None;
        } else if let Some(err) = patch.proxy_error {
            profile.proxy_error = Some(err);
        }

        if let Some(check) = patch.last_proxy_check {
            if profile.proxy.is_some() {
                profile.last_proxy_check = Some(check);
            }
        }

        if let Some(fp) = patch.fingerprint {
            if fp != profile.fingerprint {
                // A new persona invalidates the attestation baseline captured for the old one.
                profile.fp_expected = None;
                profile.fp_observed = None;
                profile.fp_verdict = None;
            }
            profile.fingerprint = fp;
        }

        if let Some(webrtc) = patch.webrtc_policy {
            profile.webrtc_policy = webrtc;
        }

        if let Some(keep_open) = patch.keep_open {
            profile.keep_open = keep_open;
        }

        if let Some(block_agent_access) = patch.block_agent_access {
            profile.block_agent_access = block_agent_access;
        }

        if let Some(close_cleanup) = patch.close_cleanup {
            profile.close_cleanup = close_cleanup;
        }

        if let Some(extensions) = patch.extensions {
            profile.extensions = clean_string_list(extensions);
        }

        profile.updated_at = now;

        let tags_json = serde_json::to_string(&profile.tags)?;
        let proxy_json = profile
            .proxy
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let last_proxy_check_json = profile
            .last_proxy_check
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let fp_json = serde_json::to_string(&profile.fingerprint)?;
        let webrtc_str = serialize_webrtc_policy(profile.webrtc_policy)?;
        let close_cleanup_json = serde_json::to_string(&profile.close_cleanup)?;
        let ext_json = serde_json::to_string(&profile.extensions)?;
        let fp_expected_json = profile.fp_expected.as_ref().map(serde_json::to_string).transpose()?;
        let fp_observed_json = profile.fp_observed.as_ref().map(serde_json::to_string).transpose()?;
        let fp_verdict_json = profile.fp_verdict.as_ref().map(serde_json::to_string).transpose()?;

        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE profiles SET
                custom_no = ?2,
                name = ?3,
                group_name = ?4,
                tags_json = ?5,
                notes = ?6,
                proxy_json = ?7,
                proxy_error = ?8,
                last_proxy_check_json = ?9,
                fingerprint_seed = ?10,
                platform_os = ?11,
                screen_width = ?12,
                screen_height = ?13,
                hardware_concurrency = ?14,
                locale = ?15,
                timezone = ?16,
                timezone_manual = ?17,
                stealth_ext_enabled = ?18,
                fingerprint_json = ?19,
                webrtc_policy = ?20,
                keep_open = ?21,
                extensions_json = ?22,
                updated_at = ?23,
                fp_expected_json = ?24,
                fp_observed_json = ?25,
                fp_verdict_json = ?26,
                close_cleanup_json = ?27,
                block_agent_access = ?28
            WHERE id = ?1",
            params![
                &profile.id,
                &profile.custom_no,
                &profile.name,
                &profile.group_name,
                &tags_json,
                &profile.notes,
                &proxy_json,
                &profile.proxy_error,
                &last_proxy_check_json,
                i64::from(profile.fingerprint.seed),
                profile.fingerprint.platform_os.as_str(),
                i64::from(profile.fingerprint.screen_width),
                i64::from(profile.fingerprint.screen_height),
                i64::from(profile.fingerprint.hardware_concurrency),
                &profile.fingerprint.locale,
                &profile.fingerprint.timezone,
                bool_to_int(profile.fingerprint.timezone_manual),
                bool_to_int(profile.fingerprint.stealth_extension_enabled),
                &fp_json,
                &webrtc_str,
                bool_to_int(profile.keep_open),
                &ext_json,
                profile.updated_at,
                &fp_expected_json,
                &fp_observed_json,
                &fp_verdict_json,
                &close_cleanup_json,
                bool_to_int(profile.block_agent_access),
            ],
        )?;
        if profile.block_agent_access {
            clear_default_agent_profile_if_matches(&tx, &profile.id)?;
        }
        tx.commit()?;

        Ok(profile)
    }

    /// Soft-deletes a profile into trash (`trashed_at = now_ms`, `keep_open = false`)
    /// without touching its `user_data_dir` on disk.
    pub fn trash_profile(&self, id: &str) -> Result<Profile, StoreError> {
        let mut conn = self.lock()?;
        if fetch_profile_by_id(&conn, id)?.is_none() {
            return Err(StoreError::NotFound(format!("profile '{id}'")));
        }
        let now = now_ms();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE profiles SET trashed_at = ?2, keep_open = 0, updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )?;
        clear_default_agent_profile_if_matches(&tx, id)?;
        tx.commit()?;
        fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
    }

    /// Restores a trashed profile (`trashed_at = 0`) and re-registers its `group_name` in `groups`
    /// if non-empty.
    pub fn restore_profile(&self, id: &str) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        let existing = fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))?;
        let now = now_ms();

        if !existing.group_name.is_empty() {
            ensure_group_exists(&conn, &existing.group_name, now)?;
        }

        conn.execute(
            "UPDATE profiles SET trashed_at = 0, updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )?;

        fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
    }

    /// Permanently deletes a profile: rejects if `is_blocked`, enforces path containment via
    /// [`resolve_profile_dir`], removes `user_data_dir` if present, and deletes `launches` + `profiles` rows.
    pub fn purge_profile(
        &self,
        id: &str,
        profiles_root: &Path,
        is_blocked: bool,
    ) -> Result<(), StoreError> {
        if is_blocked {
            return Err(StoreError::ProfileBusy(id.to_owned()));
        }

        let dir = resolve_profile_dir(profiles_root, id)?;

        let mut conn = self.lock()?;
        if fetch_profile_by_id(&conn, id)?.is_none() {
            return Err(StoreError::NotFound(format!("profile '{id}'")));
        }

        // 1. Move the data directory aside first: a failure here leaves the profile fully intact.
        let doomed_dir = dir.with_file_name(format!("{id}.deleting"));
        let has_dir = std::fs::symlink_metadata(&dir).is_ok();
        if has_dir {
            remove_path_any(&doomed_dir)?;
            std::fs::rename(&dir, &doomed_dir)?;
        }

        // 2. Delete database rows; on failure put the directory back.
        let delete_rows = (|| -> Result<(), StoreError> {
            let tx = conn.transaction()?;
            clear_default_agent_profile_if_matches(&tx, id)?;
            tx.execute("DELETE FROM launches WHERE profile_id = ?1", params![id])?;
            tx.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
            tx.commit()?;
            Ok(())
        })();
        if let Err(err) = delete_rows {
            if has_dir {
                let _ = std::fs::rename(&doomed_dir, &dir);
            }
            return Err(err);
        }

        // 3. Finally remove the detached directory.
        if has_dir {
            remove_path_any(&doomed_dir)?;
        }

        Ok(())
    }

    /// Clones a profile with a brand new ID and fresh fingerprint seed (`keep_open = false`, `trashed_at = 0`).
    ///
    /// In [`CloneMode::WithSessionData`]:
    /// - rejects running source profiles (`StoreError::ProfileBusy`),
    /// - recursively copies `user_data_dir` while excluding Chromium lock and cache directories/files.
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

        let source = self
            .get_profile(source_id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{source_id}'")))?;

        let new_id = generate_profile_id();
        let mut new_seed = fnv1a_32(&new_id);
        if new_seed == source.fingerprint.seed {
            new_seed = new_seed.wrapping_add(1);
            if new_seed == 0 {
                new_seed = 1;
            }
        }

        let mut cloned_fp = regenerate_fingerprint_with_seed(
            new_seed,
            source.fingerprint.platform_os,
            chromium_major,
            host_cores,
            Some(&source.fingerprint.timezone),
            Some(&source.fingerprint.locale),
        );
        cloned_fp.timezone_manual = source.fingerprint.timezone_manual;
        cloned_fp.canvas_noise = source.fingerprint.canvas_noise;
        cloned_fp.audio_noise = source.fingerprint.audio_noise;
        cloned_fp.webgl_noise = source.fingerprint.webgl_noise;
        cloned_fp.stealth_extension_enabled = source.fingerprint.stealth_extension_enabled;
        if source
            .fingerprint
            .geolocation
            .as_ref()
            .is_some_and(|g| g.manual)
        {
            cloned_fp.geolocation = source.fingerprint.geolocation.clone();
        }

        let resolved_name = new_name
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("{} (Copy)", source.name));

        let mut copied_dir: Option<std::path::PathBuf> = None;
        if mode == CloneMode::WithSessionData {
            let src_dir = resolve_profile_dir(profiles_root, source_id)?;
            let dst_dir = resolve_profile_dir(profiles_root, &new_id)?;
            if src_dir.exists() {
                if let Err(err) = copy_profile_dir_excluding(&src_dir, &dst_dir) {
                    let _ = std::fs::remove_dir_all(&dst_dir);
                    return Err(StoreError::Io(err));
                }
                copied_dir = Some(dst_dir);
            }
        }

        let create_input = ProfileCreateInput {
            id: Some(new_id),
            custom_no: None,
            name: resolved_name,
            group_name: source.group_name,
            tags: source.tags,
            notes: source.notes,
            proxy: source.proxy,
            platform_os: Some(cloned_fp.platform_os),
            fingerprint: Some(cloned_fp),
            webrtc_policy: Some(source.webrtc_policy),
            keep_open: false,
            block_agent_access: source.block_agent_access,
            close_cleanup: Some(source.close_cleanup),
            extensions: source.extensions,
            last_proxy_check: None,
        };

        let created = self.create_profile(create_input, chromium_major, host_cores);
        if created.is_err() {
            if let Some(dir) = copied_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        created
    }

    /// Toggles the `keep_open` flag on an active profile.
    pub fn set_keep_open(&self, id: &str, keep_open: bool) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        let existing = fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))?;
        if existing.trashed_at > 0 {
            return Err(StoreError::ProfileTrashed(id.to_owned()));
        }
        let now = now_ms();
        conn.execute(
            "UPDATE profiles SET keep_open = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, bool_to_int(keep_open), now],
        )?;
        fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
    }

    /// Returns all active (non-trashed) profiles with `keep_open = true`.
    pub fn list_keep_open_profiles(&self) -> Result<Vec<Profile>, StoreError> {
        self.list_profiles(&ProfileListFilter {
            keep_open_only: true,
            ..ProfileListFilter::default()
        })
    }

    /// Persists the latest proxy health check result for a profile.
    pub fn save_proxy_check(
        &self,
        id: &str,
        result: &ProxyCheckResult,
    ) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        if fetch_profile_by_id(&conn, id)?.is_none() {
            return Err(StoreError::NotFound(format!("profile '{id}'")));
        }
        let json = serde_json::to_string(result)?;
        let now = now_ms();
        conn.execute(
            "UPDATE profiles SET last_proxy_check_json = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, &json, now],
        )?;
        fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
    }

    /// Persists expected/observed fingerprint snapshots and attestation verdict for a profile.
    pub fn save_fingerprint_attestation(
        &self,
        id: &str,
        expected: Option<&ObservedFingerprint>,
        observed: Option<&ObservedFingerprint>,
        verdict: Option<&FingerprintVerdict>,
    ) -> Result<Profile, StoreError> {
        let conn = self.lock()?;
        if fetch_profile_by_id(&conn, id)?.is_none() {
            return Err(StoreError::NotFound(format!("profile '{id}'")));
        }
        let expected_json = expected.map(serde_json::to_string).transpose()?;
        let observed_json = observed.map(serde_json::to_string).transpose()?;
        let verdict_json = verdict.map(serde_json::to_string).transpose()?;
        let now = now_ms();
        conn.execute(
            "UPDATE profiles SET
                fp_expected_json = ?2,
                fp_observed_json = ?3,
                fp_verdict_json = ?4,
                updated_at = ?5
            WHERE id = ?1",
            params![id, &expected_json, &observed_json, &verdict_json, now],
        )?;
        fetch_profile_by_id(&conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{id}'")))
    }

    // ========================================================================
    // Groups
    // ========================================================================

    /// Lists all profile groups ordered by creation time and name.
    pub fn list_groups(&self) -> Result<Vec<GroupRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT name, parent_name, label, extension_defaults_json, created_at
             FROM groups
             ORDER BY created_at ASC, name ASC",
        )?;
        let rows = stmt.query_map([], row_to_group)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Creates a new profile group (optionally nested under an existing `parent_name`).
    pub fn create_group(
        &self,
        name: &str,
        parent_name: Option<&str>,
        label: Option<&str>,
        extension_defaults: Vec<String>,
    ) -> Result<GroupRecord, StoreError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(StoreError::InvalidInput(
                "group name must not be empty".to_owned(),
            ));
        }

        let clean_parent = parent_name
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(ToOwned::to_owned);

        if clean_parent.as_deref() == Some(trimmed_name) {
            return Err(StoreError::InvalidInput(
                "group cannot be its own parent".to_owned(),
            ));
        }

        let resolved_label = label
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .unwrap_or(trimmed_name)
            .to_owned();
        let clean_exts = clean_string_list(extension_defaults);
        let ext_json = serde_json::to_string(&clean_exts)?;
        let now = now_ms();

        let conn = self.lock()?;

        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM groups WHERE name = ?1",
                params![trimmed_name],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if exists {
            return Err(StoreError::InvalidInput(format!(
                "group '{trimmed_name}' already exists"
            )));
        }

        if let Some(ref parent) = clean_parent {
            let parent_exists: bool = conn
                .query_row(
                    "SELECT 1 FROM groups WHERE name = ?1",
                    params![parent],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !parent_exists {
                return Err(StoreError::NotFound(format!("parent group '{parent}'")));
            }
        }

        conn.execute(
            "INSERT INTO groups (name, parent_name, label, extension_defaults_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![trimmed_name, &clean_parent, &resolved_label, &ext_json, now],
        )?;

        Ok(GroupRecord {
            name: trimmed_name.to_owned(),
            parent_name: clean_parent,
            label: resolved_label,
            extension_defaults: clean_exts,
            created_at: now,
        })
    }

    /// Renames a group and atomically updates child `parent_name` references and profile `group_name` references.
    pub fn rename_group(
        &self,
        old_name: &str,
        new_name: &str,
        new_label: Option<&str>,
    ) -> Result<GroupRecord, StoreError> {
        let old_trimmed = old_name.trim();
        let new_trimmed = new_name.trim();
        if new_trimmed.is_empty() {
            return Err(StoreError::InvalidInput(
                "new group name must not be empty".to_owned(),
            ));
        }

        let mut conn = self.lock()?;
        let existing: GroupRecord = conn
            .query_row(
                "SELECT name, parent_name, label, extension_defaults_json, created_at
                 FROM groups WHERE name = ?1",
                params![old_trimmed],
                row_to_group,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("group '{old_trimmed}'")))?;

        if old_trimmed != new_trimmed {
            let target_exists: bool = conn
                .query_row(
                    "SELECT 1 FROM groups WHERE name = ?1",
                    params![new_trimmed],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if target_exists {
                return Err(StoreError::InvalidInput(format!(
                    "group '{new_trimmed}' already exists"
                )));
            }
        }

        let resolved_label = match new_label {
            Some(l) if !l.trim().is_empty() => l.trim().to_owned(),
            _ if existing.label == old_trimmed => new_trimmed.to_owned(),
            _ => existing.label.clone(),
        };

        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE groups SET name = ?2, label = ?3 WHERE name = ?1",
            params![old_trimmed, new_trimmed, &resolved_label],
        )?;
        if old_trimmed != new_trimmed {
            tx.execute(
                "UPDATE groups SET parent_name = ?2 WHERE parent_name = ?1",
                params![old_trimmed, new_trimmed],
            )?;
            tx.execute(
                "UPDATE profiles SET group_name = ?2 WHERE group_name = ?1",
                params![old_trimmed, new_trimmed],
            )?;
        }
        tx.commit()?;

        Ok(GroupRecord {
            name: new_trimmed.to_owned(),
            parent_name: existing.parent_name,
            label: resolved_label,
            extension_defaults: existing.extension_defaults,
            created_at: existing.created_at,
        })
    }

    /// Deletes a group if it has no child subgroups and moves its profiles to ungrouped (`group_name = ''`).
    pub fn delete_group(&self, name: &str) -> Result<(), StoreError> {
        let trimmed = name.trim();
        let mut conn = self.lock()?;

        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM groups WHERE name = ?1",
                params![trimmed],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !exists {
            return Err(StoreError::NotFound(format!("group '{trimmed}'")));
        }

        let child_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM groups WHERE parent_name = ?1",
            params![trimmed],
            |row| row.get(0),
        )?;
        if child_count > 0 {
            return Err(StoreError::GroupHasChildren(trimmed.to_owned()));
        }

        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE profiles SET group_name = '' WHERE group_name = ?1 AND trashed_at = 0",
            params![trimmed],
        )?;
        tx.execute("DELETE FROM groups WHERE name = ?1", params![trimmed])?;
        tx.commit()?;

        Ok(())
    }

    // ========================================================================
    // Launches
    // ========================================================================

    /// Inserts or updates a persisted launch record for a profile.
    pub fn upsert_launch(&self, record: &LaunchRecord) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO launches (
                profile_id, pid, debug_port, relay_port, ws_url, started_at,
                binary_path, binary_sha256, user_data_dir,
                persona_digest, persona_json, headless
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ON CONFLICT(profile_id) DO UPDATE SET
                pid = excluded.pid,
                debug_port = excluded.debug_port,
                relay_port = excluded.relay_port,
                ws_url = excluded.ws_url,
                started_at = excluded.started_at,
                binary_path = excluded.binary_path,
                binary_sha256 = excluded.binary_sha256,
                user_data_dir = excluded.user_data_dir,
                persona_digest = excluded.persona_digest,
                persona_json = excluded.persona_json,
                headless = excluded.headless",
            params![
                &record.profile_id,
                i64::from(record.pid),
                i64::from(record.debug_port),
                record.relay_port.map(i64::from),
                &record.ws_url,
                record.started_at,
                &record.binary_path,
                &record.binary_sha256,
                &record.user_data_dir,
                &record.persona_digest,
                &record.persona_json,
                bool_to_int(record.headless),
            ],
        )?;
        Ok(())
    }

    /// Fetches a persisted launch record by `profile_id`.
    pub fn get_launch(&self, profile_id: &str) -> Result<Option<LaunchRecord>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT profile_id, pid, debug_port, relay_port, ws_url, started_at,
                    binary_path, binary_sha256, user_data_dir,
                    persona_digest, persona_json, headless
             FROM launches WHERE profile_id = ?1",
            params![profile_id],
            row_to_launch,
        )
        .optional()
        .map_err(StoreError::Sqlite)
    }

    /// Lists all active/provisional launch records.
    pub fn list_launches(&self) -> Result<Vec<LaunchRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT profile_id, pid, debug_port, relay_port, ws_url, started_at,
                    binary_path, binary_sha256, user_data_dir,
                    persona_digest, persona_json, headless
             FROM launches ORDER BY started_at ASC",
        )?;
        let rows = stmt.query_map([], row_to_launch)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Removes the launch record for `profile_id` (no-op if absent).
    pub fn delete_launch(&self, profile_id: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM launches WHERE profile_id = ?1",
            params![profile_id],
        )?;
        Ok(())
    }

    /// Updates `last_open_at` on a profile to the current epoch millisecond timestamp.
    pub fn touch_last_open(&self, profile_id: &str) -> Result<i64, StoreError> {
        let conn = self.lock()?;
        let now = now_ms();
        let changed = conn.execute(
            "UPDATE profiles SET last_open_at = ?2 WHERE id = ?1",
            params![profile_id, now],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("profile '{profile_id}'")));
        }
        Ok(now)
    }

    // ========================================================================
    // Extensions
    // ========================================================================

    /// Lists all installed Chromium extensions.
    pub fn list_extensions(&self) -> Result<Vec<ExtensionRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, extension_id, load_dir, source, created_at
             FROM extensions ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ExtensionRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                extension_id: row.get(2)?,
                load_dir: row.get(3)?,
                source: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Inserts or updates an extension record.
    pub fn upsert_extension(&self, ext: &ExtensionRecord) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO extensions (id, name, extension_id, load_dir, source, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                extension_id = excluded.extension_id,
                load_dir = excluded.load_dir,
                source = excluded.source",
            params![
                &ext.id,
                &ext.name,
                &ext.extension_id,
                &ext.load_dir,
                &ext.source,
                ext.created_at,
            ],
        )?;
        Ok(())
    }

    /// Deletes an extension record by `id` and atomically removes dangling references
    /// from all profiles and group extension defaults.
    pub fn delete_extension(&self, id: &str) -> Result<(), StoreError> {
        let mut conn = self.lock()?;
        let now = now_ms();
        let tx = conn.transaction()?;

        tx.execute("DELETE FROM extensions WHERE id = ?1", params![id])?;

        let profile_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, extensions_json FROM profiles")?;
            let mapped = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };

        for (profile_id, extensions_json) in profile_rows {
            let mut exts: Vec<String> = serde_json::from_str(&extensions_json)?;
            let original_len = exts.len();
            exts.retain(|ext_id| ext_id != id);
            if exts.len() != original_len {
                let updated_json = serde_json::to_string(&exts)?;
                tx.execute(
                    "UPDATE profiles SET extensions_json = ?2, updated_at = ?3 WHERE id = ?1",
                    params![&profile_id, &updated_json, now],
                )?;
            }
        }

        let group_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT name, extension_defaults_json FROM groups")?;
            let mapped = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            rows
        };

        for (group_name, defaults_json) in group_rows {
            let mut defaults: Vec<String> = serde_json::from_str(&defaults_json)?;
            let original_len = defaults.len();
            defaults.retain(|ext_id| ext_id != id);
            if defaults.len() != original_len {
                let updated_json = serde_json::to_string(&defaults)?;
                tx.execute(
                    "UPDATE groups SET extension_defaults_json = ?2 WHERE name = ?1",
                    params![&group_name, &updated_json],
                )?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    // ========================================================================
    // Profile Credentials
    // ========================================================================

    /// Lists password-free [`CredentialSummary`] entries for `profile_id`.
    pub fn list_credentials(&self, profile_id: &str) -> Result<Vec<CredentialSummary>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, profile_id, label, origin_pattern, username, notes, created_at, updated_at
             FROM profile_credentials
             WHERE profile_id = ?1
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![profile_id], row_to_credential_summary)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Fetches a full internal [`CredentialRecord`] (including its redacted password) by ID.
    ///
    /// Intended strictly for trusted in-process autofill inside the Rust application.
    pub fn get_credential_secret(
        &self,
        credential_id: &str,
    ) -> Result<Option<CredentialRecord>, StoreError> {
        let conn = self.lock()?;
        fetch_credential_secret(&conn, credential_id)
    }

    /// Creates a saved credential on `profile_id` with a generated `c_<12_hex>` ID.
    pub fn create_credential(
        &self,
        profile_id: &str,
        input: CredentialCreateInput,
    ) -> Result<CredentialSummary, StoreError> {
        let label = input.label.trim().to_owned();
        if label.is_empty() {
            return Err(StoreError::InvalidInput(
                "credential label must not be empty".to_owned(),
            ));
        }
        let origin_pattern = input.origin_pattern.trim().to_owned();
        if origin_pattern.is_empty() {
            return Err(StoreError::InvalidInput(
                "credential origin_pattern must not be empty".to_owned(),
            ));
        }
        validate_origin_pattern(&origin_pattern).map_err(StoreError::InvalidInput)?;

        let username = input.username.trim().to_owned();
        if username.is_empty() {
            return Err(StoreError::InvalidInput(
                "credential username must not be empty".to_owned(),
            ));
        }
        if input.password.is_empty() {
            return Err(StoreError::InvalidInput(
                "credential password must not be empty".to_owned(),
            ));
        }

        let conn = self.lock()?;
        let profile = fetch_profile_by_id(&conn, profile_id)?
            .ok_or_else(|| StoreError::NotFound(format!("profile '{profile_id}'")))?;
        if profile.trashed_at > 0 {
            return Err(StoreError::ProfileTrashed(profile_id.to_owned()));
        }

        let id = generate_credential_id();
        let now = now_ms();
        conn.execute(
            "INSERT INTO profile_credentials (
                id, profile_id, label, origin_pattern, username, password, notes, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                &id,
                profile_id,
                &label,
                &origin_pattern,
                &username,
                input.password.expose(),
                &input.notes,
                now,
            ],
        )?;

        Ok(CredentialSummary {
            id,
            profile_id: profile_id.to_owned(),
            label,
            origin_pattern,
            username,
            notes: input.notes,
            created_at: now,
            updated_at: now,
        })
    }

    /// Updates a saved credential. When `input.password` is `None` or empty, the existing
    /// password is preserved unchanged.
    pub fn update_credential(
        &self,
        credential_id: &str,
        input: CredentialUpdateInput,
    ) -> Result<CredentialSummary, StoreError> {
        let conn = self.lock()?;
        let mut existing = fetch_credential_secret(&conn, credential_id)?
            .ok_or_else(|| StoreError::NotFound(format!("credential '{credential_id}'")))?;

        if let Some(label) = input.label {
            let trimmed = label.trim().to_owned();
            if trimmed.is_empty() {
                return Err(StoreError::InvalidInput(
                    "credential label must not be empty".to_owned(),
                ));
            }
            existing.label = trimmed;
        }
        if let Some(origin_pattern) = input.origin_pattern {
            let trimmed = origin_pattern.trim().to_owned();
            if trimmed.is_empty() {
                return Err(StoreError::InvalidInput(
                    "credential origin_pattern must not be empty".to_owned(),
                ));
            }
            validate_origin_pattern(&trimmed).map_err(StoreError::InvalidInput)?;
            existing.origin_pattern = trimmed;
        }
        if let Some(username) = input.username {
            let trimmed = username.trim().to_owned();
            if trimmed.is_empty() {
                return Err(StoreError::InvalidInput(
                    "credential username must not be empty".to_owned(),
                ));
            }
            existing.username = trimmed;
        }
        if let Some(password) = input.password {
            if !password.is_empty() {
                existing.password = password;
            }
        }
        if let Some(notes) = input.notes {
            existing.notes = notes;
        }

        existing.updated_at = now_ms();
        conn.execute(
            "UPDATE profile_credentials SET
                label = ?2,
                origin_pattern = ?3,
                username = ?4,
                password = ?5,
                notes = ?6,
                updated_at = ?7
             WHERE id = ?1",
            params![
                &existing.id,
                &existing.label,
                &existing.origin_pattern,
                &existing.username,
                existing.password.expose(),
                &existing.notes,
                existing.updated_at,
            ],
        )?;

        Ok(existing.to_summary())
    }

    /// Deletes a saved credential by ID, returning `true` if a row was removed.
    pub fn delete_credential(&self, credential_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let deleted = conn.execute(
            "DELETE FROM profile_credentials WHERE id = ?1",
            params![credential_id],
        )?;
        Ok(deleted > 0)
    }

    // ========================================================================
    // Settings
    // ========================================================================

    /// Reads global [`AppSettings`], returning defaults populated with `default_data_dir` if absent.
    pub fn get_settings(&self, default_data_dir: &str) -> Result<AppSettings, StoreError> {
        let conn = self.lock()?;
        read_settings_with_conn(&conn, default_data_dir)
    }

    /// Persists global [`AppSettings`], validating `default_agent_profile_id` when set.
    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        self.update_settings(settings)
    }

    /// Validates and persists global [`AppSettings`], syncing `"default_agent_profile_id"`
    /// and `"pacing_json"` in `settings`.
    pub fn update_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        let normalized_default = clean_opt_string(settings.default_agent_profile_id.clone());
        let normalized_pacing = normalize_pacing_config(&settings.pacing)?;
        let mut conn = self.lock()?;

        if let Some(ref profile_id) = normalized_default {
            validate_default_agent_profile(&conn, profile_id)?;
        }

        let mut normalized = settings.clone();
        normalized.default_agent_profile_id = normalized_default.clone();
        normalized.pacing = normalized_pacing;
        let json = serde_json::to_string(&normalized)?;

        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![SETTINGS_KEY_APP, &json],
        )?;
        write_default_agent_profile_key(&tx, normalized_default.as_deref())?;
        write_pacing_key(&tx, &normalized.pacing)?;
        tx.commit()?;
        Ok(())
    }

    /// Inserts or updates a per-domain pacing rule, normalizing and validating `domain`.
    ///
    /// When `allow_weaken` is `false` and an existing rule for the normalized domain already has a
    /// stricter mode (`existing.mode > mode`), returns [`StoreError::CannotWeakenPacingRule`].
    pub fn upsert_domain_pacing_rule(
        &self,
        data_dir: &str,
        domain: &str,
        mode: PacingMode,
        allow_weaken: bool,
    ) -> Result<PacingConfig, StoreError> {
        let normalized_domain = normalize_domain_pattern(domain).map_err(StoreError::InvalidInput)?;
        let mut conn = self.lock()?;
        let mut settings = read_settings_with_conn(&conn, data_dir)?;
        let mut pacing = normalize_pacing_config(&settings.pacing)?;

        if let Some(existing) = pacing
            .domain_rules
            .iter_mut()
            .find(|r| r.domain == normalized_domain)
        {
            if !allow_weaken && existing.mode > mode {
                return Err(StoreError::CannotWeakenPacingRule {
                    domain: normalized_domain,
                    existing: existing.mode,
                    requested: mode,
                });
            }
            existing.mode = mode;
        } else {
            pacing.domain_rules.push(DomainPacingRule {
                domain: normalized_domain,
                mode,
            });
        }

        settings.pacing = pacing.clone();
        let tx = conn.transaction()?;
        write_pacing_key(&tx, &pacing)?;
        sync_app_settings_pacing(&tx, &settings)?;
        tx.commit()?;
        Ok(pacing)
    }

    /// Sets or clears `default_agent_profile_id` directly, validating the target profile when set.
    pub fn set_default_agent_profile_id(
        &self,
        profile_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let normalized = clean_opt_string(profile_id.map(ToOwned::to_owned));
        let mut conn = self.lock()?;

        if let Some(ref id) = normalized {
            validate_default_agent_profile(&conn, id)?;
        }

        let tx = conn.transaction()?;
        write_default_agent_profile_key(&tx, normalized.as_deref())?;
        sync_app_settings_default_profile_id(&tx, normalized)?;
        tx.commit()?;
        Ok(())
    }
}

// ============================================================================
// Internal SQL & Filesystem Helpers
// ============================================================================

const PROFILE_SELECT_COLS: &str = "
    rowid, id, custom_no, name, group_name, tags_json, notes,
    proxy_json, proxy_error, last_proxy_check_json,
    fingerprint_json, fp_expected_json, fp_observed_json, fp_verdict_json,
    webrtc_policy, keep_open, close_cleanup_json, extensions_json,
    trashed_at, created_at, updated_at, last_open_at, block_agent_access
";

fn fetch_profile_by_id(conn: &Connection, id: &str) -> Result<Option<Profile>, StoreError> {
    let sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles WHERE id = ?1");
    conn.query_row(&sql, params![id], row_to_profile)
        .optional()
        .map_err(StoreError::Sqlite)
}

fn row_to_profile(row: &Row<'_>) -> rusqlite::Result<Profile> {
    let serial: i64 = row.get(0)?;
    let id: String = row.get(1)?;
    let custom_no: Option<String> = row.get(2)?;
    let name: String = row.get(3)?;
    let group_name: String = row.get(4)?;
    let tags_json: String = row.get(5)?;
    let notes: String = row.get(6)?;
    let proxy_json: Option<String> = row.get(7)?;
    let proxy_error: Option<String> = row.get(8)?;
    let last_proxy_check_json: Option<String> = row.get(9)?;
    let fingerprint_json: String = row.get(10)?;
    let fp_expected_json: Option<String> = row.get(11)?;
    let fp_observed_json: Option<String> = row.get(12)?;
    let fp_verdict_json: Option<String> = row.get(13)?;
    let webrtc_policy_str: String = row.get(14)?;
    let keep_open: i64 = row.get(15)?;
    let close_cleanup_json: String = row.get(16)?;
    let extensions_json: String = row.get(17)?;
    let trashed_at: i64 = row.get(18)?;
    let created_at: i64 = row.get(19)?;
    let updated_at: i64 = row.get(20)?;
    let last_open_at: Option<i64> = row.get(21)?;
    let block_agent_access: i64 = row.get(22)?;

    let tags: Vec<String> = parse_json_col(&tags_json, 5)?;
    let proxy: Option<ProxySpec> = proxy_json
        .as_deref()
        .map(|s| parse_json_col(s, 7))
        .transpose()?;
    let last_proxy_check: Option<ProxyCheckResult> = last_proxy_check_json
        .as_deref()
        .map(|s| parse_json_col(s, 9))
        .transpose()?;
    let fingerprint: FingerprintConfig = parse_json_col(&fingerprint_json, 10)?;
    let fp_expected: Option<ObservedFingerprint> = fp_expected_json
        .as_deref()
        .map(|s| parse_json_col(s, 11))
        .transpose()?;
    let fp_observed: Option<ObservedFingerprint> = fp_observed_json
        .as_deref()
        .map(|s| parse_json_col(s, 12))
        .transpose()?;
    let fp_verdict: Option<FingerprintVerdict> = fp_verdict_json
        .as_deref()
        .map(|s| parse_json_col(s, 13))
        .transpose()?;
    let webrtc_policy = deserialize_webrtc_policy(&webrtc_policy_str);
    let close_cleanup: CloseCleanupPolicy = parse_json_col(&close_cleanup_json, 16)?;
    let extensions: Vec<String> = parse_json_col(&extensions_json, 17)?;

    Ok(Profile {
        id,
        serial,
        custom_no,
        name,
        group_name,
        tags,
        notes,
        proxy,
        proxy_error,
        last_proxy_check,
        fingerprint,
        fp_expected,
        fp_observed,
        fp_verdict,
        webrtc_policy,
        keep_open: keep_open != 0,
        block_agent_access: block_agent_access != 0,
        close_cleanup,
        extensions,
        trashed_at,
        created_at,
        updated_at,
        last_open_at,
    })
}

fn row_to_credential_summary(row: &Row<'_>) -> rusqlite::Result<CredentialSummary> {
    Ok(CredentialSummary {
        id: row.get(0)?,
        profile_id: row.get(1)?,
        label: row.get(2)?,
        origin_pattern: row.get(3)?,
        username: row.get(4)?,
        notes: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn fetch_credential_secret(
    conn: &Connection,
    credential_id: &str,
) -> Result<Option<CredentialRecord>, StoreError> {
    conn.query_row(
        "SELECT id, profile_id, label, origin_pattern, username, password, notes, created_at, updated_at
         FROM profile_credentials
         WHERE id = ?1",
        params![credential_id],
        |row| {
            let pw: String = row.get(5)?;
            Ok(CredentialRecord {
                id: row.get(0)?,
                profile_id: row.get(1)?,
                label: row.get(2)?,
                origin_pattern: row.get(3)?,
                username: row.get(4)?,
                password: RedactedString::new(pw),
                notes: row.get(6)?,
                created_at: row.get(7)?,
                updated_at: row.get(8)?,
            })
        },
    )
    .optional()
    .map_err(StoreError::Sqlite)
}

fn generate_credential_id() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    format!("c_{}", &hex[..12])
}

fn read_settings_with_conn(
    conn: &Connection,
    default_data_dir: &str,
) -> Result<AppSettings, StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            params![SETTINGS_KEY_APP],
            |row| row.get(0),
        )
        .optional()?;

    let mut settings = match raw {
        Some(json) => serde_json::from_str::<AppSettings>(&json)?,
        None => AppSettings::default(),
    };

    if let Some(explicit_default) = read_default_agent_profile_key(conn)? {
        settings.default_agent_profile_id = explicit_default;
    } else {
        settings.default_agent_profile_id = clean_opt_string(settings.default_agent_profile_id);
    }

    if let Some(explicit_pacing) = read_pacing_key(conn)? {
        settings.pacing = explicit_pacing;
    }

    if settings.data_dir.trim().is_empty() {
        settings.data_dir = default_data_dir.to_owned();
    }
    Ok(settings)
}

fn normalize_pacing_config(config: &PacingConfig) -> Result<PacingConfig, StoreError> {
    let mut normalized_rules: Vec<DomainPacingRule> = Vec::with_capacity(config.domain_rules.len());
    for rule in &config.domain_rules {
        let domain = normalize_domain_pattern(&rule.domain).map_err(StoreError::InvalidInput)?;
        if let Some(existing) = normalized_rules.iter_mut().find(|r| r.domain == domain) {
            existing.mode = rule.mode;
        } else {
            normalized_rules.push(DomainPacingRule {
                domain,
                mode: rule.mode,
            });
        }
    }
    Ok(PacingConfig {
        default_mode: config.default_mode,
        domain_rules: normalized_rules,
    })
}

fn read_pacing_key(conn: &Connection) -> Result<Option<PacingConfig>, StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            params![SETTINGS_KEY_PACING],
            |row| row.get(0),
        )
        .optional()?;

    match raw {
        Some(json) => Ok(Some(serde_json::from_str::<PacingConfig>(&json)?)),
        None => Ok(None),
    }
}

fn write_pacing_key(conn: &Connection, pacing: &PacingConfig) -> Result<(), StoreError> {
    let json = serde_json::to_string(pacing)?;
    conn.execute(
        "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        params![SETTINGS_KEY_PACING, &json],
    )?;
    Ok(())
}

fn sync_app_settings_pacing(conn: &Connection, settings: &AppSettings) -> Result<(), StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            params![SETTINGS_KEY_APP],
            |row| row.get(0),
        )
        .optional()?;

    if let Some(json) = raw {
        let mut stored: AppSettings = serde_json::from_str(&json)?;
        if stored.pacing != settings.pacing {
            stored.pacing = settings.pacing.clone();
            let updated_json = serde_json::to_string(&stored)?;
            conn.execute(
                "UPDATE settings SET value_json = ?2 WHERE key = ?1",
                params![SETTINGS_KEY_APP, &updated_json],
            )?;
        }
    } else {
        let updated_json = serde_json::to_string(settings)?;
        conn.execute(
            "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![SETTINGS_KEY_APP, &updated_json],
        )?;
    }
    Ok(())
}

fn validate_default_agent_profile(conn: &Connection, profile_id: &str) -> Result<(), StoreError> {
    let profile = fetch_profile_by_id(conn, profile_id)?.ok_or_else(|| {
        StoreError::InvalidInput(format!("default agent profile '{profile_id}' does not exist"))
    })?;
    if profile.trashed_at > 0 {
        return Err(StoreError::InvalidInput(format!(
            "default agent profile '{profile_id}' is in trash"
        )));
    }
    if profile.block_agent_access {
        return Err(StoreError::InvalidInput(format!(
            "default agent profile '{profile_id}' has agent access blocked"
        )));
    }
    Ok(())
}

fn read_default_agent_profile_key(conn: &Connection) -> Result<Option<Option<String>>, StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            params![SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID],
            |row| row.get(0),
        )
        .optional()?;

    match raw {
        Some(json) => {
            let parsed: Option<String> = serde_json::from_str(&json)?;
            Ok(Some(clean_opt_string(parsed)))
        }
        None => Ok(None),
    }
}

fn write_default_agent_profile_key(
    conn: &Connection,
    profile_id: Option<&str>,
) -> Result<(), StoreError> {
    match profile_id {
        Some(id) => {
            let json = serde_json::to_string(id)?;
            conn.execute(
                "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                params![SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID, &json],
            )?;
        }
        None => {
            conn.execute(
                "DELETE FROM settings WHERE key = ?1",
                params![SETTINGS_KEY_DEFAULT_AGENT_PROFILE_ID],
            )?;
        }
    }
    Ok(())
}

fn sync_app_settings_default_profile_id(
    conn: &Connection,
    default_agent_profile_id: Option<String>,
) -> Result<(), StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            params![SETTINGS_KEY_APP],
            |row| row.get(0),
        )
        .optional()?;

    if let Some(json) = raw {
        let mut settings: AppSettings = serde_json::from_str(&json)?;
        if settings.default_agent_profile_id != default_agent_profile_id {
            settings.default_agent_profile_id = default_agent_profile_id;
            let updated_json = serde_json::to_string(&settings)?;
            conn.execute(
                "UPDATE settings SET value_json = ?2 WHERE key = ?1",
                params![SETTINGS_KEY_APP, &updated_json],
            )?;
        }
    }
    Ok(())
}

fn clear_default_agent_profile_if_matches(
    conn: &Connection,
    profile_id: &str,
) -> Result<(), StoreError> {
    let key_matches = matches!(
        read_default_agent_profile_key(conn)?,
        Some(Some(ref current)) if current == profile_id
    );
    if key_matches {
        write_default_agent_profile_key(conn, None)?;
    }

    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM settings WHERE key = ?1",
            params![SETTINGS_KEY_APP],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(json) = raw {
        let mut settings: AppSettings = serde_json::from_str(&json)?;
        if settings.default_agent_profile_id.as_deref() == Some(profile_id) {
            settings.default_agent_profile_id = None;
            let updated_json = serde_json::to_string(&settings)?;
            conn.execute(
                "UPDATE settings SET value_json = ?2 WHERE key = ?1",
                params![SETTINGS_KEY_APP, &updated_json],
            )?;
        }
    }
    Ok(())
}

fn row_to_group(row: &Row<'_>) -> rusqlite::Result<GroupRecord> {
    let ext_json: String = row.get(3)?;
    let extension_defaults: Vec<String> = parse_json_col(&ext_json, 3)?;
    Ok(GroupRecord {
        name: row.get(0)?,
        parent_name: row.get(1)?,
        label: row.get(2)?,
        extension_defaults,
        created_at: row.get(4)?,
    })
}

fn row_to_launch(row: &Row<'_>) -> rusqlite::Result<LaunchRecord> {
    let pid_i64: i64 = row.get(1)?;
    let debug_port_i64: i64 = row.get(2)?;
    let relay_port_i64: Option<i64> = row.get(3)?;
    let headless_i64: i64 = row.get(11)?;
    Ok(LaunchRecord {
        profile_id: row.get(0)?,
        pid: u32::try_from(pid_i64).unwrap_or(0),
        debug_port: u16::try_from(debug_port_i64).unwrap_or(0),
        relay_port: relay_port_i64.and_then(|v| u16::try_from(v).ok()),
        ws_url: row.get(4)?,
        started_at: row.get(5)?,
        binary_path: row.get(6)?,
        binary_sha256: row.get(7)?,
        user_data_dir: row.get(8)?,
        persona_digest: row.get(9)?,
        persona_json: row.get(10)?,
        headless: headless_i64 != 0,
    })
}

fn parse_json_col<T: serde::de::DeserializeOwned>(
    raw: &str,
    col_idx: usize,
) -> rusqlite::Result<T> {
    serde_json::from_str(raw).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(
            col_idx,
            rusqlite::types::Type::Text,
            Box::new(err),
        )
    })
}

fn ensure_group_exists(conn: &Connection, name: &str, now: i64) -> Result<(), StoreError> {
    conn.execute(
        "INSERT OR IGNORE INTO groups (name, parent_name, label, extension_defaults_json, created_at)
         VALUES (?1, NULL, ?1, '[]', ?2)",
        params![name, now],
    )?;
    Ok(())
}

fn copy_profile_dir_excluding(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if let Some(name_str) = file_name.to_str() {
            if is_excluded_clone_entry(name_str) {
                continue;
            }
        }

        // `DirEntry::file_type` uses `lstat` on Unix and does NOT follow symlinks.
        let ft = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(&file_name);

        if ft.is_dir() {
            copy_profile_dir_excluding(&src_path, &dst_path)?;
        } else if ft.is_file() {
            std::fs::copy(&src_path, &dst_path)?;
        }
        // Symlinks and special files (e.g. sockets) are skipped for safety.
    }
    Ok(())
}

/// Removes a file, symlink, or directory tree at `path`; a missing path is not an error.
fn remove_path_any(path: &Path) -> Result<(), std::io::Error> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn is_excluded_clone_entry(name: &str) -> bool {
    CLONE_EXCLUDED_NAMES.contains(&name)
}

fn serialize_webrtc_policy(policy: WebRtcPolicy) -> Result<String, StoreError> {
    let quoted = serde_json::to_string(&policy)?;
    Ok(quoted.trim_matches('"').to_owned())
}

fn deserialize_webrtc_policy(raw: &str) -> WebRtcPolicy {
    match raw {
        "disable_non_proxied_udp" => WebRtcPolicy::DisableNonProxiedUdp,
        "default_public_interface_only" => WebRtcPolicy::DefaultPublicInterfaceOnly,
        "disabled" => WebRtcPolicy::Disabled,
        _ => WebRtcPolicy::DisableNonProxiedUdp,
    }
}

fn clean_opt_string(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn clean_string_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn bool_to_int(v: bool) -> i64 {
    if v {
        1
    } else {
        0
    }
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        PlatformOs, ProxyScheme, ProxyStatus, RedactedString, ThemePreference,
    };
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-{prefix}-{}",
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn store_is_send_and_sync_for_tauri_state() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Store>();
    }

    #[test]
    fn file_store_sets_wal_mode_and_survives_reopen() {
        let tmp = TempDirGuard::new("store-wal");
        let db_path = tmp.path().join("nested/antidebrowser.sqlite");

        {
            let store = Store::open(&db_path).expect("open file store");
            let mode: String = {
                let conn = store.lock().unwrap();
                conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))
                    .unwrap()
            };
            assert_eq!(mode.to_lowercase(), "wal");

            store
                .create_profile(
                    ProfileCreateInput {
                        id: Some("p_aabbccddeeff".to_owned()),
                        name: "Persisted Profile".to_owned(),
                        ..ProfileCreateInput::default()
                    },
                    136,
                    8,
                )
                .unwrap();
        }

        // Reopen existing DB: idempotent migrations and preserved rows.
        let reopened = Store::open(&db_path).expect("reopen file store");
        let p = reopened
            .get_profile("p_aabbccddeeff")
            .unwrap()
            .expect("profile should persist");
        assert_eq!(p.name, "Persisted Profile");
        assert_eq!(p.serial, 1);
    }

    #[test]
    fn profile_crud_preserves_rowid_stability_and_supports_filtering() {
        let store = Store::open_in_memory().unwrap();

        let p1 = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_111111111111".to_owned()),
                    custom_no: Some("ACC-01".to_owned()),
                    name: "Alpha Ads".to_owned(),
                    group_name: "Clients".to_owned(),
                    tags: vec!["google".to_owned(), "warm".to_owned(), "google".to_owned()],
                    notes: "High trust account".to_owned(),
                    proxy: Some(ProxySpec {
                        scheme: ProxyScheme::Socks5,
                        host: "eu-proxy.example.com".to_owned(),
                        port: 1080,
                        username: "usr".to_owned(),
                        password: RedactedString::new("secret"),
                    }),
                    platform_os: Some(PlatformOs::MacOs),
                    keep_open: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let original_serial = p1.serial;
        assert_eq!(p1.tags, vec!["google", "warm"]);

        // create_profile with an existing ID must be rejected instead of overwriting the profile.
        let duplicate_err = store
            .create_profile(
                ProfileCreateInput {
                    id: Some("p_111111111111".to_owned()),
                    custom_no: Some("ACC-01".to_owned()),
                    name: "Alpha Ads v2".to_owned(),
                    group_name: "Clients".to_owned(),
                    tags: vec!["google".to_owned(), "warm".to_owned()],
                    notes: "High trust account".to_owned(),
                    proxy: p1.proxy.clone(),
                    platform_os: Some(PlatformOs::MacOs),
                    keep_open: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap_err();
        assert!(matches!(duplicate_err, StoreError::AlreadyExists(ref id) if id == "p_111111111111"));
        let p1_after_duplicate = store.get_profile(&p1.id).unwrap().unwrap();
        assert_eq!(p1_after_duplicate.serial, original_serial);
        assert_eq!(p1_after_duplicate.name, p1.name);

        // Update must also preserve serial.
        let p1_updated = store
            .update_profile(
                &p1.id,
                ProfileUpdateInput {
                    notes: Some("Updated notes for search".to_owned()),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(p1_updated.serial, original_serial);

        let _p2 = store
            .create_profile(
                ProfileCreateInput {
                    name: "Beta Social".to_owned(),
                    group_name: "Personal".to_owned(),
                    tags: vec!["meta".to_owned()],
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        // Filter by query across name, notes, tags, group_name, proxy host, custom_no.
        for q in [
            "alpha",
            "updated notes",
            "warm",
            "clients",
            "eu-proxy.example.com",
            "acc-01",
        ] {
            let found = store
                .list_profiles(&ProfileListFilter {
                    query: Some(q.to_owned()),
                    ..ProfileListFilter::default()
                })
                .unwrap();
            assert_eq!(found.len(), 1, "query '{q}' should match p1");
            assert_eq!(found[0].id, p1.id);
        }

        // Filter by keep_open_only and tag.
        let keep_open = store.list_keep_open_profiles().unwrap();
        assert_eq!(keep_open.len(), 1);
        assert_eq!(keep_open[0].id, p1.id);

        let by_tag = store
            .list_profiles(&ProfileListFilter {
                tag: Some("META".to_owned()),
                ..ProfileListFilter::default()
            })
            .unwrap();
        assert_eq!(by_tag.len(), 1);
        assert_eq!(by_tag[0].name, "Beta Social");
    }

    #[test]
    fn trash_restore_and_purge_enforce_safety_invariants() {
        let tmp = TempDirGuard::new("store-trash");
        let profiles_root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();

        let p = store
            .create_profile(
                ProfileCreateInput {
                    name: "Disposable".to_owned(),
                    group_name: "TempGroup".to_owned(),
                    keep_open: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let profile_dir = resolve_profile_dir(&profiles_root, &p.id).unwrap();
        std::fs::create_dir_all(profile_dir.join("Default")).unwrap();
        std::fs::write(profile_dir.join("Default/Cookies"), b"cookie-bytes").unwrap();

        // Trash resets keep_open, preserves user_data_dir, hides from default list.
        let trashed = store.trash_profile(&p.id).unwrap();
        assert!(trashed.trashed_at > 0);
        assert!(!trashed.keep_open);
        assert!(profile_dir.join("Default/Cookies").exists());
        assert!(store
            .list_profiles(&ProfileListFilter::default())
            .unwrap()
            .is_empty());
        assert_eq!(
            store
                .list_profiles(&ProfileListFilter {
                    trashed_only: true,
                    ..ProfileListFilter::default()
                })
                .unwrap()
                .len(),
            1
        );

        // Editing a trashed profile is forbidden!
        let edit_err = store
            .update_profile(
                &p.id,
                ProfileUpdateInput {
                    name: Some("Should Fail".to_owned()),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap_err();
        assert!(matches!(edit_err, StoreError::ProfileTrashed(_)));

        // Delete the group while profile is trashed, then restore: restore must re-register the group!
        store.delete_group("TempGroup").unwrap();
        assert!(!store
            .list_groups()
            .unwrap()
            .iter()
            .any(|g| g.name == "TempGroup"));

        let restored = store.restore_profile(&p.id).unwrap();
        assert_eq!(restored.trashed_at, 0);
        assert_eq!(restored.group_name, "TempGroup");
        assert!(store
            .list_groups()
            .unwrap()
            .iter()
            .any(|g| g.name == "TempGroup"));

        // Move back to trash before purge check.
        store.trash_profile(&p.id).unwrap();

        // Add a launch record for p to verify purge cleans both launches & profiles.
        store
            .upsert_launch(&LaunchRecord {
                profile_id: p.id.clone(),
                pid: 1234,
                debug_port: 9333,
                relay_port: Some(18080),
                ws_url: "ws://127.0.0.1:9333/devtools/browser/1".to_owned(),
                started_at: 1000,
                binary_path: "/bin/chromium".to_owned(),
                binary_sha256: "abc".to_owned(),
                user_data_dir: profile_dir.to_string_lossy().into_owned(),
                persona_digest: "deadbeef".to_owned(),
                persona_json: "{}".to_owned(),
                headless: false,
            })
            .unwrap();

        // Purge blocked when profile is busy/running.
        let busy_err = store.purge_profile(&p.id, &profiles_root, true).unwrap_err();
        assert!(matches!(busy_err, StoreError::ProfileBusy(_)));
        assert!(profile_dir.exists());

        // Purge succeeds when not blocked: removes user_data_dir, launches, and profile.
        store.purge_profile(&p.id, &profiles_root, false).unwrap();
        assert!(!profile_dir.exists());
        assert!(store.get_profile(&p.id).unwrap().is_none());
        assert!(store.get_launch(&p.id).unwrap().is_none());
    }

    #[test]
    fn clone_profile_supports_settings_only_and_session_data_excluding_locks_and_caches() {
        let tmp = TempDirGuard::new("store-clone");
        let profiles_root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();

        let src = store
            .create_profile(
                ProfileCreateInput {
                    name: "Master Profile".to_owned(),
                    group_name: "Team".to_owned(),
                    tags: vec!["vip".to_owned()],
                    notes: "Keep cookies".to_owned(),
                    keep_open: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        // Populate realistic user_data_dir including excluded locks & caches.
        let src_dir = resolve_profile_dir(&profiles_root, &src.id).unwrap();
        std::fs::create_dir_all(src_dir.join("Default/Network")).unwrap();
        std::fs::create_dir_all(src_dir.join("Default/GPUCache")).unwrap();
        std::fs::create_dir_all(src_dir.join("Default/Service Worker/CacheStorage")).unwrap();
        std::fs::create_dir_all(src_dir.join("Default/Code Cache")).unwrap();
        std::fs::create_dir_all(src_dir.join("Default/Cache")).unwrap();
        std::fs::create_dir_all(src_dir.join("GrShaderCache")).unwrap();
        std::fs::create_dir_all(src_dir.join("component_crx_cache")).unwrap();

        std::fs::write(src_dir.join("Default/Network/Cookies"), b"session-cookie").unwrap();
        std::fs::write(src_dir.join("Default/Preferences"), b"{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("hostname-99999", src_dir.join("SingletonLock")).unwrap();
        #[cfg(not(unix))]
        std::fs::write(src_dir.join("SingletonLock"), b"lock").unwrap();
        std::fs::write(src_dir.join("SingletonCookie"), b"cookie").unwrap();
        std::fs::write(src_dir.join("Default/GPUCache/data_0"), b"gpu").unwrap();
        std::fs::write(
            src_dir.join("Default/Service Worker/CacheStorage/blob"),
            b"sw",
        )
        .unwrap();
        std::fs::write(src_dir.join("Default/Code Cache/js"), b"cc").unwrap();
        std::fs::write(src_dir.join("Default/Cache/http"), b"c").unwrap();
        std::fs::write(src_dir.join("GrShaderCache/shader"), b"s").unwrap();

        // 1. SettingsOnly clone: works even when running, does not copy user_data_dir, gets new seed!
        let clone_settings = store
            .clone_profile(
                &src.id,
                None,
                CloneMode::SettingsOnly,
                &profiles_root,
                true,
                136,
                8,
            )
            .unwrap();
        assert_ne!(clone_settings.id, src.id);
        assert_ne!(clone_settings.fingerprint.seed, src.fingerprint.seed);
        assert_eq!(clone_settings.name, "Master Profile (Copy)");
        assert!(!clone_settings.keep_open);
        assert_eq!(clone_settings.trashed_at, 0);
        assert_eq!(clone_settings.group_name, "Team");
        assert_eq!(clone_settings.tags, vec!["vip"]);
        assert!(!resolve_profile_dir(&profiles_root, &clone_settings.id)
            .unwrap()
            .exists());

        // 2. WithSessionData clone while running -> ProfileBusy!
        let busy = store
            .clone_profile(
                &src.id,
                Some("Running Clone".to_owned()),
                CloneMode::WithSessionData,
                &profiles_root,
                true,
                136,
                8,
            )
            .unwrap_err();
        assert!(matches!(busy, StoreError::ProfileBusy(_)));

        // 3. WithSessionData clone while stopped -> copies session files, skips locks & caches!
        let clone_session = store
            .clone_profile(
                &src.id,
                Some("Full Clone".to_owned()),
                CloneMode::WithSessionData,
                &profiles_root,
                false,
                136,
                8,
            )
            .unwrap();
        assert_ne!(clone_session.id, src.id);
        assert_ne!(clone_session.fingerprint.seed, src.fingerprint.seed);
        assert_eq!(clone_session.name, "Full Clone");
        assert!(!clone_session.keep_open);

        let dst_dir = resolve_profile_dir(&profiles_root, &clone_session.id).unwrap();
        assert_eq!(
            std::fs::read(dst_dir.join("Default/Network/Cookies")).unwrap(),
            b"session-cookie"
        );
        assert_eq!(std::fs::read(dst_dir.join("Default/Preferences")).unwrap(), b"{}");

        // Excluded files/dirs must NOT exist in clone!
        assert!(!dst_dir.join("SingletonLock").exists());
        assert!(!dst_dir.join("SingletonCookie").exists());
        assert!(!dst_dir.join("Default/GPUCache").exists());
        // Service Worker registrations are session data and must survive cloning.
        assert!(dst_dir.join("Default/Service Worker/CacheStorage/blob").exists());
        assert!(!dst_dir.join("Default/Code Cache").exists());
        assert!(!dst_dir.join("Default/Cache").exists());
        assert!(!dst_dir.join("GrShaderCache").exists());
        assert!(!dst_dir.join("component_crx_cache").exists());
    }

    #[test]
    fn groups_hierarchy_rename_and_delete_protection_work() {
        let store = Store::open_in_memory().unwrap();

        let parent = store
            .create_group("Work", None, Some("Work Folder"), vec!["ext1".to_owned()])
            .unwrap();
        assert_eq!(parent.name, "Work");
        let child = store
            .create_group("Work/Ads", Some("Work"), None, vec![])
            .unwrap();
        assert_eq!(child.parent_name.as_deref(), Some("Work"));

        let prof = store
            .create_profile(
                ProfileCreateInput {
                    name: "Ad Account".to_owned(),
                    group_name: "Work".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        // Deleting parent with children must fail.
        let del_err = store.delete_group("Work").unwrap_err();
        assert!(matches!(del_err, StoreError::GroupHasChildren(_)));

        // Rename parent updates both child.parent_name and profile.group_name.
        store
            .rename_group("Work", "Agency", Some("Agency Root"))
            .unwrap();
        let groups = store.list_groups().unwrap();
        let child_after = groups.iter().find(|g| g.name == "Work/Ads").unwrap();
        assert_eq!(child_after.parent_name.as_deref(), Some("Agency"));
        assert_eq!(
            store.get_profile(&prof.id).unwrap().unwrap().group_name,
            "Agency"
        );

        // Delete leaf child, then delete parent -> profile becomes ungrouped ("").
        store.delete_group("Work/Ads").unwrap();
        store.delete_group("Agency").unwrap();
        assert_eq!(store.get_profile(&prof.id).unwrap().unwrap().group_name, "");
    }

    #[test]
    fn proxy_check_attestation_launches_extensions_and_settings_round_trip() {
        let store = Store::open_in_memory().unwrap();
        let p = store
            .create_profile(
                ProfileCreateInput {
                    name: "Ops Profile".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let check = ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "OK".to_owned(),
            exit_ip: Some("203.0.113.42".to_owned()),
            direct_ip: Some("198.51.100.1".to_owned()),
            rotating: false,
            latency_ms: Some(115),
            geo: None,
            attempts: vec![],
            checked_at: 1_700_000_000_000,
        };
        let p = store.save_proxy_check(&p.id, &check).unwrap();
        assert_eq!(p.last_proxy_check.as_ref(), Some(&check));

        let obs = ObservedFingerprint {
            canvas: Some("c1".to_owned()),
            audio: Some("a1".to_owned()),
            platform: Some("MacIntel".to_owned()),
            ..ObservedFingerprint::default()
        };
        let verdict = FingerprintVerdict {
            matched: true,
            mismatches: vec![],
            checked_at: 1_700_000_000_123,
        };
        let p = store
            .save_fingerprint_attestation(&p.id, Some(&obs), Some(&obs), Some(&verdict))
            .unwrap();
        assert_eq!(p.fp_verdict.as_ref(), Some(&verdict));

        let ts = store.touch_last_open(&p.id).unwrap();
        assert_eq!(store.get_profile(&p.id).unwrap().unwrap().last_open_at, Some(ts));

        // Extensions CRUD
        let ext = ExtensionRecord {
            id: "ext_ublock".to_owned(),
            name: "uBlock Origin".to_owned(),
            extension_id: "cjpalhdlnbpafiamejdnhcphjbkeiagm".to_owned(),
            load_dir: "/tmp/ext/ublock".to_owned(),
            source: "cws".to_owned(),
            created_at: 100,
        };
        store.upsert_extension(&ext).unwrap();
        assert_eq!(store.list_extensions().unwrap(), vec![ext.clone()]);
        store.delete_extension(&ext.id).unwrap();
        assert!(store.list_extensions().unwrap().is_empty());

        // Settings defaults & save
        let defaults = store.get_settings("/Users/test/AppSupport").unwrap();
        assert_eq!(defaults.data_dir, "/Users/test/AppSupport");
        assert_eq!(defaults.theme, ThemePreference::System);

        let updated_settings = AppSettings {
            theme: ThemePreference::Dark,
            active_runtime_id: Some("cft-136".to_owned()),
            custom_chromium_path: Some("/Applications/Chromium.app".to_owned()),
            auto_start_keep_open: false,
            default_webrtc_policy: WebRtcPolicy::DefaultPublicInterfaceOnly,
            data_dir: "/Users/test/CustomData".to_owned(),
            default_agent_profile_id: None,
            pacing: PacingConfig::default(),
        };
        store.save_settings(&updated_settings).unwrap();
        assert_eq!(
            store.get_settings("/Users/test/AppSupport").unwrap(),
            updated_settings
        );
    }

    #[test]
    fn delete_extension_removes_dangling_references_from_profiles() {
        let store = Store::open_in_memory().unwrap();

        let ext_a = ExtensionRecord {
            id: "ext_alpha".to_owned(),
            name: "Alpha Extension".to_owned(),
            extension_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            load_dir: "/tmp/ext/alpha".to_owned(),
            source: "webstore:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            created_at: 100,
        };
        let ext_b = ExtensionRecord {
            id: "ext_beta".to_owned(),
            name: "Beta Extension".to_owned(),
            extension_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            load_dir: "/tmp/ext/beta".to_owned(),
            source: "zip:/tmp/beta.zip".to_owned(),
            created_at: 200,
        };
        store.upsert_extension(&ext_a).unwrap();
        store.upsert_extension(&ext_b).unwrap();

        store
            .create_group(
                "Marketing",
                None,
                None,
                vec![ext_a.id.clone(), ext_b.id.clone()],
            )
            .unwrap();

        let p_both = store
            .create_profile(
                ProfileCreateInput {
                    name: "Both Extensions".to_owned(),
                    group_name: "Marketing".to_owned(),
                    extensions: vec![ext_a.id.clone(), ext_b.id.clone()],
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let p_only_a = store
            .create_profile(
                ProfileCreateInput {
                    name: "Only Alpha".to_owned(),
                    extensions: vec![ext_a.id.clone()],
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let p_only_b = store
            .create_profile(
                ProfileCreateInput {
                    name: "Only Beta".to_owned(),
                    extensions: vec![ext_b.id.clone()],
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let p_trashed = store
            .create_profile(
                ProfileCreateInput {
                    name: "Trashed Alpha".to_owned(),
                    extensions: vec![ext_a.id.clone(), ext_b.id.clone()],
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        store.trash_profile(&p_trashed.id).unwrap();

        // Deleting ext_a must remove its ID from every profile and group default.
        store.delete_extension(&ext_a.id).unwrap();

        let remaining_exts = store.list_extensions().unwrap();
        assert_eq!(remaining_exts, vec![ext_b.clone()]);

        assert_eq!(
            store.get_profile(&p_both.id).unwrap().unwrap().extensions,
            vec![ext_b.id.clone()]
        );
        assert!(store
            .get_profile(&p_only_a.id)
            .unwrap()
            .unwrap()
            .extensions
            .is_empty());
        assert_eq!(
            store.get_profile(&p_only_b.id).unwrap().unwrap().extensions,
            vec![ext_b.id.clone()]
        );
        assert_eq!(
            store.get_profile(&p_trashed.id).unwrap().unwrap().extensions,
            vec![ext_b.id.clone()]
        );

        let group = store
            .list_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.name == "Marketing")
            .unwrap();
        assert_eq!(group.extension_defaults, vec![ext_b.id]);
    }

    #[test]
    fn update_profile_resets_last_proxy_check_on_proxy_change_and_preserves_on_notes_update() {
        let store = Store::open_in_memory().unwrap();

        let proxy_a = ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "de-proxy.example.com".to_owned(),
            port: 1080,
            username: "user1".to_owned(),
            password: RedactedString::new("pass1"),
        };

        let p = store
            .create_profile(
                ProfileCreateInput {
                    name: "GeoIP Profile".to_owned(),
                    proxy: Some(proxy_a.clone()),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let check = ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "OK".to_owned(),
            exit_ip: Some("91.64.218.73".to_owned()),
            direct_ip: None,
            rotating: false,
            latency_ms: Some(70),
            geo: None,
            attempts: vec![],
            checked_at: 1_700_000_000_000,
        };
        let p = store.save_proxy_check(&p.id, &check).unwrap();
        assert_eq!(p.last_proxy_check.as_ref(), Some(&check));

        // Updating only notes must preserve last_proxy_check.
        let p_notes = store
            .update_profile(
                &p.id,
                ProfileUpdateInput {
                    notes: Some("Updated comment".to_owned()),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(p_notes.last_proxy_check.as_ref(), Some(&check));

        // Updating with equivalent proxy identity (uppercase host) must preserve last_proxy_check.
        let proxy_a_upper = ProxySpec {
            host: "DE-PROXY.EXAMPLE.COM".to_owned(),
            ..proxy_a.clone()
        };
        let p_same = store
            .update_profile(
                &p.id,
                ProfileUpdateInput {
                    proxy: Some(proxy_a_upper),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(p_same.last_proxy_check.as_ref(), Some(&check));

        // Changing password/host/port/scheme changes proxy_identity_key -> must reset last_proxy_check.
        let proxy_b = ProxySpec {
            password: RedactedString::new("pass2"),
            ..proxy_a
        };
        let p_changed = store
            .update_profile(
                &p.id,
                ProfileUpdateInput {
                    proxy: Some(proxy_b),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert!(p_changed.last_proxy_check.is_none());

        // Saving check again and then clearing proxy -> must also reset last_proxy_check.
        store.save_proxy_check(&p.id, &check).unwrap();
        let p_cleared = store
            .update_profile(
                &p.id,
                ProfileUpdateInput {
                    clear_proxy: true,
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert!(p_cleared.proxy.is_none());
        assert!(p_cleared.last_proxy_check.is_none());
    }

    #[test]
    fn update_profile_clear_proxy_resets_auto_timezone_and_geo_to_system() {
        let store = Store::open_in_memory().unwrap();
        let sys_tz = crate::locale::system_timezone();
        let foreign_tz = if sys_tz == "Europe/Berlin" {
            "America/New_York"
        } else {
            "Europe/Berlin"
        };

        // Case 1: timezone_manual = false, geolocation.manual = false -> both reset to system timezone.
        let mut fp_auto = generate_fingerprint(
            "p_clear_proxy_auto",
            PlatformOs::MacOs,
            136,
            8,
            Some(foreign_tz),
            None,
        );
        fp_auto.timezone_manual = false;
        let p_auto = store
            .create_profile(
                ProfileCreateInput {
                    name: "Auto TZ".to_owned(),
                    proxy: Some(sample_proxy()),
                    fingerprint: Some(fp_auto),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        assert_eq!(p_auto.fingerprint.timezone, foreign_tz);

        let cleared_auto = store
            .update_profile(
                &p_auto.id,
                ProfileUpdateInput {
                    clear_proxy: true,
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(cleared_auto.fingerprint.timezone, sys_tz);
        assert_eq!(
            cleared_auto.fingerprint.geolocation,
            geolocation_for_timezone(cleared_auto.fingerprint.seed, &sys_tz)
        );

        // Case 2: timezone_manual = true -> timezone and geolocation stay untouched.
        let mut fp_manual = generate_fingerprint(
            "p_clear_proxy_manual",
            PlatformOs::MacOs,
            136,
            8,
            Some(foreign_tz),
            None,
        );
        fp_manual.timezone_manual = true;
        let orig_geo = fp_manual.geolocation.clone();
        let p_manual = store
            .create_profile(
                ProfileCreateInput {
                    name: "Manual TZ".to_owned(),
                    proxy: Some(sample_proxy()),
                    fingerprint: Some(fp_manual),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let cleared_manual = store
            .update_profile(
                &p_manual.id,
                ProfileUpdateInput {
                    clear_proxy: true,
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(cleared_manual.fingerprint.timezone, foreign_tz);
        assert_eq!(cleared_manual.fingerprint.geolocation, orig_geo);
    }

    fn sample_proxy() -> ProxySpec {
        ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "de-proxy.example.com".to_owned(),
            port: 1080,
            username: "user1".to_owned(),
            password: RedactedString::new("pass1"),
        }
    }

    fn sample_check(exit_ip: &str) -> ProxyCheckResult {
        ProxyCheckResult {
            status: ProxyStatus::Working,
            failure_reason: None,
            diagnostic_message: "OK".to_owned(),
            exit_ip: Some(exit_ip.to_owned()),
            direct_ip: None,
            rotating: false,
            latency_ms: Some(70),
            geo: None,
            attempts: vec![],
            checked_at: 1_700_000_000_000,
        }
    }

    #[test]
    fn update_profile_resets_attestation_when_fingerprint_changes() {
        let store = Store::open_in_memory().unwrap();
        let p = store
            .create_profile(
                ProfileCreateInput {
                    name: "Attested".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let observed = ObservedFingerprint {
            timezone: Some("Europe/Berlin".to_owned()),
            ..ObservedFingerprint::default()
        };
        let verdict = FingerprintVerdict {
            matched: true,
            mismatches: vec![],
            checked_at: 1,
        };
        store
            .save_fingerprint_attestation(&p.id, Some(&observed), Some(&observed), Some(&verdict))
            .unwrap();

        // Same fingerprint re-sent (e.g. editor save without changes) keeps the baseline.
        let same = store
            .update_profile(
                &p.id,
                ProfileUpdateInput {
                    fingerprint: Some(p.fingerprint.clone()),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert!(same.fp_expected.is_some());
        assert!(same.fp_verdict.is_some());

        let mut changed_fp = p.fingerprint.clone();
        changed_fp.timezone = "Asia/Tokyo".to_owned();
        let changed = store
            .update_profile(
                &p.id,
                ProfileUpdateInput {
                    fingerprint: Some(changed_fp),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert!(changed.fp_expected.is_none());
        assert!(changed.fp_observed.is_none());
        assert!(changed.fp_verdict.is_none());

        let reloaded = store.get_profile(&p.id).unwrap().unwrap();
        assert!(reloaded.fp_expected.is_none());
        assert!(reloaded.fp_observed.is_none());
        assert!(reloaded.fp_verdict.is_none());
    }

    #[test]
    fn last_proxy_check_is_saved_atomically_with_create_and_proxy_change() {
        let store = Store::open_in_memory().unwrap();
        let check_a = sample_check("91.64.218.73");
        let created = store
            .create_profile(
                ProfileCreateInput {
                    name: "Checked".to_owned(),
                    proxy: Some(sample_proxy()),
                    last_proxy_check: Some(check_a.clone()),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        assert_eq!(created.last_proxy_check.as_ref(), Some(&check_a));

        // Proxy change resets the old check, but the check sent with the new proxy wins.
        let check_b = sample_check("203.0.113.7");
        let proxy_b = ProxySpec {
            host: "nl-proxy.example.com".to_owned(),
            ..sample_proxy()
        };
        let updated = store
            .update_profile(
                &created.id,
                ProfileUpdateInput {
                    proxy: Some(proxy_b),
                    last_proxy_check: Some(check_b.clone()),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(updated.last_proxy_check.as_ref(), Some(&check_b));
        assert_eq!(
            store.get_profile(&created.id).unwrap().unwrap().last_proxy_check,
            Some(check_b)
        );

        // A check without any proxy is meaningless and is not stored.
        let direct = store
            .create_profile(
                ProfileCreateInput {
                    name: "Direct".to_owned(),
                    last_proxy_check: Some(check_a),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        assert!(direct.last_proxy_check.is_none());
    }

    #[test]
    fn purge_profile_removes_directory_without_leftovers() {
        let tmp = TempDirGuard::new("store-purge-atomic");
        let profiles_root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();
        let p = store
            .create_profile(
                ProfileCreateInput {
                    name: "Purge Me".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let dir = resolve_profile_dir(&profiles_root, &p.id).unwrap();
        std::fs::create_dir_all(dir.join("Default")).unwrap();
        std::fs::write(dir.join("Default/Cookies"), b"c").unwrap();

        store.purge_profile(&p.id, &profiles_root, false).unwrap();

        assert!(store.get_profile(&p.id).unwrap().is_none());
        assert!(!dir.exists());
        assert!(!dir.with_file_name(format!("{}.deleting", p.id)).exists());
    }

    #[test]
    fn list_profiles_skips_a_corrupt_row_instead_of_failing_entirely() {
        let store = Store::open_in_memory().unwrap();
        let good = store
            .create_profile(
                ProfileCreateInput {
                    name: "Healthy".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let broken = store
            .create_profile(
                ProfileCreateInput {
                    name: "Broken".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE profiles SET fingerprint_json = '{not json' WHERE id = ?1",
                params![&broken.id],
            )
            .unwrap();

        let listed = store.list_profiles(&ProfileListFilter::default()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, good.id);
    }

    #[test]
    fn migrate_adds_close_cleanup_column_to_legacy_database_idempotently() {
        let tmp = TempDirGuard::new("store-migrate-close-cleanup");
        let db_path = tmp.path().join("legacy.sqlite");
        let fp = generate_fingerprint("legacy_prof", PlatformOs::MacOs, 136, 8, None, None);
        let fp_json = serde_json::to_string(&fp).unwrap();

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE profiles (
                    id TEXT PRIMARY KEY,
                    custom_no TEXT,
                    name TEXT NOT NULL,
                    group_name TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    proxy_json TEXT,
                    proxy_error TEXT,
                    last_proxy_check_json TEXT,
                    fingerprint_seed INTEGER NOT NULL,
                    platform_os TEXT NOT NULL,
                    screen_width INTEGER NOT NULL,
                    screen_height INTEGER NOT NULL,
                    hardware_concurrency INTEGER NOT NULL,
                    locale TEXT NOT NULL,
                    timezone TEXT NOT NULL,
                    timezone_manual INTEGER NOT NULL DEFAULT 0,
                    stealth_ext_enabled INTEGER NOT NULL DEFAULT 1,
                    fingerprint_json TEXT NOT NULL,
                    fp_expected_json TEXT,
                    fp_observed_json TEXT,
                    fp_verdict_json TEXT,
                    webrtc_policy TEXT NOT NULL DEFAULT 'disable_non_proxied_udp',
                    keep_open INTEGER NOT NULL DEFAULT 0,
                    extensions_json TEXT NOT NULL DEFAULT '[]',
                    trashed_at INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    last_open_at INTEGER
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO profiles (
                    id, name, fingerprint_seed, platform_os, screen_width, screen_height,
                    hardware_concurrency, locale, timezone, fingerprint_json, created_at, updated_at
                ) VALUES (?1, 'Legacy', ?2, 'macos', 1440, 900, 8, 'en-US', 'UTC', ?3, 1, 1)",
                params!["legacy_prof", i64::from(fp.seed), &fp_json],
            )
            .unwrap();
        }

        let store = Store::open(&db_path).unwrap();
        let profile = store.get_profile("legacy_prof").unwrap().unwrap();
        assert_eq!(profile.close_cleanup, CloseCleanupPolicy::default());
        assert!(!profile.close_cleanup.is_any_enabled());

        // Re-opening must remain idempotent.
        drop(store);
        let reopened = Store::open(&db_path).unwrap();
        let again = reopened.get_profile("legacy_prof").unwrap().unwrap();
        assert_eq!(again.close_cleanup, CloseCleanupPolicy::default());
    }

    #[test]
    fn close_cleanup_policy_round_trips_across_create_update_list_and_clone() {
        let tmp = TempDirGuard::new("store-close-cleanup-roundtrip");
        let profiles_root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();

        let initial_policy = CloseCleanupPolicy {
            clear_history: true,
            clear_tabs: false,
            clear_cookies: false,
            clear_site_storage: true,
        };
        let created = store
            .create_profile(
                ProfileCreateInput {
                    name: "Cleanup Profile".to_owned(),
                    close_cleanup: Some(initial_policy.clone()),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        assert_eq!(created.close_cleanup, initial_policy);
        assert!(created.close_cleanup.is_any_enabled());

        let updated_policy = CloseCleanupPolicy {
            clear_history: true,
            clear_tabs: true,
            clear_cookies: true,
            clear_site_storage: false,
        };
        let updated = store
            .update_profile(
                &created.id,
                ProfileUpdateInput {
                    close_cleanup: Some(updated_policy.clone()),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(updated.close_cleanup, updated_policy);

        let listed = store.list_profiles(&ProfileListFilter::default()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].close_cleanup, updated_policy);

        let cloned = store
            .clone_profile(
                &created.id,
                Some("Cleanup Copy".to_owned()),
                CloneMode::SettingsOnly,
                &profiles_root,
                false,
                136,
                8,
            )
            .unwrap();
        assert_eq!(cloned.close_cleanup, updated_policy);
        assert_eq!(
            store.get_profile(&cloned.id).unwrap().unwrap().close_cleanup,
            updated_policy
        );
    }

    #[test]
    fn migrate_adds_block_agent_access_column_to_legacy_database_idempotently() {
        let tmp = TempDirGuard::new("store-migrate-block-agent-access");
        let db_path = tmp.path().join("legacy_no_block_agent.sqlite");
        let fp = generate_fingerprint("legacy_agent_prof", PlatformOs::MacOs, 136, 8, None, None);
        let fp_json = serde_json::to_string(&fp).unwrap();

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE profiles (
                    id TEXT PRIMARY KEY,
                    custom_no TEXT,
                    name TEXT NOT NULL,
                    group_name TEXT NOT NULL DEFAULT '',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    proxy_json TEXT,
                    proxy_error TEXT,
                    last_proxy_check_json TEXT,
                    fingerprint_seed INTEGER NOT NULL,
                    platform_os TEXT NOT NULL,
                    screen_width INTEGER NOT NULL,
                    screen_height INTEGER NOT NULL,
                    hardware_concurrency INTEGER NOT NULL,
                    locale TEXT NOT NULL,
                    timezone TEXT NOT NULL,
                    timezone_manual INTEGER NOT NULL DEFAULT 0,
                    stealth_ext_enabled INTEGER NOT NULL DEFAULT 1,
                    fingerprint_json TEXT NOT NULL,
                    fp_expected_json TEXT,
                    fp_observed_json TEXT,
                    fp_verdict_json TEXT,
                    webrtc_policy TEXT NOT NULL DEFAULT 'disable_non_proxied_udp',
                    keep_open INTEGER NOT NULL DEFAULT 0,
                    close_cleanup_json TEXT NOT NULL DEFAULT '{}',
                    extensions_json TEXT NOT NULL DEFAULT '[]',
                    trashed_at INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    last_open_at INTEGER
                );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO profiles (
                    id, name, fingerprint_seed, platform_os, screen_width, screen_height,
                    hardware_concurrency, locale, timezone, fingerprint_json, created_at, updated_at
                ) VALUES (?1, 'Legacy Agent', ?2, 'macos', 1440, 900, 8, 'en-US', 'UTC', ?3, 1, 1)",
                params!["legacy_agent_prof", i64::from(fp.seed), &fp_json],
            )
            .unwrap();
        }

        let store = Store::open(&db_path).unwrap();
        let profile = store.get_profile("legacy_agent_prof").unwrap().unwrap();
        assert!(!profile.block_agent_access);

        // Re-opening must remain idempotent.
        drop(store);
        let reopened = Store::open(&db_path).unwrap();
        let again = reopened.get_profile("legacy_agent_prof").unwrap().unwrap();
        assert!(!again.block_agent_access);
    }

    #[test]
    fn block_agent_access_round_trips_across_create_update_list_and_clone() {
        let tmp = TempDirGuard::new("store-block-agent-roundtrip");
        let profiles_root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();

        let created = store
            .create_profile(
                ProfileCreateInput {
                    name: "Private Profile".to_owned(),
                    block_agent_access: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        assert!(created.block_agent_access);

        let updated = store
            .update_profile(
                &created.id,
                ProfileUpdateInput {
                    block_agent_access: Some(false),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert!(!updated.block_agent_access);

        let reblocked = store
            .update_profile(
                &created.id,
                ProfileUpdateInput {
                    block_agent_access: Some(true),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert!(reblocked.block_agent_access);

        let listed = store.list_profiles(&ProfileListFilter::default()).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].block_agent_access);

        let cloned = store
            .clone_profile(
                &created.id,
                Some("Private Copy".to_owned()),
                CloneMode::SettingsOnly,
                &profiles_root,
                false,
                136,
                8,
            )
            .unwrap();
        assert!(cloned.block_agent_access);
        assert!(store.get_profile(&cloned.id).unwrap().unwrap().block_agent_access);
    }

    #[test]
    fn default_agent_profile_id_validation_and_auto_clear() {
        let tmp = TempDirGuard::new("store-default-agent-profile");
        let profiles_root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();

        let p1 = store
            .create_profile(
                ProfileCreateInput {
                    name: "Agent Default".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let blocked = store
            .create_profile(
                ProfileCreateInput {
                    name: "Private Blocked".to_owned(),
                    block_agent_access: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let trashed = store
            .create_profile(
                ProfileCreateInput {
                    name: "Trashed Profile".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        store.trash_profile(&trashed.id).unwrap();

        // Reject nonexistent, blocked, and trashed profiles.
        for bad_id in ["p_missing000000", blocked.id.as_str(), trashed.id.as_str()] {
            let err = store
                .update_settings(&AppSettings {
                    default_agent_profile_id: Some(bad_id.to_owned()),
                    ..AppSettings::default()
                })
                .unwrap_err();
            assert!(
                matches!(err, StoreError::InvalidInput(_)),
                "expected InvalidInput for '{bad_id}', got {err:?}"
            );
        }

        // Valid profile succeeds and is persisted under key "default_agent_profile_id".
        store
            .update_settings(&AppSettings {
                default_agent_profile_id: Some(p1.id.clone()),
                ..AppSettings::default()
            })
            .unwrap();
        assert_eq!(
            store
                .get_settings("/tmp/data")
                .unwrap()
                .default_agent_profile_id
                .as_deref(),
            Some(p1.id.as_str())
        );

        // Verify the dedicated settings table key is stored.
        {
            let conn = store.lock().unwrap();
            let raw: String = conn
                .query_row(
                    "SELECT value_json FROM settings WHERE key = 'default_agent_profile_id'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(serde_json::from_str::<String>(&raw).unwrap(), p1.id);
        }

        // Auto-clear when block_agent_access becomes true.
        store
            .update_profile(
                &p1.id,
                ProfileUpdateInput {
                    block_agent_access: Some(true),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(
            store
                .get_settings("/tmp/data")
                .unwrap()
                .default_agent_profile_id,
            None
        );

        // Re-enable agent access, set default again, then trash -> auto-clears.
        store
            .update_profile(
                &p1.id,
                ProfileUpdateInput {
                    block_agent_access: Some(false),
                    ..ProfileUpdateInput::default()
                },
            )
            .unwrap();
        store.set_default_agent_profile_id(Some(&p1.id)).unwrap();
        assert_eq!(
            store
                .get_settings("/tmp/data")
                .unwrap()
                .default_agent_profile_id
                .as_deref(),
            Some(p1.id.as_str())
        );

        store.trash_profile(&p1.id).unwrap();
        assert_eq!(
            store
                .get_settings("/tmp/data")
                .unwrap()
                .default_agent_profile_id,
            None
        );

        // Restore, set default again, then purge -> auto-clears.
        store.restore_profile(&p1.id).unwrap();
        store.set_default_agent_profile_id(Some(&p1.id)).unwrap();
        store.purge_profile(&p1.id, &profiles_root, false).unwrap();
        assert_eq!(
            store
                .get_settings("/tmp/data")
                .unwrap()
                .default_agent_profile_id,
            None
        );
    }

    #[test]
    fn profile_credentials_crud_password_preservation_and_cascade_delete() {
        let tmp = TempDirGuard::new("store-credentials");
        let profiles_root = tmp.path().join("profiles");
        let store = Store::open_in_memory().unwrap();

        let p1 = store
            .create_profile(
                ProfileCreateInput {
                    name: "Cred Profile".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        // Validation rejects empty fields and invalid origin patterns.
        assert!(matches!(
            store.create_credential(
                &p1.id,
                CredentialCreateInput {
                    label: " ".to_owned(),
                    origin_pattern: "suno.com".to_owned(),
                    username: "a@b.com".to_owned(),
                    password: RedactedString::new("secret"),
                    notes: String::new(),
                }
            ),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.create_credential(
                &p1.id,
                CredentialCreateInput {
                    label: "Bad Origin".to_owned(),
                    origin_pattern: "com".to_owned(),
                    username: "a@b.com".to_owned(),
                    password: RedactedString::new("secret"),
                    notes: String::new(),
                }
            ),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.create_credential(
                &p1.id,
                CredentialCreateInput {
                    label: "Empty Pass".to_owned(),
                    origin_pattern: "suno.com".to_owned(),
                    username: "a@b.com".to_owned(),
                    password: RedactedString::new(""),
                    notes: String::new(),
                }
            ),
            Err(StoreError::InvalidInput(_))
        ));

        // Create credential.
        let created = store
            .create_credential(
                &p1.id,
                CredentialCreateInput {
                    label: "Suno Account".to_owned(),
                    origin_pattern: "suno.com".to_owned(),
                    username: "music@example.com".to_owned(),
                    password: RedactedString::new("initial_s3cr3t!"),
                    notes: "Primary login".to_owned(),
                },
            )
            .unwrap();
        assert!(created.id.starts_with("c_"));
        assert_eq!(created.id.len(), 14);
        assert_eq!(created.profile_id, p1.id);
        assert_eq!(created.label, "Suno Account");

        // List returns summaries without password.
        let listed = store.list_credentials(&p1.id).unwrap();
        assert_eq!(listed, vec![created.clone()]);
        let listed_json = serde_json::to_string(&listed).unwrap();
        assert!(!listed_json.contains("initial_s3cr3t!"));
        assert!(!listed_json.contains("\"password\""));

        // Secret lookup returns full record.
        let secret = store.get_credential_secret(&created.id).unwrap().unwrap();
        assert_eq!(secret.password.expose(), "initial_s3cr3t!");

        // Update with None password -> preserves existing password.
        let updated1 = store
            .update_credential(
                &created.id,
                CredentialUpdateInput {
                    label: Some("Suno Pro".to_owned()),
                    notes: Some("Updated note".to_owned()),
                    password: None,
                    ..CredentialUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(updated1.label, "Suno Pro");
        assert_eq!(updated1.notes, "Updated note");
        assert_eq!(
            store
                .get_credential_secret(&created.id)
                .unwrap()
                .unwrap()
                .password
                .expose(),
            "initial_s3cr3t!"
        );

        // Update with empty password -> also preserves existing password.
        store
            .update_credential(
                &created.id,
                CredentialUpdateInput {
                    username: Some("pro@example.com".to_owned()),
                    password: Some(RedactedString::new("")),
                    ..CredentialUpdateInput::default()
                },
            )
            .unwrap();
        let after_empty_pw = store.get_credential_secret(&created.id).unwrap().unwrap();
        assert_eq!(after_empty_pw.username, "pro@example.com");
        assert_eq!(after_empty_pw.password.expose(), "initial_s3cr3t!");

        // Update with new non-empty password -> replaces password.
        store
            .update_credential(
                &created.id,
                CredentialUpdateInput {
                    password: Some(RedactedString::new("rotated_pw_2026")),
                    ..CredentialUpdateInput::default()
                },
            )
            .unwrap();
        assert_eq!(
            store
                .get_credential_secret(&created.id)
                .unwrap()
                .unwrap()
                .password
                .expose(),
            "rotated_pw_2026"
        );

        // Create second credential and delete the first.
        let second = store
            .create_credential(
                &p1.id,
                CredentialCreateInput {
                    label: "GitHub".to_owned(),
                    origin_pattern: "https://github.com/login".to_owned(),
                    username: "dev@example.com".to_owned(),
                    password: RedactedString::new("gh_pass"),
                    notes: String::new(),
                },
            )
            .unwrap();
        assert!(store.delete_credential(&created.id).unwrap());
        assert!(!store.delete_credential(&created.id).unwrap());
        assert_eq!(store.list_credentials(&p1.id).unwrap(), vec![second.clone()]);

        // Purging the profile cascades and removes remaining credentials.
        store.purge_profile(&p1.id, &profiles_root, false).unwrap();
        assert!(store.get_credential_secret(&second.id).unwrap().is_none());
        assert!(store.list_credentials(&p1.id).unwrap().is_empty());
    }

    #[test]
    fn pacing_settings_normalization_defaults_and_upsert_guard() {
        let store = Store::open_in_memory().unwrap();

        // Fresh/legacy DB without pacing_json returns default Normal + suno.com -> Careful.
        let initial = store.get_settings("/tmp/data").unwrap();
        assert_eq!(initial.pacing, PacingConfig::default());

        // Saving settings normalizes domains (URL, wildcard, uppercase) and deduplicates.
        let mut custom = initial.clone();
        custom.pacing = PacingConfig {
            default_mode: PacingMode::Fast,
            domain_rules: vec![
                DomainPacingRule {
                    domain: "https://*.Suno.COM/create".to_owned(),
                    mode: PacingMode::Normal,
                },
                DomainPacingRule {
                    domain: "suno.com".to_owned(),
                    mode: PacingMode::Careful,
                },
                DomainPacingRule {
                    domain: "  *.Instagram.com  ".to_owned(),
                    mode: PacingMode::Careful,
                },
            ],
        };
        store.update_settings(&custom).unwrap();
        let reloaded = store.get_settings("/tmp/data").unwrap();
        assert_eq!(reloaded.pacing.default_mode, PacingMode::Fast);
        assert_eq!(
            reloaded.pacing.domain_rules,
            vec![
                DomainPacingRule {
                    domain: "suno.com".to_owned(),
                    mode: PacingMode::Careful,
                },
                DomainPacingRule {
                    domain: "instagram.com".to_owned(),
                    mode: PacingMode::Careful,
                },
            ]
        );

        // Invalid domain is rejected cleanly.
        let mut bad = reloaded.clone();
        bad.pacing.domain_rules.push(DomainPacingRule {
            domain: "com".to_owned(),
            mode: PacingMode::Careful,
        });
        assert!(matches!(
            store.update_settings(&bad),
            Err(StoreError::InvalidInput(_))
        ));

        // upsert_domain_pacing_rule(allow_weaken = false) rejects weakening suno.com from Careful -> Fast/Normal.
        let weaken_err = store
            .upsert_domain_pacing_rule("/tmp/data", "https://SUNO.com/home", PacingMode::Fast, false)
            .expect_err("must reject weakening existing stricter rule");
        assert!(matches!(
            weaken_err,
            StoreError::CannotWeakenPacingRule {
                ref domain,
                existing: PacingMode::Careful,
                requested: PacingMode::Fast,
            } if domain == "suno.com"
        ));

        // Adding a new domain or tightening an existing one succeeds with allow_weaken = false.
        let added = store
            .upsert_domain_pacing_rule("/tmp/data", "https://x.com/home", PacingMode::Normal, false)
            .unwrap();
        assert!(added.domain_rules.iter().any(|r| r.domain == "x.com" && r.mode == PacingMode::Normal));

        let tightened = store
            .upsert_domain_pacing_rule("/tmp/data", "*.X.COM", PacingMode::Careful, false)
            .unwrap();
        assert!(tightened.domain_rules.iter().any(|r| r.domain == "x.com" && r.mode == PacingMode::Careful));

        // allow_weaken = true allows weakening (e.g. user edit).
        let weakened = store
            .upsert_domain_pacing_rule("/tmp/data", "x.com", PacingMode::Fast, true)
            .unwrap();
        assert!(weakened.domain_rules.iter().any(|r| r.domain == "x.com" && r.mode == PacingMode::Fast));
    }
}
