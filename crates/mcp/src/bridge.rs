//! Authenticated HTTP bridge from `antidebrowser-mcp` to the running AntiDebrowser
//! loopback control API via `<data_dir>/agent-runtime.json`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use antidebrowser_core::local_api::{
    default_data_dir, read_runtime_descriptor, ProfileWithRuntime, RuntimeDescriptor,
};
use antidebrowser_core::models::{
    CredentialFillResult, CredentialSummary, PacingConfig, PacingMode,
};
use antidebrowser_core::profile_id::generate_profile_id;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::process::Command;
use url::form_urlencoded;

const HEALTH_TIMEOUT: Duration = Duration::from_millis(1500);
const DEFAULT_API_TIMEOUT: Duration = Duration::from_secs(30);
const OPEN_PROFILE_TIMEOUT: Duration = Duration::from_secs(90);
const AUTOSTART_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const AUTOSTART_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Errors returned by [`LocalApiBridge`].
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("AntiDebrowser is not running and autostart is disabled (data_dir={0})")]
    NotRunning(String),
    #[error("AntiDebrowser.app not found for background autostart; start AntiDebrowser manually or set ANTIDEBROWSER_APP_PATH")]
    AppBundleNotFound,
    #[error("AntiDebrowser did not become ready within {0:?} after background launch")]
    AutostartTimeout(Duration),
    #[error("failed to launch AntiDebrowser.app: {0}")]
    LaunchFailed(String),
    #[error("HTTP transport error: {0}")]
    Http(String),
    /// The request never reached the local API (connection refused before sending);
    /// retrying is always safe.
    #[error("could not connect to local API: {0}")]
    ConnectFailed(String),
    /// The request may already have been processed (timeout or broken connection after sending);
    /// non-idempotent requests must NOT be retried.
    #[error("local API transport failed after request was sent: {0}")]
    TransportAfterSend(String),
    #[error("local API error ({status}, code={code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
    #[error("invalid JSON from local API: {0}")]
    InvalidJson(String),
}

impl BridgeError {
    /// Returns `true` when the local API denied access because `block_agent_access` is enabled.
    ///
    /// Strictly checks `code == "agent_access_blocked"` so other 403 responses (such as
    /// `origin_mismatch` on credential autofill) do NOT revoke the active session.
    pub fn is_agent_access_blocked(&self) -> bool {
        matches!(self, Self::Api { code, .. } if code == "agent_access_blocked")
    }

    /// Returns `true` when credential autofill was denied because the live page origin
    /// does not match the credential's `origin_pattern`.
    pub fn is_origin_mismatch(&self) -> bool {
        matches!(self, Self::Api { code, .. } if code == "origin_mismatch")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub app_version: String,
    pub pid: u32,
    pub generation: String,
    pub active_profiles: usize,
    #[serde(default)]
    pub default_agent_profile_id: Option<String>,
    #[serde(default)]
    pub pacing: Option<PacingConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProfilesListResponse {
    pub profiles: Vec<ProfileWithRuntime>,
    #[serde(default)]
    pub default_agent_profile_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CredentialsListResponse {
    pub profile_id: String,
    pub credentials: Vec<CredentialSummary>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OpenProfileResponse {
    pub profile_id: String,
    pub name: String,
    pub debug_port: Option<u16>,
    pub ws_url: String,
    pub already_open: bool,
    pub owned_by_connection: bool,
    pub keep_open: bool,
    pub headless: bool,
    /// Identifies the running browser instance; used to avoid closing a later relaunch.
    #[serde(default)]
    pub started_at: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CloseProfileResponse {
    pub profile_id: String,
    pub closed: bool,
    pub kept_open: bool,
    pub keep_open: bool,
    /// `true` when a different browser instance is running than the one the caller expected.
    #[serde(default)]
    pub instance_changed: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProfileStatusResponse {
    pub profile_id: String,
    pub name: String,
    pub state: String,
    pub debug_port: Option<u16>,
    pub ws_url: Option<String>,
    pub keep_open: bool,
    pub pid: Option<u32>,
    #[serde(default)]
    pub headless: Option<bool>,
}

/// Authenticated client for AntiDebrowser's local loopback HTTP API.
pub struct LocalApiBridge {
    data_dir: PathBuf,
    no_autostart: bool,
    client: reqwest::Client,
    cached_descriptor: Option<RuntimeDescriptor>,
    api_timeout: Duration,
}

impl LocalApiBridge {
    /// Creates a bridge using environment variables (`ANTIDEBROWSER_DATA_DIR`,
    /// `ANTIDEBROWSER_NO_AUTOSTART`) with sane macOS defaults.
    pub fn from_env() -> Self {
        let data_dir = std::env::var("ANTIDEBROWSER_DATA_DIR")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);

        let no_autostart = std::env::var("ANTIDEBROWSER_NO_AUTOSTART")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        Self::new(data_dir, no_autostart)
    }

    /// Creates a bridge explicitly configured with `data_dir` and `no_autostart`.
    pub fn new(data_dir: PathBuf, no_autostart: bool) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .build()
            .expect("build reqwest loopback client");

        Self {
            data_dir,
            no_autostart,
            client,
            cached_descriptor: None,
            api_timeout: DEFAULT_API_TIMEOUT,
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Ensures a live, authenticated `RuntimeDescriptor` is available, soft-launching
    /// `AntiDebrowser.app --background` if needed and allowed.
    pub async fn ensure_ready(&mut self) -> Result<RuntimeDescriptor, BridgeError> {
        if let Some(ref desc) = self.cached_descriptor {
            if self.probe_health(desc).await.is_ok() {
                return Ok(desc.clone());
            }
            self.cached_descriptor = None;
        }

        if let Some(desc) = read_runtime_descriptor(&self.data_dir) {
            if self.probe_health(&desc).await.is_ok() {
                self.cached_descriptor = Some(desc.clone());
                return Ok(desc);
            }
        }

        if self.no_autostart {
            return Err(BridgeError::NotRunning(
                self.data_dir.to_string_lossy().into_owned(),
            ));
        }

        self.launch_app_background().await?;

        let deadline = Instant::now() + AUTOSTART_WAIT_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(desc) = read_runtime_descriptor(&self.data_dir) {
                if self.probe_health(&desc).await.is_ok() {
                    self.cached_descriptor = Some(desc.clone());
                    return Ok(desc);
                }
            }
            tokio::time::sleep(AUTOSTART_POLL_INTERVAL).await;
        }

        Err(BridgeError::AutostartTimeout(AUTOSTART_WAIT_TIMEOUT))
    }

    async fn probe_health(&self, desc: &RuntimeDescriptor) -> Result<HealthResponse, BridgeError> {
        let url = format!("http://127.0.0.1:{}/v1/health", desc.port);
        let resp = tokio::time::timeout(
            HEALTH_TIMEOUT,
            self.client
                .get(&url)
                .header("Authorization", format!("Bearer {}", desc.nonce))
                .send(),
        )
        .await
        .map_err(|_| BridgeError::Http("health check timed out".to_owned()))?
        .map_err(|e| BridgeError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(BridgeError::Api {
                status: resp.status().as_u16(),
                code: "health_failed".to_owned(),
                message: format!("HTTP {}", resp.status()),
            });
        }

        let health: HealthResponse = resp
            .json()
            .await
            .map_err(|e| BridgeError::InvalidJson(e.to_string()))?;
        if !health.ok {
            return Err(BridgeError::Api {
                status: 503,
                code: "not_ready".to_owned(),
                message: "AntiDebrowser reported ok=false".to_owned(),
            });
        }
        Ok(health)
    }

    async fn launch_app_background(&self) -> Result<(), BridgeError> {
        let app_path = find_app_bundle().ok_or(BridgeError::AppBundleNotFound)?;
        tracing::info!(app = %app_path.display(), "soft-launching AntiDebrowser.app in background");

        #[cfg(target_os = "macos")]
        {
            let status = Command::new("open")
                .arg("-g")
                .arg("-a")
                .arg(&app_path)
                .arg("--args")
                .arg("--background")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .map_err(|e| BridgeError::LaunchFailed(e.to_string()))?;
            if !status.success() {
                return Err(BridgeError::LaunchFailed(format!(
                    "`open -g -a {}` exited with {status}",
                    app_path.display()
                )));
            }
            Ok(())
        }

        #[cfg(not(target_os = "macos"))]
        {
            Command::new(&app_path)
                .arg("--background")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| BridgeError::LaunchFailed(e.to_string()))?;
            Ok(())
        }
    }

    async fn request_json(
        &mut self,
        method: Method,
        path_and_query: &str,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, BridgeError> {
        let desc = self.ensure_ready().await?;
        match self
            .send_once(&desc, method.clone(), path_and_query, body.as_ref(), timeout)
            .await
        {
            Ok(v) => Ok(v),
            Err(err) if is_safe_to_retry(&method, &err) => {
                // Descriptor may have rotated after an app restart; refresh once and retry.
                self.cached_descriptor = None;
                let fresh = self.ensure_ready().await?;
                self.send_once(&fresh, method, path_and_query, body.as_ref(), timeout)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn send_once(
        &self,
        desc: &RuntimeDescriptor,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<Value, BridgeError> {
        let url = format!("http://127.0.0.1:{}{}", desc.port, path_and_query);
        let mut req = self
            .client
            .request(method, &url)
            .header("Authorization", format!("Bearer {}", desc.nonce));
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = tokio::time::timeout(timeout, req.send())
            .await
            .map_err(|_| {
                BridgeError::TransportAfterSend(format!("request timed out: {path_and_query}"))
            })?
            .map_err(|e| {
                if e.is_connect() {
                    BridgeError::ConnectFailed(e.to_string())
                } else {
                    BridgeError::TransportAfterSend(e.to_string())
                }
            })?;

        let status = resp.status();
        let text = tokio::time::timeout(timeout, resp.text())
            .await
            .map_err(|_| {
                BridgeError::TransportAfterSend(format!(
                    "reading response timed out: {path_and_query}"
                ))
            })?
            .map_err(|e| BridgeError::TransportAfterSend(e.to_string()))?;

        let parsed: Value = serde_json::from_str(&text)
            .map_err(|e| BridgeError::InvalidJson(format!("{e}: {text}")))?;

        if !status.is_success() {
            let code = parsed
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("api_error")
                .to_owned();
            let message = parsed
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or(&text)
                .to_owned();
            return Err(BridgeError::Api {
                status: status.as_u16(),
                code,
                message,
            });
        }

        Ok(parsed)
    }

    // ========================================================================
    // High-level API operations
    // ========================================================================

    pub async fn health(&mut self) -> Result<HealthResponse, BridgeError> {
        let v = self
            .request_json(Method::GET, "/v1/health", None, HEALTH_TIMEOUT)
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    pub async fn list_profiles(
        &mut self,
        query: Option<&str>,
        group: Option<&str>,
        keep_open: Option<bool>,
    ) -> Result<ProfilesListResponse, BridgeError> {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            serializer.append_pair("query", q);
        }
        if let Some(g) = group.map(str::trim).filter(|s| !s.is_empty()) {
            serializer.append_pair("group", g);
        }
        if let Some(ko) = keep_open {
            serializer.append_pair("keep_open", if ko { "true" } else { "false" });
        }
        let qs = serializer.finish();
        let path = if qs.is_empty() {
            "/v1/profiles".to_owned()
        } else {
            format!("/v1/profiles?{qs}")
        };

        let v = self
            .request_json(Method::GET, &path, None, self.api_timeout)
            .await?;
        let profiles_val = v.get("profiles").cloned().unwrap_or_else(|| json!([]));
        let profiles: Vec<ProfileWithRuntime> = serde_json::from_value(profiles_val)
            .map_err(|e| BridgeError::InvalidJson(e.to_string()))?;
        let default_agent_profile_id = v
            .get("default_agent_profile_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Ok(ProfilesListResponse {
            profiles,
            default_agent_profile_id,
        })
    }

    /// Creates a profile. A client-side `id` is assigned before the first send so a retried
    /// request can never produce a duplicate profile.
    pub async fn create_profile(
        &mut self,
        mut payload: Value,
    ) -> Result<ProfileWithRuntime, BridgeError> {
        let has_id = payload
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.trim().is_empty());
        if !has_id {
            payload["id"] = Value::String(generate_profile_id());
        }
        let v = self
            .request_json(Method::POST, "/v1/profiles", Some(payload), self.api_timeout)
            .await?;
        let prof_val = v.get("profile").cloned().unwrap_or(v);
        serde_json::from_value(prof_val).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    pub async fn update_profile(
        &mut self,
        id_or_name: &str,
        payload: Value,
    ) -> Result<ProfileWithRuntime, BridgeError> {
        let path = format!("/v1/profiles/{}", encode_path_segment(id_or_name.trim()));
        let v = self
            .request_json(Method::PATCH, &path, Some(payload), self.api_timeout)
            .await?;
        let prof_val = v.get("profile").cloned().unwrap_or(v);
        serde_json::from_value(prof_val).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    pub async fn delete_profile(&mut self, id_or_name: &str) -> Result<Value, BridgeError> {
        let path = format!("/v1/profiles/{}", encode_path_segment(id_or_name.trim()));
        self.request_json(Method::DELETE, &path, None, self.api_timeout)
            .await
    }

    pub async fn open_profile(
        &mut self,
        id_or_name: &str,
        headless: bool,
        sync_geoip: bool,
    ) -> Result<OpenProfileResponse, BridgeError> {
        let path = format!(
            "/v1/profiles/{}/open",
            encode_path_segment(id_or_name.trim())
        );
        let v = self
            .request_json(
                Method::POST,
                &path,
                Some(json!({ "headless": headless, "sync_geoip": sync_geoip })),
                OPEN_PROFILE_TIMEOUT,
            )
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    pub async fn close_profile(
        &mut self,
        id_or_name: &str,
    ) -> Result<CloseProfileResponse, BridgeError> {
        self.close_profile_with_body(id_or_name, json!({})).await
    }

    /// Closes the profile only if the running instance is still the one started at `started_at`;
    /// a relaunch by the user is left untouched (`instance_changed = true`).
    pub async fn close_profile_if_instance(
        &mut self,
        id_or_name: &str,
        started_at: i64,
    ) -> Result<CloseProfileResponse, BridgeError> {
        self.close_profile_with_body(id_or_name, json!({ "expected_started_at": started_at }))
            .await
    }

    async fn close_profile_with_body(
        &mut self,
        id_or_name: &str,
        body: Value,
    ) -> Result<CloseProfileResponse, BridgeError> {
        let path = format!(
            "/v1/profiles/{}/close",
            encode_path_segment(id_or_name.trim())
        );
        let v = self
            .request_json(Method::POST, &path, Some(body), self.api_timeout)
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    pub async fn profile_status(
        &mut self,
        id_or_name: &str,
    ) -> Result<ProfileStatusResponse, BridgeError> {
        let path = format!(
            "/v1/profiles/{}/status",
            encode_path_segment(id_or_name.trim())
        );
        let v = self
            .request_json(Method::GET, &path, None, self.api_timeout)
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    /// Lists saved credential summaries for a profile (strictly WITHOUT passwords).
    pub async fn list_credentials(
        &mut self,
        id_or_name: &str,
    ) -> Result<CredentialsListResponse, BridgeError> {
        let path = format!(
            "/v1/profiles/{}/credentials",
            encode_path_segment(id_or_name.trim())
        );
        let v = self
            .request_json(Method::GET, &path, None, self.api_timeout)
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    /// Asks the local API to autofill a saved credential directly via CDP inside the core app.
    /// Passwords NEVER cross the HTTP boundary or enter `antidebrowser-mcp`.
    pub async fn fill_credential(
        &mut self,
        id_or_name: &str,
        cred_id: &str,
        target_id: Option<&str>,
        username_selector: Option<&str>,
        password_selector: Option<&str>,
        submit: bool,
    ) -> Result<CredentialFillResult, BridgeError> {
        let path = format!(
            "/v1/profiles/{}/credentials/{}/fill",
            encode_path_segment(id_or_name.trim()),
            encode_path_segment(cred_id.trim()),
        );
        let mut body = json!({ "submit": submit });
        if let Some(tid) = target_id.map(str::trim).filter(|s| !s.is_empty()) {
            body["target_id"] = Value::String(tid.to_owned());
        }
        if let Some(sel) = username_selector.map(str::trim).filter(|s| !s.is_empty()) {
            body["username_selector"] = Value::String(sel.to_owned());
        }
        if let Some(sel) = password_selector.map(str::trim).filter(|s| !s.is_empty()) {
            body["password_selector"] = Value::String(sel.to_owned());
        }
        let v = self
            .request_json(Method::POST, &path, Some(body), self.api_timeout)
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    /// Reads the current global and per-domain pacing configuration from `GET /v1/pacing`.
    pub async fn get_pacing(&mut self) -> Result<PacingConfig, BridgeError> {
        let v = self
            .request_json(Method::GET, "/v1/pacing", None, self.api_timeout)
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }

    /// Persists a per-domain pacing rule via `POST /v1/pacing/domain`.
    /// Never retries `403 cannot_weaken_pacing_rule`.
    pub async fn set_domain_pacing(
        &mut self,
        domain: &str,
        mode: PacingMode,
    ) -> Result<PacingConfig, BridgeError> {
        let body = json!({
            "domain": domain.trim(),
            "mode": mode,
        });
        let v = self
            .request_json(Method::POST, "/v1/pacing/domain", Some(body), self.api_timeout)
            .await?;
        serde_json::from_value(v).map_err(|e| BridgeError::InvalidJson(e.to_string()))
    }
}

/// Retry only when the server certainly did not process the request (`401`, connect failure),
/// or when a lost response can be re-read safely (`GET`).
fn is_safe_to_retry(method: &Method, err: &BridgeError) -> bool {
    match err {
        BridgeError::Api { status: 401, .. } | BridgeError::ConnectFailed(_) => true,
        BridgeError::TransportAfterSend(_) => *method == Method::GET,
        _ => false,
    }
}

fn encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn find_app_bundle() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("ANTIDEBROWSER_APP_PATH") {
        let p = PathBuf::from(explicit.trim());
        if p.exists() {
            return Some(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        // Check if running inside AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp
        for anc in exe.ancestors() {
            if anc
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("AntiDebrowser.app"))
            {
                return Some(anc.to_path_buf());
            }
            let sibling = anc.join("AntiDebrowser.app");
            if sibling.exists() {
                return Some(sibling);
            }
        }
    }

    let apps = PathBuf::from("/Applications/AntiDebrowser.app");
    if apps.exists() {
        return Some(apps);
    }

    if let Some(home) = dirs::home_dir() {
        let user_apps = home.join("Applications/AntiDebrowser.app");
        if user_apps.exists() {
            return Some(user_apps);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{fake_profile_json, FakeLocalApi, FakeReply};

    const CREATE: &str = "POST /v1/profiles";

    #[tokio::test]
    async fn create_profile_is_not_resent_after_read_timeout() {
        let fake = FakeLocalApi::start(|_, _| FakeReply::Hang).await;
        let mut bridge = LocalApiBridge::new(fake.data_dir.clone(), true);
        bridge.api_timeout = Duration::from_millis(400);

        let err = bridge
            .create_profile(json!({ "name": "Once" }))
            .await
            .expect_err("hanging create must fail");
        assert!(
            matches!(err, BridgeError::TransportAfterSend(_)),
            "unexpected error: {err:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            fake.count(CREATE),
            1,
            "POST /v1/profiles must not be retried after it was sent"
        );
    }

    #[tokio::test]
    async fn create_profile_is_not_resent_after_dropped_connection() {
        let fake = FakeLocalApi::start(|_, _| FakeReply::Drop).await;
        let mut bridge = LocalApiBridge::new(fake.data_dir.clone(), true);

        let err = bridge
            .create_profile(json!({ "name": "Once" }))
            .await
            .expect_err("dropped create must fail");
        assert!(
            matches!(err, BridgeError::TransportAfterSend(_)),
            "unexpected error: {err:?}"
        );
        assert_eq!(fake.count(CREATE), 1);
    }

    #[tokio::test]
    async fn create_profile_sends_client_generated_id() {
        let fake = FakeLocalApi::start(|_, body| {
            let id = body["id"].as_str().unwrap_or("p_missing").to_owned();
            FakeReply::Json(201, fake_profile_json(&id))
        })
        .await;
        let mut bridge = LocalApiBridge::new(fake.data_dir.clone(), true);

        let profile = bridge
            .create_profile(json!({ "name": "With id" }))
            .await
            .expect("create succeeds");
        let sent = fake.requests();
        assert_eq!(sent.len(), 1);
        let sent_id = sent[0].1["id"].as_str().expect("client id sent").to_owned();
        assert!(sent_id.starts_with("p_"), "unexpected generated id {sent_id}");
        assert_eq!(profile.id, sent_id);

        let explicit = bridge
            .create_profile(json!({ "name": "Explicit", "id": "my_custom_id" }))
            .await
            .expect("explicit create");
        assert_eq!(explicit.id, "my_custom_id");
    }

    #[test]
    fn retry_policy_only_allows_requests_that_were_not_processed() {
        let connect = BridgeError::ConnectFailed("refused".to_owned());
        let after_send = BridgeError::TransportAfterSend("timeout".to_owned());
        let unauthorized = BridgeError::Api {
            status: 401,
            code: "unauthorized".to_owned(),
            message: String::new(),
        };
        let forbidden = BridgeError::Api {
            status: 403,
            code: "agent_access_blocked".to_owned(),
            message: "Доступ к этому профилю закрыт для ИИ-агентов".to_owned(),
        };
        let origin_mismatch = BridgeError::Api {
            status: 403,
            code: "origin_mismatch".to_owned(),
            message: "page URL does not match credential pattern".to_owned(),
        };
        let cannot_weaken = BridgeError::Api {
            status: 403,
            code: "cannot_weaken_pacing_rule".to_owned(),
            message: "cannot weaken pacing rule".to_owned(),
        };
        assert!(forbidden.is_agent_access_blocked());
        assert!(!forbidden.is_origin_mismatch());
        assert!(!origin_mismatch.is_agent_access_blocked());
        assert!(origin_mismatch.is_origin_mismatch());
        assert!(!cannot_weaken.is_agent_access_blocked());
        assert!(is_safe_to_retry(&Method::POST, &connect));
        assert!(is_safe_to_retry(&Method::POST, &unauthorized));
        assert!(!is_safe_to_retry(&Method::GET, &forbidden));
        assert!(!is_safe_to_retry(&Method::POST, &forbidden));
        assert!(!is_safe_to_retry(&Method::PATCH, &forbidden));
        assert!(!is_safe_to_retry(&Method::DELETE, &forbidden));
        assert!(!is_safe_to_retry(&Method::POST, &origin_mismatch));
        assert!(!is_safe_to_retry(&Method::POST, &cannot_weaken));
        assert!(!is_safe_to_retry(&Method::POST, &after_send));
        assert!(!is_safe_to_retry(&Method::PATCH, &after_send));
        assert!(!is_safe_to_retry(&Method::DELETE, &after_send));
        assert!(is_safe_to_retry(&Method::GET, &after_send));
    }

    #[tokio::test]
    async fn percent_encodes_russian_profile_names_and_supports_default_and_credentials() {
        let ru_name = "Профиль для агентов";
        let expected_encoded = encode_path_segment(ru_name);
        assert!(
            expected_encoded.contains("%20") && expected_encoded.contains("%D0%9F"),
            "expected UTF-8 percent-encoding for Cyrillic + spaces, got: {expected_encoded}"
        );

        let fake = FakeLocalApi::start(move |route, body| {
            if route == format!("POST /v1/profiles/{expected_encoded}/open") {
                return FakeReply::Json(
                    200,
                    json!({
                        "profile_id": "p_ru_canonical",
                        "name": ru_name,
                        "debug_port": 9222,
                        "ws_url": "ws://127.0.0.1:9222/devtools/browser/ru",
                        "already_open": false,
                        "owned_by_connection": true,
                        "keep_open": false,
                        "headless": false,
                        "started_at": 42
                    }),
                );
            }
            if route == "GET /v1/profiles/default/credentials" {
                return FakeReply::Json(
                    200,
                    json!({
                        "profile_id": "p_ru_canonical",
                        "credentials": [{
                            "id": "cred_1",
                            "profile_id": "p_ru_canonical",
                            "label": "Suno",
                            "origin_pattern": "suno.com",
                            "username": "user@example.com",
                            "notes": "main",
                            "created_at": 1,
                            "updated_at": 2
                        }]
                    }),
                );
            }
            if route == "POST /v1/profiles/default/credentials/cred_1/fill" {
                assert_eq!(body["target_id"], "T_ACTIVE");
                assert_eq!(body["submit"], true);
                return FakeReply::Json(
                    200,
                    json!({
                        "filled": true,
                        "username_filled": true,
                        "password_filled": true,
                        "submitted": true,
                        "origin": "https://suno.com/login",
                        "label": "Suno"
                    }),
                );
            }
            if route == "GET /v1/profiles" {
                return FakeReply::Json(
                    200,
                    json!({
                        "profiles": [],
                        "default_agent_profile_id": "p_ru_canonical"
                    }),
                );
            }
            FakeReply::Json(404, json!({ "error": route, "code": "not_found" }))
        })
        .await;

        let mut bridge = LocalApiBridge::new(fake.data_dir.clone(), true);

        let opened = bridge
            .open_profile(ru_name, false, false)
            .await
            .expect("open by Russian name");
        assert_eq!(opened.profile_id, "p_ru_canonical");

        let listed = bridge
            .list_profiles(None, None, None)
            .await
            .expect("list profiles");
        assert_eq!(
            listed.default_agent_profile_id.as_deref(),
            Some("p_ru_canonical")
        );

        let creds = bridge
            .list_credentials("default")
            .await
            .expect("list credentials");
        assert_eq!(creds.profile_id, "p_ru_canonical");
        assert_eq!(creds.credentials.len(), 1);
        assert_eq!(creds.credentials[0].id, "cred_1");

        let filled = bridge
            .fill_credential("default", "cred_1", Some("T_ACTIVE"), None, None, true)
            .await
            .expect("fill credential");
        assert!(filled.filled && filled.password_filled && filled.submitted);
        assert_eq!(filled.origin, "https://suno.com/login");
    }
}
