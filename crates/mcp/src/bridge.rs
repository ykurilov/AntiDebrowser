//! Authenticated HTTP bridge from `antidebrowser-mcp` to the running AntiDebrowser
//! loopback control API via `<data_dir>/agent-runtime.json`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use antidebrowser_core::local_api::{
    default_data_dir, read_runtime_descriptor, ProfileWithRuntime, RuntimeDescriptor,
};
use antidebrowser_core::models::{
    CredentialFillMode, CredentialFillResult, CredentialSummary, PacingConfig, PacingMode,
};
use antidebrowser_core::profile_id::generate_profile_id;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::process::Command;
use url::form_urlencoded;

const HEALTH_TIMEOUT: Duration = Duration::from_millis(3500);
const HEALTH_RETRY_DELAY: Duration = Duration::from_millis(300);
const DEFAULT_API_TIMEOUT: Duration = Duration::from_secs(30);
const OPEN_PROFILE_TIMEOUT: Duration = Duration::from_secs(180);
const AUTOSTART_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const AUTOSTART_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("AntiDebrowser is not running and autostart is disabled (data_dir={0})")]
    NotRunning(String),
    #[error("AntiDebrowser.app not found for background autostart; start AntiDebrowser manually or set ANTIDEBROWSER_APP_PATH")]
    AppBundleNotFound,
    #[error("{}", format_autostart_timeout(*waited, *process_running))]
    AutostartTimeout { waited: Duration, process_running: bool },
    #[error("failed to launch AntiDebrowser.app: {0}")]
    LaunchFailed(String),
    #[error("HTTP transport error: {0}")]
    Http(String),
    #[error("could not connect to local API: {0}")]
    ConnectFailed(String),
    #[error("local API transport failed after request was sent: {0}")]
    TransportAfterSend(String),
    #[error("local API error ({status}, code={code}): {message}")]
    Api { status: u16, code: String, message: String },
    #[error("invalid JSON from local API: {0}")]
    InvalidJson(String),
}

impl BridgeError {
    pub fn is_agent_access_blocked(&self) -> bool {
        matches!(self, Self::Api { code, .. } if code == "agent_access_blocked")
    }
    pub fn is_origin_mismatch(&self) -> bool {
        matches!(self, Self::Api { code, .. } if code == "origin_mismatch")
    }
    pub fn is_ambiguous_after_send(&self) -> bool {
        matches!(self, Self::TransportAfterSend(_) | Self::Http(_) | Self::InvalidJson(_))
    }
}

fn format_autostart_timeout(waited: Duration, process_running: bool) -> String {
    if process_running {
        format!("Процесс AntiDebrowser запущен, но локальный API не отвечает (ожидание {waited:?})")
    } else {
        format!("AntiDebrowser did not become ready within {waited:?} after background launch")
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
    #[serde(default)]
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
    #[serde(default)]
    pub started_at: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CloseProfileResponse {
    pub profile_id: String,
    pub closed: bool,
    pub kept_open: bool,
    pub keep_open: bool,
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
    #[serde(default)]
    pub started_at: Option<i64>,
}

#[derive(Clone)]
pub struct LocalApiBridge {
    data_dir: PathBuf,
    no_autostart: bool,
    client: reqwest::Client,
    cached_descriptor: Option<RuntimeDescriptor>,
    api_timeout: Duration,
    open_timeout: Duration,
    health_timeout: Duration,
    autostart_wait_timeout: Duration,
    #[cfg(test)]
    test_process_running: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    #[cfg(test)]
    test_launch_calls: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl LocalApiBridge {
    pub fn from_env() -> Self {
        let data_dir = std::env::var("ANTIDEBROWSER_DATA_DIR").ok()
            .map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
            .map(PathBuf::from).unwrap_or_else(default_data_dir);
        let no_autostart = std::env::var("ANTIDEBROWSER_NO_AUTOSTART").ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        Self::new(data_dir, no_autostart)
    }

    pub fn new(data_dir: PathBuf, no_autostart: bool) -> Self {
        let client = reqwest::Client::builder().no_proxy().pool_max_idle_per_host(0).build().expect("reqwest client");
        Self {
            data_dir,
            no_autostart,
            client,
            cached_descriptor: None,
            api_timeout: DEFAULT_API_TIMEOUT,
            open_timeout: OPEN_PROFILE_TIMEOUT,
            health_timeout: HEALTH_TIMEOUT,
            autostart_wait_timeout: AUTOSTART_WAIT_TIMEOUT,
            #[cfg(test)]
            test_process_running: None,
            #[cfg(test)]
            test_launch_calls: None,
        }
    }

    pub fn data_dir(&self) -> &Path { &self.data_dir }

    #[cfg(test)]
    pub(crate) fn set_open_timeout_for_test(&mut self, timeout: Duration) {
        self.open_timeout = timeout;
    }

    pub fn clone_no_autostart(&self) -> Self {
        let mut copy = self.clone();
        copy.no_autostart = true;
        copy
    }

    async fn try_read_and_probe_result(&mut self) -> Result<Option<RuntimeDescriptor>, BridgeError> {
        let Some(desc) = read_runtime_descriptor(&self.data_dir) else {
            return Ok(None);
        };
        self.probe_health(&desc).await?;
        self.cached_descriptor = Some(desc.clone());
        Ok(Some(desc))
    }

    async fn try_read_and_probe(&mut self) -> Option<RuntimeDescriptor> {
        self.try_read_and_probe_result().await.ok().flatten()
    }

    pub async fn ensure_ready(&mut self) -> Result<RuntimeDescriptor, BridgeError> {
        if let Some(ref desc) = self.cached_descriptor {
            if self.probe_health(desc).await.is_ok() {
                return Ok(desc.clone());
            }
            self.cached_descriptor = None;
        }
        match self.try_read_and_probe_result().await {
            Ok(Some(desc)) => return Ok(desc),
            Err(BridgeError::ConnectFailed(_) | BridgeError::TransportAfterSend(_)) => {
                tokio::time::sleep(HEALTH_RETRY_DELAY).await;
                if let Some(desc) = self.try_read_and_probe().await {
                    return Ok(desc);
                }
            }
            Ok(None) | Err(_) => {}
        }
        if self.no_autostart {
            return Err(BridgeError::NotRunning(self.data_dir.to_string_lossy().into_owned()));
        }
        if self.is_app_process_running().await {
            tracing::info!("AntiDebrowser process is already running; waiting for local API without relaunching");
        } else {
            self.launch_app_background().await?;
        }
        let deadline = Instant::now() + self.autostart_wait_timeout;
        while Instant::now() < deadline {
            if let Some(desc) = self.try_read_and_probe().await {
                return Ok(desc);
            }
            tokio::time::sleep(AUTOSTART_POLL_INTERVAL).await;
        }
        let process_running = self.is_app_process_running().await;
        Err(BridgeError::AutostartTimeout {
            waited: self.autostart_wait_timeout,
            process_running,
        })
    }

    async fn probe_health(&self, desc: &RuntimeDescriptor) -> Result<HealthResponse, BridgeError> {
        let health: HealthResponse = parse_json(self.send_once(desc, Method::GET, "/v1/health", None, self.health_timeout).await?)?;
        if !health.ok {
            return Err(BridgeError::Api { status: 503, code: "not_ready".into(), message: "AntiDebrowser reported ok=false".into() });
        }
        Ok(health)
    }

    async fn is_app_process_running(&self) -> bool {
        #[cfg(test)]
        if let Some(ref flag) = self.test_process_running {
            return flag.load(std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(desc) = read_runtime_descriptor(&self.data_dir) {
            if desc.pid > 0 && is_pid_running_antidebrowser(desc.pid).await {
                return true;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if is_default_data_dir(&self.data_dir) && is_macos_antidebrowser_running_by_pgrep().await {
                return true;
            }
        }
        false
    }

    async fn launch_app_background(&self) -> Result<(), BridgeError> {
        #[cfg(test)]
        if let Some(ref calls) = self.test_launch_calls {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Ok(());
        }
        let app_path = find_app_bundle().ok_or(BridgeError::AppBundleNotFound)?;
        tracing::info!(app = %app_path.display(), "soft-launching AntiDebrowser.app in background");
        #[cfg(target_os = "macos")]
        {
            match resolve_macos_launch_plan(&app_path) {
                MacLaunchPlan::DirectBinary(bin_path) => {
                    tracing::info!(bin = %bin_path.display(), "spawning AntiDebrowser binary directly in background");
                    let mut cmd = Command::new(&bin_path);
                    cmd.arg("--background")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .process_group(0);
                    cmd.spawn().map_err(|e| BridgeError::LaunchFailed(e.to_string()))?;
                }
                MacLaunchPlan::OpenAppBundle(bundle_path) => {
                    tracing::warn!(app = %bundle_path.display(), "direct binary missing inside .app bundle; falling back to open -g -a");
                    let mut cmd = Command::new("open");
                    cmd.args(["-g", "-a"])
                        .arg(&bundle_path)
                        .args(["--args", "--background"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    let status = cmd.status().await.map_err(|e| BridgeError::LaunchFailed(e.to_string()))?;
                    if !status.success() {
                        return Err(BridgeError::LaunchFailed(format!("`open -g -a {}` exited with {status}", bundle_path.display())));
                    }
                }
            }
            return Ok(());
        }
        #[cfg(not(target_os = "macos"))]
        {
            let mut cmd = Command::new(&app_path);
            cmd.arg("--background")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(unix)]
            cmd.process_group(0);
            #[cfg(target_os = "windows")]
            {
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            cmd.spawn().map_err(|e| BridgeError::LaunchFailed(e.to_string()))?;
            Ok(())
        }
    }

    async fn request_json(&mut self, method: Method, path: &str, body: Option<Value>, timeout: Duration) -> Result<Value, BridgeError> {
        let desc = self.ensure_ready().await?;
        match self.send_once(&desc, method.clone(), path, body.as_ref(), timeout).await {
            Ok(v) => Ok(v),
            Err(err) if is_safe_to_retry(&method, &err) => {
                self.cached_descriptor = None;
                let fresh = self.ensure_ready().await?;
                self.send_once(&fresh, method, path, body.as_ref(), timeout).await
            }
            Err(err) => Err(err),
        }
    }

    async fn request_typed<T: DeserializeOwned>(&mut self, method: Method, path: &str, body: Option<Value>, timeout: Duration) -> Result<T, BridgeError> {
        parse_json(self.request_json(method, path, body, timeout).await?)
    }

    async fn send_once(&self, desc: &RuntimeDescriptor, method: Method, path: &str, body: Option<&Value>, timeout: Duration) -> Result<Value, BridgeError> {
        let mut req = self.client.request(method, format!("http://127.0.0.1:{}{path}", desc.port))
            .header("Authorization", format!("Bearer {}", desc.nonce));
        if let Some(payload) = body { req = req.json(payload); }

        let resp = tokio::time::timeout(timeout, req.send()).await
            .map_err(|_| BridgeError::TransportAfterSend(format!("request timed out: {path}")))?
            .map_err(|e| if e.is_connect() { BridgeError::ConnectFailed(e.to_string()) } else { BridgeError::TransportAfterSend(e.to_string()) })?;
        let status = resp.status();
        let text = tokio::time::timeout(timeout, resp.text()).await
            .map_err(|_| BridgeError::TransportAfterSend(format!("reading response timed out: {path}")))?
            .map_err(|e| BridgeError::TransportAfterSend(e.to_string()))?;
        let parsed: Value = serde_json::from_str(&text).map_err(|e| BridgeError::InvalidJson(format!("{e}: {text}")))?;
        if !status.is_success() {
            return Err(BridgeError::Api {
                status: status.as_u16(),
                code: parsed.get("code").and_then(Value::as_str).unwrap_or("api_error").to_owned(),
                message: parsed.get("error").and_then(Value::as_str).unwrap_or(&text).to_owned(),
            });
        }
        Ok(parsed)
    }

    // --- High-level API operations ---

    pub async fn health(&mut self) -> Result<HealthResponse, BridgeError> {
        self.request_typed(Method::GET, "/v1/health", None, self.health_timeout).await
    }

    pub async fn list_profiles(&mut self, query: Option<&str>, group: Option<&str>, keep_open: Option<bool>) -> Result<ProfilesListResponse, BridgeError> {
        let mut qs = form_urlencoded::Serializer::new(String::new());
        if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) { qs.append_pair("query", q); }
        if let Some(g) = group.map(str::trim).filter(|s| !s.is_empty()) { qs.append_pair("group", g); }
        if let Some(ko) = keep_open { qs.append_pair("keep_open", if ko { "true" } else { "false" }); }
        let encoded = qs.finish();
        let path = if encoded.is_empty() { "/v1/profiles".into() } else { format!("/v1/profiles?{encoded}") };
        let mut res: ProfilesListResponse = self.request_typed(Method::GET, &path, None, self.api_timeout).await?;
        res.default_agent_profile_id = res.default_agent_profile_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        Ok(res)
    }

    pub async fn create_profile(&mut self, mut payload: Value) -> Result<ProfileWithRuntime, BridgeError> {
        if !payload.get("id").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty()) {
            payload["id"] = Value::String(generate_profile_id());
        }
        let v = self.request_json(Method::POST, "/v1/profiles", Some(payload), self.api_timeout).await?;
        parse_json(v.get("profile").cloned().unwrap_or(v))
    }

    pub async fn update_profile(&mut self, id: &str, payload: Value) -> Result<ProfileWithRuntime, BridgeError> {
        let v = self.request_json(Method::PATCH, &profile_path(id, ""), Some(payload), self.api_timeout).await?;
        parse_json(v.get("profile").cloned().unwrap_or(v))
    }

    pub async fn delete_profile(&mut self, id: &str) -> Result<Value, BridgeError> {
        self.request_json(Method::DELETE, &profile_path(id, ""), None, self.api_timeout).await
    }

    pub async fn open_profile(&mut self, id: &str, headless: bool, sync_geoip: bool) -> Result<OpenProfileResponse, BridgeError> {
        self.open_profile_with_request_id(id, headless, sync_geoip, None).await
    }

    pub async fn open_profile_with_request_id(
        &mut self,
        id: &str,
        headless: bool,
        sync_geoip: bool,
        client_request_id: Option<&str>,
    ) -> Result<OpenProfileResponse, BridgeError> {
        let mut body = json!({ "headless": headless, "sync_geoip": sync_geoip });
        if let Some(req_id) = client_request_id.map(str::trim).filter(|s| !s.is_empty()) {
            body["client_request_id"] = Value::String(req_id.to_owned());
        }
        self.request_typed(Method::POST, &profile_path(id, "/open"), Some(body), self.open_timeout).await
    }

    pub async fn close_profile(&mut self, id: &str) -> Result<CloseProfileResponse, BridgeError> {
        self.request_typed(Method::POST, &profile_path(id, "/close"), Some(json!({})), self.api_timeout).await
    }

    pub async fn close_profile_if_instance(&mut self, id: &str, started_at: i64) -> Result<CloseProfileResponse, BridgeError> {
        self.request_typed(Method::POST, &profile_path(id, "/close"), Some(json!({ "expected_started_at": started_at })), self.api_timeout).await
    }

    pub async fn close_profile_if_request(&mut self, id: &str, expected_request_id: &str) -> Result<CloseProfileResponse, BridgeError> {
        self.request_typed(
            Method::POST,
            &profile_path(id, "/close"),
            Some(json!({ "expected_request_id": expected_request_id })),
            self.api_timeout,
        ).await
    }

    pub async fn profile_status(&mut self, id: &str) -> Result<ProfileStatusResponse, BridgeError> {
        self.request_typed(Method::GET, &profile_path(id, "/status"), None, self.api_timeout).await
    }

    pub async fn list_credentials(&mut self, id: &str) -> Result<CredentialsListResponse, BridgeError> {
        self.request_typed(Method::GET, &profile_path(id, "/credentials"), None, self.api_timeout).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn fill_credential(
        &mut self,
        id: &str,
        cred_id: &str,
        target_id: Option<&str>,
        username_selector: Option<&str>,
        password_selector: Option<&str>,
        submit: bool,
        mode: Option<CredentialFillMode>,
    ) -> Result<CredentialFillResult, BridgeError> {
        let path = format!("/v1/profiles/{}/credentials/{}/fill", encode_path_segment(id.trim()), encode_path_segment(cred_id.trim()));
        let mut body = json!({ "submit": submit });
        for (k, val) in [("target_id", target_id), ("username_selector", username_selector), ("password_selector", password_selector)] {
            if let Some(s) = val.map(str::trim).filter(|s| !s.is_empty()) { body[k] = Value::String(s.to_owned()); }
        }
        if let Some(m) = mode {
            body["mode"] = Value::String(m.as_str().to_owned());
        }
        self.request_typed(Method::POST, &path, Some(body), self.api_timeout).await
    }

    pub async fn get_pacing(&mut self) -> Result<PacingConfig, BridgeError> {
        self.request_typed(Method::GET, "/v1/pacing", None, self.api_timeout).await
    }

    pub async fn set_domain_pacing(&mut self, domain: &str, mode: PacingMode) -> Result<PacingConfig, BridgeError> {
        self.request_typed(Method::POST, "/v1/pacing/domain", Some(json!({ "domain": domain.trim(), "mode": mode })), self.api_timeout).await
    }
}

fn parse_json<T: DeserializeOwned>(val: Value) -> Result<T, BridgeError> {
    serde_json::from_value(val).map_err(|e| BridgeError::InvalidJson(e.to_string()))
}

fn profile_path(id_or_name: &str, suffix: &str) -> String {
    format!("/v1/profiles/{}{suffix}", encode_path_segment(id_or_name.trim()))
}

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
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.exists() {
                return Some(p);
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        let exe_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf));
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::data_local_dir);
        let program_files = std::env::var_os("ProgramFiles")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(r"C:\Program Files")));
        windows_app_bundle_candidates(
            exe_dir.as_deref(),
            local_app_data.as_deref(),
            program_files.as_deref(),
        )
        .into_iter()
        .find(|p| p.is_file())
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(exe) = std::env::current_exe() {
            for anc in exe.ancestors() {
                if anc.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("AntiDebrowser.app")) {
                    return Some(anc.to_path_buf());
                }
                let sibling = anc.join("AntiDebrowser.app");
                if sibling.exists() { return Some(sibling); }
            }
        }
        [Some(PathBuf::from("/Applications/AntiDebrowser.app")), dirs::home_dir().map(|h| h.join("Applications/AntiDebrowser.app"))]
            .into_iter().flatten().find(|p| p.exists())
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum MacLaunchPlan {
    DirectBinary(PathBuf),
    OpenAppBundle(PathBuf),
}

#[cfg(any(target_os = "macos", test))]
fn resolve_macos_launch_plan(app_path: &Path) -> MacLaunchPlan {
    if app_path.is_file() {
        return MacLaunchPlan::DirectBinary(app_path.to_path_buf());
    }
    let macos_dir = app_path.join("Contents").join("MacOS");
    for name in ["antidebrowser", "AntiDebrowser"] {
        let candidate = macos_dir.join(name);
        if candidate.is_file() {
            return MacLaunchPlan::DirectBinary(candidate);
        }
    }
    MacLaunchPlan::OpenAppBundle(app_path.to_path_buf())
}

#[cfg(unix)]
async fn is_pid_running_antidebrowser(pid: u32) -> bool {
    let Ok(output) = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let comm = String::from_utf8_lossy(&output.stdout);
    is_antidebrowser_app_comm(&comm)
}

#[cfg(target_os = "windows")]
async fn is_pid_running_antidebrowser(pid: u32) -> bool {
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut cmd = Command::new("tasklist");
    cmd.args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let Ok(output) = cmd.output().await else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    is_windows_tasklist_antidebrowser_csv(&stdout)
}

#[cfg(not(any(unix, target_os = "windows")))]
async fn is_pid_running_antidebrowser(_pid: u32) -> bool {
    false
}

#[cfg(any(target_os = "windows", test))]
fn is_windows_tasklist_antidebrowser_csv(stdout: &str) -> bool {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('"') else { continue };
        let Some((image_name, after_quote)) = rest.split_once('"') else { continue };
        if !after_quote.is_empty() && !after_quote.starts_with(',') {
            continue;
        }
        if is_antidebrowser_app_comm(image_name) {
            return true;
        }
    }
    false
}

#[cfg(any(target_os = "macos", test))]
fn is_default_data_dir(data_dir: &Path) -> bool {
    let default_dir = default_data_dir();
    if data_dir == default_dir {
        return true;
    }
    match (std::fs::canonicalize(data_dir), std::fs::canonicalize(&default_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(target_os = "macos")]
fn current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid() is a standard POSIX syscall with no preconditions.
    unsafe { geteuid() }
}

#[cfg(any(target_os = "macos", test))]
fn macos_pgrep_args(uid: u32) -> [String; 4] {
    ["-u".to_owned(), uid.to_string(), "-ix".to_owned(), "antidebrowser".to_owned()]
}

#[cfg(target_os = "macos")]
async fn is_macos_antidebrowser_running_by_pgrep() -> bool {
    let args = macos_pgrep_args(current_euid());
    Command::new("pgrep")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

fn is_antidebrowser_app_comm(comm: &str) -> bool {
    let trimmed = comm.trim();
    if trimmed.is_empty() {
        return false;
    }
    let name = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed);
    name.eq_ignore_ascii_case("antidebrowser") || name.eq_ignore_ascii_case("antidebrowser.exe")
}

#[cfg(any(target_os = "windows", test))]
fn windows_app_bundle_candidates(
    exe_dir: Option<&Path>,
    local_app_data: Option<&Path>,
    program_files: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(4);
    if let Some(dir) = exe_dir {
        out.push(dir.join("AntiDebrowser.exe"));
        out.push(dir.join("antidebrowser.exe"));
    }
    if let Some(local) = local_app_data {
        out.push(local.join("AntiDebrowser").join("AntiDebrowser.exe"));
    }
    if let Some(pf) = program_files {
        out.push(pf.join("AntiDebrowser").join("AntiDebrowser.exe"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{fake_profile_json, FakeLocalApi, FakeReply};

    #[tokio::test]
    async fn create_profile_never_retries_after_send_and_generates_client_id() {
        for (reply, timeout_ms) in [(FakeReply::Hang, 300), (FakeReply::Drop, 5_000)] {
            let is_hang = matches!(reply, FakeReply::Hang);
            let fake = FakeLocalApi::start(move |_, _| if is_hang { FakeReply::Hang } else { FakeReply::Drop }).await;
            let mut bridge = LocalApiBridge::new(fake.data_dir.clone(), true);
            bridge.api_timeout = Duration::from_millis(timeout_ms);
            assert!(matches!(bridge.create_profile(json!({ "name": "Once" })).await, Err(BridgeError::TransportAfterSend(_))));
            if is_hang { tokio::time::sleep(Duration::from_millis(120)).await; }
            assert_eq!(fake.count("POST /v1/profiles"), 1);
        }
        let ok = FakeLocalApi::start(|_, b| FakeReply::Json(201, fake_profile_json(b["id"].as_str().unwrap_or("p_missing")))).await;
        let mut bridge = LocalApiBridge::new(ok.data_dir.clone(), true);
        let prof = bridge.create_profile(json!({ "name": "Auto" })).await.unwrap();
        let sent_id = ok.requests()[0].1["id"].as_str().unwrap().to_owned();
        assert!(sent_id.starts_with("p_") && prof.id == sent_id);
        assert_eq!(bridge.create_profile(json!({ "name": "Exp", "id": "my_custom_id" })).await.unwrap().id, "my_custom_id");
    }

    #[test]
    fn retry_policy_and_error_classification_are_strict() {
        let api = |status, code: &str| BridgeError::Api { status, code: code.into(), message: String::new() };
        let (connect, after_send) = (BridgeError::ConnectFailed("refused".into()), BridgeError::TransportAfterSend("timeout".into()));
        let (unauth, blocked, origin, weaken) = (api(401, "unauthorized"), api(403, "agent_access_blocked"), api(403, "origin_mismatch"), api(403, "cannot_weaken_pacing_rule"));

        assert!(blocked.is_agent_access_blocked() && !blocked.is_origin_mismatch());
        assert!(origin.is_origin_mismatch() && !origin.is_agent_access_blocked() && !weaken.is_agent_access_blocked());
        assert!(is_safe_to_retry(&Method::POST, &connect) && is_safe_to_retry(&Method::POST, &unauth) && is_safe_to_retry(&Method::GET, &after_send));
        for m in [&Method::POST, &Method::PATCH, &Method::DELETE] {
            assert!(!is_safe_to_retry(m, &after_send) && !is_safe_to_retry(m, &blocked));
        }
        assert!(!is_safe_to_retry(&Method::GET, &blocked) && !is_safe_to_retry(&Method::POST, &origin) && !is_safe_to_retry(&Method::POST, &weaken));
    }

    #[tokio::test]
    async fn percent_encodes_russian_profile_names_and_supports_default_and_credentials() {
        let ru_name = "Профиль для агентов";
        let enc = encode_path_segment(ru_name);
        assert!(enc.contains("%20") && enc.contains("%D0%9F"));
        let fake = FakeLocalApi::start(move |route, body| match route {
            r if r == format!("POST /v1/profiles/{enc}/open") => FakeReply::Json(200, json!({
                "profile_id": "p_ru_canonical", "name": ru_name, "debug_port": 9222, "ws_url": "ws://127.0.0.1:9222/devtools/browser/ru",
                "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": false, "started_at": 42
            })),
            "GET /v1/profiles/default/credentials" => FakeReply::Json(200, json!({
                "profile_id": "p_ru_canonical",
                "credentials": [{ "id": "cred_1", "profile_id": "p_ru_canonical", "label": "Suno", "origin_pattern": "suno.com", "username": "user@example.com", "notes": "main", "created_at": 1, "updated_at": 2 }]
            })),
            "POST /v1/profiles/default/credentials/cred_1/fill" => {
                assert_eq!((body["target_id"].as_str(), body["submit"].as_bool(), body["mode"].as_str()), (Some("T_ACTIVE"), Some(true), Some("username_only")));
                FakeReply::Json(200, json!({ "filled": true, "username_filled": true, "password_filled": false, "submitted": true, "origin": "https://suno.com/login", "label": "Suno", "step": "username_only", "next_step": "Wait for password field." }))
            }
            "GET /v1/profiles" => FakeReply::Json(200, json!({ "profiles": [], "default_agent_profile_id": "p_ru_canonical" })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut bridge = LocalApiBridge::new(fake.data_dir.clone(), true);
        assert_eq!(bridge.open_profile(ru_name, false, false).await.unwrap().profile_id, "p_ru_canonical");
        assert_eq!(bridge.list_profiles(None, None, None).await.unwrap().default_agent_profile_id.as_deref(), Some("p_ru_canonical"));
        let creds = bridge.list_credentials("default").await.unwrap();
        assert_eq!((creds.profile_id.as_str(), creds.credentials[0].id.as_str()), ("p_ru_canonical", "cred_1"));
        let filled = bridge.fill_credential("default", "cred_1", Some("T_ACTIVE"), None, None, true, Some(CredentialFillMode::UsernameOnly)).await.unwrap();
        assert!(filled.filled && filled.username_filled && !filled.password_filled && filled.submitted && filled.origin == "https://suno.com/login" && filled.step.as_deref() == Some("username_only"));
    }

    #[test]
    fn windows_app_bundle_candidates_follow_expected_priority() {
        let cands = windows_app_bundle_candidates(
            Some(Path::new(r"C:\Tools\mcp")),
            Some(Path::new(r"C:\Users\Alice\AppData\Local")),
            Some(Path::new(r"C:\Program Files")),
        );
        assert_eq!(cands.len(), 4);
        assert_eq!(cands[0], PathBuf::from(r"C:\Tools\mcp").join("AntiDebrowser.exe"));
        assert_eq!(cands[1], PathBuf::from(r"C:\Tools\mcp").join("antidebrowser.exe"));
        assert_eq!(cands[2], PathBuf::from(r"C:\Users\Alice\AppData\Local").join("AntiDebrowser").join("AntiDebrowser.exe"));
        assert_eq!(cands[3], PathBuf::from(r"C:\Program Files").join("AntiDebrowser").join("AntiDebrowser.exe"));
    }

    #[test]
    fn macos_launch_plan_prefers_direct_binary_and_process_comm_excludes_mcp() {
        assert_eq!(HEALTH_TIMEOUT, Duration::from_millis(3500));
        assert_eq!(OPEN_PROFILE_TIMEOUT, Duration::from_secs(180));

        let root = std::env::temp_dir().join(format!("antidebrowser-mcp-launch-plan-{}", uuid::Uuid::new_v4()));
        let bundle = root.join("AntiDebrowser.app");
        let macos_dir = bundle.join("Contents").join("MacOS");
        std::fs::create_dir_all(&macos_dir).unwrap();

        // Without direct binary, falls back to OpenAppBundle.
        assert_eq!(resolve_macos_launch_plan(&bundle), MacLaunchPlan::OpenAppBundle(bundle.clone()));

        // With Contents/MacOS/antidebrowser present, resolves to DirectBinary (never `open -a`).
        let bin = macos_dir.join("antidebrowser");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        assert_eq!(resolve_macos_launch_plan(&bundle), MacLaunchPlan::DirectBinary(bin.clone()));
        assert_eq!(resolve_macos_launch_plan(&bin), MacLaunchPlan::DirectBinary(bin));

        // Process name check must match the desktop app binary, never `antidebrowser-mcp` or test binaries.
        assert!(is_antidebrowser_app_comm("antidebrowser"));
        assert!(is_antidebrowser_app_comm("/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser"));
        assert!(is_antidebrowser_app_comm("AntiDebrowser.exe"));
        assert!(!is_antidebrowser_app_comm("antidebrowser-mcp"));
        assert!(!is_antidebrowser_app_comm("/tmp/target/debug/deps/antidebrowser_mcp-12345"));
        assert!(!is_antidebrowser_app_comm("/bin/zsh"));
        assert!(!is_antidebrowser_app_comm(""));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ensure_ready_retries_health_and_never_relaunches_already_running_process() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use antidebrowser_core::local_api::write_runtime_descriptor;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn start_flaky_health_server(fail_first_n: usize) -> (PathBuf, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let data_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-flaky-health-{}", uuid::Uuid::new_v4()));
            write_runtime_descriptor(&data_dir, &RuntimeDescriptor {
                protocol: 1, app_version: "test".into(), generation: "g".repeat(64),
                nonce: "n".repeat(64), port, pid: 0, started_at: 0, readiness: "ready".into(),
            }).unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_bg = hits.clone();
            let task = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let h = hits_bg.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = sock.read(&mut buf).await;
                        let n = h.fetch_add(1, Ordering::SeqCst);
                        if n < fail_first_n {
                            drop(sock);
                            return;
                        }
                        let body = json!({
                            "ok": true, "app_version": "test", "pid": 42, "generation": "g", "active_profiles": 0
                        }).to_string();
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            (data_dir, hits, task)
        }

        // 1. Single transient drop: retry after 300ms recovers BEFORE any autostart decision.
        let (dir1, hits1, task1) = start_flaky_health_server(1).await;
        let launch_calls_1 = Arc::new(AtomicUsize::new(0));
        let mut bridge1 = LocalApiBridge::new(dir1.clone(), false);
        bridge1.health_timeout = Duration::from_millis(500);
        bridge1.test_process_running = Some(Arc::new(AtomicBool::new(false)));
        bridge1.test_launch_calls = Some(launch_calls_1.clone());
        let desc1 = bridge1.ensure_ready().await.unwrap();
        assert_eq!(desc1.protocol, 1);
        assert_eq!(hits1.load(Ordering::SeqCst), 2, "must perform exactly 1 retry after transient failure");
        assert_eq!(launch_calls_1.load(Ordering::SeqCst), 0, "must not launch app when retry succeeds");
        task1.abort();
        let _ = std::fs::remove_dir_all(&dir1);

        // 2. Process is already running while initial + retry healthcheck fail:
        //    must NOT call launch_app_background (no `open -a` / no second instance), just wait for healthcheck.
        let (dir2, hits2, task2) = start_flaky_health_server(3).await;
        let launch_calls_2 = Arc::new(AtomicUsize::new(0));
        let mut bridge2 = LocalApiBridge::new(dir2.clone(), false);
        bridge2.health_timeout = Duration::from_millis(500);
        bridge2.autostart_wait_timeout = Duration::from_secs(5);
        bridge2.test_process_running = Some(Arc::new(AtomicBool::new(true)));
        bridge2.test_launch_calls = Some(launch_calls_2.clone());
        let desc2 = bridge2.ensure_ready().await.unwrap();
        assert_eq!(desc2.protocol, 1);
        assert!(hits2.load(Ordering::SeqCst) >= 4);
        assert_eq!(launch_calls_2.load(Ordering::SeqCst), 0, "must never launch when AntiDebrowser process is already running");
        task2.abort();
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn open_and_close_propagate_client_and_expected_request_id() {
        let fake = FakeLocalApi::start(|route, _| match route {
            "POST /v1/profiles/p1/open" => FakeReply::Json(200, json!({
                "profile_id": "p1", "name": "P1", "debug_port": null, "ws_url": "ws://127.0.0.1:1/x",
                "already_open": false, "owned_by_connection": true, "keep_open": false, "headless": true, "started_at": 123
            })),
            "POST /v1/profiles/p1/close" => FakeReply::Json(200, json!({
                "profile_id": "p1", "closed": true, "kept_open": false, "keep_open": false, "instance_changed": false
            })),
            _ => FakeReply::Json(404, json!({ "error": route, "code": "not_found" })),
        }).await;

        let mut bridge = LocalApiBridge::new(fake.data_dir.clone(), true);
        let opened = bridge.open_profile_with_request_id("p1", true, false, Some("req-abc-1")).await.unwrap();
        assert_eq!(opened.profile_id, "p1");
        let closed = bridge.close_profile_if_request("p1", "req-abc-1").await.unwrap();
        assert!(closed.closed);

        let reqs = fake.requests();
        assert_eq!(reqs[0].0, "POST /v1/profiles/p1/open");
        assert_eq!(reqs[0].1["client_request_id"].as_str(), Some("req-abc-1"));
        assert_eq!(reqs[1].0, "POST /v1/profiles/p1/close");
        assert_eq!(reqs[1].1["expected_request_id"].as_str(), Some("req-abc-1"));
    }

    #[tokio::test]
    async fn autostart_timeout_distinguishes_running_process_from_not_running() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::Arc;

        let empty_dir = std::env::temp_dir().join(format!("antidebrowser-mcp-timeout-msg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&empty_dir).unwrap();

        // 1. Process is already running, but local API never becomes ready -> clear Russian message.
        let mut bridge_running = LocalApiBridge::new(empty_dir.clone(), false);
        bridge_running.autostart_wait_timeout = Duration::from_millis(120);
        bridge_running.test_process_running = Some(Arc::new(AtomicBool::new(true)));
        bridge_running.test_launch_calls = Some(Arc::new(AtomicUsize::new(0)));
        let err_running = bridge_running.ensure_ready().await.unwrap_err().to_string();
        assert!(
            err_running.contains("Процесс AntiDebrowser запущен, но локальный API не отвечает"),
            "expected clear message when process is running, got: {err_running}"
        );

        // 2. Process is NOT running after launch -> standard background launch timeout message.
        let mut bridge_down = LocalApiBridge::new(empty_dir.clone(), false);
        bridge_down.autostart_wait_timeout = Duration::from_millis(120);
        bridge_down.test_process_running = Some(Arc::new(AtomicBool::new(false)));
        bridge_down.test_launch_calls = Some(Arc::new(AtomicUsize::new(0)));
        let err_down = bridge_down.ensure_ready().await.unwrap_err().to_string();
        assert!(
            err_down.contains("did not become ready") && !err_down.contains("Процесс AntiDebrowser запущен"),
            "expected background launch timeout message when process is not running, got: {err_down}"
        );

        let _ = std::fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn pgrep_filters_by_uid_default_data_dir_only_and_windows_tasklist_csv_excludes_mcp() {
        assert_eq!(macos_pgrep_args(501), ["-u", "501", "-ix", "antidebrowser"]);
        assert!(is_default_data_dir(&default_data_dir()));
        assert!(!is_default_data_dir(Path::new("/tmp/antidebrowser-custom-data-dir-test")));

        assert!(is_windows_tasklist_antidebrowser_csv(
            "\"AntiDebrowser.exe\",\"4242\",\"Console\",\"1\",\"120,000 K\"\r\n"
        ));
        assert!(is_windows_tasklist_antidebrowser_csv(
            "\"antidebrowser.exe\",\"4242\",\"Console\",\"1\",\"120,000 K\"\n"
        ));
        assert!(!is_windows_tasklist_antidebrowser_csv(
            "\"antidebrowser-mcp.exe\",\"4242\",\"Console\",\"1\",\"12,000 K\"\r\n"
        ));
        assert!(!is_windows_tasklist_antidebrowser_csv(
            "INFO: No tasks are running which match the specified criteria.\r\n"
        ));
        assert!(!is_windows_tasklist_antidebrowser_csv(""));
    }
}
