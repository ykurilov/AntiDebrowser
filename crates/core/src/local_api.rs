//! Authenticated loopback HTTP control API (`127.0.0.1:0`) and atomic `agent-runtime.json`
//! discovery descriptor for MCP/CLI automation clients.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use url::form_urlencoded;

use crate::cdp::{fill_credential_via_cdp, redact_url_for_log, CdpError};
use crate::launcher::{LaunchOptions, Launcher, LauncherError};
use crate::models::{
    CredentialFillMode, LaunchRecord, PacingMode, PlatformOs, Profile, ProfileCreateInput,
    ProfileLifecycleState, ProfileRuntimeView, ProfileUpdateInput, ProxySummary, WebRtcPolicy,
};
use crate::proxy::parse_proxy;
use crate::runtime::{extract_chromium_major, resolve_active_runtime};
use crate::store::{ProfileListFilter, Store, StoreError};
use crate::APP_IDENTIFIER;

pub const LOCAL_API_PROTOCOL_VERSION: u32 = 1;
pub const RUNTIME_DESCRIPTOR_FILE: &str = "agent-runtime.json";
pub const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDescriptor {
    pub protocol: u32,
    pub app_version: String,
    pub generation: String,
    pub nonce: String,
    pub port: u16,
    pub pid: u32,
    pub started_at: i64,
    pub readiness: String,
}

fn fallback_data_dir_from_home(home: &Path, is_windows: bool) -> PathBuf {
    if is_windows {
        home.join("AppData").join("Roaming").join(APP_IDENTIFIER)
    } else {
        home.join("Library").join("Application Support").join(APP_IDENTIFIER)
    }
}

pub fn default_data_dir() -> PathBuf {
    if let Some(base) = dirs::data_dir() {
        return base.join(APP_IDENTIFIER);
    }
    if let Some(home) = dirs::home_dir() {
        return fallback_data_dir_from_home(&home, cfg!(target_os = "windows"));
    }
    PathBuf::from(".").join(APP_IDENTIFIER)
}

pub fn runtime_descriptor_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RUNTIME_DESCRIPTOR_FILE)
}

/// Cryptographically random 64-char lowercase hex token (256 bits).
pub fn generate_hex_token_64() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Atomically writes `<data_dir>/agent-runtime.json` with mode `0600` on Unix.
pub fn write_runtime_descriptor(data_dir: &Path, desc: &RuntimeDescriptor) -> io::Result<()> {
    fs::create_dir_all(data_dir)?;
    let target = runtime_descriptor_path(data_dir);
    let tmp = data_dir.join(format!(
        ".{RUNTIME_DESCRIPTOR_FILE}.{}.{}.tmp",
        std::process::id(),
        &generate_hex_token_64()[..16]
    ));
    let payload = serde_json::to_vec_pretty(desc)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(&payload)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, &target)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn read_runtime_descriptor(data_dir: &Path) -> Option<RuntimeDescriptor> {
    serde_json::from_slice(&fs::read(runtime_descriptor_path(data_dir)).ok()?).ok()
}

/// Removes `agent-runtime.json` ONLY if its `generation` matches `generation`.
pub fn remove_runtime_descriptor_if_matching(data_dir: &Path, generation: &str) -> io::Result<bool> {
    let path = runtime_descriptor_path(data_dir);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let Ok(existing) = serde_json::from_slice::<RuntimeDescriptor>(&bytes) else { return Ok(false) };
    if existing.generation != generation {
        return Ok(false);
    }
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRuntimeSummary {
    pub state: ProfileLifecycleState,
    pub pid: Option<u32>,
    pub debug_port: Option<u16>,
    pub ws_url: Option<String>,
    pub headless: Option<bool>,
    pub needs_restart: bool,
    pub started_at: Option<i64>,
}

/// Credential-safe profile projection returned by `/v1/profiles` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileWithRuntime {
    pub id: String,
    pub serial: i64,
    pub custom_no: Option<String>,
    pub name: String,
    pub group_name: String,
    pub tags: Vec<String>,
    pub notes: String,
    #[serde(default)] pub proxy_id: Option<String>,
    pub proxy: Option<ProxySummary>,
    pub proxy_error: Option<String>,
    pub platform_os: PlatformOs,
    pub timezone: String,
    pub locale: String,
    pub screen_width: u32,
    pub screen_height: u32,
    pub webrtc_policy: WebRtcPolicy,
    pub keep_open: bool,
    pub extensions: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_open_at: Option<i64>,
    pub runtime: ProfileRuntimeSummary,
}

impl ProfileWithRuntime {
    fn from_profile(
        p: &Profile,
        view: Option<&ProfileRuntimeView>,
        ws_url: Option<String>,
        headless: Option<bool>,
    ) -> Self {
        let runtime = match view {
            Some(v) => ProfileRuntimeSummary {
                state: v.state, pid: v.pid, debug_port: v.debug_port,
                ws_url, headless, needs_restart: v.needs_restart, started_at: v.started_at,
            },
            None => ProfileRuntimeSummary {
                state: ProfileLifecycleState::Stopped, pid: None, debug_port: None,
                ws_url: None, headless: None, needs_restart: false, started_at: None,
            },
        };
        Self {
            id: p.id.clone(), serial: p.serial, custom_no: p.custom_no.clone(),
            name: p.name.clone(), group_name: p.group_name.clone(), tags: p.tags.clone(),
            notes: p.notes.clone(), proxy_id: p.proxy_id.clone(), proxy: p.proxy.as_ref().map(|x| x.to_safe_summary()),
            proxy_error: p.proxy_error.clone(), platform_os: p.fingerprint.platform_os,
            timezone: p.fingerprint.timezone.clone(), locale: p.fingerprint.locale.clone(),
            screen_width: p.fingerprint.screen_width, screen_height: p.fingerprint.screen_height,
            webrtc_policy: p.webrtc_policy, keep_open: p.keep_open, extensions: p.extensions.clone(),
            created_at: p.created_at, updated_at: p.updated_at, last_open_at: p.last_open_at, runtime,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ApiCreateProfileRequest {
    pub name: String,
    #[serde(default)] pub id: Option<String>,
    #[serde(default)] pub custom_no: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub platform_os: Option<PlatformOs>,
    #[serde(default)] pub proxy_id: Option<String>,
    #[serde(default)] pub proxy_raw: Option<String>,
    #[serde(default)] pub group_name: Option<String>,
    #[serde(default)] pub tags: Option<Vec<String>>,
    #[serde(default)] pub notes: Option<String>,
    #[serde(default)] pub keep_open: Option<bool>,
    #[serde(default)] pub webrtc_policy: Option<WebRtcPolicy>,
    #[serde(default)] pub extensions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ApiUpdateProfileRequest {
    pub name: Option<String>,
    pub custom_no: Option<String>,
    pub clear_custom_no: Option<bool>,
    pub proxy_id: Option<String>,
    pub clear_proxy_id: Option<bool>,
    pub proxy_raw: Option<String>,
    pub clear_proxy: Option<bool>,
    pub group_name: Option<String>,
    pub tags: Option<Vec<String>>,
    pub notes: Option<String>,
    pub keep_open: Option<bool>,
    pub webrtc_policy: Option<WebRtcPolicy>,
    pub extensions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ApiCloseProfileRequest {
    pub expected_started_at: Option<i64>,
    pub expected_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ApiOpenProfileRequest {
    pub headless: bool,
    pub sync_geoip: bool,
    pub client_request_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ApiFillCredentialRequest {
    pub target_id: Option<String>,
    pub username_selector: Option<String>,
    pub password_selector: Option<String>,
    pub submit: bool,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiSetDomainPacingRequest {
    pub domain: String,
    pub mode: PacingMode,
}

struct LocalApiState {
    store: Arc<Store>,
    launcher: Arc<Launcher>,
    data_dir: PathBuf,
    app_version: String,
    generation: String,
    nonce: String,
    port: u16,
    pid: u32,
    profiles_changed: broadcast::Sender<()>,
}

impl LocalApiState {
    fn notify_profiles_changed(&self) { let _ = self.profiles_changed.send(()); }
    fn data_dir_str(&self) -> String { self.data_dir.to_string_lossy().into_owned() }
    fn default_agent_profile_id(&self) -> Option<String> {
        let id = self.store.get_settings(&self.data_dir_str()).ok().and_then(|s| s.default_agent_profile_id)?;
        match self.store.get_profile(&id).ok().flatten() {
            Some(p) if p.trashed_at == 0 && !p.block_agent_access => Some(p.id),
            _ => None,
        }
    }
    async fn resolve_ws_url(&self, id: &str, launch: Option<&LaunchRecord>) -> Option<String> {
        match self.launcher.ws_url(id).await {
            Some(ws) if !ws.is_empty() => Some(ws),
            _ => launch.map(|l| l.ws_url.clone()).filter(|s| !s.is_empty()),
        }
    }
    async fn project_profile(
        &self,
        profile: &Profile,
        view: Option<&ProfileRuntimeView>,
        launch: Option<&LaunchRecord>,
    ) -> ProfileWithRuntime {
        let ws = self.resolve_ws_url(&profile.id, launch).await;
        let headless = view.and_then(|_| launch.map(|l| l.headless));
        ProfileWithRuntime::from_profile(profile, view, ws, headless)
    }
}

pub struct LocalApiHandle {
    port: u16,
    generation: String,
    nonce: String,
    descriptor: RuntimeDescriptor,
    data_dir: PathBuf,
    profiles_changed: broadcast::Sender<()>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LocalApiHandle {
    pub async fn start(
        store: Arc<Store>,
        launcher: Arc<Launcher>,
        data_dir: PathBuf,
        app_version: String,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let (generation, nonce, pid) = (generate_hex_token_64(), generate_hex_token_64(), std::process::id());
        let descriptor = RuntimeDescriptor {
            protocol: LOCAL_API_PROTOCOL_VERSION, app_version: app_version.clone(),
            generation: generation.clone(), nonce: nonce.clone(), port, pid,
            started_at: Utc::now().timestamp_millis(), readiness: "ready".to_owned(),
        };
        write_runtime_descriptor(&data_dir, &descriptor)?;

        let (profiles_changed, _) = broadcast::channel(16);
        let state = Arc::new(LocalApiState {
            store, launcher, data_dir: data_dir.clone(), app_version,
            generation: generation.clone(), nonce: nonce.clone(), port, pid,
            profiles_changed: profiles_changed.clone(),
        });
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = listener.accept() => match res {
                        Ok((stream, _)) => {
                            let st = state.clone();
                            tokio::spawn(async move { handle_connection(stream, st).await });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "local_api accept error");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        });
        Ok(Self { port, generation, nonce, descriptor, data_dir, profiles_changed, cancel, task: Some(task) })
    }

    pub fn port(&self) -> u16 { self.port }
    pub fn generation(&self) -> &str { &self.generation }
    pub fn nonce(&self) -> &str { &self.nonce }
    pub fn descriptor(&self) -> &RuntimeDescriptor { &self.descriptor }
    pub fn subscribe_profiles_changed(&self) -> broadcast::Receiver<()> { self.profiles_changed.subscribe() }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        let _ = remove_runtime_descriptor_if_matching(&self.data_dir, &self.generation);
    }
}

impl Drop for LocalApiHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = remove_runtime_descriptor_if_matching(&self.data_dir, &self.generation);
    }
}

// ============================================================================
// HTTP/1.1 Parser, Auth & Response Helpers
// ============================================================================

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

type ApiResult = Result<HttpResponse, HttpResponse>;

fn json_ok(value: &Value) -> HttpResponse { json_status(200, value) }
fn json_status(status: u16, value: &Value) -> HttpResponse {
    HttpResponse { status, body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()) }
}
fn json_err(status: u16, code: &str, message: impl Into<String>) -> HttpResponse {
    json_status(status, &json!({ "error": message.into(), "code": code }))
}
fn parse_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, HttpResponse> {
    serde_json::from_slice(body).map_err(|e| json_err(400, "invalid_json", e.to_string()))
}
fn parse_body_or_default<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, HttpResponse> {
    if body.is_empty() { Ok(T::default()) } else { parse_body(body) }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK", 201 => "Created", 400 => "Bad Request", 401 => "Unauthorized",
        403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
        408 => "Request Timeout", 409 => "Conflict", 413 => "Payload Too Large",
        500 => "Internal Server Error", _ => "Unknown",
    }
}

enum ParseError { Timeout, BadRequest(&'static str), PayloadTooLarge, Closed }

async fn handle_connection(mut stream: TcpStream, state: Arc<LocalApiState>) {
    let response = match read_http_request(&mut stream).await {
        Ok(req) if !is_allowed_host_header(req.headers.get("host").map(String::as_str), state.port) => {
            json_err(403, "forbidden_host", "disallowed Host header")
        }
        Ok(req) if !is_allowed_origin_header(req.headers.get("origin").map(String::as_str)) => {
            json_err(403, "forbidden_origin", "disallowed Origin header")
        }
        Ok(req) if !is_authorized(&req.headers, &state.nonce) => {
            json_err(401, "unauthorized", "missing or invalid Bearer token")
        }
        Ok(req) => route_request(req, &state).await.unwrap_or_else(|e| e),
        Err(ParseError::Closed) => return,
        Err(ParseError::Timeout) => json_err(408, "request_timeout", "request read timed out"),
        Err(ParseError::PayloadTooLarge) => json_err(413, "payload_too_large", format!("request body exceeds {MAX_REQUEST_BODY_BYTES} bytes")),
        Err(ParseError::BadRequest(msg)) => json_err(400, "bad_request", msg),
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        response.status, status_reason(response.status), response.body.len()
    );
    let _ = tokio::time::timeout(CONNECTION_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&response.body).await?;
        stream.flush().await
    })
    .await;
}

async fn read_more(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_chunk: usize,
    deadline: tokio::time::Instant,
    eof_err: ParseError,
    io_err: ParseError,
) -> Result<(), ParseError> {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        return Err(ParseError::Timeout);
    }
    let mut tmp = [0u8; 4096];
    let n = tokio::time::timeout(rem, stream.read(&mut tmp[..max_chunk.min(4096)]))
        .await
        .map_err(|_| ParseError::Timeout)?
        .map_err(|_| io_err)?;
    if n == 0 {
        return Err(eof_err);
    }
    buf.extend_from_slice(&tmp[..n]);
    Ok(())
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseError> {
    let deadline = tokio::time::Instant::now() + CONNECTION_TIMEOUT;
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_REQUEST_HEADER_BYTES {
            return Err(ParseError::BadRequest("request headers too large"));
        }
        let eof = if buf.is_empty() { ParseError::Closed } else { ParseError::BadRequest("unexpected EOF while reading headers") };
        read_more(stream, &mut buf, 4096, deadline, eof, ParseError::Closed).await?;
    };

    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| ParseError::BadRequest("invalid UTF-8 in HTTP headers"))?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().ok_or(ParseError::BadRequest("missing request line"))?.split_whitespace();
    let method = parts.next().ok_or(ParseError::BadRequest("missing HTTP method"))?.to_ascii_uppercase();
    let target = parts.next().ok_or(ParseError::BadRequest("missing request target"))?.to_owned();
    if !parts.next().ok_or(ParseError::BadRequest("missing HTTP version"))?.starts_with("HTTP/1.") {
        return Err(ParseError::BadRequest("unsupported HTTP version"));
    }

    let mut headers = HashMap::new();
    for line in lines.filter(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    if headers.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        let body = read_chunked_body(stream, body, deadline).await?;
        return Ok(HttpRequest { method, target, headers, body });
    }
    let content_len = headers
        .get("content-length")
        .map(|raw| raw.parse::<usize>().map_err(|_| ParseError::BadRequest("invalid Content-Length")))
        .transpose()?
        .unwrap_or(0);
    if content_len > MAX_REQUEST_BODY_BYTES {
        return Err(ParseError::PayloadTooLarge);
    }
    while body.len() < content_len {
        let need = content_len - body.len();
        read_more(stream, &mut body, need, deadline, ParseError::BadRequest("unexpected EOF reading body"), ParseError::BadRequest("socket error reading body")).await?;
    }
    body.truncate(content_len);
    Ok(HttpRequest { method, target, headers, body })
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut raw: Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, ParseError> {
    let (mut out, mut cursor) = (Vec::new(), 0usize);
    loop {
        let line_end = loop {
            if let Some(rel) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            if raw.len() > MAX_REQUEST_BODY_BYTES + 64 * 1024 {
                return Err(ParseError::PayloadTooLarge);
            }
            read_more(stream, &mut raw, 4096, deadline, ParseError::BadRequest("unexpected EOF in chunked body"), ParseError::BadRequest("socket error reading chunked body")).await?;
        };
        let hex = std::str::from_utf8(&raw[cursor..line_end])
            .map_err(|_| ParseError::BadRequest("invalid chunk size line"))?
            .split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| ParseError::BadRequest("invalid hex chunk size"))?;
        cursor = line_end + 2;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > MAX_REQUEST_BODY_BYTES {
            return Err(ParseError::PayloadTooLarge);
        }
        while raw.len() < cursor + size + 2 {
            read_more(stream, &mut raw, 4096, deadline, ParseError::BadRequest("unexpected EOF in chunked body"), ParseError::BadRequest("socket error reading chunked body")).await?;
        }
        out.extend_from_slice(&raw[cursor..cursor + size]);
        if &raw[cursor + size..cursor + size + 2] != b"\r\n" {
            return Err(ParseError::BadRequest("missing CRLF after chunk"));
        }
        cursor += size + 2;
    }
    Ok(out)
}

/// Constant-time byte equality check for Bearer token authentication.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

fn is_allowed_host_header(host: Option<&str>, port: u16) -> bool {
    let Some(raw) = host else { return false };
    let h = raw.trim().to_ascii_lowercase();
    h == format!("127.0.0.1:{port}")
        || h == format!("localhost:{port}")
        || h == format!("[::1]:{port}")
}

fn is_allowed_origin_header(origin: Option<&str>) -> bool {
    let Some(raw) = origin else { return true };
    let trimmed = raw.trim();
    let Ok(parsed) = url::Url::parse(trimmed) else { return false };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !(parsed.path().is_empty() || parsed.path() == "/")
    {
        return false;
    }
    match (parsed.scheme(), parsed.host_str(), parsed.port()) {
        ("tauri", Some("localhost"), None) => true,
        ("http" | "https", Some("tauri.localhost"), None) => true,
        ("http", Some("127.0.0.1") | Some("localhost"), _) => true,
        _ => false,
    }
}

fn is_authorized(headers: &HashMap<String, String>, expected_nonce: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|a| a.split_once(' '))
        .is_some_and(|(s, t)| s.eq_ignore_ascii_case("bearer") && constant_time_eq(t.trim().as_bytes(), expected_nonce.as_bytes()))
}

// ============================================================================
// REST Router & Handlers
// ============================================================================

async fn route_request(req: HttpRequest, state: &LocalApiState) -> ApiResult {
    let (raw_path, raw_query) = req.target.split_once('?').map_or((req.target.as_str(), None), |(p, q)| (p, Some(q)));
    let segs: Vec<&str> = raw_path.trim_end_matches('/').split('/').filter(|s| !s.is_empty()).collect();

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["v1", "health"]) => handle_health(state).await,
        ("GET", ["v1", "pacing"]) => {
            let s = state.store.get_settings(&state.data_dir_str()).map_err(map_store_error)?;
            Ok(json_ok(&serde_json::to_value(&s.pacing).unwrap_or_else(|_| json!({}))))
        }
        ("POST", ["v1", "pacing", "domain"]) => {
            let body: ApiSetDomainPacingRequest = parse_body(&req.body)?;
            let pacing = state.store.upsert_domain_pacing_rule(&state.data_dir_str(), &body.domain, body.mode, false).map_err(map_store_error)?;
            state.notify_profiles_changed();
            Ok(json_ok(&serde_json::to_value(&pacing).unwrap_or_else(|_| json!({}))))
        }
        ("GET", ["v1", "profiles"]) => handle_list_profiles(raw_query, state).await,
        ("POST", ["v1", "profiles"]) => handle_create_profile(&req.body, state),
        ("PATCH", ["v1", "profiles", id]) => handle_update_profile(id, &req.body, state).await,
        ("DELETE", ["v1", "profiles", id]) => handle_delete_profile(id, state).await,
        ("POST", ["v1", "profiles", id, "open"]) => handle_open_profile(id, &req.body, state).await,
        ("POST", ["v1", "profiles", id, "close"]) => handle_close_profile(id, &req.body, state).await,
        ("GET", ["v1", "profiles", id, "status"]) => handle_profile_status(id, state).await,
        ("GET", ["v1", "profiles", id, "credentials"]) => {
            let profile = resolve_profile_identifier(state, id)?;
            let credentials = state.store.list_credentials(&profile.id).map_err(map_store_error)?;
            Ok(json_ok(&json!({ "profile_id": profile.id, "credentials": credentials })))
        }
        ("POST", ["v1", "profiles", id, "credentials", cid, "fill"]) => {
            handle_fill_credential(id, cid, &req.body, state).await
        }
        _ => Err(json_err(404, "not_found", format!("unknown route: {} {}", req.method, raw_path))),
    }
}

fn agent_access_blocked() -> HttpResponse {
    json_err(403, "agent_access_blocked", "Доступ к этому профилю закрыт для ИИ-агентов")
}

/// Resolves `id`, `"default"`, or percent-encoded case-insensitive `name`, enforcing
/// `block_agent_access` (`403`) as the first check on any matched profile.
fn resolve_profile_identifier(state: &LocalApiState, raw: &str) -> Result<Profile, HttpResponse> {
    let decoded = percent_decode(raw);
    let identifier = decoded.trim();
    if identifier.is_empty() {
        return Err(json_err(404, "not_found", "profile identifier must not be empty"));
    }
    if identifier.eq_ignore_ascii_case("default") {
        let default_id = state.default_agent_profile_id()
            .ok_or_else(|| json_err(404, "default_profile_not_configured", "default_profile_not_configured"))?;
        let profile = match state.store.get_profile(&default_id).map_err(map_store_error)? {
            Some(p) if p.trashed_at == 0 => p,
            _ => return Err(json_err(404, "default_profile_not_configured", "default_profile_not_configured")),
        };
        return if profile.block_agent_access { Err(agent_access_blocked()) } else { Ok(profile) };
    }
    if let Some(p) = state.store.get_profile(identifier).map_err(map_store_error)? {
        if p.block_agent_access {
            return Err(agent_access_blocked());
        }
        if p.trashed_at > 0 {
            return Err(json_err(409, "profile_trashed", format!("profile '{}' is in trash", p.id)));
        }
        return Ok(p);
    }

    let needle = identifier.to_lowercase();
    let matches: Vec<Profile> = state.store.list_profiles(&ProfileListFilter::default())
        .map_err(map_store_error)?
        .into_iter()
        .filter(|p| p.name.to_lowercase() == needle)
        .collect();
    if matches.is_empty() {
        return Err(json_err(404, "not_found", format!("profile '{identifier}' not found")));
    }
    if matches.len() == 1 {
        let p = matches.into_iter().next().unwrap();
        return if p.block_agent_access { Err(agent_access_blocked()) } else { Ok(p) };
    }
    if matches.iter().all(|p| p.block_agent_access) {
        return Err(agent_access_blocked());
    }
    let ids: Vec<String> = matches.iter().filter(|p| !p.block_agent_access).map(|p| p.id.clone()).collect();
    Err(json_status(409, &json!({
        "error": format!("multiple profiles match name '{identifier}': {}", ids.join(", ")),
        "code": "ambiguous_profile_name",
        "profile_ids": ids,
    })))
}

async fn handle_health(state: &LocalApiState) -> ApiResult {
    let active_profiles = state.launcher.runtime_views().await.iter()
        .filter(|v| !state.store.get_profile(&v.profile_id).ok().flatten().is_some_and(|p| p.block_agent_access))
        .count();
    let settings = state.store.get_settings(&state.data_dir_str()).ok();
    let default_id = state.default_agent_profile_id();
    let pacing = settings.map(|s| s.pacing).unwrap_or_default();
    Ok(json_ok(&json!({
        "ok": true, "app_version": state.app_version, "pid": state.pid, "generation": state.generation,
        "active_profiles": active_profiles, "default_agent_profile_id": default_id, "pacing": pacing,
    })))
}

async fn handle_list_profiles(raw_query: Option<&str>, state: &LocalApiState) -> ApiResult {
    let (mut filter, mut keep_open_exact) = (ProfileListFilter::default(), None);
    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            let val = v.trim();
            if val.is_empty() { continue; }
            match k.as_ref() {
                "query" => filter.query = Some(val.to_owned()),
                "group" | "group_name" => filter.group_name = Some(val.to_owned()),
                "tag" => filter.tag = Some(val.to_owned()),
                "keep_open" => match val.to_ascii_lowercase().as_str() {
                    "true" | "1" => { filter.keep_open_only = true; keep_open_exact = Some(true); }
                    "false" | "0" => keep_open_exact = Some(false),
                    _ => {}
                },
                _ => {}
            }
        }
    }
    let profiles = state.store.list_profiles(&filter).map_err(map_store_error)?;
    let views: HashMap<String, ProfileRuntimeView> = state.launcher.runtime_views().await.into_iter().map(|v| (v.profile_id.clone(), v)).collect();
    let launches: HashMap<String, LaunchRecord> = state.store.list_launches().unwrap_or_default().into_iter().map(|l| (l.profile_id.clone(), l)).collect();

    let mut out = Vec::with_capacity(profiles.len());
    for p in profiles {
        if p.block_agent_access || keep_open_exact.is_some_and(|exp| p.keep_open != exp) {
            continue;
        }
        out.push(state.project_profile(&p, views.get(&p.id), launches.get(&p.id)).await);
    }
    Ok(json_ok(&json!({ "profiles": out, "default_agent_profile_id": state.default_agent_profile_id() })))
}

fn handle_create_profile(body: &[u8], state: &LocalApiState) -> ApiResult {
    let req: ApiCreateProfileRequest = parse_body(body)?;
    let proxy = match req.proxy_raw.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(parse_proxy(raw, None).map_err(|e| json_err(400, "invalid_proxy", e.to_string()))?),
        _ => None,
    };
    let input = ProfileCreateInput {
        id: req.id, custom_no: req.custom_no, name: req.name,
        group_name: req.group_name.unwrap_or_default(), tags: req.tags.unwrap_or_default(),
        notes: req.notes.unwrap_or_default(), proxy_id: req.proxy_id, proxy, platform_os: Some(PlatformOs::host()),
        webrtc_policy: req.webrtc_policy, keep_open: req.keep_open.unwrap_or(false),
        block_agent_access: false, extensions: req.extensions.unwrap_or_default(), ..Default::default()
    };
    let profile = state.store.create_profile(input, detect_chromium_major(state), host_logical_cores()).map_err(map_store_error)?;
    state.notify_profiles_changed();
    Ok(json_status(201, &json!({ "profile": ProfileWithRuntime::from_profile(&profile, None, None, None) })))
}

async fn handle_update_profile(raw_id: &str, body: &[u8], state: &LocalApiState) -> ApiResult {
    let resolved = resolve_profile_identifier(state, raw_id)?;
    let req: ApiUpdateProfileRequest = parse_body(body)?;
    let mut patch = ProfileUpdateInput {
        name: req.name, custom_no: req.custom_no, clear_custom_no: req.clear_custom_no.unwrap_or(false),
        group_name: req.group_name, tags: req.tags, notes: req.notes,
        proxy_id: req.proxy_id, clear_proxy_id: req.clear_proxy_id.unwrap_or(false),
        webrtc_policy: req.webrtc_policy, keep_open: req.keep_open, extensions: req.extensions,
        ..Default::default()
    };
    if req.clear_proxy.unwrap_or(false) {
        patch.clear_proxy = true;
    } else if let Some(raw) = req.proxy_raw {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            patch.clear_proxy = true;
        } else {
            patch.proxy = Some(parse_proxy(trimmed, None).map_err(|e| json_err(400, "invalid_proxy", e.to_string()))?);
        }
    }
    let ext_lock = if patch.extensions.is_some() {
        let lock = state.launcher.get_profile_lock(&resolved.id);
        let guard = lock.lock_owned().await;
        if state
            .store
            .get_profile(&resolved.id)
            .map_err(map_store_error)?
            .is_some_and(|p| p.block_agent_access)
        {
            return Err(agent_access_blocked());
        }
        Some(guard)
    } else {
        None
    };
    let profile = state.store.update_profile(&resolved.id, patch).map_err(map_store_error)?;
    drop(ext_lock);
    state.notify_profiles_changed();
    let view = state.launcher.runtime_view(&profile.id).await;
    let launch = state.store.get_launch(&profile.id).ok().flatten();
    Ok(json_ok(&json!({ "profile": state.project_profile(&profile, view.as_ref(), launch.as_ref()).await })))
}

async fn handle_delete_profile(raw_id: &str, state: &LocalApiState) -> ApiResult {
    let resolved = resolve_profile_identifier(state, raw_id)?;
    let id = resolved.id.as_str();
    let lock = state.launcher.get_profile_lock(id);
    let _guard = lock.lock().await;
    match state.store.get_profile(id).map_err(map_store_error)? {
        Some(p) if p.block_agent_access => return Err(agent_access_blocked()),
        Some(p) if p.trashed_at > 0 => return Err(json_err(409, "profile_trashed", format!("profile '{id}' is in trash"))),
        Some(_) => {}
        None => return Err(json_err(404, "not_found", format!("profile '{id}' not found"))),
    }
    if state.launcher.is_profile_busy(id).await {
        return Err(json_err(409, "profile_running", format!("profile '{id}' is currently running or busy and must be stopped first")));
    }
    let profile = state.store.trash_profile(id).map_err(map_store_error)?;
    state.notify_profiles_changed();
    Ok(json_ok(&json!({ "deleted": true, "trashed": true, "profile_id": profile.id })))
}

async fn handle_open_profile(raw_id: &str, body: &[u8], state: &LocalApiState) -> ApiResult {
    let resolved = resolve_profile_identifier(state, raw_id)?;
    let req: ApiOpenProfileRequest = parse_body_or_default(body)?;
    let id = resolved.id.as_str();
    let outcome = state
        .launcher
        .start_profile(
            id,
            LaunchOptions {
                headless: req.headless,
                automation_client: true,
                sync_geoip: req.sync_geoip,
                background: false,
                client_request_id: req.client_request_id,
            },
        )
        .await
        .map_err(map_launcher_error)?;
    let name = state.store.get_profile(id).ok().flatten().map(|p| p.name).unwrap_or_default();
    let launch = state.store.get_launch(id).ok().flatten();
    let ws_url = state.resolve_ws_url(id, launch.as_ref()).await.unwrap_or_default();
    let headless = launch.map(|l| l.headless).unwrap_or(if outcome.keep_open { false } else { req.headless });
    Ok(json_ok(&json!({
        "profile_id": outcome.runtime.profile_id, "name": name, "debug_port": outcome.runtime.debug_port,
        "ws_url": ws_url, "already_open": outcome.already_open, "owned_by_connection": outcome.owned_by_connection,
        "keep_open": outcome.keep_open, "headless": headless, "started_at": outcome.runtime.started_at,
    })))
}

async fn handle_close_profile(raw_id: &str, body: &[u8], state: &LocalApiState) -> ApiResult {
    let req: ApiCloseProfileRequest = parse_body_or_default(body)?;
    let profile = resolve_profile_identifier(state, raw_id)?;
    let (outcome, instance_changed) = state
        .launcher
        .stop_profile_guarded(
            &profile.id,
            true,
            req.expected_started_at,
            req.expected_request_id.as_deref(),
        )
        .await
        .map_err(map_launcher_error)?;
    Ok(json_ok(&json!({
        "profile_id": profile.id, "closed": outcome.closed, "kept_open": outcome.kept_open,
        "keep_open": outcome.keep_open, "instance_changed": instance_changed,
    })))
}

async fn handle_profile_status(raw_id: &str, state: &LocalApiState) -> ApiResult {
    let profile = resolve_profile_identifier(state, raw_id)?;
    let view = state.launcher.runtime_view(&profile.id).await;
    let launch = state.store.get_launch(&profile.id).ok().flatten();
    let (st, port, ws, pid, headless, started_at) = match view {
        Some(v) => {
            let started_at = v.started_at.or_else(|| launch.as_ref().map(|l| l.started_at));
            let ws = state.resolve_ws_url(&profile.id, launch.as_ref()).await;
            let headless = launch.map(|l| l.headless);
            (v.state, v.debug_port, ws, v.pid, headless, started_at)
        }
        None => (ProfileLifecycleState::Stopped, None, None, None, None, None),
    };
    Ok(json_ok(&json!({
        "profile_id": profile.id, "name": profile.name, "state": st, "debug_port": port,
        "ws_url": ws, "keep_open": profile.keep_open, "pid": pid, "headless": headless,
        "started_at": started_at,
    })))
}

async fn handle_fill_credential(raw_id: &str, raw_cid: &str, body: &[u8], state: &LocalApiState) -> ApiResult {
    let profile = resolve_profile_identifier(state, raw_id)?;
    let req: ApiFillCredentialRequest = parse_body_or_default(body)?;
    let mode = match req.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => CredentialFillMode::parse(raw).map_err(|msg| json_err(400, "invalid_input", msg))?,
        None => CredentialFillMode::Auto,
    };
    let cid = percent_decode(raw_cid);
    let credential = match state.store.get_credential_secret(&cid).map_err(map_store_error)? {
        Some(c) if c.profile_id == profile.id => c,
        _ => return Err(json_err(404, "not_found", format!("credential '{cid}' not found for profile '{}'", profile.id))),
    };
    let debug_port = match state.launcher.verify_running_cdp_owner(&profile.id).await {
        Ok(port) => port,
        Err(LauncherError::NotRunning(_)) => {
            return Err(json_err(409, "profile_not_running", format!("profile '{}' is not running", profile.id)));
        }
        Err(err) => return Err(map_launcher_error(err)),
    };

    match fill_credential_via_cdp(
        debug_port, req.target_id.as_deref(), &credential,
        req.username_selector.as_deref(), req.password_selector.as_deref(),
        req.submit, mode, CONNECTION_TIMEOUT,
    )
    .await
    {
        Ok(res) => Ok(json_ok(&serde_json::to_value(&res).unwrap_or_else(|_| json!({})))),
        Err(CdpError::OriginMismatch { actual_url, origin_pattern }) => {
            let safe_url = redact_url_for_log(&actual_url);
            Err(json_err(
                403, "origin_mismatch", format!("page URL '{safe_url}' does not match credential pattern '{origin_pattern}'"),
            ))
        }
        Err(CdpError::TargetNotFound(msg)) => Err(json_err(404, "target_not_found", msg)),
        Err(CdpError::Timeout(msg)) => Err(json_err(408, "cdp_timeout", msg)),
        Err(err) => Err(json_err(500, "cdp_error", err.to_string())),
    }
}

fn map_store_error(err: StoreError) -> HttpResponse {
    match err {
        StoreError::NotFound(msg) => json_err(404, "not_found", msg),
        StoreError::AlreadyExists(id) => json_err(409, "already_exists", format!("profile '{id}' already exists")),
        StoreError::ProfileTrashed(msg) => json_err(409, "profile_trashed", msg),
        StoreError::NotTrashed(id) => json_err(409, "profile_not_trashed", format!("profile '{id}' is not in trash")),
        StoreError::ProfileBusy(msg) => json_err(409, "profile_busy", msg),
        StoreError::InvalidInput(msg) => json_err(400, "invalid_input", msg),
        StoreError::CannotWeakenPacingRule { .. } => json_err(403, "cannot_weaken_pacing_rule", err.to_string()),
        StoreError::ProfileId(e) => json_err(400, "invalid_profile_id", e.to_string()),
        other => json_err(500, "store_error", other.to_string()),
    }
}

fn map_launcher_error(err: LauncherError) -> HttpResponse {
    match err {
        LauncherError::ProfileNotFound(id) => json_err(404, "not_found", format!("profile '{id}' not found")),
        LauncherError::ProfileTrashed(id) => json_err(409, "profile_trashed", format!("profile '{id}' is in trash")),
        LauncherError::ProxyQuarantined { profile_id, reason } => json_err(409, "proxy_quarantined", format!("profile '{profile_id}' has quarantined proxy error: {reason}")),
        LauncherError::ModeConflict { profile_id, running_headless, requested_headless } => json_err(
            409, "mode_conflict", format!("profile '{profile_id}' is already running with headless={running_headless}, requested headless={requested_headless}"),
        ),
        LauncherError::NotRunning(id) => json_err(409, "not_running", format!("profile '{id}' is not running")),
        LauncherError::Store(e) => map_store_error(e),
        other => json_err(500, "launcher_error", other.to_string()),
    }
}

fn detect_chromium_major(state: &LocalApiState) -> u32 {
    state.store.get_settings(&state.data_dir_str()).ok()
        .and_then(|s| resolve_active_runtime(&state.data_dir, &s).ok())
        .and_then(|r| extract_chromium_major(&r.version))
        .unwrap_or(136)
}

fn host_logical_cores() -> u32 {
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(8)
}

fn percent_decode(input: &str) -> String {
    let raw = input.as_bytes();
    let (mut bytes, mut i) = (Vec::with_capacity(raw.len()), 0);
    while i < raw.len() {
        if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                bytes.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        bytes.push(raw[i]);
        i += 1;
    }
    String::from_utf8(bytes).unwrap_or_else(|_| input.to_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CredentialCreateInput, PacingConfig, RedactedString};
    use reqwest::Method;
    use uuid::Uuid;

    struct TestApi {
        dir: PathBuf,
        store: Arc<Store>,
        launcher: Arc<Launcher>,
        api: Option<LocalApiHandle>,
        client: reqwest::Client,
        base: String,
        auth: String,
    }

    impl TestApi {
        async fn start(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("antidebrowser-local-api-{label}-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let store = Arc::new(Store::open(&dir.join("antidebrowser.sqlite")).unwrap());
            let launcher = Arc::new(Launcher::new(store.clone(), dir.clone()));
            let api = LocalApiHandle::start(store.clone(), launcher.clone(), dir.clone(), "0.1.0-test".into()).await.unwrap();
            let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap();
            let (base, auth) = (format!("http://127.0.0.1:{}", api.port()), format!("Bearer {}", api.nonce()));
            Self { dir, store, launcher, api: Some(api), client, base, auth }
        }
        fn handle(&self) -> &LocalApiHandle { self.api.as_ref().unwrap() }
        async fn req(&self, method: Method, path: &str, body: Option<&Value>) -> reqwest::Response {
            let mut b = self.client.request(method, format!("{}{}", self.base, path)).header("Authorization", &self.auth);
            if let Some(v) = body { b = b.json(v); }
            b.send().await.unwrap()
        }
        async fn json(&self, method: Method, path: &str, body: Option<&Value>) -> (u16, Value) {
            let r = self.req(method, path, body).await;
            (r.status().as_u16(), r.json().await.unwrap())
        }
        async fn shutdown(mut self) {
            if let Some(api) = self.api.take() { api.shutdown().await; }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
    impl Drop for TestApi {
        fn drop(&mut self) { let _ = self.api.take(); let _ = fs::remove_dir_all(&self.dir); }
    }

    fn mk_profile(store: &Store, name: &str, block_agent_access: bool) -> Profile {
        store.create_profile(ProfileCreateInput { name: name.into(), block_agent_access, ..Default::default() }, 136, 8).unwrap()
    }

    async fn expect_changed(rx: &mut broadcast::Receiver<()>, step: &str) {
        tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap_or_else(|_| panic!("no event after {step}")).unwrap();
    }

    #[test]
    fn runtime_descriptor_permissions_generation_guard_and_constant_time_eq() {
        let dir = std::env::temp_dir().join(format!("antidebrowser-local-api-desc-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let desc = RuntimeDescriptor {
            protocol: LOCAL_API_PROTOCOL_VERSION, app_version: "0.1.0".into(),
            generation: generate_hex_token_64(), nonce: generate_hex_token_64(),
            port: 54321, pid: std::process::id(), started_at: Utc::now().timestamp_millis(), readiness: "ready".into(),
        };
        assert_eq!((desc.generation.len(), desc.nonce.len()), (64, 64));
        write_runtime_descriptor(&dir, &desc).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(runtime_descriptor_path(&dir)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(read_runtime_descriptor(&dir).unwrap(), desc);
        assert!(!remove_runtime_descriptor_if_matching(&dir, &generate_hex_token_64()).unwrap());
        assert!(remove_runtime_descriptor_if_matching(&dir, &desc.generation).unwrap());
        assert!(!runtime_descriptor_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);

        assert!(constant_time_eq(b"abcdef", b"abcdef") && constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg") && !constant_time_eq(b"abcdef", b"abcde") && !constant_time_eq(b"", b"a"));
    }

    #[tokio::test]
    async fn local_api_auth_crud_proxy_redaction_and_close_guard() {
        let t = TestApi::start("crud").await;
        let mut rx = t.handle().subscribe_profiles_changed();

        assert_eq!(t.client.get(format!("{}/v1/health", t.base)).send().await.unwrap().status(), 401);
        assert_eq!(t.client.get(format!("{}/v1/health", t.base)).header("Authorization", "Bearer deadbeef").send().await.unwrap().status(), 401);

        let (st, health) = t.json(Method::GET, "/v1/health", None).await;
        assert_eq!((st, &health["ok"], &health["app_version"], &health["generation"], &health["active_profiles"]),
            (200, &json!(true), &json!("0.1.0-test"), &json!(t.handle().generation()), &json!(0)));

        let create_resp = t.req(Method::POST, "/v1/profiles", Some(&json!({
            "name": "Alpha Agent", "platform_os": "macos",
            "proxy_raw": "socks5://secret_user:ultra_secret_pass_999@203.0.113.10:1080",
            "group_name": "Agents", "tags": ["mcp", "prod"], "notes": "Test notes", "keep_open": true
        }))).await;
        assert_eq!(create_resp.status(), 201);
        let create_text = create_resp.text().await.unwrap();
        assert!(!create_text.contains("ultra_secret_pass_999") && !create_text.contains("secret_user"));
        let created: Value = serde_json::from_str(&create_text).unwrap();
        let pid = created["profile"]["id"].as_str().unwrap().to_owned();
        assert_eq!(created["profile"]["proxy"]["has_auth"], true);
        expect_changed(&mut rx, "POST /v1/profiles").await;

        assert_eq!(t.json(Method::POST, "/v1/profiles", Some(&json!({ "id": "dup_1", "name": "A" }))).await.0, 201);
        expect_changed(&mut rx, "POST dup_1").await;
        let (st, dup) = t.json(Method::POST, "/v1/profiles", Some(&json!({ "id": "dup_1", "name": "B" }))).await;
        assert_eq!((st, &dup["code"]), (409, &json!("already_exists")));

        let list_text = t.req(Method::GET, "/v1/profiles?group=Agents&keep_open=true&query=Alpha", None).await.text().await.unwrap();
        assert!(!list_text.contains("ultra_secret_pass_999") && !list_text.contains("secret_user"));
        let list_json: Value = serde_json::from_str(&list_text).unwrap();
        assert_eq!((list_json["profiles"].as_array().unwrap().len(), &list_json["profiles"][0]["id"]), (1, &json!(pid)));

        let (st, patched) = t.json(Method::PATCH, &format!("/v1/profiles/{pid}"), Some(&json!({
            "name": "Alpha Renamed", "clear_proxy": true, "keep_open": false, "notes": "Updated"
        }))).await;
        assert_eq!((st, &patched["profile"]["name"]), (200, &json!("Alpha Renamed")));
        assert!(patched["profile"]["proxy"].is_null());
        expect_changed(&mut rx, "PATCH").await;
        assert_eq!(t.json(Method::PATCH, "/v1/profiles/missing_profile", Some(&json!({ "name": "x" }))).await.0, 404);
        assert!(rx.try_recv().is_err());

        assert_eq!(t.json(Method::GET, &format!("/v1/profiles/{pid}/status"), None).await.1["state"], "stopped");
        let (_, guarded) = t.json(Method::POST, &format!("/v1/profiles/{pid}/close"), Some(&json!({ "expected_started_at": 111 }))).await;
        assert_eq!((&guarded["closed"], &guarded["instance_changed"]), (&json!(false), &json!(true)));
        assert_eq!(t.json(Method::POST, &format!("/v1/profiles/{pid}/close"), None).await.1["instance_changed"], false);

        t.store.upsert_launch(&LaunchRecord {
            profile_id: pid.clone(), pid: 99999, debug_port: 9555, relay_port: None,
            ws_url: "ws://127.0.0.1:9555/devtools/browser/fake".into(), started_at: Utc::now().timestamp_millis(),
            binary_path: "/fake/chromium".into(), binary_sha256: "abc".into(), user_data_dir: "/fake/dir".into(),
            persona_digest: "d".into(), persona_json: "{}".into(), headless: true,
        }).unwrap();
        assert_eq!(t.req(Method::DELETE, &format!("/v1/profiles/{pid}"), None).await.status(), 409);

        t.store.delete_launch(&pid).unwrap();
        let (st, del) = t.json(Method::DELETE, &format!("/v1/profiles/{pid}"), None).await;
        assert_eq!((st, &del["deleted"], &del["trashed"]), (200, &json!(true), &json!(true)));
        expect_changed(&mut rx, "DELETE").await;

        let dir = t.dir.clone();
        t.shutdown().await;
        assert!(!runtime_descriptor_path(&dir).exists());
    }

    #[tokio::test]
    async fn local_api_blocks_agent_access_resolves_names_and_enforces_credentials_and_pacing() {
        let t = TestApi::start("security").await;
        let mut rx = t.handle().subscribe_profiles_changed();

        assert!(t.json(Method::GET, "/v1/health", None).await.1["default_agent_profile_id"].is_null());
        assert_eq!(t.json(Method::GET, "/v1/profiles/default/status", None).await, (404, json!({"code": "default_profile_not_configured", "error": "default_profile_not_configured"})));

        let ru = mk_profile(&t.store, "Профиль для агентов", false);
        let other = mk_profile(&t.store, "Other Agent", false);
        let blocked = mk_profile(&t.store, "Личный секрет", true);
        t.store.set_default_agent_profile_id(Some(&ru.id)).unwrap();

        let (_, list) = t.json(Method::GET, "/v1/profiles", None).await;
        assert_eq!(list["default_agent_profile_id"], ru.id);
        let ids: Vec<&str> = list["profiles"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
        assert!(ids.contains(&ru.id.as_str()) && !ids.contains(&blocked.id.as_str()));

        for (m, path, body) in [
            (Method::GET, format!("/v1/profiles/{}/status", blocked.id), None),
            (Method::POST, format!("/v1/profiles/{}/open", blocked.id), Some(json!({}))),
            (Method::POST, format!("/v1/profiles/{}/close", blocked.id), Some(json!({}))),
            (Method::PATCH, format!("/v1/profiles/{}", blocked.id), Some(json!({ "name": "Hacked", "block_agent_access": false }))),
            (Method::DELETE, format!("/v1/profiles/{}", blocked.id), None),
            (Method::GET, format!("/v1/profiles/{}/credentials", blocked.id), None),
            (Method::GET, "/v1/profiles/%D0%9B%D0%B8%D1%87%D0%BD%D1%8B%D0%B9%20%D1%81%D0%B5%D0%BA%D1%80%D0%B5%D1%82/status".into(), None),
        ] {
            let r = t.req(m, &path, body.as_ref()).await;
            assert_eq!(r.status(), 403, "path={path}");
            let txt = r.text().await.unwrap();
            assert!(!txt.contains("ws_url") && !txt.contains("debug_port"));
            assert_eq!(serde_json::from_str::<Value>(&txt).unwrap()["code"], "agent_access_blocked");
        }
        assert!(t.store.get_profile(&blocked.id).unwrap().unwrap().block_agent_access);

        let (st, created) = t.json(Method::POST, "/v1/profiles", Some(&json!({ "name": "Agent Created", "block_agent_access": true }))).await;
        assert_eq!(st, 201);
        assert!(!t.store.get_profile(created["profile"]["id"].as_str().unwrap()).unwrap().unwrap().block_agent_access);
        expect_changed(&mut rx, "POST Agent Created").await;

        assert_eq!(t.json(Method::GET, "/v1/profiles/default/status", None).await.1["profile_id"], ru.id);
        let enc_ru = "/v1/profiles/%D0%BF%D1%80%D0%BE%D1%84%D0%B8%D0%BB%D1%8C%20%D0%B4%D0%BB%D1%8F%20%D0%B0%D0%B3%D0%B5%D0%BD%D1%82%D0%BE%D0%B2/status";
        assert_eq!(t.json(Method::GET, enc_ru, None).await.1["profile_id"], ru.id);

        let d1 = mk_profile(&t.store, "Duplicate Name", false);
        let d2 = mk_profile(&t.store, "duplicate name", false);
        let (st, conflict) = t.json(Method::GET, "/v1/profiles/Duplicate%20Name/status", None).await;
        assert_eq!((st, &conflict["code"]), (409, &json!("ambiguous_profile_name")));
        let cids: Vec<&str> = conflict["profile_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert!(cids.contains(&d1.id.as_str()) && cids.contains(&d2.id.as_str()));

        let cred = t.store.create_credential(&ru.id, CredentialCreateInput {
            label: "Suno".into(), origin_pattern: "suno.com".into(), username: "me@suno.com".into(),
            password: RedactedString::new("TOP_SECRET_CRED_PASS_42"), notes: "Main".into(),
        }).unwrap();
        let blocked_cred = t.store.create_credential(&blocked.id, CredentialCreateInput {
            label: "Bank".into(), origin_pattern: "bank.example.com".into(), username: "owner".into(),
            password: RedactedString::new("BANK_PASS_99"), notes: String::new(),
        }).unwrap();

        let creds_text = t.req(Method::GET, "/v1/profiles/default/credentials", None).await.text().await.unwrap();
        assert!(!creds_text.contains("TOP_SECRET_CRED_PASS_42") && !creds_text.contains("\"password\""));
        assert_eq!(serde_json::from_str::<Value>(&creds_text).unwrap()["credentials"][0]["id"], cred.id);

        assert_eq!(t.json(Method::POST, &format!("/v1/profiles/{}/credentials/{}/fill", blocked.id, blocked_cred.id), Some(&json!({}))).await.0, 403);
        assert_eq!(t.json(Method::POST, &format!("/v1/profiles/{}/credentials/{}/fill", other.id, cred.id), Some(&json!({}))).await.0, 404);
        let (st, stopped) = t.json(Method::POST, &format!("/v1/profiles/default/credentials/{}/fill", cred.id), Some(&json!({ "submit": true }))).await;
        assert_eq!((st, &stopped["code"]), (409, &json!("profile_not_running")));

        assert_eq!(serde_json::from_value::<PacingConfig>(t.json(Method::GET, "/v1/pacing", None).await.1).unwrap(), PacingConfig::default());
        let (st, weaken) = t.json(Method::POST, "/v1/pacing/domain", Some(&json!({ "domain": "https://SUNO.com/create", "mode": "fast" }))).await;
        assert_eq!((st, &weaken["code"]), (403, &json!("cannot_weaken_pacing_rule")));
        let (st, added) = t.json(Method::POST, "/v1/pacing/domain", Some(&json!({ "domain": "*.Instagram.com", "mode": "careful" }))).await;
        assert_eq!(st, 200);
        assert!(serde_json::from_value::<PacingConfig>(added).unwrap().domain_rules.iter().any(|r| r.domain == "instagram.com" && r.mode == PacingMode::Careful));
        expect_changed(&mut rx, "POST /v1/pacing/domain").await;

        t.shutdown().await;
    }

    #[tokio::test]
    async fn audit2_rejects_trashed_by_id_and_ambiguous_blocked_namesake() {
        let t = TestApi::start("audit2-resolver").await;
        let trashed = mk_profile(&t.store, "Will Trash", false);
        t.store.trash_profile(&trashed.id).unwrap();
        for (m, path, body) in [
            (Method::GET, format!("/v1/profiles/{}/status", trashed.id), None),
            (Method::GET, format!("/v1/profiles/{}/credentials", trashed.id), None),
            (Method::POST, format!("/v1/profiles/{}/open", trashed.id), Some(json!({}))),
            (Method::PATCH, format!("/v1/profiles/{}", trashed.id), Some(json!({ "name": "Nope" }))),
        ] {
            let (st, resp) = t.json(m, &path, body.as_ref()).await;
            assert_eq!((st, &resp["code"]), (409, &json!("profile_trashed")), "path={path}");
        }

        // Namesake: 1 accessible + 1 blocked -> must return 409 ambiguous_profile_name (NOT open accessible!)
        let vis = mk_profile(&t.store, "Shared Name", false);
        let blk = mk_profile(&t.store, "shared name", true);
        let (st, conflict) = t.json(Method::GET, "/v1/profiles/Shared%20Name/status", None).await;
        assert_eq!((st, &conflict["code"]), (409, &json!("ambiguous_profile_name")));
        let cids: Vec<&str> = conflict["profile_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert!(cids.contains(&vis.id.as_str()) && !cids.contains(&blk.id.as_str()), "must not leak blocked profile id");

        t.shutdown().await;
    }

    #[tokio::test]
    async fn audit3_status_returns_started_at_and_health_filters_blocked_default() {
        let t = TestApi::start("audit3-status-health").await;
        let p = mk_profile(&t.store, "StatusProfile", false);
        t.store.set_default_agent_profile_id(Some(&p.id)).unwrap();

        // Stopped profile status must explicitly include started_at: null
        let (st, stopped_status) = t.json(Method::GET, &format!("/v1/profiles/{}/status", p.id), None).await;
        assert_eq!(st, 200);
        assert!(stopped_status.as_object().unwrap().contains_key("started_at"), "status must include started_at key");
        assert!(stopped_status["started_at"].is_null());

        // Running profile status must include started_at timestamp
        t.store.upsert_launch(&LaunchRecord {
            profile_id: p.id.clone(), pid: 4242, debug_port: 9556, relay_port: None,
            ws_url: "ws://127.0.0.1:9556/devtools/browser/test".into(), started_at: 1_760_123_456_789,
            binary_path: "/fake/chromium".into(), binary_sha256: "abc".into(), user_data_dir: "/fake/dir".into(),
            persona_digest: "d".into(), persona_json: "{}".into(), headless: false,
        }).unwrap();
        // Inject running view via starting/running helper
        t.launcher.insert_test_running_handle(&p, 1_760_123_456_789).await;
        let (st2, run_status) = t.json(Method::GET, &format!("/v1/profiles/{}/status", p.id), None).await;
        assert_eq!(st2, 200);
        assert_eq!(run_status["started_at"], json!(1_760_123_456_789_i64));

        // Force block_agent_access directly in DB (bypassing update_profile cleanup) -> health & list must return null
        t.store.force_block_agent_access_for_test(&p.id);
        let (_, health) = t.json(Method::GET, "/v1/health", None).await;
        assert!(health["default_agent_profile_id"].is_null(), "handle_health must not return blocked default profile id: {health}");
        let (_, list) = t.json(Method::GET, "/v1/profiles", None).await;
        assert!(list["default_agent_profile_id"].is_null(), "handle_list_profiles must not return blocked default profile id: {list}");

        t.shutdown().await;
    }

    #[tokio::test]
    async fn audit4_patch_profile_extensions_acquires_profile_lock_and_validates() {
        let t = TestApi::start("audit4-ext-lock").await;
        let p = mk_profile(&t.store, "ExtLockProfile", false);
        t.store
            .upsert_extension(&crate::models::ExtensionRecord {
                id: "ext_valid_api".into(),
                name: "Valid Ext".into(),
                extension_id: "c".repeat(32),
                load_dir: "/tmp/ext_valid_api".into(),
                source: "local".into(),
                created_at: 100,
            })
            .unwrap();

        // Hold per-profile lock; PATCH with extensions must wait until lock is released
        let lock = t.launcher.get_profile_lock(&p.id);
        let held = lock.lock_owned().await;
        let base = t.base.clone();
        let auth = t.auth.clone();
        let pid = p.id.clone();
        let client = t.client.clone();
        let patch_task = tokio::spawn(async move {
            client
                .request(Method::PATCH, format!("{base}/v1/profiles/{pid}"))
                .header("Authorization", auth)
                .json(&json!({ "extensions": ["ext_valid_api"] }))
                .send()
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            !patch_task.is_finished(),
            "PATCH /v1/profiles/{{id}} with extensions must wait for profile_lock"
        );
        drop(held);
        let resp = tokio::time::timeout(Duration::from_secs(3), patch_task).await.unwrap().unwrap();
        assert_eq!(resp.status(), 200);

        // Unknown extension ID must be rejected with 400 invalid_input
        let (st, err_body) = t
            .json(
                Method::PATCH,
                &format!("/v1/profiles/{}", p.id),
                Some(&json!({ "extensions": ["ext_does_not_exist"] })),
            )
            .await;
        assert_eq!((st, &err_body["code"]), (400, &json!("invalid_input")));

        t.shutdown().await;
    }

    #[tokio::test]
    async fn audit6_close_profile_expected_request_id_and_windows_default_data_dir_fallback() {
        // Windows fallback aligns with src-tauri/src/state.rs
        let home = Path::new("/Users/test");
        assert_eq!(
            fallback_data_dir_from_home(home, true),
            home.join("AppData").join("Roaming").join(APP_IDENTIFIER)
        );
        assert_eq!(
            fallback_data_dir_from_home(home, false),
            home.join("Library").join("Application Support").join(APP_IDENTIFIER)
        );

        let t = TestApi::start("audit6-req-id").await;
        let p = mk_profile(&t.store, "ReqIdApiProfile", false);

        // Running with req-1: closing with req-2 must NOT close and return instance_changed=true
        t.launcher
            .insert_test_running_handle_with_request(&p, 12345, Some("req-1".into()))
            .await;
        let (st1, body1) = t
            .json(
                Method::POST,
                &format!("/v1/profiles/{}/close", p.id),
                Some(&json!({ "expected_request_id": "req-2" })),
            )
            .await;
        assert_eq!((st1, &body1["closed"], &body1["instance_changed"]), (200, &json!(false), &json!(true)));
        assert!(t.launcher.runtime_view(&p.id).await.is_some());

        // Closing with matching req-1 closes the profile
        let (st2, body2) = t
            .json(
                Method::POST,
                &format!("/v1/profiles/{}/close", p.id),
                Some(&json!({ "expected_request_id": "req-1" })),
            )
            .await;
        assert_eq!((st2, &body2["closed"], &body2["instance_changed"]), (200, &json!(true), &json!(false)));
        assert!(t.launcher.runtime_view(&p.id).await.is_none());

        t.shutdown().await;
    }

    #[tokio::test]
    async fn fill_credential_validates_mode_argument() {
        let t = TestApi::start("fill-mode").await;
        let p = mk_profile(&t.store, "FillModeProfile", false);
        let cred = t.store.create_credential(&p.id, CredentialCreateInput {
            label: "TwoStep".into(), origin_pattern: "accounts.example.com".into(),
            username: "user@example.com".into(), password: RedactedString::new("SECRET_TWO_STEP"),
            notes: String::new(),
        }).unwrap();
        let path = format!("/v1/profiles/{}/credentials/{}/fill", p.id, cred.id);

        // Invalid mode must be rejected with 400 invalid_input before checking running state.
        let (st_bad, body_bad) = t.json(Method::POST, &path, Some(&json!({ "mode": "magic_login" }))).await;
        assert_eq!(st_bad, 400, "invalid mode must return 400, got: {body_bad}");
        assert_eq!(body_bad["code"], json!("invalid_input"));

        // Valid modes pass validation and proceed to profile_not_running check (409).
        for mode in ["auto", "username_only", "password_only", "both"] {
            let (st_ok, body_ok) = t.json(Method::POST, &path, Some(&json!({ "mode": mode, "submit": true }))).await;
            assert_eq!((st_ok, &body_ok["code"]), (409, &json!("profile_not_running")), "valid mode '{mode}' failed validation: {body_ok}");
        }

        t.shutdown().await;
    }

    #[tokio::test]
    async fn sec_dns_rebinding_host_origin_checks_and_owner_verified_credential_fill() {
        let t = TestApi::start("sec-rebinding").await;
        let port = t.handle().port();

        // 1. Disallowed Host header (DNS rebinding) rejected with 403 before auth/routing
        for bad_host in ["evil.com", &format!("evil.com:{port}"), "127.0.0.1:9999", "127.0.0.2:80"] {
            let r = t.client.get(format!("{}/v1/health", t.base))
                .header("Host", bad_host)
                .header("Authorization", &t.auth)
                .send().await.unwrap();
            assert_eq!(r.status(), 403, "Host '{bad_host}' must be rejected with 403");
            assert_eq!(r.json::<Value>().await.unwrap()["code"], "forbidden_host");
        }
        // Allowed Host headers succeed
        for ok_host in [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")] {
            assert!(is_allowed_host_header(Some(&ok_host), port));
        }

        // 2. Disallowed Origin headers rejected with 403; allowed Origins pass
        for bad_origin in [
            "https://evil.com",
            "http://evil.localhost",
            "https://127.0.0.1",
            "http://127.0.0.1.evil.com",
            "null",
        ] {
            let r = t.client.get(format!("{}/v1/health", t.base))
                .header("Origin", bad_origin)
                .header("Authorization", &t.auth)
                .send().await.unwrap();
            assert_eq!(r.status(), 403, "Origin '{bad_origin}' must be rejected with 403");
            assert_eq!(r.json::<Value>().await.unwrap()["code"], "forbidden_origin");
        }
        for ok_origin in [
            "http://127.0.0.1",
            "http://127.0.0.1:1420",
            "http://localhost",
            "http://localhost:1420",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ] {
            let r = t.client.get(format!("{}/v1/health", t.base))
                .header("Origin", ok_origin)
                .header("Authorization", &t.auth)
                .send().await.unwrap();
            assert_eq!(r.status(), 200, "Origin '{ok_origin}' must be allowed");
        }

        // 3. Unowned CDP port must be rejected BEFORE connecting to CDP during credential fill
        let p = mk_profile(&t.store, "FakeRunningCred", false);
        let cred = t.store.create_credential(&p.id, CredentialCreateInput {
            label: "Vault".into(), origin_pattern: "example.com".into(),
            username: "alice".into(), password: RedactedString::new("SUPER_SECRET"),
            notes: String::new(),
        }).unwrap();
        let mock_cdp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_cdp.local_addr().unwrap().port();
        let hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_bg = hit.clone();
        let mock_task = tokio::spawn(async move {
            if mock_cdp.accept().await.is_ok() {
                hit_bg.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        t.launcher.insert_test_running_handle_on_port(&p, 12345, mock_port).await;
        let (st, body) = t.json(
            Method::POST,
            &format!("/v1/profiles/{}/credentials/{}/fill", p.id, cred.id),
            Some(&json!({})),
        ).await;
        assert_eq!((st, &body["code"]), (409, &json!("profile_not_running")));
        assert!(!hit.load(std::sync::atomic::Ordering::SeqCst), "must not connect to unverified CDP port");
        mock_task.abort();

        // 4. redact_url_for_log strips sensitive query/fragment from OriginMismatch URL
        assert_eq!(
            redact_url_for_log("https://evil.example.com/oauth?token=secret_123&code=abc#frag"),
            "https://evil.example.com"
        );

        t.shutdown().await;
    }

    #[tokio::test]
    async fn create_profile_always_forces_host_platform_os() {
        let t = TestApi::start("host-os-only").await;
        let expected = PlatformOs::host().as_str();

        for (name, body) in [
            ("From Windows", json!({ "name": "From Windows", "platform_os": "windows" })),
            ("From Linux", json!({ "name": "From Linux", "platform_os": "linux" })),
            ("From macOS", json!({ "name": "From macOS", "platform_os": "macos" })),
            ("Omitted OS", json!({ "name": "Omitted OS" })),
        ] {
            let (status, resp) = t.json(Method::POST, "/v1/profiles", Some(&body)).await;
            assert_eq!(status, 201, "POST /v1/profiles for '{name}' must succeed with 201, got: {resp}");
            assert_eq!(
                resp["profile"]["platform_os"].as_str(),
                Some(expected),
                "profile '{name}' must use host platform_os"
            );
        }

        t.shutdown().await;
    }
}
