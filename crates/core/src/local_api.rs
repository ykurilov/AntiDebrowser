//! Authenticated loopback HTTP control API (`127.0.0.1:0`) and atomic `agent-runtime.json`
//! discovery descriptor for MCP/CLI automation clients.
//!
//! Security & hygiene guarantees:
//! - Binds strictly to `127.0.0.1:0` (ephemeral loopback port).
//! - Every endpoint requires `Authorization: Bearer <nonce>` checked in constant time.
//! - `agent-runtime.json` is written atomically with mode `0600` on Unix and removed ONLY when
//!   its `generation` matches the shutting-down process.
//! - Proxy passwords and raw credentials are NEVER returned in profile list or status responses
//!   (only safe [`ProxySummary`] projections are serialized).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use url::form_urlencoded;

use crate::cdp::{fill_credential_via_cdp, CdpError};
use crate::launcher::{LaunchOptions, Launcher, LauncherError};
use crate::models::{
    PacingConfig, PacingMode, PlatformOs, Profile, ProfileCreateInput, ProfileLifecycleState,
    ProfileRuntimeView, ProfileUpdateInput, ProxySummary, WebRtcPolicy,
};
use crate::proxy::parse_proxy;
use crate::runtime::{extract_chromium_major, resolve_active_runtime};
use crate::store::{ProfileListFilter, Store, StoreError};
use crate::APP_IDENTIFIER;

/// Protocol version written to `agent-runtime.json`.
pub const LOCAL_API_PROTOCOL_VERSION: u32 = 1;

/// Filename of the atomic runtime discovery descriptor under `<data_dir>`.
pub const RUNTIME_DESCRIPTOR_FILE: &str = "agent-runtime.json";

/// Maximum HTTP request header size (64 KiB).
pub const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;

/// Maximum HTTP request body size (4 MiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

// ============================================================================
// RuntimeDescriptor (`agent-runtime.json`)
// ============================================================================

/// Discovery file written by the running AntiDebrowser instance so local MCP/CLI clients
/// can authenticate against its loopback control API.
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

/// Returns the default AntiDebrowser application data directory on the current OS
/// (`~/Library/Application Support/com.antidebrowser.desktop` on macOS).
pub fn default_data_dir() -> PathBuf {
    if let Some(base) = dirs::data_dir() {
        return base.join(APP_IDENTIFIER);
    }
    if let Some(home) = dirs::home_dir() {
        return home
            .join("Library")
            .join("Application Support")
            .join(APP_IDENTIFIER);
    }
    PathBuf::from(".").join(APP_IDENTIFIER)
}

/// Returns `<data_dir>/agent-runtime.json`.
pub fn runtime_descriptor_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RUNTIME_DESCRIPTOR_FILE)
}

/// Generates a cryptographically random 64-character lowercase hexadecimal token (256 bits).
pub fn generate_hex_token_64() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Atomically writes `<data_dir>/agent-runtime.json` with `0600` permissions on Unix.
pub fn write_runtime_descriptor(data_dir: &Path, desc: &RuntimeDescriptor) -> io::Result<()> {
    fs::create_dir_all(data_dir)?;
    let target = runtime_descriptor_path(data_dir);
    let suffix = generate_hex_token_64();
    let tmp_path = data_dir.join(format!(
        ".{RUNTIME_DESCRIPTOR_FILE}.{}.{}.tmp",
        std::process::id(),
        &suffix[..16]
    ));

    let payload = serde_json::to_vec_pretty(desc)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&payload)?;
        file.write_all(b"\n")?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(&tmp_path, perms)?;
        }

        fs::rename(&tmp_path, &target)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Reads and parses `<data_dir>/agent-runtime.json`, returning `None` if absent or malformed.
pub fn read_runtime_descriptor(data_dir: &Path) -> Option<RuntimeDescriptor> {
    let path = runtime_descriptor_path(data_dir);
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Removes `<data_dir>/agent-runtime.json` ONLY if its `generation` field matches `generation`.
///
/// Prevents a slow-shutting-down older instance from deleting the descriptor written by a newer one.
/// Returns `Ok(true)` if the file was removed, or `Ok(false)` if absent or owned by another generation.
pub fn remove_runtime_descriptor_if_matching(data_dir: &Path, generation: &str) -> io::Result<bool> {
    let path = runtime_descriptor_path(data_dir);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    let Ok(existing) = serde_json::from_slice::<RuntimeDescriptor>(&bytes) else {
        return Ok(false);
    };

    if existing.generation != generation {
        return Ok(false);
    }

    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

// ============================================================================
// Safe API DTOs
// ============================================================================

/// Safe runtime state embedded in [`ProfileWithRuntime`].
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
/// Proxy credentials are stripped down to [`ProxySummary`] so passwords never leak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileWithRuntime {
    pub id: String,
    pub serial: i64,
    pub custom_no: Option<String>,
    pub name: String,
    pub group_name: String,
    pub tags: Vec<String>,
    pub notes: String,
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
        profile: &Profile,
        view: Option<&ProfileRuntimeView>,
        ws_url: Option<String>,
        headless: Option<bool>,
    ) -> Self {
        let runtime = match view {
            Some(v) => ProfileRuntimeSummary {
                state: v.state,
                pid: v.pid,
                debug_port: v.debug_port,
                ws_url,
                headless,
                needs_restart: v.needs_restart,
                started_at: v.started_at,
            },
            None => ProfileRuntimeSummary {
                state: ProfileLifecycleState::Stopped,
                pid: None,
                debug_port: None,
                ws_url: None,
                headless: None,
                needs_restart: false,
                started_at: None,
            },
        };

        Self {
            id: profile.id.clone(),
            serial: profile.serial,
            custom_no: profile.custom_no.clone(),
            name: profile.name.clone(),
            group_name: profile.group_name.clone(),
            tags: profile.tags.clone(),
            notes: profile.notes.clone(),
            proxy: profile.proxy.as_ref().map(|p| p.to_safe_summary()),
            proxy_error: profile.proxy_error.clone(),
            platform_os: profile.fingerprint.platform_os,
            timezone: profile.fingerprint.timezone.clone(),
            locale: profile.fingerprint.locale.clone(),
            screen_width: profile.fingerprint.screen_width,
            screen_height: profile.fingerprint.screen_height,
            webrtc_policy: profile.webrtc_policy,
            keep_open: profile.keep_open,
            extensions: profile.extensions.clone(),
            created_at: profile.created_at,
            updated_at: profile.updated_at,
            last_open_at: profile.last_open_at,
            runtime,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ApiCreateProfileRequest {
    pub name: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub custom_no: Option<String>,
    #[serde(default)]
    pub platform_os: Option<PlatformOs>,
    #[serde(default)]
    pub proxy_raw: Option<String>,
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub keep_open: Option<bool>,
    #[serde(default)]
    pub webrtc_policy: Option<WebRtcPolicy>,
    #[serde(default)]
    pub extensions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ApiUpdateProfileRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub custom_no: Option<String>,
    #[serde(default)]
    pub clear_custom_no: Option<bool>,
    #[serde(default)]
    pub proxy_raw: Option<String>,
    #[serde(default)]
    pub clear_proxy: Option<bool>,
    #[serde(default)]
    pub group_name: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub keep_open: Option<bool>,
    #[serde(default)]
    pub webrtc_policy: Option<WebRtcPolicy>,
    #[serde(default)]
    pub extensions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ApiCloseProfileRequest {
    /// `started_at` of the instance the caller opened; a different running instance stays open.
    #[serde(default)]
    pub expected_started_at: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ApiOpenProfileRequest {
    #[serde(default)]
    pub headless: bool,
    #[serde(default)]
    pub sync_geoip: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ApiFillCredentialRequest {
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub username_selector: Option<String>,
    #[serde(default)]
    pub password_selector: Option<String>,
    #[serde(default)]
    pub submit: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct ApiSetDomainPacingRequest {
    pub domain: String,
    pub mode: PacingMode,
}

// ============================================================================
// LocalApiHandle & Loopback HTTP/1.1 Server
// ============================================================================

struct LocalApiState {
    store: Arc<Store>,
    launcher: Arc<Launcher>,
    data_dir: PathBuf,
    app_version: String,
    generation: String,
    nonce: String,
    pid: u32,
    profiles_changed: broadcast::Sender<()>,
}

impl LocalApiState {
    fn notify_profiles_changed(&self) {
        // No subscribers is fine: the UI may not be listening yet.
        let _ = self.profiles_changed.send(());
    }
}

/// Running loopback control API server handle.
///
/// Dropping or calling [`LocalApiHandle::shutdown`] stops accepting new connections and removes
/// `agent-runtime.json` only if its `generation` still matches this handle.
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
    /// Starts the authenticated loopback HTTP server on `127.0.0.1:0` and atomically writes
    /// `<data_dir>/agent-runtime.json` with mode `0600`.
    pub async fn start(
        store: Arc<Store>,
        launcher: Arc<Launcher>,
        data_dir: PathBuf,
        app_version: String,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();

        let generation = generate_hex_token_64();
        let nonce = generate_hex_token_64();
        let pid = std::process::id();
        let started_at = Utc::now().timestamp_millis();

        let descriptor = RuntimeDescriptor {
            protocol: LOCAL_API_PROTOCOL_VERSION,
            app_version: app_version.clone(),
            generation: generation.clone(),
            nonce: nonce.clone(),
            port,
            pid,
            started_at,
            readiness: "ready".to_owned(),
        };

        write_runtime_descriptor(&data_dir, &descriptor)?;

        let (profiles_changed, _) = broadcast::channel(16);
        let state = Arc::new(LocalApiState {
            store,
            launcher,
            data_dir: data_dir.clone(),
            app_version,
            generation: generation.clone(),
            nonce: nonce.clone(),
            pid,
            profiles_changed: profiles_changed.clone(),
        });

        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let st = state.clone();
                                tokio::spawn(async move {
                                    handle_connection(stream, st).await;
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "local_api accept error");
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            port,
            generation,
            nonce,
            descriptor,
            data_dir,
            profiles_changed,
            cancel,
            task: Some(task),
        })
    }

    /// Loopback TCP port assigned to this server.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Unique 64-hex process generation string.
    pub fn generation(&self) -> &str {
        &self.generation
    }

    /// Secret 64-hex Bearer token required on all requests.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Snapshot of the `RuntimeDescriptor` written to `agent-runtime.json`.
    pub fn descriptor(&self) -> &RuntimeDescriptor {
        &self.descriptor
    }

    /// Subscribes to notifications sent after every successful profile create, update, or delete
    /// made through the local API, so the UI can refresh its profile list.
    pub fn subscribe_profiles_changed(&self) -> broadcast::Receiver<()> {
        self.profiles_changed.subscribe()
    }

    /// Stops the server and removes `agent-runtime.json` if its generation still matches.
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
// HTTP/1.1 Connection Parser & Response Writer
// ============================================================================

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason: status_reason(status),
            body,
        }
    }

    fn error(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            &json!({
                "error": message.into(),
                "code": code,
            }),
        )
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

enum ParseError {
    Timeout,
    BadRequest(&'static str),
    PayloadTooLarge,
    Closed,
}

async fn handle_connection(mut stream: TcpStream, state: Arc<LocalApiState>) {
    let response = match read_http_request(&mut stream).await {
        Ok(req) => {
            if !is_authorized(&req.headers, &state.nonce) {
                HttpResponse::error(401, "unauthorized", "missing or invalid Bearer token")
            } else {
                route_request(req, &state).await
            }
        }
        Err(ParseError::Closed) => return,
        Err(ParseError::Timeout) => {
            HttpResponse::error(408, "request_timeout", "request read timed out")
        }
        Err(ParseError::PayloadTooLarge) => HttpResponse::error(
            413,
            "payload_too_large",
            format!("request body exceeds {} bytes", MAX_REQUEST_BODY_BYTES),
        ),
        Err(ParseError::BadRequest(msg)) => HttpResponse::error(400, "bad_request", msg),
    };

    let _ = write_http_response(&mut stream, &response).await;
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseError> {
    let deadline = tokio::time::Instant::now() + CONNECTION_READ_TIMEOUT;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_REQUEST_HEADER_BYTES {
            return Err(ParseError::BadRequest("request headers too large"));
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(ParseError::Timeout);
        }
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| ParseError::Timeout)?
            .map_err(|_| ParseError::Closed)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(ParseError::Closed);
            }
            return Err(ParseError::BadRequest("unexpected EOF while reading headers"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = &buf[..header_end];
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| ParseError::BadRequest("invalid UTF-8 in HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ParseError::BadRequest("missing request line"))?;

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ParseError::BadRequest("missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or(ParseError::BadRequest("missing request target"))?
        .to_owned();
    let version = parts
        .next()
        .ok_or(ParseError::BadRequest("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ParseError::BadRequest("unsupported HTTP version"));
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let mut body = buf[header_end + 4..].to_vec();

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    if is_chunked {
        let decoded = read_chunked_body(stream, body, deadline).await?;
        return Ok(HttpRequest {
            method,
            target,
            headers,
            body: decoded,
        });
    }

    let content_len: usize = match headers.get("content-length") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ParseError::BadRequest("invalid Content-Length"))?,
        None => 0,
    };

    if content_len > MAX_REQUEST_BODY_BYTES {
        return Err(ParseError::PayloadTooLarge);
    }

    while body.len() < content_len {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(ParseError::Timeout);
        }
        let to_read = (content_len - body.len()).min(tmp.len());
        let n = tokio::time::timeout(rem, stream.read(&mut tmp[..to_read]))
            .await
            .map_err(|_| ParseError::Timeout)?
            .map_err(|_| ParseError::BadRequest("socket error reading body"))?;
        if n == 0 {
            return Err(ParseError::BadRequest("unexpected EOF while reading body"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Ok(HttpRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut raw: Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, ParseError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut tmp = [0u8; 4096];

    loop {
        // Ensure we have the chunk size line ending in \r\n.
        let line_end = loop {
            if let Some(rel) = find_crlf(&raw[cursor..]) {
                break cursor + rel;
            }
            if raw.len() > MAX_REQUEST_BODY_BYTES + 64 * 1024 {
                return Err(ParseError::PayloadTooLarge);
            }
            read_more(stream, &mut raw, &mut tmp, deadline).await?;
        };

        let size_line = std::str::from_utf8(&raw[cursor..line_end])
            .map_err(|_| ParseError::BadRequest("invalid chunk size line"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ParseError::BadRequest("invalid hex chunk size"))?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_REQUEST_BODY_BYTES {
            return Err(ParseError::PayloadTooLarge);
        }

        // Need chunk_size bytes + trailing \r\n.
        let needed = cursor + chunk_size + 2;
        while raw.len() < needed {
            read_more(stream, &mut raw, &mut tmp, deadline).await?;
        }
        out.extend_from_slice(&raw[cursor..cursor + chunk_size]);
        if &raw[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(ParseError::BadRequest("missing CRLF after chunk"));
        }
        cursor += chunk_size + 2;
    }

    Ok(out)
}

async fn read_more(
    stream: &mut TcpStream,
    raw: &mut Vec<u8>,
    tmp: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<(), ParseError> {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        return Err(ParseError::Timeout);
    }
    let n = tokio::time::timeout(rem, stream.read(tmp))
        .await
        .map_err(|_| ParseError::Timeout)?
        .map_err(|_| ParseError::BadRequest("socket error reading chunked body"))?;
    if n == 0 {
        return Err(ParseError::BadRequest("unexpected EOF in chunked body"));
    }
    raw.extend_from_slice(&tmp[..n]);
    Ok(())
}

async fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    let _ = tokio::time::timeout(CONNECTION_WRITE_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&resp.body).await?;
        stream.flush().await
    })
    .await;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Constant-time byte slice equality check for Bearer token authentication.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

fn is_authorized(headers: &HashMap<String, String>, expected_nonce: &str) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let mut parts = auth.splitn(2, ' ');
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    constant_time_eq(token.trim().as_bytes(), expected_nonce.as_bytes())
}

// ============================================================================
// REST Router
// ============================================================================

async fn route_request(req: HttpRequest, state: &LocalApiState) -> HttpResponse {
    let (raw_path, raw_query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    let path = raw_path.trim_end_matches('/');
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["v1", "health"]) => handle_health(state).await,
        ("GET", ["v1", "pacing"]) => handle_get_pacing(state).await,
        ("POST", ["v1", "pacing", "domain"]) => handle_set_domain_pacing(&req.body, state).await,
        ("GET", ["v1", "profiles"]) => handle_list_profiles(raw_query, state).await,
        ("POST", ["v1", "profiles"]) => handle_create_profile(&req.body, state).await,
        ("PATCH", ["v1", "profiles", raw_id]) => {
            handle_update_profile(raw_id, &req.body, state).await
        }
        ("DELETE", ["v1", "profiles", raw_id]) => handle_delete_profile(raw_id, state).await,
        ("POST", ["v1", "profiles", raw_id, "open"]) => {
            handle_open_profile(raw_id, &req.body, state).await
        }
        ("POST", ["v1", "profiles", raw_id, "close"]) => {
            handle_close_profile(raw_id, &req.body, state).await
        }
        ("GET", ["v1", "profiles", raw_id, "status"]) => {
            handle_profile_status(raw_id, state).await
        }
        ("GET", ["v1", "profiles", raw_id, "credentials"]) => {
            handle_list_credentials(raw_id, state).await
        }
        ("POST", ["v1", "profiles", raw_id, "credentials", raw_cred_id, "fill"]) => {
            handle_fill_credential(raw_id, raw_cred_id, &req.body, state).await
        }
        _ => HttpResponse::error(404, "not_found", format!("unknown route: {} {}", req.method, raw_path)),
    }
}

fn agent_access_blocked_response() -> HttpResponse {
    HttpResponse::error(
        403,
        "agent_access_blocked",
        "Доступ к этому профилю закрыт для ИИ-агентов",
    )
}

fn load_default_agent_profile_id(state: &LocalApiState) -> Option<String> {
    let data_dir_str = state.data_dir.to_string_lossy().into_owned();
    state
        .store
        .get_settings(&data_dir_str)
        .ok()
        .and_then(|s| s.default_agent_profile_id)
}

/// Resolves a profile path segment (`id`, `"default"`, or percent-encoded case-insensitive `name`)
/// and enforces `block_agent_access` (`403 Forbidden`) as the very first check on any matched profile.
fn resolve_profile_identifier(state: &LocalApiState, raw: &str) -> Result<Profile, HttpResponse> {
    let decoded = percent_decode(raw);
    let identifier = decoded.trim();
    if identifier.is_empty() {
        return Err(HttpResponse::error(
            404,
            "not_found",
            "profile identifier must not be empty",
        ));
    }

    if identifier == "default" {
        let Some(default_id) = load_default_agent_profile_id(state) else {
            return Err(HttpResponse::error(
                404,
                "default_profile_not_configured",
                "default_profile_not_configured",
            ));
        };
        let profile = match state.store.get_profile(&default_id) {
            Ok(Some(p)) if p.trashed_at == 0 => p,
            Ok(_) => {
                return Err(HttpResponse::error(
                    404,
                    "default_profile_not_configured",
                    "default_profile_not_configured",
                ));
            }
            Err(err) => return Err(map_store_error(err)),
        };
        if profile.block_agent_access {
            return Err(agent_access_blocked_response());
        }
        return Ok(profile);
    }

    // 1. Exact profile ID lookup.
    match state.store.get_profile(identifier) {
        Ok(Some(profile)) => {
            if profile.block_agent_access {
                return Err(agent_access_blocked_response());
            }
            return Ok(profile);
        }
        Ok(None) => {}
        Err(err) => return Err(map_store_error(err)),
    }

    // 2. Exact case-insensitive name match among active (non-trashed) profiles.
    let needle = identifier.to_lowercase();
    let profiles = state
        .store
        .list_profiles(&ProfileListFilter::default())
        .map_err(map_store_error)?;
    let matches: Vec<Profile> = profiles
        .into_iter()
        .filter(|p| p.name.to_lowercase() == needle)
        .collect();

    if matches.is_empty() {
        return Err(HttpResponse::error(
            404,
            "not_found",
            format!("profile '{identifier}' not found"),
        ));
    }

    if matches.len() == 1 {
        let profile = matches.into_iter().next().unwrap();
        if profile.block_agent_access {
            return Err(agent_access_blocked_response());
        }
        return Ok(profile);
    }

    let accessible: Vec<Profile> = matches
        .into_iter()
        .filter(|p| !p.block_agent_access)
        .collect();
    if accessible.is_empty() {
        return Err(agent_access_blocked_response());
    }
    if accessible.len() == 1 {
        return Ok(accessible.into_iter().next().unwrap());
    }

    let ids: Vec<String> = accessible.iter().map(|p| p.id.clone()).collect();
    Err(HttpResponse::json(
        409,
        &json!({
            "error": format!(
                "multiple profiles match name '{identifier}': {}",
                ids.join(", ")
            ),
            "code": "ambiguous_profile_name",
            "profile_ids": ids,
        }),
    ))
}

async fn handle_health(state: &LocalApiState) -> HttpResponse {
    let views = state.launcher.runtime_views().await;
    let active_profiles = views
        .iter()
        .filter(|v| {
            !state
                .store
                .get_profile(&v.profile_id)
                .ok()
                .flatten()
                .is_some_and(|p| p.block_agent_access)
        })
        .count();
    let data_dir_str = state.data_dir.to_string_lossy().into_owned();
    let settings = state.store.get_settings(&data_dir_str).ok();
    let default_agent_profile_id = settings
        .as_ref()
        .and_then(|s| s.default_agent_profile_id.clone());
    let pacing = settings
        .map(|s| s.pacing)
        .unwrap_or_else(PacingConfig::default);
    HttpResponse::json(
        200,
        &json!({
            "ok": true,
            "app_version": state.app_version,
            "pid": state.pid,
            "generation": state.generation,
            "active_profiles": active_profiles,
            "default_agent_profile_id": default_agent_profile_id,
            "pacing": pacing,
        }),
    )
}

async fn handle_get_pacing(state: &LocalApiState) -> HttpResponse {
    let data_dir_str = state.data_dir.to_string_lossy().into_owned();
    match state.store.get_settings(&data_dir_str) {
        Ok(settings) => {
            let val = serde_json::to_value(&settings.pacing).unwrap_or_else(|_| json!({}));
            HttpResponse::json(200, &val)
        }
        Err(err) => map_store_error(err),
    }
}

async fn handle_set_domain_pacing(body: &[u8], state: &LocalApiState) -> HttpResponse {
    let req: ApiSetDomainPacingRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, "invalid_json", err.to_string()),
    };

    let data_dir_str = state.data_dir.to_string_lossy().into_owned();
    match state
        .store
        .upsert_domain_pacing_rule(&data_dir_str, &req.domain, req.mode, false)
    {
        Ok(pacing) => {
            state.notify_profiles_changed();
            let val = serde_json::to_value(&pacing).unwrap_or_else(|_| json!({}));
            HttpResponse::json(200, &val)
        }
        Err(err @ StoreError::CannotWeakenPacingRule { .. }) => {
            HttpResponse::error(403, "cannot_weaken_pacing_rule", err.to_string())
        }
        Err(err) => map_store_error(err),
    }
}

async fn handle_list_profiles(raw_query: Option<&str>, state: &LocalApiState) -> HttpResponse {
    let mut filter = ProfileListFilter::default();
    let mut keep_open_exact: Option<bool> = None;

    if let Some(qs) = raw_query {
        for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.as_ref() {
                "query" => filter.query = Some(val.to_owned()),
                "group" | "group_name" => filter.group_name = Some(val.to_owned()),
                "tag" => filter.tag = Some(val.to_owned()),
                "keep_open" => match val.to_ascii_lowercase().as_str() {
                    "true" | "1" => {
                        filter.keep_open_only = true;
                        keep_open_exact = Some(true);
                    }
                    "false" | "0" => {
                        keep_open_exact = Some(false);
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    let profiles = match state.store.list_profiles(&filter) {
        Ok(list) => list,
        Err(err) => return map_store_error(err),
    };

    let views: HashMap<String, ProfileRuntimeView> = state
        .launcher
        .runtime_views()
        .await
        .into_iter()
        .map(|v| (v.profile_id.clone(), v))
        .collect();

    let launches: HashMap<String, crate::models::LaunchRecord> = state
        .store
        .list_launches()
        .unwrap_or_default()
        .into_iter()
        .map(|l| (l.profile_id.clone(), l))
        .collect();

    let mut out = Vec::with_capacity(profiles.len());
    for profile in profiles {
        if profile.block_agent_access {
            continue;
        }
        if let Some(expected) = keep_open_exact {
            if profile.keep_open != expected {
                continue;
            }
        }
        let view = views.get(&profile.id);
        let launch = launches.get(&profile.id);
        let ws_url = match state.launcher.ws_url(&profile.id).await {
            Some(ws) if !ws.is_empty() => Some(ws),
            _ => launch
                .map(|l| l.ws_url.clone())
                .filter(|s| !s.is_empty()),
        };
        let headless = if view.is_some() {
            launch.map(|l| l.headless)
        } else {
            None
        };
        out.push(ProfileWithRuntime::from_profile(
            &profile, view, ws_url, headless,
        ));
    }

    let default_agent_profile_id = load_default_agent_profile_id(state);
    HttpResponse::json(
        200,
        &json!({
            "profiles": out,
            "default_agent_profile_id": default_agent_profile_id,
        }),
    )
}

async fn handle_create_profile(body: &[u8], state: &LocalApiState) -> HttpResponse {
    let req: ApiCreateProfileRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, "invalid_json", err.to_string()),
    };

    let proxy = match req.proxy_raw.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => match parse_proxy(raw, None) {
            Ok(spec) => Some(spec),
            Err(err) => return HttpResponse::error(400, "invalid_proxy", err.to_string()),
        },
        _ => None,
    };

    let input = ProfileCreateInput {
        id: req.id,
        custom_no: req.custom_no,
        name: req.name,
        group_name: req.group_name.unwrap_or_default(),
        tags: req.tags.unwrap_or_default(),
        notes: req.notes.unwrap_or_default(),
        proxy,
        platform_os: req.platform_os,
        fingerprint: None,
        webrtc_policy: req.webrtc_policy,
        keep_open: req.keep_open.unwrap_or(false),
        block_agent_access: false,
        close_cleanup: None,
        extensions: req.extensions.unwrap_or_default(),
        last_proxy_check: None,
    };

    let chromium_major = detect_chromium_major(state);
    let host_cores = host_logical_cores();

    match state.store.create_profile(input, chromium_major, host_cores) {
        Ok(profile) => {
            state.notify_profiles_changed();
            let safe = ProfileWithRuntime::from_profile(&profile, None, None, None);
            HttpResponse::json(201, &json!({ "profile": safe }))
        }
        Err(err) => map_store_error(err),
    }
}

async fn handle_update_profile(raw_id: &str, body: &[u8], state: &LocalApiState) -> HttpResponse {
    let resolved = match resolve_profile_identifier(state, raw_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let id = resolved.id.as_str();

    let req: ApiUpdateProfileRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, "invalid_json", err.to_string()),
    };

    let mut patch = ProfileUpdateInput {
        name: req.name,
        custom_no: req.custom_no,
        clear_custom_no: req.clear_custom_no.unwrap_or(false),
        group_name: req.group_name,
        tags: req.tags,
        notes: req.notes,
        webrtc_policy: req.webrtc_policy,
        keep_open: req.keep_open,
        extensions: req.extensions,
        ..ProfileUpdateInput::default()
    };

    if req.clear_proxy.unwrap_or(false) {
        patch.clear_proxy = true;
    } else if let Some(raw) = req.proxy_raw {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            patch.clear_proxy = true;
        } else {
            match parse_proxy(trimmed, None) {
                Ok(spec) => patch.proxy = Some(spec),
                Err(err) => return HttpResponse::error(400, "invalid_proxy", err.to_string()),
            }
        }
    }

    match state.store.update_profile(id, patch) {
        Ok(profile) => {
            state.notify_profiles_changed();
            let view = state.launcher.runtime_view(id).await;
            let launch = state.store.get_launch(id).ok().flatten();
            let ws_url = match state.launcher.ws_url(id).await {
                Some(ws) if !ws.is_empty() => Some(ws),
                _ => launch.as_ref().map(|l| l.ws_url.clone()).filter(|s| !s.is_empty()),
            };
            let headless = if view.is_some() {
                launch.map(|l| l.headless)
            } else {
                None
            };
            let safe = ProfileWithRuntime::from_profile(&profile, view.as_ref(), ws_url, headless);
            HttpResponse::json(200, &json!({ "profile": safe }))
        }
        Err(err) => map_store_error(err),
    }
}

async fn handle_delete_profile(raw_id: &str, state: &LocalApiState) -> HttpResponse {
    let resolved = match resolve_profile_identifier(state, raw_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let id = resolved.id.as_str();

    let lock = state.launcher.get_profile_lock(id);
    let _guard = lock.lock().await;

    match state.store.get_profile(id) {
        Ok(Some(p)) if p.block_agent_access => return agent_access_blocked_response(),
        Ok(Some(_)) => {}
        Ok(None) => return HttpResponse::error(404, "not_found", format!("profile '{id}' not found")),
        Err(err) => return map_store_error(err),
    }

    if state.launcher.is_profile_busy(id).await {
        return HttpResponse::error(
            409,
            "profile_running",
            format!("profile '{id}' is currently running or busy and must be stopped first"),
        );
    }

    match state.store.trash_profile(id) {
        Ok(profile) => {
            state.notify_profiles_changed();
            HttpResponse::json(
                200,
                &json!({
                    "deleted": true,
                    "trashed": true,
                    "profile_id": profile.id,
                }),
            )
        }
        Err(err) => map_store_error(err),
    }
}

async fn handle_open_profile(raw_id: &str, body: &[u8], state: &LocalApiState) -> HttpResponse {
    let resolved = match resolve_profile_identifier(state, raw_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let id = resolved.id.as_str();

    let req: ApiOpenProfileRequest = if body.is_empty() {
        ApiOpenProfileRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return HttpResponse::error(400, "invalid_json", err.to_string()),
        }
    };

    let outcome = match state
        .launcher
        .start_profile(
            id,
            LaunchOptions {
                headless: req.headless,
                automation_client: true,
                sync_geoip: req.sync_geoip,
            },
        )
        .await
    {
        Ok(o) => o,
        Err(err) => return map_launcher_error(err),
    };

    let name = state
        .store
        .get_profile(id)
        .ok()
        .flatten()
        .map(|p| p.name)
        .unwrap_or_default();

    let launch_rec = state.store.get_launch(id).ok().flatten();
    let ws_url = match state.launcher.ws_url(id).await {
        Some(ws) if !ws.is_empty() => ws,
        _ => launch_rec
            .as_ref()
            .map(|l| l.ws_url.clone())
            .unwrap_or_default(),
    };
    let headless = launch_rec
        .map(|l| l.headless)
        .unwrap_or(if outcome.keep_open { false } else { req.headless });

    HttpResponse::json(
        200,
        &json!({
            "profile_id": outcome.runtime.profile_id,
            "name": name,
            "debug_port": outcome.runtime.debug_port,
            "ws_url": ws_url,
            "already_open": outcome.already_open,
            "owned_by_connection": outcome.owned_by_connection,
            "keep_open": outcome.keep_open,
            "headless": headless,
            "started_at": outcome.runtime.started_at,
        }),
    )
}

async fn handle_close_profile(raw_id: &str, body: &[u8], state: &LocalApiState) -> HttpResponse {
    let req: ApiCloseProfileRequest = if body.is_empty() {
        ApiCloseProfileRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return HttpResponse::error(400, "invalid_json", err.to_string()),
        }
    };

    let profile = match resolve_profile_identifier(state, raw_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let id = profile.id.as_str();

    match state
        .launcher
        .stop_profile_if_started_at(id, true, req.expected_started_at)
        .await
    {
        Ok((outcome, instance_changed)) => HttpResponse::json(
            200,
            &json!({
                "profile_id": id,
                "closed": outcome.closed,
                "kept_open": outcome.kept_open,
                "keep_open": outcome.keep_open,
                "instance_changed": instance_changed,
            }),
        ),
        Err(err) => map_launcher_error(err),
    }
}

async fn handle_profile_status(raw_id: &str, state: &LocalApiState) -> HttpResponse {
    let profile = match resolve_profile_identifier(state, raw_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let id = profile.id.as_str();

    let view = state.launcher.runtime_view(id).await;
    let launch_rec = state.store.get_launch(id).ok().flatten();

    let (state_enum, debug_port, ws_url, pid, headless) = match view {
        Some(v) => {
            let ws = match state.launcher.ws_url(id).await {
                Some(ws) if !ws.is_empty() => Some(ws),
                _ => launch_rec
                    .as_ref()
                    .map(|l| l.ws_url.clone())
                    .filter(|s| !s.is_empty()),
            };
            (
                v.state,
                v.debug_port,
                ws,
                v.pid,
                launch_rec.map(|l| l.headless),
            )
        }
        None => (ProfileLifecycleState::Stopped, None, None, None, None),
    };

    HttpResponse::json(
        200,
        &json!({
            "profile_id": profile.id,
            "name": profile.name,
            "state": state_enum,
            "debug_port": debug_port,
            "ws_url": ws_url,
            "keep_open": profile.keep_open,
            "pid": pid,
            "headless": headless,
        }),
    )
}

async fn handle_list_credentials(raw_id: &str, state: &LocalApiState) -> HttpResponse {
    let profile = match resolve_profile_identifier(state, raw_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    match state.store.list_credentials(&profile.id) {
        Ok(credentials) => HttpResponse::json(
            200,
            &json!({
                "profile_id": profile.id,
                "credentials": credentials,
            }),
        ),
        Err(err) => map_store_error(err),
    }
}

async fn handle_fill_credential(
    raw_id: &str,
    raw_cred_id: &str,
    body: &[u8],
    state: &LocalApiState,
) -> HttpResponse {
    let profile = match resolve_profile_identifier(state, raw_id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let req: ApiFillCredentialRequest = if body.is_empty() {
        ApiFillCredentialRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return HttpResponse::error(400, "invalid_json", err.to_string()),
        }
    };

    let cred_id = percent_decode(raw_cred_id);
    let credential = match state.store.get_credential_secret(&cred_id) {
        Ok(Some(c)) if c.profile_id == profile.id => c,
        Ok(_) => {
            return HttpResponse::error(
                404,
                "not_found",
                format!("credential '{cred_id}' not found for profile '{}'", profile.id),
            );
        }
        Err(err) => return map_store_error(err),
    };

    let debug_port = match state.launcher.runtime_view(&profile.id).await {
        Some(view) if view.state == ProfileLifecycleState::Running => view.debug_port,
        _ => None,
    };
    let Some(debug_port) = debug_port else {
        return HttpResponse::error(
            409,
            "profile_not_running",
            format!("profile '{}' is not running", profile.id),
        );
    };

    match fill_credential_via_cdp(
        debug_port,
        req.target_id.as_deref(),
        &credential,
        req.username_selector.as_deref(),
        req.password_selector.as_deref(),
        req.submit,
        Duration::from_secs(15),
    )
    .await
    {
        Ok(result) => {
            let val = serde_json::to_value(&result).unwrap_or_else(|_| json!({}));
            HttpResponse::json(200, &val)
        }
        Err(CdpError::OriginMismatch {
            actual_url,
            origin_pattern,
        }) => HttpResponse::error(
            403,
            "origin_mismatch",
            format!("page URL '{actual_url}' does not match credential pattern '{origin_pattern}'"),
        ),
        Err(CdpError::TargetNotFound(msg)) => HttpResponse::error(404, "target_not_found", msg),
        Err(CdpError::Timeout(msg)) => HttpResponse::error(408, "cdp_timeout", msg),
        Err(err) => HttpResponse::error(500, "cdp_error", err.to_string()),
    }
}

fn map_store_error(err: StoreError) -> HttpResponse {
    match err {
        StoreError::NotFound(msg) => HttpResponse::error(404, "not_found", msg),
        StoreError::AlreadyExists(id) => {
            HttpResponse::error(409, "already_exists", format!("profile '{id}' already exists"))
        }
        StoreError::ProfileTrashed(msg) => HttpResponse::error(409, "profile_trashed", msg),
        StoreError::ProfileBusy(msg) => HttpResponse::error(409, "profile_busy", msg),
        StoreError::InvalidInput(msg) => HttpResponse::error(400, "invalid_input", msg),
        StoreError::CannotWeakenPacingRule { .. } => {
            HttpResponse::error(403, "cannot_weaken_pacing_rule", err.to_string())
        }
        StoreError::ProfileId(e) => HttpResponse::error(400, "invalid_profile_id", e.to_string()),
        other => HttpResponse::error(500, "store_error", other.to_string()),
    }
}

fn map_launcher_error(err: LauncherError) -> HttpResponse {
    match err {
        LauncherError::ProfileNotFound(id) => {
            HttpResponse::error(404, "not_found", format!("profile '{id}' not found"))
        }
        LauncherError::ProfileTrashed(id) => HttpResponse::error(
            409,
            "profile_trashed",
            format!("profile '{id}' is in trash"),
        ),
        LauncherError::ProxyQuarantined { profile_id, reason } => HttpResponse::error(
            409,
            "proxy_quarantined",
            format!("profile '{profile_id}' has quarantined proxy error: {reason}"),
        ),
        LauncherError::ModeConflict {
            profile_id,
            running_headless,
            requested_headless,
        } => HttpResponse::error(
            409,
            "mode_conflict",
            format!(
                "profile '{profile_id}' is already running with headless={running_headless}, requested headless={requested_headless}"
            ),
        ),
        LauncherError::NotRunning(id) => {
            HttpResponse::error(409, "not_running", format!("profile '{id}' is not running"))
        }
        LauncherError::Store(e) => map_store_error(e),
        other => HttpResponse::error(500, "launcher_error", other.to_string()),
    }
}

fn detect_chromium_major(state: &LocalApiState) -> u32 {
    let data_dir_str = state.data_dir.to_string_lossy().into_owned();
    if let Ok(settings) = state.store.get_settings(&data_dir_str) {
        if let Ok(runtime) = resolve_active_runtime(&state.data_dir, &settings) {
            if let Some(major) = extract_chromium_major(&runtime.version) {
                return major;
            }
        }
    }
    136
}

fn host_logical_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(8)
}

fn percent_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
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
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::LaunchRecord;
    use uuid::Uuid;

    fn temp_data_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "antidebrowser-local-api-{label}-{}",
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn runtime_descriptor_permissions_and_generation_guard() {
        let dir = temp_data_dir("desc");
        let desc1 = RuntimeDescriptor {
            protocol: LOCAL_API_PROTOCOL_VERSION,
            app_version: "0.1.0".to_owned(),
            generation: generate_hex_token_64(),
            nonce: generate_hex_token_64(),
            port: 54321,
            pid: std::process::id(),
            started_at: Utc::now().timestamp_millis(),
            readiness: "ready".to_owned(),
        };
        assert_eq!(desc1.generation.len(), 64);
        assert_eq!(desc1.nonce.len(), 64);

        write_runtime_descriptor(&dir, &desc1).expect("write desc1");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(runtime_descriptor_path(&dir)).expect("stat descriptor");
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "agent-runtime.json must have 0600 permissions");
        }

        let loaded = read_runtime_descriptor(&dir).expect("read desc1");
        assert_eq!(loaded, desc1);

        // Wrong generation MUST NOT remove the file.
        let wrong_gen = generate_hex_token_64();
        let removed_wrong =
            remove_runtime_descriptor_if_matching(&dir, &wrong_gen).expect("guard remove");
        assert!(!removed_wrong);
        assert!(runtime_descriptor_path(&dir).is_file());

        // Matching generation removes the file cleanly.
        let removed_ok =
            remove_runtime_descriptor_if_matching(&dir, &desc1.generation).expect("matching remove");
        assert!(removed_ok);
        assert!(!runtime_descriptor_path(&dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn constant_time_eq_behaves_correctly() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn local_api_auth_crud_and_proxy_redaction() {
        let dir = temp_data_dir("crud");
        let store = Arc::new(Store::open(&dir.join("antidebrowser.sqlite")).expect("open store"));
        let launcher = Arc::new(Launcher::new(store.clone(), dir.clone()));

        let api = LocalApiHandle::start(
            store.clone(),
            launcher.clone(),
            dir.clone(),
            "0.1.0-test".to_owned(),
        )
        .await
        .expect("start local api");

        let base = format!("http://127.0.0.1:{}", api.port());
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build reqwest client");

        // 1. Missing Authorization -> 401
        let unauth = client
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .expect("unauth request");
        assert_eq!(unauth.status(), 401);

        // 2. Wrong Bearer token -> 401
        let wrong_auth = client
            .get(format!("{base}/v1/health"))
            .header("Authorization", "Bearer deadbeef")
            .send()
            .await
            .expect("wrong auth request");
        assert_eq!(wrong_auth.status(), 401);

        let auth_header = format!("Bearer {}", api.nonce());

        // 3. GET /v1/health -> 200
        let health: Value = client
            .get(format!("{base}/v1/health"))
            .header("Authorization", &auth_header)
            .send()
            .await
            .expect("health request")
            .json()
            .await
            .expect("health json");
        assert_eq!(health["ok"], true);
        assert_eq!(health["app_version"], "0.1.0-test");
        assert_eq!(health["generation"], api.generation());
        assert_eq!(health["active_profiles"], 0);

        // 4. POST /v1/profiles with authenticated SOCKS5 proxy
        let create_resp = client
            .post(format!("{base}/v1/profiles"))
            .header("Authorization", &auth_header)
            .json(&json!({
                "name": "Alpha Agent",
                "platform_os": "macos",
                "proxy_raw": "socks5://secret_user:ultra_secret_pass_999@203.0.113.10:1080",
                "group_name": "Agents",
                "tags": ["mcp", "prod"],
                "notes": "Test profile notes",
                "keep_open": true
            }))
            .send()
            .await
            .expect("create profile");
        assert_eq!(create_resp.status(), 201);
        let create_body_text = create_resp.text().await.expect("create body text");
        assert!(
            !create_body_text.contains("ultra_secret_pass_999"),
            "proxy password must NEVER appear in create response"
        );
        assert!(
            !create_body_text.contains("secret_user"),
            "proxy username must NEVER appear in create response"
        );
        let created: Value = serde_json::from_str(&create_body_text).expect("parse created json");
        let prof_id = created["profile"]["id"].as_str().expect("profile id").to_owned();
        assert_eq!(created["profile"]["name"], "Alpha Agent");
        assert_eq!(created["profile"]["keep_open"], true);
        assert_eq!(created["profile"]["proxy"]["scheme"], "socks5");
        assert_eq!(created["profile"]["proxy"]["host"], "203.0.113.10");
        assert_eq!(created["profile"]["proxy"]["port"], 1080);
        assert_eq!(created["profile"]["proxy"]["has_auth"], true);

        // 5. GET /v1/profiles + filters + password leak check
        let list_resp = client
            .get(format!("{base}/v1/profiles?group=Agents&keep_open=true&query=Alpha"))
            .header("Authorization", &auth_header)
            .send()
            .await
            .expect("list profiles");
        assert_eq!(list_resp.status(), 200);
        let list_text = list_resp.text().await.expect("list text");
        assert!(
            !list_text.contains("ultra_secret_pass_999"),
            "proxy password must NEVER appear in GET /v1/profiles"
        );
        assert!(
            !list_text.contains("secret_user"),
            "proxy username must NEVER appear in GET /v1/profiles"
        );
        let list_json: Value = serde_json::from_str(&list_text).expect("parse list json");
        assert_eq!(list_json["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(list_json["profiles"][0]["id"], prof_id);

        // 6. PATCH /v1/profiles/{id}
        let patch_resp = client
            .patch(format!("{base}/v1/profiles/{prof_id}"))
            .header("Authorization", &auth_header)
            .json(&json!({
                "name": "Alpha Renamed",
                "clear_proxy": true,
                "keep_open": false,
                "notes": "Updated notes"
            }))
            .send()
            .await
            .expect("patch profile");
        assert_eq!(patch_resp.status(), 200);
        let patched: Value = patch_resp.json().await.expect("patch json");
        assert_eq!(patched["profile"]["name"], "Alpha Renamed");
        assert!(patched["profile"]["proxy"].is_null());
        assert_eq!(patched["profile"]["keep_open"], false);
        assert_eq!(patched["profile"]["notes"], "Updated notes");

        // 7. GET /v1/profiles/{id}/status
        let status_json: Value = client
            .get(format!("{base}/v1/profiles/{prof_id}/status"))
            .header("Authorization", &auth_header)
            .send()
            .await
            .expect("status request")
            .json()
            .await
            .expect("status json");
        assert_eq!(status_json["profile_id"], prof_id);
        assert_eq!(status_json["name"], "Alpha Renamed");
        assert_eq!(status_json["state"], "stopped");

        // 8. DELETE while profile has active launch row -> 409 Conflict
        store
            .upsert_launch(&LaunchRecord {
                profile_id: prof_id.clone(),
                pid: 99999,
                debug_port: 9555,
                relay_port: None,
                ws_url: "ws://127.0.0.1:9555/devtools/browser/fake".to_owned(),
                started_at: Utc::now().timestamp_millis(),
                binary_path: "/fake/chromium".to_owned(),
                binary_sha256: "abc".to_owned(),
                user_data_dir: "/fake/dir".to_owned(),
                persona_digest: "d".to_owned(),
                persona_json: "{}".to_owned(),
                headless: true,
            })
            .expect("insert fake launch");
        let conflict = client
            .delete(format!("{base}/v1/profiles/{prof_id}"))
            .header("Authorization", &auth_header)
            .send()
            .await
            .expect("delete running profile");
        assert_eq!(conflict.status(), 409);

        // Remove launch record -> DELETE succeeds (moves to trash)
        store.delete_launch(&prof_id).expect("delete fake launch");
        let del_resp = client
            .delete(format!("{base}/v1/profiles/{prof_id}"))
            .header("Authorization", &auth_header)
            .send()
            .await
            .expect("delete stopped profile");
        assert_eq!(del_resp.status(), 200);
        let del_json: Value = del_resp.json().await.expect("delete json");
        assert_eq!(del_json["deleted"], true);
        assert_eq!(del_json["trashed"], true);

        // Profile should no longer appear in active list
        let after_list: Value = client
            .get(format!("{base}/v1/profiles"))
            .header("Authorization", &auth_header)
            .send()
            .await
            .expect("list after delete")
            .json()
            .await
            .expect("list after delete json");
        assert_eq!(after_list["profiles"].as_array().unwrap().len(), 0);

        // Shutdown removes agent-runtime.json cleanly
        api.shutdown().await;
        assert!(!runtime_descriptor_path(&dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    async fn start_test_api(label: &str) -> (PathBuf, Arc<Store>, LocalApiHandle, reqwest::Client, String) {
        let dir = temp_data_dir(label);
        let store = Arc::new(Store::open(&dir.join("antidebrowser.sqlite")).expect("open store"));
        let launcher = Arc::new(Launcher::new(store.clone(), dir.clone()));
        let api = LocalApiHandle::start(store.clone(), launcher, dir.clone(), "0.1.0-test".to_owned())
            .await
            .expect("start local api");
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build reqwest client");
        let auth = format!("Bearer {}", api.nonce());
        (dir, store, api, client, auth)
    }

    async fn expect_profiles_changed(rx: &mut tokio::sync::broadcast::Receiver<()>, step: &str) {
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("profiles_changed was not sent after {step}"))
            .expect("profiles_changed channel open");
    }

    #[tokio::test]
    async fn local_api_notifies_profiles_changed_after_create_update_delete() {
        let (dir, _store, api, client, auth) = start_test_api("changed").await;
        let base = format!("http://127.0.0.1:{}", api.port());
        let mut rx = api.subscribe_profiles_changed();

        let created: Value = client
            .post(format!("{base}/v1/profiles"))
            .header("Authorization", &auth)
            .json(&json!({ "name": "Watched" }))
            .send()
            .await
            .expect("create")
            .json()
            .await
            .expect("create json");
        let id = created["profile"]["id"].as_str().expect("id").to_owned();
        expect_profiles_changed(&mut rx, "POST /v1/profiles").await;

        let patch = client
            .patch(format!("{base}/v1/profiles/{id}"))
            .header("Authorization", &auth)
            .json(&json!({ "name": "Watched 2" }))
            .send()
            .await
            .expect("patch");
        assert_eq!(patch.status(), 200);
        expect_profiles_changed(&mut rx, "PATCH /v1/profiles/{id}").await;

        // Failed requests must not notify.
        let bad = client
            .patch(format!("{base}/v1/profiles/missing_profile"))
            .header("Authorization", &auth)
            .json(&json!({ "name": "x" }))
            .send()
            .await
            .expect("bad patch");
        assert_eq!(bad.status(), 404);
        assert!(rx.try_recv().is_err(), "failed PATCH must not notify");

        let del = client
            .delete(format!("{base}/v1/profiles/{id}"))
            .header("Authorization", &auth)
            .send()
            .await
            .expect("delete");
        assert_eq!(del.status(), 200);
        expect_profiles_changed(&mut rx, "DELETE /v1/profiles/{id}").await;

        api.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_api_close_with_stale_expected_started_at_keeps_new_instance() {
        let (dir, _store, api, client, auth) = start_test_api("close-guard").await;
        let base = format!("http://127.0.0.1:{}", api.port());

        let created: Value = client
            .post(format!("{base}/v1/profiles"))
            .header("Authorization", &auth)
            .json(&json!({ "name": "Guarded" }))
            .send()
            .await
            .expect("create")
            .json()
            .await
            .expect("create json");
        let id = created["profile"]["id"].as_str().expect("id").to_owned();

        // The MCP that opened instance `started_at=111` must never close whatever runs now.
        let resp = client
            .post(format!("{base}/v1/profiles/{id}/close"))
            .header("Authorization", &auth)
            .json(&json!({ "expected_started_at": 111 }))
            .send()
            .await
            .expect("close with stale instance");
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.expect("close json");
        assert_eq!(body["closed"], false);
        assert_eq!(body["kept_open"], false);
        assert_eq!(body["instance_changed"], true);

        // Without the guard the regular close contract stays unchanged.
        let plain: Value = client
            .post(format!("{base}/v1/profiles/{id}/close"))
            .header("Authorization", &auth)
            .send()
            .await
            .expect("plain close")
            .json()
            .await
            .expect("plain close json");
        assert_eq!(plain["closed"], false);
        assert_eq!(plain["instance_changed"], false);

        api.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_api_create_duplicate_id_returns_409_already_exists() {
        let (dir, _store, api, client, auth) = start_test_api("dup-id").await;
        let base = format!("http://127.0.0.1:{}", api.port());

        let first = client
            .post(format!("{base}/v1/profiles"))
            .header("Authorization", &auth)
            .json(&json!({ "id": "dup_profile_1", "name": "First" }))
            .send()
            .await
            .expect("first create");
        assert_eq!(first.status(), 201);

        let second = client
            .post(format!("{base}/v1/profiles"))
            .header("Authorization", &auth)
            .json(&json!({ "id": "dup_profile_1", "name": "Second" }))
            .send()
            .await
            .expect("second create");
        assert_eq!(second.status(), 409);
        let body: Value = second.json().await.expect("conflict json");
        assert_eq!(body["code"], "already_exists");

        api.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_api_blocks_agent_access_profiles_everywhere() {
        let (dir, store, api, client, auth) = start_test_api("block-agent").await;
        let base = format!("http://127.0.0.1:{}", api.port());

        let visible = store
            .create_profile(
                ProfileCreateInput {
                    name: "Visible Profile".to_owned(),
                    block_agent_access: false,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .expect("create visible");
        let blocked = store
            .create_profile(
                ProfileCreateInput {
                    name: "Private Profile".to_owned(),
                    block_agent_access: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .expect("create blocked");

        // 1. Blocked profile is excluded from GET /v1/profiles
        let list: Value = client
            .get(format!("{base}/v1/profiles"))
            .header("Authorization", &auth)
            .send()
            .await
            .expect("list")
            .json()
            .await
            .expect("list json");
        let items = list["profiles"].as_array().expect("profiles array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], visible.id);

        // 2. GET /status, POST /open, POST /close, PATCH, DELETE all return 403 agent_access_blocked
        for (label, resp) in [
            (
                "GET /status",
                client
                    .get(format!("{base}/v1/profiles/{}/status", blocked.id))
                    .header("Authorization", &auth)
                    .send()
                    .await
                    .expect("status"),
            ),
            (
                "POST /open",
                client
                    .post(format!("{base}/v1/profiles/{}/open", blocked.id))
                    .header("Authorization", &auth)
                    .json(&json!({}))
                    .send()
                    .await
                    .expect("open"),
            ),
            (
                "POST /close",
                client
                    .post(format!("{base}/v1/profiles/{}/close", blocked.id))
                    .header("Authorization", &auth)
                    .json(&json!({}))
                    .send()
                    .await
                    .expect("close"),
            ),
            (
                "PATCH",
                client
                    .patch(format!("{base}/v1/profiles/{}", blocked.id))
                    .header("Authorization", &auth)
                    .json(&json!({ "name": "Hacked", "block_agent_access": false }))
                    .send()
                    .await
                    .expect("patch"),
            ),
            (
                "DELETE",
                client
                    .delete(format!("{base}/v1/profiles/{}", blocked.id))
                    .header("Authorization", &auth)
                    .send()
                    .await
                    .expect("delete"),
            ),
        ] {
            assert_eq!(resp.status(), 403, "{label} must return 403");
            let text = resp.text().await.expect("body text");
            assert!(!text.contains("ws_url"), "{label} must not leak ws_url");
            assert!(!text.contains("debug_port"), "{label} must not leak debug_port");
            let body: Value = serde_json::from_str(&text).expect("error json");
            assert_eq!(body["code"], "agent_access_blocked", "{label} error code");
        }

        // 3. Blocked profile remains untouched and still blocked in store
        let still_blocked = store
            .get_profile(&blocked.id)
            .expect("get blocked")
            .expect("blocked exists");
        assert!(still_blocked.block_agent_access);
        assert_eq!(still_blocked.name, "Private Profile");
        assert_eq!(still_blocked.trashed_at, 0);

        // 4. POST /v1/profiles ignores block_agent_access=true
        let created_resp = client
            .post(format!("{base}/v1/profiles"))
            .header("Authorization", &auth)
            .json(&json!({ "name": "Agent Created", "block_agent_access": true }))
            .send()
            .await
            .expect("create via api");
        assert_eq!(created_resp.status(), 201);
        let created_json: Value = created_resp.json().await.expect("created json");
        let created_id = created_json["profile"]["id"].as_str().expect("id");
        let stored_created = store
            .get_profile(created_id)
            .expect("get created")
            .expect("created exists");
        assert!(
            !stored_created.block_agent_access,
            "agents must not create blocked profiles via Local API"
        );

        api.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_api_resolves_default_russian_name_conflict_and_credentials() {
        use crate::models::{CredentialCreateInput, RedactedString};

        let (dir, store, api, client, auth) = start_test_api("resolver-creds").await;
        let base = format!("http://127.0.0.1:{}", api.port());

        // 1. Before configuring default -> health/profiles report null, /default/status -> 404 default_profile_not_configured.
        let health0: Value = client
            .get(format!("{base}/v1/health"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(health0["default_agent_profile_id"].is_null());

        let missing_default = client
            .get(format!("{base}/v1/profiles/default/status"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_default.status(), 404);
        let missing_default_json: Value = missing_default.json().await.unwrap();
        assert_eq!(missing_default_json["code"], "default_profile_not_configured");

        // 2. Create Russian-named profile, set as default, verify /health, /profiles, /default, and percent-encoded Russian name.
        let ru_profile = store
            .create_profile(
                ProfileCreateInput {
                    name: "Профиль для агентов".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let other_profile = store
            .create_profile(
                ProfileCreateInput {
                    name: "Other Agent".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let blocked_profile = store
            .create_profile(
                ProfileCreateInput {
                    name: "Личный секрет".to_owned(),
                    block_agent_access: true,
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        store
            .set_default_agent_profile_id(Some(&ru_profile.id))
            .unwrap();

        let health1: Value = client
            .get(format!("{base}/v1/health"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health1["default_agent_profile_id"], ru_profile.id);

        let profiles1: Value = client
            .get(format!("{base}/v1/profiles"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(profiles1["default_agent_profile_id"], ru_profile.id);

        // Resolve by "default".
        let by_default: Value = client
            .get(format!("{base}/v1/profiles/default/status"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(by_default["profile_id"], ru_profile.id);
        assert_eq!(by_default["name"], "Профиль для агентов");

        // Resolve by percent-encoded Russian name (case-insensitive!).
        let encoded_ru = "%D0%BF%D1%80%D0%BE%D1%84%D0%B8%D0%BB%D1%8C%20%D0%B4%D0%BB%D1%8F%20%D0%B0%D0%B3%D0%B5%D0%BD%D1%82%D0%BE%D0%B2";
        let by_ru_name: Value = client
            .get(format!("{base}/v1/profiles/{encoded_ru}/status"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(by_ru_name["profile_id"], ru_profile.id);

        // Blocked profile resolved by Russian name -> 403 agent_access_blocked.
        let encoded_blocked = "%D0%9B%D0%B8%D1%87%D0%BD%D1%8B%D0%B9%20%D1%81%D0%B5%D0%BA%D1%80%D0%B5%D1%82";
        let blocked_by_name = client
            .get(format!("{base}/v1/profiles/{encoded_blocked}/status"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_by_name.status(), 403);
        let blocked_json: Value = blocked_by_name.json().await.unwrap();
        assert_eq!(blocked_json["code"], "agent_access_blocked");

        // 3. Duplicate profile names -> 409 Conflict with list of IDs.
        let dup1 = store
            .create_profile(
                ProfileCreateInput {
                    name: "Duplicate Name".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();
        let dup2 = store
            .create_profile(
                ProfileCreateInput {
                    name: "duplicate name".to_owned(),
                    ..ProfileCreateInput::default()
                },
                136,
                8,
            )
            .unwrap();

        let conflict_resp = client
            .get(format!("{base}/v1/profiles/Duplicate%20Name/status"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(conflict_resp.status(), 409);
        let conflict_json: Value = conflict_resp.json().await.unwrap();
        assert_eq!(conflict_json["code"], "ambiguous_profile_name");
        let ids: Vec<&str> = conflict_json["profile_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(ids.contains(&dup1.id.as_str()));
        assert!(ids.contains(&dup2.id.as_str()));

        // 4. Credentials endpoints: GET never leaks password, POST /fill enforces access/ownership/running.
        let cred = store
            .create_credential(
                &ru_profile.id,
                CredentialCreateInput {
                    label: "Suno".to_owned(),
                    origin_pattern: "suno.com".to_owned(),
                    username: "me@suno.com".to_owned(),
                    password: RedactedString::new("TOP_SECRET_CRED_PASS_42"),
                    notes: "Main".to_owned(),
                },
            )
            .unwrap();
        let blocked_cred = store
            .create_credential(
                &blocked_profile.id,
                CredentialCreateInput {
                    label: "Bank".to_owned(),
                    origin_pattern: "bank.example.com".to_owned(),
                    username: "owner".to_owned(),
                    password: RedactedString::new("BANK_PASS_99"),
                    notes: String::new(),
                },
            )
            .unwrap();

        // GET /v1/profiles/default/credentials returns summary WITHOUT password.
        let creds_resp = client
            .get(format!("{base}/v1/profiles/default/credentials"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(creds_resp.status(), 200);
        let creds_text = creds_resp.text().await.unwrap();
        assert!(!creds_text.contains("TOP_SECRET_CRED_PASS_42"));
        assert!(!creds_text.contains("\"password\""));
        let creds_json: Value = serde_json::from_str(&creds_text).unwrap();
        assert_eq!(creds_json["profile_id"], ru_profile.id);
        assert_eq!(creds_json["credentials"].as_array().unwrap().len(), 1);
        assert_eq!(creds_json["credentials"][0]["id"], cred.id);

        // GET credentials for blocked profile -> 403.
        let blocked_creds = client
            .get(format!("{base}/v1/profiles/{}/credentials", blocked_profile.id))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_creds.status(), 403);

        // POST /fill on blocked profile -> 403 agent_access_blocked.
        let fill_blocked = client
            .post(format!(
                "{base}/v1/profiles/{}/credentials/{}/fill",
                blocked_profile.id, blocked_cred.id
            ))
            .header("Authorization", &auth)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(fill_blocked.status(), 403);
        let fill_blocked_json: Value = fill_blocked.json().await.unwrap();
        assert_eq!(fill_blocked_json["code"], "agent_access_blocked");

        // POST /fill with credential belonging to a DIFFERENT profile -> 404.
        let fill_wrong_owner = client
            .post(format!(
                "{base}/v1/profiles/{}/credentials/{}/fill",
                other_profile.id, cred.id
            ))
            .header("Authorization", &auth)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(fill_wrong_owner.status(), 404);

        // POST /fill on stopped profile -> 409 profile_not_running.
        let fill_stopped = client
            .post(format!(
                "{base}/v1/profiles/default/credentials/{}/fill",
                cred.id
            ))
            .header("Authorization", &auth)
            .json(&json!({ "submit": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(fill_stopped.status(), 409);
        let fill_stopped_json: Value = fill_stopped.json().await.unwrap();
        assert_eq!(fill_stopped_json["code"], "profile_not_running");

        api.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_api_pacing_endpoints_enforce_no_weaken_and_notify_ui() {
        let dir = temp_data_dir("pacing-endpoints");
        let store = Arc::new(Store::open(&dir.join("db.sqlite")).unwrap());
        let launcher = Arc::new(Launcher::new(store.clone(), dir.clone()));
        let api = LocalApiHandle::start(store, launcher, dir.clone(), "0.1.0-test".to_owned())
            .await
            .unwrap();
        let mut changed_rx = api.subscribe_profiles_changed();

        let client = reqwest::Client::new();
        let base = format!("http://127.0.0.1:{}", api.port());
        let auth = format!("Bearer {}", api.nonce());

        // GET /v1/health includes pacing with Normal + suno.com -> Careful
        let health: Value = client
            .get(format!("{base}/v1/health"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["pacing"]["default_mode"], "normal");
        assert_eq!(health["pacing"]["domain_rules"][0]["domain"], "suno.com");
        assert_eq!(health["pacing"]["domain_rules"][0]["mode"], "careful");

        // GET /v1/pacing returns PacingConfig
        let pacing: PacingConfig = client
            .get(format!("{base}/v1/pacing"))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pacing, PacingConfig::default());

        // POST /v1/pacing/domain attempting to weaken suno.com -> 403 cannot_weaken_pacing_rule
        let weaken_resp = client
            .post(format!("{base}/v1/pacing/domain"))
            .header("Authorization", &auth)
            .json(&json!({ "domain": "https://SUNO.com/create", "mode": "fast" }))
            .send()
            .await
            .unwrap();
        assert_eq!(weaken_resp.status(), 403);
        let weaken_json: Value = weaken_resp.json().await.unwrap();
        assert_eq!(weaken_json["code"], "cannot_weaken_pacing_rule");

        // POST /v1/pacing/domain adding a new domain -> 200 OK + notify_profiles_changed
        let add_resp = client
            .post(format!("{base}/v1/pacing/domain"))
            .header("Authorization", &auth)
            .json(&json!({ "domain": "*.Instagram.com", "mode": "careful" }))
            .send()
            .await
            .unwrap();
        assert_eq!(add_resp.status(), 200);
        let updated: PacingConfig = add_resp.json().await.unwrap();
        assert!(updated
            .domain_rules
            .iter()
            .any(|r| r.domain == "instagram.com" && r.mode == PacingMode::Careful));
        tokio::time::timeout(Duration::from_secs(1), changed_rx.recv())
            .await
            .expect("profiles_changed notification")
            .expect("recv ok");

        api.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }
}
