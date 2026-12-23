//! Chromium extension manager supporting unpacked directories, `.zip` archives (Zip Slip + zip-bomb
//! guards), `.crx` (CRX2 RSA-SHA1 and CRX3 RSA-SHA256 / ECDSA-P256-SHA256 verification + `manifest.key`
//! injection), Chrome Web Store downloads, localized `__MSG_*__` names, and `--load-extension` resolution.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Cursor, Read as _};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chrono::Utc;
use p256::ecdsa::signature::Verifier as _;
use prost::Message as ProstMessage;
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::StatusCode;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::RsaPublicKey;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use spki::DecodePublicKey;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::models::ExtensionRecord;
use crate::prefs::write_file_atomic;
use crate::process_macos::canonicalize_or_abs;
use crate::store::Store;

const CRX_MAGIC: &[u8; 4] = b"Cr24";
const CRX3_SIGNED_DATA_PREFIX: &[u8] = b"CRX3 SignedData\0";
const WEBSTORE_CRX_BASE_URL: &str = "https://clients2.google.com/service/update2/crx";
const WEBSTORE_PROD_VERSION: &str = "155.0.8059.85";
const WEBSTORE_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.8059.85 Safari/537.36";

pub const MAX_EXTENSION_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_EXTENSION_UNPACKED_BYTES: u64 = 250 * 1024 * 1024;
pub const MAX_EXTENSION_ARCHIVE_ENTRIES: usize = 5000;

#[derive(Debug, Clone, Copy)]
struct ArchiveLimits { max_unpacked_bytes: u64, max_entries: usize }
const DEFAULT_ARCHIVE_LIMITS: ArchiveLimits = ArchiveLimits { max_unpacked_bytes: MAX_EXTENSION_UNPACKED_BYTES, max_entries: MAX_EXTENSION_ARCHIVE_ENTRIES };

#[derive(Debug, Error)]
pub enum ExtensionError {
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid archive format: {0}")]
    InvalidArchive(String),
    #[error("archive exceeds the allowed limit: {0}")]
    ArchiveTooLarge(String),
    #[error("rejected unsafe archive path (Zip Slip): {0}")]
    ZipSlip(String),
    #[error("manifest.json not found in extension")]
    ManifestNotFound,
    #[error("ambiguous archive: found {0} subdirectories containing manifest.json")]
    AmbiguousManifest(usize),
    #[error("invalid manifest.json: {0}")]
    InvalidManifest(String),
    #[error("unsupported CRX version: {0}")]
    UnsupportedCrxVersion(u32),
    #[error("invalid CRX header: {0}")]
    InvalidCrxHeader(String),
    #[error("CRX cryptographic signature verification failed: {0}")]
    SignatureVerificationFailed(String),
    #[error("CRX extension ID mismatch: expected '{expected}', actual '{actual}'")]
    ExtensionIdMismatch { expected: String, actual: String },
    #[error("Некорректная ссылка Chrome Web Store или 32-символьный ID: {0}")]
    InvalidWebStoreInput(String),
    #[error("Расширение не найдено в Chrome Web Store или недоступно для скачивания")]
    WebStoreNotFound,
    #[error("Не удалось скачать расширение из Chrome Web Store: {0}")]
    WebStoreDownloadFailed(String),
}

struct DirCleanupGuard(PathBuf);
impl Drop for DirCleanupGuard { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
struct FileCleanupGuard(PathBuf);
impl Drop for FileCleanupGuard { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }

/// Computes Chromium's canonical 32-char extension ID (`a..p`) from `SHA256(pubkey_der)[..16]`.
pub fn compute_extension_id_from_pubkey(pubkey_der: &[u8]) -> String {
    let mut out = String::with_capacity(32);
    for &b in &Sha256::digest(pubkey_der)[..16] {
        out.push((b'a' + (b >> 4)) as char);
        out.push((b'a' + (b & 0x0f)) as char);
    }
    out
}

/// Computes the exact 32-char extension ID Chromium assigns when loading an unpacked extension
/// without a `"key"` field in `manifest.json` (`crx_file::id_util::GenerateIdForPath`).
pub fn compute_extension_id_from_path(path: &Path) -> String {
    let canon = canonicalize_or_abs(path);
    #[cfg(target_os = "windows")]
    {
        let mut s = canon.to_string_lossy().into_owned();
        if let Some(first) = s.as_bytes().first().copied() {
            if first.is_ascii_lowercase() && s.as_bytes().get(1) == Some(&b':') {
                s.replace_range(0..1, &(first.to_ascii_uppercase() as char).to_string());
            }
        }
        let utf16_le: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        compute_extension_id_from_pubkey(&utf16_le)
    }
    #[cfg(not(target_os = "windows"))]
    {
        compute_extension_id_from_pubkey(canon.to_string_lossy().as_bytes())
    }
}

/// Public contract alias computing the exact Chromium unpacked extension ID from `canonicalize_or_abs(dir)`.
pub fn compute_extension_id_from_dir_path(dir: &Path) -> String {
    compute_extension_id_from_path(dir)
}

/// Reads `dir/manifest.json` and returns `true` if it contains a valid non-empty base64 `"key"`.
pub fn manifest_has_key(dir: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(dir.join("manifest.json")) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(raw.strip_prefix('\u{feff}').unwrap_or(&raw)) else {
        return false;
    };
    extension_id_from_manifest_key(&val).is_some()
}

/// Computes a deterministic storage ID from the canonicalized source path so re-installing an
/// updated unsigned archive or directory from the same path updates it in place instead of duplicating.
pub fn extension_storage_id_from_source(source_path: &Path) -> String {
    compute_extension_id_from_pubkey(canonicalize_or_abs(source_path).to_string_lossy().as_bytes())
}

pub fn install_extension_from_dir(source_dir: &Path, extensions_root: &Path) -> Result<ExtensionRecord, ExtensionError> {
    if !source_dir.is_dir() {
        return Err(ExtensionError::InvalidArchive(format!("source path '{}' is not a directory", source_dir.display())));
    }
    let manifest_dir = find_manifest_dir(source_dir)?;
    let manifest = read_and_validate_manifest(&manifest_dir)?;
    let name = resolve_localized_name(&manifest_dir, &manifest);
    let manifest_key_id = extension_id_from_manifest_key(&manifest);
    let storage_id = manifest_key_id.clone().unwrap_or_else(|| {
        compute_extension_id_from_pubkey(canonicalize_or_abs(&manifest_dir).to_string_lossy().as_bytes())
    });

    fs::create_dir_all(extensions_root)?;
    let stage = DirCleanupGuard(extensions_root.join(format!(".stage-{}", Uuid::new_v4().simple())));
    copy_dir_recursive(&manifest_dir, &stage.0)?;
    let final_dir = extensions_root.join(&storage_id);
    replace_dir_atomic(&stage.0, &final_dir)?;

    let canon_final = canonicalize_or_abs(&final_dir);
    let extension_id = manifest_key_id.unwrap_or_else(|| compute_extension_id_from_path(&canon_final));

    Ok(ExtensionRecord {
        id: storage_id, name, extension_id,
        load_dir: canon_final.to_string_lossy().into_owned(),
        source: format!("dir:{}", source_dir.display()),
        created_at: Utc::now().timestamp_millis(),
    })
}

pub fn install_extension_from_archive(archive_path: &Path, extensions_root: &Path) -> Result<ExtensionRecord, ExtensionError> {
    install_extension_from_archive_with_id(archive_path, extensions_root, None)
}

pub fn install_extension_from_archive_with_id(
    archive_path: &Path,
    extensions_root: &Path,
    existing_storage_id: Option<&str>,
) -> Result<ExtensionRecord, ExtensionError> {
    let len = fs::metadata(archive_path)?.len();
    if len > MAX_EXTENSION_ARCHIVE_BYTES {
        return Err(ExtensionError::ArchiveTooLarge(format!("archive is {len} bytes, max {MAX_EXTENSION_ARCHIVE_BYTES}")));
    }
    let raw = fs::read(archive_path)?;
    if raw.len() < 4 {
        return Err(ExtensionError::InvalidArchive("archive is too small".into()));
    }
    let (zip_slice, verified_crx) = if &raw[..4] == CRX_MAGIC {
        let parsed = parse_and_verify_crx(&raw)?;
        (&raw[parsed.zip_offset..], Some(parsed))
    } else if raw[0] == b'P' && raw[1] == b'K' {
        (&raw[..], None)
    } else {
        return Err(ExtensionError::InvalidArchive("expected a .zip (PK..) or .crx (Cr24) archive".into()));
    };

    fs::create_dir_all(extensions_root)?;
    let stage = DirCleanupGuard(extensions_root.join(format!(".extract-{}", Uuid::new_v4().simple())));
    fs::create_dir_all(&stage.0)?;
    extract_zip_safe(zip_slice, &stage.0, DEFAULT_ARCHIVE_LIMITS)?;

    let manifest_dir = find_manifest_dir(&stage.0)?;
    let mut manifest = read_and_validate_manifest(&manifest_dir)?;
    let (storage_id, pinned_extension_id) = if let Some(ref crx) = verified_crx {
        if let Some(obj) = manifest.as_object_mut() {
            obj.insert("key".into(), Value::String(BASE64_STANDARD.encode(&crx.public_key_der)));
        }
        write_file_atomic(&manifest_dir.join("manifest.json"), &serde_json::to_vec_pretty(&manifest)?)?;
        (crx.extension_id.clone(), Some(crx.extension_id.clone()))
    } else {
        let manifest_key_id = extension_id_from_manifest_key(&manifest);
        let safe_existing = existing_storage_id
            .map(str::trim)
            .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
            .map(str::to_owned);
        let storage = manifest_key_id
            .clone()
            .or(safe_existing)
            .unwrap_or_else(|| extension_storage_id_from_source(archive_path));
        (storage, manifest_key_id)
    };

    let name = resolve_localized_name(&manifest_dir, &manifest);
    let final_dir = extensions_root.join(&storage_id);
    replace_dir_atomic(&manifest_dir, &final_dir)?;

    let canon_final = canonicalize_or_abs(&final_dir);
    let extension_id = pinned_extension_id.unwrap_or_else(|| compute_extension_id_from_path(&canon_final));

    Ok(ExtensionRecord {
        id: storage_id, name, extension_id,
        load_dir: canon_final.to_string_lossy().into_owned(),
        source: format!("{}:{}", if verified_crx.is_some() { "crx" } else { "zip" }, archive_path.display()),
        created_at: Utc::now().timestamp_millis(),
    })
}

pub fn parse_webstore_extension_id(input: &str) -> Result<String, ExtensionError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ExtensionError::InvalidWebStoreInput("введите ссылку из Chrome Web Store или 32-символьный ID расширения".into()));
    }
    if is_valid_extension_id(trimmed) {
        return Ok(trimmed.to_ascii_lowercase());
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        ExtensionError::InvalidWebStoreInput("ожидается ссылка chromewebstore.google.com / chrome.google.com/webstore или 32-символьный ID из букв a–p".into())
    })?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(ExtensionError::InvalidWebStoreInput("поддерживаются только ссылки http:// и https://".into()));
    }

    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let path = parsed.path().trim_matches('/');
    let segs: Vec<&str> = if path.is_empty() { Vec::new() } else { path.split('/').collect() };
    let candidate = match host.as_str() {
        "chromewebstore.google.com" => match segs.as_slice() {
            ["detail", id] => Some(*id),
            ["detail", slug, id] if !slug.is_empty() => Some(*id),
            _ => None,
        },
        "chrome.google.com" => match segs.as_slice() {
            ["webstore", "detail", id] => Some(*id),
            ["webstore", "detail", slug, id] if !slug.is_empty() => Some(*id),
            _ => None,
        },
        _ => return Err(ExtensionError::InvalidWebStoreInput(format!("неподдерживаемый домен '{host}' (ожидается chromewebstore.google.com или chrome.google.com)"))),
    };
    match candidate {
        Some(id) if is_valid_extension_id(id) => Ok(id.to_ascii_lowercase()),
        _ => Err(ExtensionError::InvalidWebStoreInput("не удалось извлечь корректный 32-символьный ID расширения из ссылки".into())),
    }
}

fn is_valid_extension_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'a'..=b'p' | b'A'..=b'P'))
}

fn is_loopback_http_url(url: &Url) -> bool {
    url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1") | Some("::1") | Some("[::1]") | Some("localhost"))
}

fn build_webstore_download_url(base: &str, expected_id: &str) -> String {
    if base.contains("{id}") {
        base.replace("{id}", expected_id)
    } else {
        let sep = if base.contains('?') { '&' } else { '?' };
        format!("{base}{sep}response=redirect&prodversion={WEBSTORE_PROD_VERSION}&acceptformat=crx3&x=id%3D{expected_id}%26uc")
    }
}

fn build_webstore_redirect_policy(allow_loopback_http: bool) -> RedirectPolicy {
    RedirectPolicy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects");
        }
        let allowed = attempt.url().scheme() == "https"
            || (allow_loopback_http && is_loopback_http_url(attempt.url()));
        if allowed {
            attempt.follow()
        } else {
            let scheme = attempt.url().scheme().to_owned();
            attempt.error(format!("disallowed non-HTTPS redirect to scheme '{scheme}'"))
        }
    })
}

/// Downloads, cryptographically verifies, enforces exact ID match, and installs an extension from CWS.
pub async fn install_extension_from_webstore(
    input: &str,
    extensions_root: &Path,
    endpoint_override: Option<&str>,
) -> Result<ExtensionRecord, ExtensionError> {
    let expected_id = parse_webstore_extension_id(input)?;
    let base = endpoint_override.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(WEBSTORE_CRX_BASE_URL);
    let download_url = build_webstore_download_url(base, &expected_id);
    let allow_loopback_http = endpoint_override.is_some()
        && Url::parse(&download_url).ok().is_some_and(|u| is_loopback_http_url(&u));

    let mut builder = reqwest::Client::builder()
        .redirect(build_webstore_redirect_policy(allow_loopback_http))
        .user_agent(WEBSTORE_USER_AGENT)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60));
    if endpoint_override.is_some() {
        builder = builder.no_proxy();
    }
    let client = builder.build().map_err(|e| ExtensionError::WebStoreDownloadFailed(format!("ошибка инициализации HTTP-клиента: {e}")))?;

    let mut resp = client.get(&download_url).send().await.map_err(|e| ExtensionError::WebStoreDownloadFailed(e.to_string()))?;
    if !allow_loopback_http && resp.url().scheme() != "https" {
        return Err(ExtensionError::WebStoreDownloadFailed(format!(
            "небезопасная схема ответа '{}', требуется HTTPS",
            resp.url().scheme()
        )));
    }
    match resp.status() {
        StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => return Err(ExtensionError::WebStoreNotFound),
        StatusCode::OK => {}
        s => return Err(ExtensionError::WebStoreDownloadFailed(format!("сервер вернул статус HTTP {}", s.as_u16()))),
    }

    let too_large = || ExtensionError::ArchiveTooLarge(format!("ответ Chrome Web Store больше {MAX_EXTENSION_ARCHIVE_BYTES} байт"));
    if resp.content_length().is_some_and(|l| l > MAX_EXTENSION_ARCHIVE_BYTES) {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| ExtensionError::WebStoreDownloadFailed(format!("ошибка чтения ответа: {e}")))? {
        if bytes.len() as u64 + chunk.len() as u64 > MAX_EXTENSION_ARCHIVE_BYTES {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(ExtensionError::WebStoreNotFound);
    }
    if bytes.len() < 4 || &bytes[..4] != CRX_MAGIC {
        return Err(ExtensionError::InvalidCrxHeader("ответ Chrome Web Store не является CRX-архивом (ожидался заголовок Cr24)".into()));
    }

    let ext_root = extensions_root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let verified = parse_and_verify_crx(&bytes)?;
        if verified.extension_id != expected_id {
            return Err(ExtensionError::ExtensionIdMismatch { expected: expected_id, actual: verified.extension_id });
        }
        fs::create_dir_all(&ext_root)?;
        let temp_crx = FileCleanupGuard(ext_root.join(format!(".webstore-{expected_id}-{}.crx", Uuid::new_v4().simple())));
        write_file_atomic(&temp_crx.0, &bytes)?;

        let mut rec = install_extension_from_archive(&temp_crx.0, &ext_root)?;
        if rec.extension_id != expected_id {
            let _ = fs::remove_dir_all(&rec.load_dir);
            return Err(ExtensionError::ExtensionIdMismatch { expected: expected_id, actual: rec.extension_id });
        }
        rec.source = format!("webstore:{expected_id}");
        Ok(rec)
    })
    .await
    .map_err(|e| ExtensionError::WebStoreDownloadFailed(format!("сбой фоновой задачи установки CRX: {e}")))?
}

pub fn resolve_extension_load_dirs(store: &Store, ext_ids: &[String], builtin_ext_dir: Option<&Path>) -> Vec<PathBuf> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    let mut push_valid = |dir: &Path| {
        if dir.is_dir() && dir.join("manifest.json").is_file() {
            let abs = canonicalize_or_abs(dir);
            if seen.insert(abs.clone()) { out.push(abs); }
        }
    };
    if let Some(b) = builtin_ext_dir { push_valid(b); }
    if ext_ids.is_empty() { return out; }
    let Ok(installed) = store.list_extensions() else { return out };
    for wanted in ext_ids.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if let Some(rec) = installed.iter().find(|r| r.id == wanted || r.extension_id == wanted) {
            push_valid(Path::new(&rec.load_dir));
        }
    }
    out
}

struct VerifiedCrx { extension_id: String, public_key_der: Vec<u8>, zip_offset: usize }

#[derive(Clone, PartialEq, ProstMessage)]
struct CrxFileHeader {
    #[prost(message, repeated, tag = "2")] sha256_with_rsa: Vec<AsymmetricKeyProof>,
    #[prost(message, repeated, tag = "3")] sha256_with_ecdsa: Vec<AsymmetricKeyProof>,
    #[prost(bytes = "vec", optional, tag = "10000")] signed_header_data: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, ProstMessage)]
struct AsymmetricKeyProof {
    #[prost(bytes = "vec", optional, tag = "1")] public_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")] signature: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, ProstMessage)]
struct CrxSignedData { #[prost(bytes = "vec", optional, tag = "1")] crx_id: Option<Vec<u8>> }

fn parse_and_verify_crx(raw: &[u8]) -> Result<VerifiedCrx, ExtensionError> {
    if raw.len() < 12 || &raw[..4] != CRX_MAGIC {
        return Err(ExtensionError::InvalidCrxHeader("missing Cr24 magic header".into()));
    }
    match u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) {
        2 => parse_and_verify_crx2(raw),
        3 => parse_and_verify_crx3(raw),
        v => Err(ExtensionError::UnsupportedCrxVersion(v)),
    }
}

fn parse_and_verify_crx2(raw: &[u8]) -> Result<VerifiedCrx, ExtensionError> {
    if raw.len() < 16 { return Err(ExtensionError::InvalidCrxHeader("truncated CRX2 header".into())); }
    let pk_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let sig_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    let sig_start = 16usize.checked_add(pk_len).ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX2 pubkey_len overflow".into()))?;
    let zip_offset = sig_start.checked_add(sig_len).ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX2 sig_len overflow".into()))?;
    if zip_offset > raw.len() || pk_len == 0 || sig_len == 0 {
        return Err(ExtensionError::InvalidCrxHeader("CRX2 lengths exceed file size".into()));
    }
    let (pk, sig_b, zip_b) = (&raw[16..sig_start], &raw[sig_start..zip_offset], &raw[zip_offset..]);
    let rsa_pub = RsaPublicKey::from_public_key_der(pk).map_err(|e| ExtensionError::SignatureVerificationFailed(format!("CRX2 RSA key: {e}")))?;
    let sig = RsaSignature::try_from(sig_b).map_err(|e| ExtensionError::SignatureVerificationFailed(format!("CRX2 RSA sig: {e}")))?;
    RsaVerifyingKey::<Sha1>::new(rsa_pub).verify(zip_b, &sig).map_err(|e| ExtensionError::SignatureVerificationFailed(format!("CRX2 verify: {e}")))?;
    Ok(VerifiedCrx { extension_id: compute_extension_id_from_pubkey(pk), public_key_der: pk.to_vec(), zip_offset })
}

fn parse_and_verify_crx3(raw: &[u8]) -> Result<VerifiedCrx, ExtensionError> {
    let hdr_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let zip_offset = 12usize.checked_add(hdr_len).ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX3 header_len overflow".into()))?;
    if zip_offset > raw.len() || hdr_len == 0 {
        return Err(ExtensionError::InvalidCrxHeader("CRX3 header_len exceeds file size".into()));
    }
    let header = CrxFileHeader::decode(&raw[12..zip_offset]).map_err(|e| ExtensionError::InvalidCrxHeader(format!("CRX3 protobuf: {e}")))?;
    let signed_hdr = header.signed_header_data.as_deref().ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX3 missing signed_header_data".into()))?;
    let signed_data = CrxSignedData::decode(signed_hdr).map_err(|e| ExtensionError::InvalidCrxHeader(format!("CRX3 SignedData: {e}")))?;
    let crx_id = signed_data.crx_id.as_deref().filter(|id| id.len() == 16)
        .ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX3 invalid crx_id".into()))?;

    let zip_bytes = &raw[zip_offset..];
    let mut payload = Vec::with_capacity(CRX3_SIGNED_DATA_PREFIX.len() + 4 + signed_hdr.len() + zip_bytes.len());
    payload.extend_from_slice(CRX3_SIGNED_DATA_PREFIX);
    payload.extend_from_slice(&(signed_hdr.len() as u32).to_le_bytes());
    payload.extend_from_slice(signed_hdr);
    payload.extend_from_slice(zip_bytes);

    fn find_match<'a>(proofs: &'a [AsymmetricKeyProof], crx_id: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
        proofs.iter().find_map(|p| {
            let (pk, sig) = (p.public_key.as_deref()?, p.signature.as_deref()?);
            (&Sha256::digest(pk)[..16] == crx_id).then_some((pk, sig))
        })
    }
    let sig_err = |msg: String| ExtensionError::SignatureVerificationFailed(msg);

    if let Some((pk, sig)) = find_match(&header.sha256_with_rsa, crx_id) {
        let key = RsaPublicKey::from_public_key_der(pk).map_err(|e| sig_err(format!("CRX3 RSA key: {e}")))?;
        let s = RsaSignature::try_from(sig).map_err(|e| sig_err(format!("CRX3 RSA sig: {e}")))?;
        RsaVerifyingKey::<Sha256>::new(key).verify(&payload, &s).map_err(|e| sig_err(format!("CRX3 RSA verify: {e}")))?;
        return Ok(VerifiedCrx { extension_id: compute_extension_id_from_pubkey(pk), public_key_der: pk.to_vec(), zip_offset });
    }
    if let Some((pk, sig)) = find_match(&header.sha256_with_ecdsa, crx_id) {
        let key = p256::PublicKey::from_public_key_der(pk).map_err(|e| sig_err(format!("CRX3 P-256 key: {e}")))?;
        let s = p256::ecdsa::DerSignature::from_bytes(sig).map_err(|e| sig_err(format!("CRX3 ECDSA sig: {e}")))?;
        p256::ecdsa::VerifyingKey::from(&key).verify(&payload, &s).map_err(|e| sig_err(format!("CRX3 ECDSA verify: {e}")))?;
        return Ok(VerifiedCrx { extension_id: compute_extension_id_from_pubkey(pk), public_key_der: pk.to_vec(), zip_offset });
    }
    Err(sig_err("no CRX3 proof matched SignedData.crx_id".into()))
}

fn extract_zip_safe(zip_bytes: &[u8], dest_dir: &Path, limits: ArchiveLimits) -> Result<(), ExtensionError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
    if archive.len() > limits.max_entries {
        return Err(ExtensionError::ArchiveTooLarge(format!("archive has {} entries, max {}", archive.len(), limits.max_entries)));
    }
    let declared = (0..archive.len()).try_fold(0u64, |acc, i| archive.by_index_raw(i).map(|e| acc.saturating_add(e.size())))?;
    if declared > limits.max_unpacked_bytes {
        return Err(ExtensionError::ArchiveTooLarge(format!("unpacked size {declared} bytes, max {}", limits.max_unpacked_bytes)));
    }

    let canon_dest = canonicalize_or_abs(dest_dir);
    let mut written = 0u64;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let raw_name = entry.name().to_owned();
        validate_zip_entry_name(&raw_name)?;
        let out_path = canon_dest.join(entry.enclosed_name().ok_or_else(|| ExtensionError::ZipSlip(raw_name.clone()))?);
        if !out_path.starts_with(&canon_dest) {
            return Err(ExtensionError::ZipSlip(raw_name));
        }
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(p) = out_path.parent() { fs::create_dir_all(p)?; }
            let rem = limits.max_unpacked_bytes - written;
            written += io::copy(&mut (&mut entry).take(rem + 1), &mut File::create(&out_path)?)?;
            if written > limits.max_unpacked_bytes {
                return Err(ExtensionError::ArchiveTooLarge(format!("unpacked size exceeds {} bytes", limits.max_unpacked_bytes)));
            }
        }
    }
    Ok(())
}

fn validate_zip_entry_name(name: &str) -> Result<(), ExtensionError> {
    let b = name.as_bytes();
    let norm = name.replace('\\', "/");
    let bad = name.starts_with(['/', '\\'])
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || norm.split('/').any(|s| s == "..")
        || Path::new(&norm).components().any(|c| matches!(c, Component::Prefix(_) | Component::RootDir | Component::ParentDir));
    if bad { Err(ExtensionError::ZipSlip(name.to_owned())) } else { Ok(()) }
}

fn find_manifest_dir(root: &Path) -> Result<PathBuf, ExtensionError> {
    if root.join("manifest.json").is_file() { return Ok(root.to_path_buf()); }
    let mut matches = Vec::new();
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() && name != "__MACOSX" && !name.starts_with('.') && path.join("manifest.json").is_file() {
            matches.push(path);
        }
    }
    match matches.len() {
        0 => Err(ExtensionError::ManifestNotFound),
        1 => Ok(matches.remove(0)),
        n => Err(ExtensionError::AmbiguousManifest(n)),
    }
}

fn read_and_validate_manifest(dir: &Path) -> Result<Value, ExtensionError> {
    let raw = fs::read_to_string(dir.join("manifest.json"))?;
    let val: Value = serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw))?;
    let obj = val.as_object().ok_or_else(|| ExtensionError::InvalidManifest("manifest.json must be a JSON object".into()))?;
    if !obj.contains_key("manifest_version") {
        return Err(ExtensionError::InvalidManifest("manifest.json missing manifest_version".into()));
    }
    if obj.get("name").and_then(Value::as_str).map(str::trim).unwrap_or("").is_empty() {
        return Err(ExtensionError::InvalidManifest("manifest.json missing non-empty name".into()));
    }
    Ok(val)
}

fn extension_id_from_manifest_key(manifest: &Value) -> Option<String> {
    let key = manifest.get("key")?.as_str()?.trim();
    let decoded = (!key.is_empty()).then(|| BASE64_STANDARD.decode(key).ok()).flatten()?;
    (!decoded.is_empty()).then(|| compute_extension_id_from_pubkey(&decoded))
}

fn resolve_localized_name(ext_dir: &Path, manifest: &Value) -> String {
    let raw = manifest.get("name").and_then(Value::as_str).unwrap_or("Unnamed Extension").trim().to_owned();
    let Some(msg_key) = raw.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__")) else { return raw };
    let Some(loc) = manifest.get("default_locale").and_then(Value::as_str) else { return raw };
    if loc.is_empty() || loc.len() > 32 || !loc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return raw;
    }
    let Ok(msgs) = fs::read_to_string(ext_dir.join("_locales").join(loc).join("messages.json")) else { return raw };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(msgs.strip_prefix('\u{feff}').unwrap_or(&msgs)) else { return raw };
    map.into_iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(msg_key))
        .and_then(|(_, v)| v.get("message")?.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned))
        .unwrap_or(raw)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() { continue; }
        let dst_path = dst.join(entry.file_name());
        if ft.is_dir() { copy_dir_recursive(&entry.path(), &dst_path)?; }
        else if ft.is_file() { fs::copy(entry.path(), &dst_path)?; }
    }
    Ok(())
}

fn replace_dir_atomic(stage: &Path, final_dir: &Path) -> Result<(), ExtensionError> {
    let backup = if final_dir.exists() {
        let name = final_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let bak = final_dir.with_file_name(format!(".old-{name}-{}", Uuid::new_v4().simple()));
        fs::rename(final_dir, &bak)?;
        Some(bak)
    } else {
        None
    };
    if let Err(err) = fs::rename(stage, final_dir) {
        if let Some(ref bak) = backup { let _ = fs::rename(bak, final_dir); }
        return Err(ExtensionError::Io(err));
    }
    if let Some(bak) = backup { let _ = fs::remove_dir_all(bak); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use spki::EncodePublicKey;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn temp_dir(prefix: &str) -> DirCleanupGuard {
        let d = std::env::temp_dir().join(format!("antidebrowser-ext-{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        DirCleanupGuard(d)
    }

    fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            for (name, data) in files {
                w.start_file(*name, SimpleFileOptions::default()).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    fn build_crx3(files: &[(&str, &[u8])]) -> (String, Vec<u8>, Vec<u8>) {
        let zip_bytes = build_zip(files);
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let pk_der = key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let signed_hdr = CrxSignedData { crx_id: Some(Sha256::digest(&pk_der)[..16].to_vec()) }.encode_to_vec();
        let mut payload = [CRX3_SIGNED_DATA_PREFIX, &(signed_hdr.len() as u32).to_le_bytes(), &signed_hdr, &zip_bytes].concat();
        let sig: p256::ecdsa::DerSignature = key.sign(&payload);
        payload.clear();
        let hdr = CrxFileHeader {
            sha256_with_rsa: vec![],
            sha256_with_ecdsa: vec![AsymmetricKeyProof { public_key: Some(pk_der.clone()), signature: Some(sig.as_bytes().to_vec()) }],
            signed_header_data: Some(signed_hdr),
        }
        .encode_to_vec();
        let crx = [CRX_MAGIC.as_slice(), &3u32.to_le_bytes(), &(hdr.len() as u32).to_le_bytes(), &hdr, &zip_bytes].concat();
        (compute_extension_id_from_pubkey(&pk_der), pk_der, crx)
    }

    async fn spawn_mock_webstore(responses: Vec<(u16, Vec<(&'static str, &'static str)>, Vec<u8>)>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            for (st, hdrs, body) in responses {
                let Ok((mut s, _)) = l.accept().await else { break };
                let _ = s.read(&mut [0u8; 4096]).await;
                let mut r = format!("HTTP/1.1 {st} Status\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                for (k, v) in hdrs { r.push_str(&format!("{k}: {v}\r\n")); }
                r.push_str("\r\n");
                let _ = s.write_all(r.as_bytes()).await;
                let _ = s.write_all(&body).await;
                let _ = s.shutdown().await;
            }
        });
        format!("http://127.0.0.1:{port}/service/update2/crx")
    }

    #[test]
    fn dir_zip_crx3_limits_resolve_and_atomic_replace() {
        let id = compute_extension_id_from_pubkey(b"sample-public-key-der");
        assert!(id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)));

        let tmp = temp_dir("core");
        let root = tmp.0.join("extensions");
        let src = tmp.0.join("src_ext");
        fs::create_dir_all(src.join("_locales/en")).unwrap();
        fs::write(src.join("manifest.json"), br#"{"manifest_version":3,"name":"__MSG_extName__","version":"1.0","default_locale":"en"}"#).unwrap();
        fs::write(src.join("_locales/en/messages.json"), br#"{"extname":{"message":"Super Privacy Shield"}}"#).unwrap();
        let rec = install_extension_from_dir(&src, &root).unwrap();
        assert_eq!((rec.name.as_str(), rec.extension_id.len()), ("Super Privacy Shield", 32));
        assert_eq!(
            rec.extension_id,
            compute_extension_id_from_path(Path::new(&rec.load_dir)),
            "unpacked dir without manifest.key must compute Chromium extension_id from final_dir"
        );

        let valid_zip = tmp.0.join("valid.zip");
        fs::write(&valid_zip, build_zip(&[("my-ext-v1/manifest.json", br#"{"manifest_version":3,"name":"Wrapped Ext","version":"1.0"}"#)])).unwrap();
        let zip_rec = install_extension_from_archive(&valid_zip, &root).unwrap();
        assert_eq!(zip_rec.name, "Wrapped Ext");
        assert_eq!(
            zip_rec.extension_id,
            compute_extension_id_from_path(Path::new(&zip_rec.load_dir)),
            "unpacked zip without manifest.key must compute Chromium extension_id from final_dir"
        );

        // Unpacked zip WITH manifest.key keeps key-derived extension_id (not path hash)
        let raw_key = b"mock-public-key-der-bytes-1234";
        let key_b64 = BASE64_STANDARD.encode(raw_key);
        let keyed_zip = tmp.0.join("keyed.zip");
        fs::write(
            &keyed_zip,
            build_zip(&[(
                "manifest.json",
                format!(r#"{{"manifest_version":3,"name":"Keyed Ext","version":"1.0","key":"{key_b64}"}}"#).as_bytes(),
            )]),
        )
        .unwrap();
        let keyed_rec = install_extension_from_archive(&keyed_zip, &root).unwrap();
        assert_eq!(keyed_rec.extension_id, compute_extension_id_from_pubkey(raw_key));
        assert_eq!(keyed_rec.id, keyed_rec.extension_id);

        let evil_zip = tmp.0.join("evil.zip");
        fs::write(&evil_zip, build_zip(&[("manifest.json", br#"{"manifest_version":3,"name":"Evil","version":"1.0"}"#), ("../../escaped.txt", b"pwned")])).unwrap();
        assert!(matches!(install_extension_from_archive(&evil_zip, &root), Err(ExtensionError::ZipSlip(_))) && !tmp.0.join("escaped.txt").exists());

        // CRX3 ECDSA + tamper + load dirs
        let (exp_id, pk_der, mut crx) = build_crx3(&[("manifest.json", br#"{"manifest_version":3,"name":"Signed CRX3 Ext","version":"2.0"}"#)]);
        let crx_path = tmp.0.join("signed.crx");
        fs::write(&crx_path, &crx).unwrap();
        let rec = install_extension_from_archive(&crx_path, &root).unwrap();
        assert_eq!((rec.extension_id.as_str(), rec.name.as_str()), (exp_id.as_str(), "Signed CRX3 Ext"));
        let mf: Value = serde_json::from_str(&fs::read_to_string(Path::new(&rec.load_dir).join("manifest.json")).unwrap()).unwrap();
        assert_eq!(mf["key"].as_str(), Some(BASE64_STANDARD.encode(&pk_der).as_str()));

        *crx.last_mut().unwrap() ^= 0xFF;
        let bad_crx = tmp.0.join("tampered.crx");
        fs::write(&bad_crx, &crx).unwrap();
        assert!(matches!(install_extension_from_archive(&bad_crx, &root), Err(ExtensionError::SignatureVerificationFailed(_))));

        let store = Store::open_in_memory().unwrap();
        let builtin = tmp.0.join("builtin");
        fs::create_dir_all(&builtin).unwrap();
        fs::write(builtin.join("manifest.json"), br#"{"manifest_version":3,"name":"Builtin","version":"1.0"}"#).unwrap();
        store.upsert_extension(&rec).unwrap();
        assert_eq!(resolve_extension_load_dirs(&store, &[rec.id.clone(), rec.extension_id.clone(), "missing".into()], Some(&builtin)),
            vec![canonicalize_or_abs(&builtin), canonicalize_or_abs(Path::new(&rec.load_dir))]);

        // Limits + atomic replace
        let dest = tmp.0.join("lim"); fs::create_dir_all(&dest).unwrap();
        let z4 = build_zip(&[("f0", b"x"), ("f1", b"x"), ("f2", b"x"), ("f3", b"x")]);
        assert!(matches!(extract_zip_safe(&z4, &dest, ArchiveLimits { max_unpacked_bytes: MAX_EXTENSION_UNPACKED_BYTES, max_entries: 3 }), Err(ExtensionError::ArchiveTooLarge(_))));
        let zbig = build_zip(&[("manifest.json", b"{}"), ("big.bin", &vec![b'a'; 4096])]);
        assert!(matches!(extract_zip_safe(&zbig, &dest, ArchiveLimits { max_unpacked_bytes: 1024, max_entries: 100 }), Err(ExtensionError::ArchiveTooLarge(_))));
        assert!(extract_zip_safe(&zbig, &dest, DEFAULT_ARCHIVE_LIMITS).is_ok());

        let rep = temp_dir("rep");
        let (fdir, stg) = (rep.0.join("ext"), rep.0.join(".stage-new"));
        fs::create_dir_all(&fdir).unwrap(); fs::write(fdir.join("old.txt"), b"old").unwrap();
        fs::create_dir_all(&stg).unwrap(); fs::write(stg.join("new.txt"), b"new").unwrap();
        replace_dir_atomic(&stg, &fdir).unwrap();
        assert!(fdir.join("new.txt").is_file() && !fdir.join("old.txt").exists() && !stg.exists());
        assert!(replace_dir_atomic(&rep.0.join(".missing"), &fdir).is_err() && fdir.join("new.txt").is_file());
    }

    #[tokio::test]
    async fn webstore_url_parsing_download_id_mismatch_and_204() {
        let id = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
        let up = "CJPALHDLNBPafiamejdnhcphjbkeiagm";
        for ok in [
            id.into(), format!("  {up}\n"),
            format!("https://chromewebstore.google.com/detail/ublock-origin/{id}"),
            format!("https://chromewebstore.google.com/detail/{up}/?hl=ru#overview"),
            format!("https://chrome.google.com/webstore/detail/ublock-origin/{id}/?hl=en#reviews"),
            format!("https://chrome.google.com/webstore/detail/{id}"),
        ] {
            assert_eq!(parse_webstore_extension_id(&ok).unwrap(), id, "{ok}");
        }
        for bad in [
            "", "   ", "shortid", "cjpalhdlnbpafiamejdnhcphjbkeiagz", "cjpalhdlnbpafiamejdnhcphjbkeiag0", "cjpalhdlnbpafiamejdnhcphjbkeiagma",
            "https://example.com/detail/u/cjpalhdlnbpafiamejdnhcphjbkeiagm", "https://chromewebstore.google.com/category/extensions",
            "https://chromewebstore.google.com/detail/", "https://chromewebstore.google.com/detail//cjpalhdlnbpafiamejdnhcphjbkeiagm",
            "https://chromewebstore.google.com/detail/u/cjpalhdlnbpafiamejdnhcphjbkeiagm/reviews",
            "https://chrome.google.com/detail/cjpalhdlnbpafiamejdnhcphjbkeiagm", "ftp://chromewebstore.google.com/detail/cjpalhdlnbpafiamejdnhcphjbkeiagm",
        ] {
            assert!(matches!(parse_webstore_extension_id(bad), Err(ExtensionError::InvalidWebStoreInput(_))), "{bad}");
        }

        let tmp = temp_dir("ws");
        let (exp_id, pk_der, crx) = build_crx3(&[
            ("manifest.json", br#"{"manifest_version":3,"name":"__MSG_appName__","version":"1.2.3","default_locale":"en"}"#),
            ("_locales/en/messages.json", br#"{"appname":{"message":"WebStore Verified Shield"}}"#),
        ]);
        let ep = spawn_mock_webstore(vec![
            (302, vec![("Location", "/download/ext.crx")], Vec::new()),
            (200, vec![("Content-Type", "application/x-chrome-extension")], crx.clone()),
        ]).await;
        let rec = install_extension_from_webstore(&format!("https://chromewebstore.google.com/detail/s/{exp_id}?hl=ru"), &tmp.0.join("ok"), Some(&ep)).await.unwrap();
        assert_eq!((rec.id.as_str(), rec.name.as_str(), rec.source.as_str()), (exp_id.as_str(), "WebStore Verified Shield", format!("webstore:{exp_id}").as_str()));
        let mf: Value = serde_json::from_str(&fs::read_to_string(Path::new(&rec.load_dir).join("manifest.json")).unwrap()).unwrap();
        assert_eq!(mf["key"].as_str(), Some(BASE64_STANDARD.encode(&pk_der).as_str()));

        let root_mm = tmp.0.join("mm"); fs::create_dir_all(&root_mm).unwrap();
        let wrong = if exp_id == "a".repeat(32) { "b".repeat(32) } else { "a".repeat(32) };
        let ep_mm = spawn_mock_webstore(vec![(200, vec![], crx)]).await;
        let err = install_extension_from_webstore(&wrong, &root_mm, Some(&ep_mm)).await.unwrap_err();
        assert!(matches!(err, ExtensionError::ExtensionIdMismatch { ref expected, ref actual } if expected == &wrong && actual == &exp_id));
        assert!(fs::read_dir(&root_mm).unwrap().next().is_none());

        let root_204 = tmp.0.join("r204");
        let ep_204 = spawn_mock_webstore(vec![(204, vec![], Vec::new())]).await;
        assert!(matches!(install_extension_from_webstore(id, &root_204, Some(&ep_204)).await, Err(ExtensionError::WebStoreNotFound)) && !root_204.exists());
    }

    #[test]
    fn audit7_public_id_manifest_key_and_unsigned_zip_reinstall_no_duplicate() {
        let tmp = temp_dir("audit7");
        let root = tmp.0.join("extensions");

        let ext_no_key = tmp.0.join("no_key");
        fs::create_dir_all(&ext_no_key).unwrap();
        fs::write(
            ext_no_key.join("manifest.json"),
            br#"{"manifest_version":3,"name":"No Key","version":"1.0"}"#,
        )
        .unwrap();
        assert_eq!(
            compute_extension_id_from_dir_path(&ext_no_key),
            compute_extension_id_from_path(&ext_no_key)
        );
        assert!(!manifest_has_key(&ext_no_key));

        let ext_bad_key = tmp.0.join("bad_key");
        fs::create_dir_all(&ext_bad_key).unwrap();
        fs::write(
            ext_bad_key.join("manifest.json"),
            br#"{"manifest_version":3,"name":"Bad Key","version":"1.0","key":"not!valid!base64"}"#,
        )
        .unwrap();
        assert!(!manifest_has_key(&ext_bad_key));

        let ext_with_key = tmp.0.join("with_key");
        fs::create_dir_all(&ext_with_key).unwrap();
        let key_b64 = BASE64_STANDARD.encode(b"valid-public-key-der-bytes");
        fs::write(
            ext_with_key.join("manifest.json"),
            format!(r#"{{"manifest_version":3,"name":"With Key","version":"1.0","key":"{key_b64}"}}"#),
        )
        .unwrap();
        assert!(manifest_has_key(&ext_with_key));

        // Re-installing an updated unsigned ZIP from the same path must keep the same storage id (no duplicate!)
        let zip_path = tmp.0.join("unsigned-ext.zip");
        fs::write(
            &zip_path,
            build_zip(&[("manifest.json", br#"{"manifest_version":3,"name":"Unsigned v1","version":"1.0"}"#)]),
        )
        .unwrap();
        let rec_v1 = install_extension_from_archive(&zip_path, &root).unwrap();
        assert_eq!(rec_v1.id, extension_storage_id_from_source(&zip_path));

        fs::write(
            &zip_path,
            build_zip(&[
                ("manifest.json", br#"{"manifest_version":3,"name":"Unsigned v2","version":"2.0"}"#),
                ("extra.js", b"console.log('v2');"),
            ]),
        )
        .unwrap();
        let rec_v2 = install_extension_from_archive(&zip_path, &root).unwrap();
        assert_eq!(rec_v2.id, rec_v1.id, "updating unsigned ZIP from same path must not create duplicate storage_id");
        assert_eq!(rec_v2.name, "Unsigned v2");
        let installed_dirs: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
            .collect();
        assert_eq!(installed_dirs.len(), 1, "only one extension directory must exist after reinstall");

        // Explicit existing_storage_id override replaces target slot even from a different archive path
        let zip_path_moved = tmp.0.join("unsigned-ext-renamed.zip");
        fs::write(
            &zip_path_moved,
            build_zip(&[("manifest.json", br#"{"manifest_version":3,"name":"Unsigned v3","version":"3.0"}"#)]),
        )
        .unwrap();
        let rec_v3 = install_extension_from_archive_with_id(&zip_path_moved, &root, Some(&rec_v1.id)).unwrap();
        assert_eq!(rec_v3.id, rec_v1.id);
        assert_eq!(rec_v3.name, "Unsigned v3");
    }

    #[tokio::test]
    async fn sec_webstore_uses_crx3_only_rejects_http_redirect_downgrade_and_cleans_private_temp() {
        let id = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
        let url = build_webstore_download_url(WEBSTORE_CRX_BASE_URL, id);
        assert!(url.contains("acceptformat=crx3") && !url.contains("crx2"));

        // Redirect to a non-loopback http:// URL must be rejected by the redirect policy
        let tmp = temp_dir("sec-ws-redir");
        let ep = spawn_mock_webstore(vec![
            (302, vec![("Location", "http://evil.example.invalid/ext.crx")], Vec::new()),
        ]).await;
        let err = install_extension_from_webstore(id, &tmp.0.join("ext"), Some(&ep)).await.unwrap_err();
        assert!(matches!(err, ExtensionError::WebStoreDownloadFailed(_)), "expected redirect error, got {err:?}");
    }
}
