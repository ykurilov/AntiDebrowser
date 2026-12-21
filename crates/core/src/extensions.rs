//! Chromium extension manager supporting unpacked directories, `.zip` archives
//! (with Zip Slip protection), `.crx` (CRX2 RSA-SHA1 and CRX3 RSA-SHA256 / ECDSA-P256-SHA256
//! cryptographic signature verification + `manifest.key` injection), localized `__MSG_*__` names,
//! and ordered `--load-extension` resolution.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Cursor};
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
/// Hard cap for a `.zip`/`.crx` archive on disk or a Chrome Web Store response body.
pub const MAX_EXTENSION_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;
/// Hard cap for the total uncompressed size of all archive entries (zip-bomb guard).
pub const MAX_EXTENSION_UNPACKED_BYTES: u64 = 250 * 1024 * 1024;
/// Hard cap for the number of entries in an extension archive.
pub const MAX_EXTENSION_ARCHIVE_ENTRIES: usize = 5000;

#[derive(Debug, Clone, Copy)]
struct ArchiveLimits {
    max_unpacked_bytes: u64,
    max_entries: usize,
}

const DEFAULT_ARCHIVE_LIMITS: ArchiveLimits = ArchiveLimits {
    max_unpacked_bytes: MAX_EXTENSION_UNPACKED_BYTES,
    max_entries: MAX_EXTENSION_ARCHIVE_ENTRIES,
};

const WEBSTORE_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.8059.85 Safari/537.36";

/// Errors returned while validating, verifying, or installing Chromium extensions.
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

/// Computes Chromium's canonical 32-character extension ID (`a..p` alphabet)
/// from the first 16 bytes of `SHA256(public_key_der)`.
pub fn compute_extension_id_from_pubkey(pubkey_der: &[u8]) -> String {
    let digest = Sha256::digest(pubkey_der);
    let mut out = String::with_capacity(32);
    for &b in &digest[..16] {
        out.push((b'a' + (b >> 4)) as char);
        out.push((b'a' + (b & 0x0f)) as char);
    }
    out
}

/// Installs an unpacked Chromium extension from `source_dir` into `extensions_root`.
///
/// Validates `manifest.json`, resolves localized `__MSG_*__` names, copies files atomically
/// into `<extensions_root>/<extension_id>/`, and returns the resulting [`ExtensionRecord`].
pub fn install_extension_from_dir(
    source_dir: &Path,
    extensions_root: &Path,
) -> Result<ExtensionRecord, ExtensionError> {
    if !source_dir.is_dir() {
        return Err(ExtensionError::InvalidArchive(format!(
            "source path '{}' is not a directory",
            source_dir.display()
        )));
    }

    let manifest_dir = find_manifest_dir(source_dir)?;
    let manifest = read_and_validate_manifest(&manifest_dir)?;
    let ext_name = resolve_localized_name(&manifest_dir, &manifest);

    let extension_id = extension_id_from_manifest_key(&manifest).unwrap_or_else(|| {
        let seed_path = canonicalize_or_abs(&manifest_dir);
        compute_extension_id_from_pubkey(seed_path.to_string_lossy().as_bytes())
    });

    fs::create_dir_all(extensions_root)?;
    let stage_dir = extensions_root.join(format!(".stage-{}", Uuid::new_v4().simple()));
    if let Err(err) = copy_dir_recursive(&manifest_dir, &stage_dir) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(ExtensionError::Io(err));
    }

    let final_dir = extensions_root.join(&extension_id);
    replace_dir_atomic(&stage_dir, &final_dir)?;

    let abs_load_dir = canonicalize_or_abs(&final_dir);
    Ok(ExtensionRecord {
        id: extension_id.clone(),
        name: ext_name,
        extension_id,
        load_dir: abs_load_dir.to_string_lossy().into_owned(),
        source: format!("dir:{}", source_dir.display()),
        created_at: Utc::now().timestamp_millis(),
    })
}

/// Installs a Chromium extension from a `.zip`, `.crx` (CRX2 or CRX3) archive into `extensions_root`.
///
/// - Protects against Zip Slip (`..`, absolute paths, drive prefixes).
/// - Supports flat archives and single-wrapper-directory archives.
/// - For CRX2/CRX3: cryptographically verifies the signature, derives the stable 32-char ID
///   from the public key, and injects `"key": base64(pubkey)` into `manifest.json`.
pub fn install_extension_from_archive(
    archive_path: &Path,
    extensions_root: &Path,
) -> Result<ExtensionRecord, ExtensionError> {
    let archive_len = fs::metadata(archive_path)?.len();
    if archive_len > MAX_EXTENSION_ARCHIVE_BYTES {
        return Err(ExtensionError::ArchiveTooLarge(format!(
            "archive is {archive_len} bytes, max {MAX_EXTENSION_ARCHIVE_BYTES}"
        )));
    }
    let raw = fs::read(archive_path)?;
    if raw.len() < 4 {
        return Err(ExtensionError::InvalidArchive(
            "archive is too small".to_owned(),
        ));
    }

    let (zip_slice, verified_crx): (&[u8], Option<VerifiedCrx>) = if &raw[..4] == CRX_MAGIC {
        let parsed = parse_and_verify_crx(&raw)?;
        let zip_start = parsed.zip_offset;
        (&raw[zip_start..], Some(parsed))
    } else if raw[0] == b'P' && raw[1] == b'K' {
        (&raw[..], None)
    } else {
        return Err(ExtensionError::InvalidArchive(
            "expected a .zip (PK..) or .crx (Cr24) archive".to_owned(),
        ));
    };

    fs::create_dir_all(extensions_root)?;
    let stage_root = extensions_root.join(format!(".extract-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&stage_root)?;

    let extract_res = extract_zip_safe(zip_slice, &stage_root, DEFAULT_ARCHIVE_LIMITS);
    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&stage_root);
        return Err(err);
    }

    let manifest_dir = match find_manifest_dir(&stage_root) {
        Ok(dir) => dir,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err);
        }
    };

    let mut manifest = match read_and_validate_manifest(&manifest_dir) {
        Ok(m) => m,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err);
        }
    };

    let extension_id = if let Some(ref crx) = verified_crx {
        if let Some(obj) = manifest.as_object_mut() {
            obj.insert(
                "key".to_owned(),
                Value::String(BASE64_STANDARD.encode(&crx.public_key_der)),
            );
        }
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        write_file_atomic(&manifest_dir.join("manifest.json"), &manifest_bytes)?;
        crx.extension_id.clone()
    } else {
        extension_id_from_manifest_key(&manifest).unwrap_or_else(|| {
            let hash_seed = Sha256::digest(zip_slice);
            compute_extension_id_from_pubkey(&hash_seed)
        })
    };

    let ext_name = resolve_localized_name(&manifest_dir, &manifest);
    let final_dir = extensions_root.join(&extension_id);

    // Move the manifest directory itself into `<extensions_root>/<extension_id>`.
    if manifest_dir == stage_root {
        if let Err(err) = replace_dir_atomic(&stage_root, &final_dir) {
            let _ = fs::remove_dir_all(&stage_root);
            return Err(err);
        }
    } else {
        let move_res = replace_dir_atomic(&manifest_dir, &final_dir);
        let _ = fs::remove_dir_all(&stage_root);
        move_res?;
    }

    let abs_load_dir = canonicalize_or_abs(&final_dir);
    let source_kind = if verified_crx.is_some() { "crx" } else { "zip" };

    Ok(ExtensionRecord {
        id: extension_id.clone(),
        name: ext_name,
        extension_id,
        load_dir: abs_load_dir.to_string_lossy().into_owned(),
        source: format!("{source_kind}:{}", archive_path.display()),
        created_at: Utc::now().timestamp_millis(),
    })
}

/// Validates and extracts a lowercase 32-character Chromium extension ID (`[a-p]{32}`)
/// from either a raw ID or a Chrome Web Store detail URL.
///
/// Supported formats:
/// - `<id>` (32 chars `a-p`, case-insensitive)
/// - `https://chromewebstore.google.com/detail/<slug>/<id>`
/// - `https://chromewebstore.google.com/detail/<id>`
/// - `https://chrome.google.com/webstore/detail/<slug>/<id>`
/// - `https://chrome.google.com/webstore/detail/<id>`
///   (with optional trailing slash, query string, or fragment)
pub fn parse_webstore_extension_id(input: &str) -> Result<String, ExtensionError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ExtensionError::InvalidWebStoreInput(
            "введите ссылку из Chrome Web Store или 32-символьный ID расширения".to_owned(),
        ));
    }

    if is_valid_extension_id(trimmed) {
        return Ok(trimmed.to_ascii_lowercase());
    }

    let parsed = Url::parse(trimmed).map_err(|_| {
        ExtensionError::InvalidWebStoreInput(
            "ожидается ссылка chromewebstore.google.com / chrome.google.com/webstore или 32-символьный ID из букв a–p".to_owned(),
        )
    })?;

    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(ExtensionError::InvalidWebStoreInput(
            "поддерживаются только ссылки http:// и https://".to_owned(),
        ));
    }

    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let trimmed_path = parsed.path().trim_end_matches('/');
    let stripped = trimmed_path.strip_prefix('/').unwrap_or(trimmed_path);
    let segments: Vec<&str> = if stripped.is_empty() {
        Vec::new()
    } else {
        stripped.split('/').collect()
    };

    let candidate_id = match host.as_str() {
        "chromewebstore.google.com" => match segments.as_slice() {
            ["detail", id] => Some(*id),
            ["detail", slug, id] if !slug.is_empty() => Some(*id),
            _ => None,
        },
        "chrome.google.com" => match segments.as_slice() {
            ["webstore", "detail", id] => Some(*id),
            ["webstore", "detail", slug, id] if !slug.is_empty() => Some(*id),
            _ => None,
        },
        _ => {
            return Err(ExtensionError::InvalidWebStoreInput(format!(
                "неподдерживаемый домен '{host}' (ожидается chromewebstore.google.com или chrome.google.com)"
            )));
        }
    };

    match candidate_id {
        Some(id) if is_valid_extension_id(id) => Ok(id.to_ascii_lowercase()),
        _ => Err(ExtensionError::InvalidWebStoreInput(
            "не удалось извлечь корректный 32-символьный ID расширения из ссылки".to_owned(),
        )),
    }
}

fn is_valid_extension_id(candidate: &str) -> bool {
    candidate.len() == 32
        && candidate
            .bytes()
            .all(|b| matches!(b, b'a'..=b'p' | b'A'..=b'P'))
}

fn build_webstore_download_url(extension_id: &str, endpoint_override: Option<&str>) -> String {
    let base = endpoint_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(WEBSTORE_CRX_BASE_URL);
    let query = format!(
        "response=redirect&prodversion={WEBSTORE_PROD_VERSION}&acceptformat=crx2,crx3&x=id%3D{extension_id}%26uc"
    );

    if base.contains("{id}") {
        base.replace("{id}", extension_id)
    } else if base.contains('?') {
        format!("{base}&{query}")
    } else {
        format!("{base}?{query}")
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Downloads, cryptographically verifies, and installs a Chromium extension from Chrome Web Store
/// by URL or 32-character extension ID.
///
/// - Follows HTTP redirects from Google's CRX update endpoint (`endpoint_override` allows offline mock tests).
/// - Verifies HTTP 200 status, non-empty body, and `Cr24` magic bytes.
/// - Runs full CRX2/CRX3 signature verification, `manifest.json` `"key"` injection, and `__MSG_*__` localization
///   via [`install_extension_from_archive`].
/// - Enforces strict cryptographic equality between the verified CRX ID and the requested `<id>`
///   (cleaning up any extracted files if they do not match).
pub async fn install_extension_from_webstore(
    input: &str,
    extensions_root: &Path,
    endpoint_override: Option<&str>,
) -> Result<ExtensionRecord, ExtensionError> {
    let expected_id = parse_webstore_extension_id(input)?;
    let download_url = build_webstore_download_url(&expected_id, endpoint_override);

    let mut client_builder = reqwest::Client::builder()
        .redirect(RedirectPolicy::limited(10))
        .user_agent(WEBSTORE_USER_AGENT)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60));

    if endpoint_override.is_some() {
        client_builder = client_builder.no_proxy();
    }

    let client = client_builder.build().map_err(|e| {
        ExtensionError::WebStoreDownloadFailed(format!("ошибка инициализации HTTP-клиента: {e}"))
    })?;

    let response = client
        .get(&download_url)
        .send()
        .await
        .map_err(|e| ExtensionError::WebStoreDownloadFailed(e.to_string()))?;

    let status = response.status();
    if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_FOUND {
        return Err(ExtensionError::WebStoreNotFound);
    }
    if status != StatusCode::OK {
        return Err(ExtensionError::WebStoreDownloadFailed(format!(
            "сервер вернул статус HTTP {}",
            status.as_u16()
        )));
    }

    if response
        .content_length()
        .is_some_and(|len| len > MAX_EXTENSION_ARCHIVE_BYTES)
    {
        return Err(ExtensionError::ArchiveTooLarge(format!(
            "ответ Chrome Web Store больше {MAX_EXTENSION_ARCHIVE_BYTES} байт"
        )));
    }
    let mut response = response;
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| ExtensionError::WebStoreDownloadFailed(format!("ошибка чтения ответа: {e}")))?
    {
        if body.len() as u64 + chunk.len() as u64 > MAX_EXTENSION_ARCHIVE_BYTES {
            return Err(ExtensionError::ArchiveTooLarge(format!(
                "ответ Chrome Web Store больше {MAX_EXTENSION_ARCHIVE_BYTES} байт"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    let bytes = body;

    if bytes.is_empty() {
        return Err(ExtensionError::WebStoreNotFound);
    }
    if bytes.len() < 4 || &bytes[..4] != CRX_MAGIC {
        return Err(ExtensionError::InvalidCrxHeader(
            "ответ Chrome Web Store не является CRX-архивом (ожидался заголовок Cr24)".to_owned(),
        ));
    }

    let ext_root = extensions_root.to_path_buf();
    let expected_id_owned = expected_id.clone();

    tokio::task::spawn_blocking(move || {
        // Pre-verify cryptographic signature and extension ID before writing into `extensions_root`
        // so an ID mismatch can neither leave garbage nor overwrite a previously installed extension.
        let verified = parse_and_verify_crx(&bytes)?;
        if verified.extension_id != expected_id_owned {
            return Err(ExtensionError::ExtensionIdMismatch {
                expected: expected_id_owned,
                actual: verified.extension_id,
            });
        }

        let temp_crx = TempFileGuard(std::env::temp_dir().join(format!(
            "antidebrowser-webstore-{}-{}.crx",
            expected_id_owned,
            Uuid::new_v4().simple()
        )));
        fs::write(&temp_crx.0, &bytes)?;

        let mut record = install_extension_from_archive(&temp_crx.0, &ext_root)?;
        if record.extension_id != expected_id_owned {
            let _ = fs::remove_dir_all(&record.load_dir);
            return Err(ExtensionError::ExtensionIdMismatch {
                expected: expected_id_owned,
                actual: record.extension_id,
            });
        }

        record.source = format!("webstore:{expected_id_owned}");
        Ok(record)
    })
    .await
    .map_err(|e| {
        ExtensionError::WebStoreDownloadFailed(format!("сбой фоновой задачи установки CRX: {e}"))
    })?
}

/// Resolves absolute extension load directories for `--load-extension`, always placing
/// `builtin_ext_dir` first (when provided and valid) followed by deduplicated installed
/// extensions matching `ext_ids`.
pub fn resolve_extension_load_dirs(
    store: &Store,
    ext_ids: &[String],
    builtin_ext_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    if let Some(builtin) = builtin_ext_dir {
        if builtin.is_dir() && builtin.join("manifest.json").is_file() {
            let abs = canonicalize_or_abs(builtin);
            if seen.insert(abs.clone()) {
                out.push(abs);
            }
        }
    }

    if ext_ids.is_empty() {
        return out;
    }

    let installed = match store.list_extensions() {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(error = %err, "failed to query installed extensions from store");
            return out;
        }
    };

    for wanted in ext_ids {
        let trimmed = wanted.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rec) = installed
            .iter()
            .find(|r| r.id == trimmed || r.extension_id == trimmed)
        {
            let dir = PathBuf::from(&rec.load_dir);
            if dir.is_dir() && dir.join("manifest.json").is_file() {
                let abs = canonicalize_or_abs(&dir);
                if seen.insert(abs.clone()) {
                    out.push(abs);
                }
            }
        }
    }

    out
}

// ============================================================================
// CRX2 / CRX3 Parsing & Cryptographic Verification
// ============================================================================

struct VerifiedCrx {
    extension_id: String,
    public_key_der: Vec<u8>,
    zip_offset: usize,
}

#[derive(Clone, PartialEq, ProstMessage)]
struct CrxFileHeader {
    #[prost(message, repeated, tag = "2")]
    sha256_with_rsa: Vec<AsymmetricKeyProof>,
    #[prost(message, repeated, tag = "3")]
    sha256_with_ecdsa: Vec<AsymmetricKeyProof>,
    #[prost(bytes = "vec", optional, tag = "10000")]
    signed_header_data: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, ProstMessage)]
struct AsymmetricKeyProof {
    #[prost(bytes = "vec", optional, tag = "1")]
    public_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    signature: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, ProstMessage)]
struct CrxSignedData {
    #[prost(bytes = "vec", optional, tag = "1")]
    crx_id: Option<Vec<u8>>,
}

fn parse_and_verify_crx(raw: &[u8]) -> Result<VerifiedCrx, ExtensionError> {
    if raw.len() < 12 || &raw[..4] != CRX_MAGIC {
        return Err(ExtensionError::InvalidCrxHeader(
            "missing Cr24 magic header".to_owned(),
        ));
    }

    let version = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    match version {
        2 => parse_and_verify_crx2(raw),
        3 => parse_and_verify_crx3(raw),
        other => Err(ExtensionError::UnsupportedCrxVersion(other)),
    }
}

fn parse_and_verify_crx2(raw: &[u8]) -> Result<VerifiedCrx, ExtensionError> {
    if raw.len() < 16 {
        return Err(ExtensionError::InvalidCrxHeader(
            "truncated CRX2 header".to_owned(),
        ));
    }
    let pubkey_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let sig_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;

    let pubkey_start = 16usize;
    let sig_start = pubkey_start
        .checked_add(pubkey_len)
        .ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX2 pubkey_len overflow".to_owned()))?;
    let zip_offset = sig_start
        .checked_add(sig_len)
        .ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX2 sig_len overflow".to_owned()))?;

    if zip_offset > raw.len() || pubkey_len == 0 || sig_len == 0 {
        return Err(ExtensionError::InvalidCrxHeader(
            "CRX2 lengths exceed file size".to_owned(),
        ));
    }

    let pubkey_der = &raw[pubkey_start..sig_start];
    let sig_bytes = &raw[sig_start..zip_offset];
    let zip_bytes = &raw[zip_offset..];

    let rsa_pub = RsaPublicKey::from_public_key_der(pubkey_der).map_err(|e| {
        ExtensionError::SignatureVerificationFailed(format!("invalid CRX2 RSA public key: {e}"))
    })?;
    let verifying_key = RsaVerifyingKey::<Sha1>::new(rsa_pub);
    let signature = RsaSignature::try_from(sig_bytes).map_err(|e| {
        ExtensionError::SignatureVerificationFailed(format!("invalid CRX2 RSA signature: {e}"))
    })?;

    verifying_key.verify(zip_bytes, &signature).map_err(|e| {
        ExtensionError::SignatureVerificationFailed(format!("CRX2 RSA-SHA1 verify failed: {e}"))
    })?;

    let extension_id = compute_extension_id_from_pubkey(pubkey_der);
    Ok(VerifiedCrx {
        extension_id,
        public_key_der: pubkey_der.to_vec(),
        zip_offset,
    })
}

fn parse_and_verify_crx3(raw: &[u8]) -> Result<VerifiedCrx, ExtensionError> {
    if raw.len() < 12 {
        return Err(ExtensionError::InvalidCrxHeader(
            "truncated CRX3 header".to_owned(),
        ));
    }

    let header_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let zip_offset = 12usize
        .checked_add(header_len)
        .ok_or_else(|| ExtensionError::InvalidCrxHeader("CRX3 header_len overflow".to_owned()))?;
    if zip_offset > raw.len() || header_len == 0 {
        return Err(ExtensionError::InvalidCrxHeader(
            "CRX3 header_len exceeds file size".to_owned(),
        ));
    }

    let header_bytes = &raw[12..zip_offset];
    let zip_bytes = &raw[zip_offset..];

    let header = CrxFileHeader::decode(header_bytes).map_err(|e| {
        ExtensionError::InvalidCrxHeader(format!("failed to decode CRX3 protobuf header: {e}"))
    })?;

    let signed_header_data = header.signed_header_data.as_deref().ok_or_else(|| {
        ExtensionError::InvalidCrxHeader("CRX3 header missing signed_header_data".to_owned())
    })?;

    let signed_data = CrxSignedData::decode(signed_header_data).map_err(|e| {
        ExtensionError::InvalidCrxHeader(format!("failed to decode CRX3 SignedData: {e}"))
    })?;
    let crx_id = signed_data.crx_id.as_deref().ok_or_else(|| {
        ExtensionError::InvalidCrxHeader("CRX3 SignedData missing crx_id".to_owned())
    })?;
    if crx_id.len() != 16 {
        return Err(ExtensionError::InvalidCrxHeader(format!(
            "CRX3 crx_id must be 16 bytes, got {}",
            crx_id.len()
        )));
    }

    // Build CRX3 signed payload:
    // "CRX3 SignedData\0" || u32_le(signed_header_data.len()) || signed_header_data || zip_bytes
    let mut payload =
        Vec::with_capacity(CRX3_SIGNED_DATA_PREFIX.len() + 4 + signed_header_data.len() + zip_bytes.len());
    payload.extend_from_slice(CRX3_SIGNED_DATA_PREFIX);
    payload.extend_from_slice(&(signed_header_data.len() as u32).to_le_bytes());
    payload.extend_from_slice(signed_header_data);
    payload.extend_from_slice(zip_bytes);

    // Try RSA-SHA256 proofs matching crx_id
    for proof in &header.sha256_with_rsa {
        let (Some(pk), Some(sig)) = (proof.public_key.as_deref(), proof.signature.as_deref())
        else {
            continue;
        };
        let digest = Sha256::digest(pk);
        if &digest[..16] != crx_id {
            continue;
        }
        let rsa_pub = RsaPublicKey::from_public_key_der(pk).map_err(|e| {
            ExtensionError::SignatureVerificationFailed(format!("invalid CRX3 RSA key: {e}"))
        })?;
        let verifying_key = RsaVerifyingKey::<Sha256>::new(rsa_pub);
        let signature = RsaSignature::try_from(sig).map_err(|e| {
            ExtensionError::SignatureVerificationFailed(format!("invalid CRX3 RSA sig: {e}"))
        })?;
        verifying_key.verify(&payload, &signature).map_err(|e| {
            ExtensionError::SignatureVerificationFailed(format!(
                "CRX3 RSA-SHA256 verification failed: {e}"
            ))
        })?;

        return Ok(VerifiedCrx {
            extension_id: compute_extension_id_from_pubkey(pk),
            public_key_der: pk.to_vec(),
            zip_offset,
        });
    }

    // Try ECDSA-P256-SHA256 proofs matching crx_id
    for proof in &header.sha256_with_ecdsa {
        let (Some(pk), Some(sig)) = (proof.public_key.as_deref(), proof.signature.as_deref())
        else {
            continue;
        };
        let digest = Sha256::digest(pk);
        if &digest[..16] != crx_id {
            continue;
        }
        let ecdsa_pub = p256::PublicKey::from_public_key_der(pk).map_err(|e| {
            ExtensionError::SignatureVerificationFailed(format!("invalid CRX3 P-256 key: {e}"))
        })?;
        let verifying_key = p256::ecdsa::VerifyingKey::from(&ecdsa_pub);
        let der_sig = p256::ecdsa::DerSignature::from_bytes(sig).map_err(|e| {
            ExtensionError::SignatureVerificationFailed(format!(
                "invalid CRX3 ECDSA DER signature: {e}"
            ))
        })?;
        verifying_key.verify(&payload, &der_sig).map_err(|e| {
            ExtensionError::SignatureVerificationFailed(format!(
                "CRX3 ECDSA-SHA256 verification failed: {e}"
            ))
        })?;

        return Ok(VerifiedCrx {
            extension_id: compute_extension_id_from_pubkey(pk),
            public_key_der: pk.to_vec(),
            zip_offset,
        });
    }

    Err(ExtensionError::SignatureVerificationFailed(
        "no CRX3 proof matched SignedData.crx_id".to_owned(),
    ))
}

// ============================================================================
// Safe ZIP Extraction, Manifest & Localization Helpers
// ============================================================================

fn extract_zip_safe(
    zip_bytes: &[u8],
    dest_dir: &Path,
    limits: ArchiveLimits,
) -> Result<(), ExtensionError> {
    use std::io::Read as _;

    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
    if archive.len() > limits.max_entries {
        return Err(ExtensionError::ArchiveTooLarge(format!(
            "archive has {} entries, max {}",
            archive.len(),
            limits.max_entries
        )));
    }
    let canonical_dest = canonicalize_or_abs(dest_dir);

    // Declared sizes can lie, so the real byte count is enforced while copying too.
    let declared_total = (0..archive.len()).try_fold(0u64, |acc, i| {
        archive
            .by_index_raw(i)
            .map(|entry| acc.saturating_add(entry.size()))
    })?;
    if declared_total > limits.max_unpacked_bytes {
        return Err(ExtensionError::ArchiveTooLarge(format!(
            "unpacked size {declared_total} bytes, max {}",
            limits.max_unpacked_bytes
        )));
    }
    let mut written_total: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let raw_name = entry.name().to_owned();

        validate_zip_entry_name(&raw_name)?;

        let rel_path = entry
            .enclosed_name()
            .ok_or_else(|| ExtensionError::ZipSlip(raw_name.clone()))?;

        let out_path = canonical_dest.join(rel_path);
        if !out_path.starts_with(&canonical_dest) {
            return Err(ExtensionError::ZipSlip(raw_name));
        }

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&out_path)?;
            let remaining = limits.max_unpacked_bytes - written_total;
            let copied = io::copy(&mut (&mut entry).take(remaining + 1), &mut out_file)?;
            written_total += copied;
            if written_total > limits.max_unpacked_bytes {
                return Err(ExtensionError::ArchiveTooLarge(format!(
                    "unpacked size exceeds {} bytes",
                    limits.max_unpacked_bytes
                )));
            }
        }
    }

    Ok(())
}

fn validate_zip_entry_name(name: &str) -> Result<(), ExtensionError> {
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(ExtensionError::ZipSlip(name.to_owned()));
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ExtensionError::ZipSlip(name.to_owned()));
    }
    let normalized = name.replace('\\', "/");
    for seg in normalized.split('/') {
        if seg == ".." {
            return Err(ExtensionError::ZipSlip(name.to_owned()));
        }
    }
    for comp in Path::new(&normalized).components() {
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        ) {
            return Err(ExtensionError::ZipSlip(name.to_owned()));
        }
    }
    Ok(())
}

fn find_manifest_dir(root: &Path) -> Result<PathBuf, ExtensionError> {
    if root.join("manifest.json").is_file() {
        return Ok(root.to_path_buf());
    }

    let mut matches = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "__MACOSX" || name.starts_with('.') {
            continue;
        }
        if path.join("manifest.json").is_file() {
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
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let val: Value = serde_json::from_str(trimmed)?;
    let obj = val.as_object().ok_or_else(|| {
        ExtensionError::InvalidManifest("manifest.json must be a JSON object".to_owned())
    })?;
    if !obj.contains_key("manifest_version") {
        return Err(ExtensionError::InvalidManifest(
            "manifest.json missing manifest_version".to_owned(),
        ));
    }
    if obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        return Err(ExtensionError::InvalidManifest(
            "manifest.json missing non-empty name".to_owned(),
        ));
    }
    Ok(val)
}

fn extension_id_from_manifest_key(manifest: &Value) -> Option<String> {
    let key_b64 = manifest.get("key")?.as_str()?.trim();
    if key_b64.is_empty() {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(key_b64).ok()?;
    if decoded.is_empty() {
        return None;
    }
    Some(compute_extension_id_from_pubkey(&decoded))
}

fn resolve_localized_name(ext_dir: &Path, manifest: &Value) -> String {
    let raw_name = manifest
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Unnamed Extension")
        .trim()
        .to_owned();

    let Some(msg_key) = raw_name
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    else {
        return raw_name;
    };

    let Some(default_locale) = manifest.get("default_locale").and_then(Value::as_str) else {
        return raw_name;
    };

    if !is_safe_locale_segment(default_locale) {
        return raw_name;
    }

    let messages_path = ext_dir
        .join("_locales")
        .join(default_locale)
        .join("messages.json");
    let Ok(raw_messages) = fs::read_to_string(&messages_path) else {
        return raw_name;
    };
    let clean = raw_messages
        .strip_prefix('\u{feff}')
        .unwrap_or(&raw_messages);
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(clean) else {
        return raw_name;
    };

    for (k, v) in map {
        if k.eq_ignore_ascii_case(msg_key) {
            if let Some(msg) = v
                .get("message")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return msg.to_owned();
            }
        }
    }

    raw_name
}

fn is_safe_locale_segment(locale: &str) -> bool {
    !locale.is_empty()
        && locale.len() <= 32
        && locale
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Swaps `stage` into `final_dir` without a window where the extension is missing or half-written:
/// the old directory is renamed aside first and restored if the swap fails.
fn replace_dir_atomic(stage: &Path, final_dir: &Path) -> Result<(), ExtensionError> {
    let backup = if final_dir.exists() {
        let name = final_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let backup = final_dir.with_file_name(format!(".old-{name}-{}", Uuid::new_v4().simple()));
        fs::rename(final_dir, &backup)?;
        Some(backup)
    } else {
        None
    };

    if let Err(err) = fs::rename(stage, final_dir) {
        if let Some(ref backup) = backup {
            let _ = fs::rename(backup, final_dir);
        }
        return Err(ExtensionError::Io(err));
    }

    if let Some(backup) = backup {
        let _ = fs::remove_dir_all(backup);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use spki::EncodePublicKey;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-ext-{prefix}-{}",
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

    fn build_zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            for (name, data) in files {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn compute_extension_id_from_pubkey_uses_a_to_p_alphabet_and_length_32() {
        let id = compute_extension_id_from_pubkey(b"sample-public-key-der");
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| (b'a'..=b'p').contains(&b)));
        assert_eq!(id, compute_extension_id_from_pubkey(b"sample-public-key-der"));
    }

    #[test]
    fn install_extension_from_dir_resolves_localized_msg_name() {
        let tmp = TempDirGuard::new("dir");
        let src = tmp.path().join("src_ext");
        fs::create_dir_all(src.join("_locales/en")).unwrap();
        fs::write(
            src.join("manifest.json"),
            br#"{"manifest_version":3,"name":"__MSG_extName__","version":"1.0","default_locale":"en"}"#,
        )
        .unwrap();
        fs::write(
            src.join("_locales/en/messages.json"),
            br#"{"extname":{"message":"Super Privacy Shield"}}"#,
        )
        .unwrap();

        let root = tmp.path().join("extensions");
        let rec = install_extension_from_dir(&src, &root).expect("install from dir");
        assert_eq!(rec.name, "Super Privacy Shield");
        assert_eq!(rec.extension_id.len(), 32);
        assert!(Path::new(&rec.load_dir).join("manifest.json").is_file());
    }

    #[test]
    fn install_extension_from_zip_supports_wrapper_dir_and_blocks_zip_slip() {
        let tmp = TempDirGuard::new("zip");
        let root = tmp.path().join("extensions");

        // 1. Valid ZIP with single wrapper directory
        let valid_zip = build_zip_bytes(&[(
            "my-ext-v1/manifest.json",
            br#"{"manifest_version":3,"name":"Wrapped Ext","version":"1.0"}"#,
        )]);
        let valid_path = tmp.path().join("valid.zip");
        fs::write(&valid_path, valid_zip).unwrap();

        let rec = install_extension_from_archive(&valid_path, &root).expect("install valid zip");
        assert_eq!(rec.name, "Wrapped Ext");
        assert!(Path::new(&rec.load_dir).join("manifest.json").is_file());

        // 2. Malicious Zip Slip archive must be rejected
        let evil_zip = build_zip_bytes(&[
            (
                "manifest.json",
                br#"{"manifest_version":3,"name":"Evil","version":"1.0"}"#,
            ),
            ("../../escaped.txt", b"pwned"),
        ]);
        let evil_path = tmp.path().join("evil.zip");
        fs::write(&evil_path, evil_zip).unwrap();

        let err = install_extension_from_archive(&evil_path, &root).unwrap_err();
        assert!(matches!(err, ExtensionError::ZipSlip(_)), "got {err:?}");
        assert!(!tmp.path().join("escaped.txt").exists());
    }

    #[test]
    fn install_extension_from_crx3_verifies_ecdsa_signature_derives_id_and_injects_manifest_key() {
        let tmp = TempDirGuard::new("crx3");
        let root = tmp.path().join("extensions");

        let zip_bytes = build_zip_bytes(&[(
            "manifest.json",
            br#"{"manifest_version":3,"name":"Signed CRX3 Ext","version":"2.0"}"#,
        )]);

        let signing_key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let pubkey_der = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("encode spki der")
            .as_bytes()
            .to_vec();
        let expected_id = compute_extension_id_from_pubkey(&pubkey_der);
        let crx_id = Sha256::digest(&pubkey_der)[..16].to_vec();

        let signed_data = CrxSignedData {
            crx_id: Some(crx_id),
        };
        let signed_header_data = signed_data.encode_to_vec();

        let mut payload = Vec::new();
        payload.extend_from_slice(CRX3_SIGNED_DATA_PREFIX);
        payload.extend_from_slice(&(signed_header_data.len() as u32).to_le_bytes());
        payload.extend_from_slice(&signed_header_data);
        payload.extend_from_slice(&zip_bytes);

        let sig: p256::ecdsa::DerSignature = signing_key.sign(&payload);

        let header = CrxFileHeader {
            sha256_with_rsa: vec![],
            sha256_with_ecdsa: vec![AsymmetricKeyProof {
                public_key: Some(pubkey_der.clone()),
                signature: Some(sig.as_bytes().to_vec()),
            }],
            signed_header_data: Some(signed_header_data),
        };
        let header_bytes = header.encode_to_vec();

        let mut crx_bytes = Vec::new();
        crx_bytes.extend_from_slice(CRX_MAGIC);
        crx_bytes.extend_from_slice(&3u32.to_le_bytes());
        crx_bytes.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        crx_bytes.extend_from_slice(&header_bytes);
        crx_bytes.extend_from_slice(&zip_bytes);

        let crx_path = tmp.path().join("signed.crx");
        fs::write(&crx_path, &crx_bytes).unwrap();

        let rec = install_extension_from_archive(&crx_path, &root).expect("install valid crx3");
        assert_eq!(rec.extension_id, expected_id);
        assert_eq!(rec.name, "Signed CRX3 Ext");

        let installed_manifest: Value = serde_json::from_str(
            &fs::read_to_string(Path::new(&rec.load_dir).join("manifest.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            installed_manifest["key"].as_str(),
            Some(BASE64_STANDARD.encode(&pubkey_der).as_str())
        );

        // Tamper 1 byte in the ZIP payload -> verification must fail!
        let mut tampered = crx_bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let tampered_path = tmp.path().join("tampered.crx");
        fs::write(&tampered_path, &tampered).unwrap();

        let err = install_extension_from_archive(&tampered_path, &root).unwrap_err();
        assert!(
            matches!(err, ExtensionError::SignatureVerificationFailed(_)),
            "expected SignatureVerificationFailed, got {err:?}"
        );
    }

    #[test]
    fn resolve_extension_load_dirs_puts_builtin_first_and_deduplicates() {
        let tmp = TempDirGuard::new("resolve");
        let store = Store::open_in_memory().unwrap();

        let builtin = tmp.path().join("builtin");
        fs::create_dir_all(&builtin).unwrap();
        fs::write(
            builtin.join("manifest.json"),
            br#"{"manifest_version":3,"name":"Builtin","version":"1.0"}"#,
        )
        .unwrap();

        let user_src = tmp.path().join("user_src");
        fs::create_dir_all(&user_src).unwrap();
        fs::write(
            user_src.join("manifest.json"),
            br#"{"manifest_version":3,"name":"UserExt","version":"1.0"}"#,
        )
        .unwrap();
        let rec = install_extension_from_dir(&user_src, &tmp.path().join("exts")).unwrap();
        store.upsert_extension(&rec).unwrap();

        let dirs = resolve_extension_load_dirs(
            &store,
            &[rec.id.clone(), rec.extension_id.clone(), "missing".to_owned()],
            Some(&builtin),
        );
        assert_eq!(dirs.len(), 2);
        assert_eq!(dirs[0], canonicalize_or_abs(&builtin));
        assert_eq!(dirs[1], canonicalize_or_abs(Path::new(&rec.load_dir)));
    }

    fn build_signed_crx3(files: &[(&str, &[u8])]) -> (String, Vec<u8>, Vec<u8>) {
        let zip_bytes = build_zip_bytes(files);
        let signing_key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let pubkey_der = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("encode spki der")
            .as_bytes()
            .to_vec();
        let expected_id = compute_extension_id_from_pubkey(&pubkey_der);
        let crx_id = Sha256::digest(&pubkey_der)[..16].to_vec();

        let signed_data = CrxSignedData {
            crx_id: Some(crx_id),
        };
        let signed_header_data = signed_data.encode_to_vec();

        let mut payload = Vec::new();
        payload.extend_from_slice(CRX3_SIGNED_DATA_PREFIX);
        payload.extend_from_slice(&(signed_header_data.len() as u32).to_le_bytes());
        payload.extend_from_slice(&signed_header_data);
        payload.extend_from_slice(&zip_bytes);

        let sig: p256::ecdsa::DerSignature = signing_key.sign(&payload);

        let header = CrxFileHeader {
            sha256_with_rsa: vec![],
            sha256_with_ecdsa: vec![AsymmetricKeyProof {
                public_key: Some(pubkey_der.clone()),
                signature: Some(sig.as_bytes().to_vec()),
            }],
            signed_header_data: Some(signed_header_data),
        };
        let header_bytes = header.encode_to_vec();

        let mut crx_bytes = Vec::new();
        crx_bytes.extend_from_slice(CRX_MAGIC);
        crx_bytes.extend_from_slice(&3u32.to_le_bytes());
        crx_bytes.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        crx_bytes.extend_from_slice(&header_bytes);
        crx_bytes.extend_from_slice(&zip_bytes);

        (expected_id, pubkey_der, crx_bytes)
    }

    async fn spawn_mock_webstore_server(
        responses: Vec<(u16, Vec<(String, String)>, Vec<u8>)>,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock webstore listener");
        let addr = listener.local_addr().expect("mock local_addr");

        tokio::spawn(async move {
            for (status, headers, body) in responses {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;

                let reason = match status {
                    200 => "OK",
                    204 => "No Content",
                    302 => "Found",
                    404 => "Not Found",
                    _ => "Status",
                };
                let mut resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");

                let _ = stream.write_all(resp.as_bytes()).await;
                if !body.is_empty() {
                    let _ = stream.write_all(&body).await;
                }
                let _ = stream.shutdown().await;
            }
        });

        format!("http://127.0.0.1:{}/service/update2/crx", addr.port())
    }

    #[test]
    fn parse_webstore_extension_id_supports_all_valid_formats_and_rejects_invalid_inputs() {
        let sample_id = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
        let upper_id = "CJPALHDLNBPafiamejdnhcphjbkeiagm";

        // Raw 32-char IDs (lowercase, mixed-case, padded with whitespace)
        assert_eq!(parse_webstore_extension_id(sample_id).unwrap(), sample_id);
        assert_eq!(
            parse_webstore_extension_id(&format!("  {upper_id}\n")).unwrap(),
            sample_id
        );

        // New Chrome Web Store URLs (with and without slug, trailing slash, query, fragment)
        assert_eq!(
            parse_webstore_extension_id(&format!(
                "https://chromewebstore.google.com/detail/ublock-origin/{sample_id}"
            ))
            .unwrap(),
            sample_id
        );
        assert_eq!(
            parse_webstore_extension_id(&format!(
                "https://chromewebstore.google.com/detail/{upper_id}/?hl=ru&utm_source=ext#overview"
            ))
            .unwrap(),
            sample_id
        );

        // Legacy Chrome Web Store URLs (with and without slug, trailing slash, query, fragment)
        assert_eq!(
            parse_webstore_extension_id(&format!(
                "https://chrome.google.com/webstore/detail/ublock-origin/{sample_id}/?hl=en#reviews"
            ))
            .unwrap(),
            sample_id
        );
        assert_eq!(
            parse_webstore_extension_id(&format!(
                "https://chrome.google.com/webstore/detail/{sample_id}"
            ))
            .unwrap(),
            sample_id
        );

        // Invalid inputs
        let invalid_cases = [
            "",
            "   ",
            "shortid",
            "cjpalhdlnbpafiamejdnhcphjbkeiagz", // 'z' outside a..p
            "cjpalhdlnbpafiamejdnhcphjbkeiag0", // digit outside a..p
            "cjpalhdlnbpafiamejdnhcphjbkeiagma", // 33 chars
            "https://example.com/detail/ublock-origin/cjpalhdlnbpafiamejdnhcphjbkeiagm",
            "https://chromewebstore.google.com/category/extensions",
            "https://chromewebstore.google.com/detail/",
            "https://chromewebstore.google.com/detail//cjpalhdlnbpafiamejdnhcphjbkeiagm",
            "https://chromewebstore.google.com/detail/ublock/cjpalhdlnbpafiamejdnhcphjbkeiagm/reviews",
            "https://chrome.google.com/detail/cjpalhdlnbpafiamejdnhcphjbkeiagm",
            "ftp://chromewebstore.google.com/detail/cjpalhdlnbpafiamejdnhcphjbkeiagm",
        ];

        for bad in invalid_cases {
            let err = parse_webstore_extension_id(bad).unwrap_err();
            assert!(
                matches!(err, ExtensionError::InvalidWebStoreInput(_)),
                "expected InvalidWebStoreInput for '{bad}', got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn install_extension_from_webstore_downloads_verifies_injects_key_and_sets_source() {
        let tmp = TempDirGuard::new("webstore-ok");
        let root = tmp.path().join("extensions");

        let (expected_id, pubkey_der, crx_bytes) = build_signed_crx3(&[
            (
                "manifest.json",
                br#"{"manifest_version":3,"name":"__MSG_appName__","version":"1.2.3","default_locale":"en"}"#,
            ),
            (
                "_locales/en/messages.json",
                br#"{"appname":{"message":"WebStore Verified Shield"}}"#,
            ),
        ]);

        // Test redirect (302 -> 200 CRX3) just like Google's update2/crx endpoint
        let endpoint = spawn_mock_webstore_server(vec![
            (
                302,
                vec![("Location".to_owned(), "/download/ext.crx".to_owned())],
                Vec::new(),
            ),
            (
                200,
                vec![(
                    "Content-Type".to_owned(),
                    "application/x-chrome-extension".to_owned(),
                )],
                crx_bytes,
            ),
        ])
        .await;

        let webstore_url =
            format!("https://chromewebstore.google.com/detail/verified-shield/{expected_id}?hl=ru");
        let rec = install_extension_from_webstore(&webstore_url, &root, Some(&endpoint))
            .await
            .expect("install from mock webstore");

        assert_eq!(rec.id, expected_id);
        assert_eq!(rec.extension_id, expected_id);
        assert_eq!(rec.name, "WebStore Verified Shield");
        assert_eq!(rec.source, format!("webstore:{expected_id}"));

        let manifest_path = Path::new(&rec.load_dir).join("manifest.json");
        assert!(manifest_path.is_file());
        let installed_manifest: Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(
            installed_manifest["key"].as_str(),
            Some(BASE64_STANDARD.encode(&pubkey_der).as_str())
        );
    }

    #[tokio::test]
    async fn install_extension_from_webstore_rejects_mismatched_crx_id_without_leaving_files() {
        let tmp = TempDirGuard::new("webstore-mismatch");
        let root = tmp.path().join("extensions");
        fs::create_dir_all(&root).unwrap();

        let (actual_id, _pubkey_der, crx_bytes) = build_signed_crx3(&[(
            "manifest.json",
            br#"{"manifest_version":3,"name":"Foreign Extension","version":"1.0"}"#,
        )]);

        // Request a completely different valid 32-char ID
        let requested_id = if actual_id == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        } else {
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        };

        let endpoint = spawn_mock_webstore_server(vec![(200, vec![], crx_bytes)]).await;

        let err = install_extension_from_webstore(requested_id, &root, Some(&endpoint))
            .await
            .unwrap_err();

        assert!(
            matches!(
                err,
                ExtensionError::ExtensionIdMismatch {
                    ref expected,
                    ref actual
                } if expected == requested_id && actual == &actual_id
            ),
            "expected ExtensionIdMismatch, got {err:?}"
        );

        // Verify zero leftover files or directories in extensions_root
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            leftovers.is_empty(),
            "extensions_root must remain clean on ID mismatch, found: {leftovers:?}"
        );
    }

    #[tokio::test]
    async fn install_extension_from_webstore_returns_clear_error_on_http_204() {
        let tmp = TempDirGuard::new("webstore-204");
        let root = tmp.path().join("extensions");

        let endpoint = spawn_mock_webstore_server(vec![(204, vec![], Vec::new())]).await;
        let err = install_extension_from_webstore(
            "cjpalhdlnbpafiamejdnhcphjbkeiagm",
            &root,
            Some(&endpoint),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, ExtensionError::WebStoreNotFound),
            "expected WebStoreNotFound on HTTP 204, got {err:?}"
        );
        assert!(
            err.to_string()
                .contains("Расширение не найдено в Chrome Web Store или недоступно для скачивания"),
            "unexpected error text: {err}"
        );
        assert!(!root.exists());
    }

    #[test]
    fn extract_zip_safe_rejects_too_many_entries() {
        let names: Vec<String> = (0..4).map(|i| format!("f{i}.txt")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let zip = build_zip_bytes(&files);
        let dest = TempDirGuard::new("limit-entries");
        let limits = ArchiveLimits {
            max_unpacked_bytes: MAX_EXTENSION_UNPACKED_BYTES,
            max_entries: 3,
        };
        let err = extract_zip_safe(&zip, dest.path(), limits).unwrap_err();
        assert!(matches!(err, ExtensionError::ArchiveTooLarge(_)), "{err}");
    }

    #[test]
    fn extract_zip_safe_rejects_oversized_unpacked_content() {
        let big = vec![b'a'; 4096];
        let zip = build_zip_bytes(&[("manifest.json", b"{}"), ("big.bin", &big)]);
        let dest = TempDirGuard::new("limit-size");
        let limits = ArchiveLimits {
            max_unpacked_bytes: 1024,
            max_entries: MAX_EXTENSION_ARCHIVE_ENTRIES,
        };
        let err = extract_zip_safe(&zip, dest.path(), limits).unwrap_err();
        assert!(matches!(err, ExtensionError::ArchiveTooLarge(_)), "{err}");

        let ok = extract_zip_safe(&zip, dest.path(), DEFAULT_ARCHIVE_LIMITS);
        assert!(ok.is_ok(), "{ok:?}");
    }

    #[test]
    fn replace_dir_atomic_swaps_existing_extension_without_leftovers() {
        let root = TempDirGuard::new("replace-atomic");
        let final_dir = root.path().join("ext");
        fs::create_dir_all(&final_dir).unwrap();
        fs::write(final_dir.join("old.txt"), b"old").unwrap();
        let stage = root.path().join(".stage-new");
        fs::create_dir_all(&stage).unwrap();
        fs::write(stage.join("new.txt"), b"new").unwrap();

        replace_dir_atomic(&stage, &final_dir).unwrap();

        assert!(final_dir.join("new.txt").is_file());
        assert!(!final_dir.join("old.txt").exists());
        assert!(!stage.exists());
        let leftovers: Vec<_> = fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["ext".to_owned()]);
    }

    #[test]
    fn replace_dir_atomic_restores_old_extension_when_stage_is_missing() {
        let root = TempDirGuard::new("replace-restore");
        let final_dir = root.path().join("ext");
        fs::create_dir_all(&final_dir).unwrap();
        fs::write(final_dir.join("old.txt"), b"old").unwrap();

        let missing_stage = root.path().join(".stage-missing");
        assert!(replace_dir_atomic(&missing_stage, &final_dir).is_err());
        assert!(final_dir.join("old.txt").is_file());
    }
}
