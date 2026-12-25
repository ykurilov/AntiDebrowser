//! Authenticated AES-256-GCM encryption at rest for credential vault passwords and proxy passwords.
//!
//! Ciphertext format: `"enc:v1:<base64(nonce12 || ciphertext_with_tag)>"`.
//!
//! Master key storage (32 random bytes):
//! - In unit tests (`#[cfg(test)]`) or when `ANTIDEBROWSER_VAULT_TEST_KEY` is set: deterministic
//!   in-memory key (no GUI/Keychain required for SSH/CI test runs).
//! - On macOS: stored in macOS Keychain (`com.antidebrowser.desktop` / `vault-master-key`).
//! - On Windows: protected with DPAPI (`CryptProtectData` + `CRYPTPROTECT_UI_FORBIDDEN`) and
//!   persisted atomically to `<data_dir>/vault.key.dpapi`.
//! - On other OSes (fallback): persisted atomically to `<data_dir>/vault.key` with mode `0o600`.

use std::fmt;
#[cfg(any(test, not(target_os = "macos")))]
use std::fs;
use std::io;
use std::path::Path;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

#[cfg(any(test, not(target_os = "macos")))]
use crate::prefs::write_file_atomic;

pub const ENCRYPTED_PREFIX: &str = "enc:v1:";
pub const VAULT_TEST_KEY_ENV: &str = "ANTIDEBROWSER_VAULT_TEST_KEY";

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

#[cfg(all(target_os = "macos", not(test)))]
const KEYCHAIN_ACCOUNT: &str = "vault-master-key";

#[cfg(all(target_os = "windows", not(test)))]
const DPAPI_KEY_FILENAME: &str = "vault.key.dpapi";

#[cfg(any(test, all(not(target_os = "macos"), not(target_os = "windows"))))]
const FALLBACK_KEY_FILENAME: &str = "vault.key";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("vault master key storage error: {0}")]
    KeyStorage(String),
    #[error("vault cryptography error: {0}")]
    Crypto(String),
    #[error("invalid encrypted secret format: {0}")]
    InvalidFormat(String),
}

/// Authenticated symmetric vault holding a 256-bit master key zeroized on drop.
pub struct Vault {
    key: [u8; KEY_LEN],
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vault([REDACTED])")
    }
}

impl Vault {
    /// Creates a vault directly from a 32-byte key.
    pub fn from_key_bytes(key: [u8; KEY_LEN]) -> Self {
        Self { key }
    }

    /// Creates an ephemeral in-memory vault with a fresh random 256-bit key.
    pub fn ephemeral() -> Self {
        let mut key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }

    /// Opens or initializes the vault master key for `data_dir` (`None` = in-memory DB).
    pub fn open(data_dir: Option<&Path>) -> Result<Self, VaultError> {
        #[cfg(any(test, debug_assertions))]
        if let Ok(raw) = std::env::var(VAULT_TEST_KEY_ENV) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Self::from_key_bytes(derive_test_key(trimmed)));
            }
        }

        #[cfg(test)]
        {
            let _ = data_dir;
            Ok(Self::from_key_bytes(derive_test_key("antidebrowser-cfg-test-default-vault-key-v1")))
        }

        #[cfg(not(test))]
        {
            let Some(dir) = data_dir else {
                return Ok(Self::ephemeral());
            };
            Self::open_platform_key(dir)
        }
    }

    /// Returns `true` if `value` carries the `"enc:v1:"` encrypted envelope prefix.
    pub fn is_encrypted(value: &str) -> bool {
        value.starts_with(ENCRYPTED_PREFIX)
    }

    /// Encrypts `plaintext` with AES-256-GCM and a fresh 96-bit random nonce.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, VaultError> {
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .map_err(|e| VaultError::Crypto(format!("encryption failed: {e}")))?;

        let mut payload = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        Ok(format!("{ENCRYPTED_PREFIX}{}", BASE64_STANDARD.encode(&payload)))
    }

    /// Decrypts an `"enc:v1:<base64>"` string produced by [`Self::encrypt`].
    pub fn decrypt(&self, encoded: &str) -> Result<String, VaultError> {
        let Some(b64) = encoded.strip_prefix(ENCRYPTED_PREFIX) else {
            return Err(VaultError::InvalidFormat("missing 'enc:v1:' prefix".into()));
        };
        let payload = BASE64_STANDARD
            .decode(b64)
            .map_err(|e| VaultError::InvalidFormat(format!("invalid base64 payload: {e}")))?;
        if payload.len() < NONCE_LEN + TAG_LEN {
            return Err(VaultError::InvalidFormat("encrypted payload truncated".into()));
        }
        let (nonce_bytes, ciphertext) = payload.split_at(NONCE_LEN);
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("invalid nonce length".into()))?;
        let nonce = Nonce::from(nonce_arr);
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
        let mut plain = cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| VaultError::Crypto("authentication tag verification failed".into()))?;
        let text = String::from_utf8(plain.clone())
            .map_err(|e| VaultError::InvalidFormat(format!("decrypted secret is not valid UTF-8: {e}")));
        plain.zeroize();
        text
    }

    #[cfg(all(target_os = "macos", not(test)))]
    fn open_platform_key(_data_dir: &Path) -> Result<Self, VaultError> {
        use security_framework::passwords::{get_generic_password, set_generic_password};

        const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
        const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;

        match get_generic_password(crate::APP_IDENTIFIER, KEYCHAIN_ACCOUNT) {
            Ok(mut bytes) => {
                let res = bytes_to_key(&bytes);
                bytes.zeroize();
                Ok(Self::from_key_bytes(res?))
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => {
                let mut key = [0u8; KEY_LEN];
                OsRng.fill_bytes(&mut key);
                match set_generic_password(crate::APP_IDENTIFIER, KEYCHAIN_ACCOUNT, &key) {
                    Ok(()) => Ok(Self::from_key_bytes(key)),
                    Err(set_err) if set_err.code() == ERR_SEC_DUPLICATE_ITEM => {
                        key.zeroize();
                        let mut existing = get_generic_password(crate::APP_IDENTIFIER, KEYCHAIN_ACCOUNT)
                            .map_err(|e| VaultError::KeyStorage(format!("macOS Keychain read after race failed: {e}")))?;
                        let res = bytes_to_key(&existing);
                        existing.zeroize();
                        Ok(Self::from_key_bytes(res?))
                    }
                    Err(set_err) => {
                        key.zeroize();
                        Err(VaultError::KeyStorage(format!("macOS Keychain write failed: {set_err}")))
                    }
                }
            }
            Err(err) => Err(VaultError::KeyStorage(format!("macOS Keychain read failed: {err}"))),
        }
    }

    #[cfg(all(target_os = "windows", not(test)))]
    fn open_platform_key(data_dir: &Path) -> Result<Self, VaultError> {
        let key_path = data_dir.join(DPAPI_KEY_FILENAME);
        if key_path.is_file() {
            let protected = fs::read(&key_path)?;
            let mut raw = dpapi_unprotect(&protected)?;
            let res = bytes_to_key(&raw);
            raw.zeroize();
            return Ok(Self::from_key_bytes(res?));
        }
        let mut key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut key);
        let protected = dpapi_protect(&key)?;
        write_file_atomic(&key_path, &protected)?;
        Ok(Self::from_key_bytes(key))
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows"), not(test)))]
    fn open_platform_key(data_dir: &Path) -> Result<Self, VaultError> {
        Self::open_file_key(data_dir)
    }

    /// Reads or generates `<data_dir>/vault.key` with `0o600` permissions on Unix.
    #[cfg(any(test, all(not(target_os = "macos"), not(target_os = "windows"))))]
    pub(crate) fn open_file_key(data_dir: &Path) -> Result<Self, VaultError> {
        let key_path = data_dir.join(FALLBACK_KEY_FILENAME);
        if key_path.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
            }
            let mut raw = fs::read(&key_path)?;
            let res = bytes_to_key(&raw);
            raw.zeroize();
            return Ok(Self::from_key_bytes(res?));
        }
        let mut key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut key);
        write_file_atomic(&key_path, &key)?;
        Ok(Self::from_key_bytes(key))
    }
}

#[cfg(any(test, debug_assertions))]
fn derive_test_key(raw: &str) -> [u8; KEY_LEN] {
    if raw.len() == KEY_LEN * 2 {
        if let Some(decoded) = decode_hex_32(raw) {
            return decoded;
        }
    }
    let digest = Sha256::digest(raw.as_bytes());
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&digest);
    key
}

#[cfg(any(test, debug_assertions))]
fn decode_hex_32(s: &str) -> Option<[u8; KEY_LEN]> {
    let bytes = s.as_bytes();
    if bytes.len() != KEY_LEN * 2 {
        return None;
    }
    let hex_nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; KEY_LEN];
    for i in 0..KEY_LEN {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn bytes_to_key(bytes: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
    if bytes.len() != KEY_LEN {
        return Err(VaultError::KeyStorage(format!(
            "unexpected master key length: expected {KEY_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(bytes);
    Ok(key)
}

#[cfg(all(target_os = "windows", not(test)))]
fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(VaultError::KeyStorage(format!(
            "Windows DPAPI CryptProtectData failed: {}",
            io::Error::last_os_error()
        )));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let result = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(result)
}

#[cfg(all(target_os = "windows", not(test)))]
fn dpapi_unprotect(protected: &[u8]) -> Result<Vec<u8>, VaultError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: protected.len() as u32,
        pbData: protected.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(VaultError::KeyStorage(format!(
            "Windows DPAPI CryptUnprotectData failed: {}",
            io::Error::last_os_error()
        )));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let result = slice.to_vec();
    unsafe {
        std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        LocalFree(out_blob.pbData as _);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("antidebrowser-vault-{prefix}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_random_nonces_and_tamper_detection() {
        let vault = Vault::ephemeral();
        assert_eq!(format!("{vault:?}"), "Vault([REDACTED])");

        let secret = "s3cr3t-p@ss:with:unicode-пароль-🔐";
        let c1 = vault.encrypt(secret).unwrap();
        let c2 = vault.encrypt(secret).unwrap();
        assert!(Vault::is_encrypted(&c1) && Vault::is_encrypted(&c2));
        assert!(!c1.contains(secret) && !c1.contains("s3cr3t"));
        assert_ne!(c1, c2, "each encryption must use a fresh random 96-bit nonce");
        assert_eq!(vault.decrypt(&c1).unwrap(), secret);
        assert_eq!(vault.decrypt(&c2).unwrap(), secret);

        // Wrong key must fail authentication tag check
        let other = Vault::ephemeral();
        assert!(matches!(other.decrypt(&c1), Err(VaultError::Crypto(_))));

        // Tampered ciphertext must fail authentication tag check
        let mut raw = BASE64_STANDARD.decode(c1.strip_prefix(ENCRYPTED_PREFIX).unwrap()).unwrap();
        *raw.last_mut().unwrap() ^= 0x01;
        let tampered = format!("{ENCRYPTED_PREFIX}{}", BASE64_STANDARD.encode(&raw));
        assert!(matches!(vault.decrypt(&tampered), Err(VaultError::Crypto(_))));

        // Missing prefix / truncated payload must fail InvalidFormat
        assert!(matches!(vault.decrypt("plain-password"), Err(VaultError::InvalidFormat(_))));
        assert!(matches!(vault.decrypt("enc:v1:AAAA"), Err(VaultError::InvalidFormat(_))));
    }

    #[test]
    fn file_fallback_key_persists_with_0600_and_test_key_derivation() {
        let tmp = TempDirGuard::new("file-key");
        let v1 = Vault::open_file_key(&tmp.0).unwrap();
        let key_file = tmp.0.join(FALLBACK_KEY_FILENAME);
        assert!(key_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&key_file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let ct = v1.encrypt("persisted-secret").unwrap();
        let v2 = Vault::open_file_key(&tmp.0).unwrap();
        assert_eq!(v2.decrypt(&ct).unwrap(), "persisted-secret");

        // Hex vs arbitrary passphrase derivation
        let hex_key = derive_test_key(&"ab".repeat(32));
        assert_eq!(hex_key, [0xab; 32]);
        let str_key = derive_test_key("my-ci-test-passphrase");
        assert_eq!(str_key, derive_test_key("my-ci-test-passphrase"));
        assert_ne!(str_key, hex_key);
    }
}
