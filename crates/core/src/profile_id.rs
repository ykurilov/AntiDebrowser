//! Profile ID validation, generation, and canonical path containment inside `profiles_root`.

use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use uuid::Uuid;

use crate::process_macos::strip_windows_verbatim_prefix;

pub const MAX_PROFILE_ID_LEN: usize = 128;

#[derive(Debug, Error)]
pub enum ProfileIdError {
    #[error("profile id must not be empty")]
    Empty,
    #[error("profile id exceeds maximum length of {max} characters (got {len})")]
    TooLong { len: usize, max: usize },
    #[error("profile id '{0}' must match ^[A-Za-z0-9][A-Za-z0-9_-]{{0,127}}$")]
    InvalidFormat(String),
    #[error("profile id '{0}' is a reserved Windows device name")]
    ReservedDeviceName(String),
    #[error("profile id '{0}' is reserved")]
    ReservedId(String),
    #[error("resolved profile path '{path}' escapes profiles root '{root}'")]
    PathEscapesRoot { path: PathBuf, root: PathBuf },
    #[error("filesystem error while resolving profile path: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates a profile ID against `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$` and rejects
/// Windows reserved device names case-insensitively.
pub fn validate_profile_id(id: &str) -> Result<(), ProfileIdError> {
    if id.is_empty() {
        return Err(ProfileIdError::Empty);
    }
    if id.len() > MAX_PROFILE_ID_LEN {
        return Err(ProfileIdError::TooLong { len: id.len(), max: MAX_PROFILE_ID_LEN });
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ProfileIdError::InvalidFormat(id.to_owned()));
    }
    if id.eq_ignore_ascii_case("default") {
        return Err(ProfileIdError::ReservedId(id.to_owned()));
    }
    if is_reserved_windows_device_name(id) {
        return Err(ProfileIdError::ReservedDeviceName(id.to_owned()));
    }
    Ok(())
}

/// Generates a unique safe profile ID of the form `p_<12_hex_chars>`.
pub fn generate_profile_id() -> String {
    format!("p_{}", &Uuid::new_v4().simple().to_string()[..12])
}

/// Validates `profile_id` and returns a canonical absolute path strictly inside `profiles_root`.
pub fn resolve_profile_dir(profiles_root: &Path, profile_id: &str) -> Result<PathBuf, ProfileIdError> {
    resolve_profile_dir_inner(profiles_root, profile_id, false)
}

/// Resolves a canonical path strictly inside `profiles_root` for an existing DB profile record,
/// allowing legacy reserved IDs like `"default"` while still enforcing full path containment.
pub(crate) fn resolve_existing_profile_dir(profiles_root: &Path, profile_id: &str) -> Result<PathBuf, ProfileIdError> {
    resolve_profile_dir_inner(profiles_root, profile_id, true)
}

fn resolve_profile_dir_inner(
    profiles_root: &Path,
    profile_id: &str,
    allow_reserved_id: bool,
) -> Result<PathBuf, ProfileIdError> {
    match validate_profile_id(profile_id) {
        Ok(()) => {}
        Err(ProfileIdError::ReservedId(_)) if allow_reserved_id => {}
        Err(err) => return Err(err),
    }
    let mut comps = Path::new(profile_id).components();
    if !matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None)) {
        return Err(ProfileIdError::InvalidFormat(profile_id.to_owned()));
    }

    let root = canonicalize_or_normalize_root(profiles_root)?;
    let candidate = root.join(profile_id);

    match std::fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            let resolved = match std::fs::canonicalize(&candidate) {
                Ok(p) => strip_windows_verbatim_prefix(p),
                Err(_) if meta.file_type().is_symlink() => {
                    return Err(ProfileIdError::PathEscapesRoot { path: candidate, root });
                }
                Err(err) => return Err(ProfileIdError::Io(err)),
            };
            if !resolved.starts_with(&root) || resolved == root {
                return Err(ProfileIdError::PathEscapesRoot { path: resolved, root });
            }
            return Ok(resolved);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(ProfileIdError::Io(err)),
    }

    if !candidate.starts_with(&root) || candidate.parent() != Some(root.as_path()) {
        return Err(ProfileIdError::PathEscapesRoot { path: candidate, root });
    }
    Ok(candidate)
}

fn is_reserved_windows_device_name(id: &str) -> bool {
    let b = id.as_bytes();
    if !matches!(b.len(), 3 | 4) {
        return false;
    }
    let up = [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase(), b[2].to_ascii_uppercase()];
    if b.len() == 3 {
        matches!(&up, b"CON" | b"PRN" | b"AUX" | b"NUL")
    } else {
        matches!((&up, b[3]), (b"COM" | b"LPT", b'1'..=b'9'))
    }
}

fn canonicalize_or_normalize_root(profiles_root: &Path) -> Result<PathBuf, ProfileIdError> {
    let abs = if profiles_root.is_absolute() {
        profiles_root.to_path_buf()
    } else {
        std::env::current_dir()?.join(profiles_root)
    };
    if abs.exists() {
        return Ok(strip_windows_verbatim_prefix(std::fs::canonicalize(&abs)?));
    }

    let mut normalized = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => { normalized.pop(); }
            other => normalized.push(other.as_os_str()),
        }
    }

    let mut missing = Vec::new();
    let mut cursor = normalized.as_path();
    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            missing.push(name.to_os_string());
        }
        let Some(parent) = cursor.parent() else { break };
        cursor = parent;
    }

    let mut base = if cursor.exists() {
        strip_windows_verbatim_prefix(std::fs::canonicalize(cursor)?)
    } else {
        strip_windows_verbatim_prefix(cursor.to_path_buf())
    };
    for seg in missing.into_iter().rev() {
        base.push(seg);
    }
    Ok(strip_windows_verbatim_prefix(base))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn validates_ids_generates_unique_and_enforces_path_containment() {
        let max_id = "a".repeat(128);
        for valid in ["a", "0", "p_1234567890ab", "Profile-01_Main", "COM0", "COM10", "LPT0", "LPT10", "console", max_id.as_str()] {
            assert!(validate_profile_id(valid).is_ok(), "valid={valid}");
        }
        assert!(matches!(validate_profile_id(""), Err(ProfileIdError::Empty)));
        assert!(matches!(validate_profile_id(&"a".repeat(129)), Err(ProfileIdError::TooLong { len: 129, max: 128 })));
        for invalid in [
            "-starts-with-dash", "_starts-with-underscore", "..", ".", "../escape", "a/../b",
            "a/b", "a\\b", "/abs/path", "has space", "dot.inside", "cyrillic_профиль", "null\0byte", "prof:1",
        ] {
            assert!(matches!(validate_profile_id(invalid), Err(ProfileIdError::InvalidFormat(_))));
        }
        for name in ["CON", "con", "Con", "PRN", "prn", "AUX", "aux", "NUL", "nul"] {
            assert!(matches!(validate_profile_id(name), Err(ProfileIdError::ReservedDeviceName(_))));
        }
        for n in 1..=9 {
            for p in ["COM", "com", "LPT", "lpt"] {
                assert!(matches!(validate_profile_id(&format!("{p}{n}")), Err(ProfileIdError::ReservedDeviceName(_))));
            }
        }

        let mut seen = HashSet::new();
        for _ in 0..100 {
            let id = generate_profile_id();
            assert!(id.starts_with("p_") && id.len() == 14 && id[2..].bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(validate_profile_id(&id).is_ok() && seen.insert(id));
        }

        let tmp = std::env::temp_dir().join(format!("antidebrowser-profile-id-{}", Uuid::new_v4().simple()));
        let root = tmp.join("profiles");
        std::fs::create_dir_all(&tmp).unwrap();
        let resolved = resolve_profile_dir(&root, "p_abcdef123456").unwrap();
        assert!(resolved.is_absolute() && resolved.file_name().and_then(|s| s.to_str()) == Some("p_abcdef123456"));
        for bad in ["../outside", "/etc/passwd", "CON"] {
            assert!(resolve_profile_dir(&root, bad).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tmp.join("outside");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::create_dir_all(&outside).unwrap();
            symlink(&outside, root.join("p_escape123456")).unwrap();
            symlink(tmp.join("nonexistent_outside"), root.join("p_dangling1234")).unwrap();
            assert!(matches!(resolve_profile_dir(&root, "p_escape123456"), Err(ProfileIdError::PathEscapesRoot { .. })));
            assert!(matches!(resolve_profile_dir(&root, "p_dangling1234"), Err(ProfileIdError::PathEscapesRoot { .. })));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn audit3_rejects_reserved_default_profile_id_case_insensitively() {
        for name in ["default", "DEFAULT", "Default", "DeFaUlT"] {
            assert!(
                matches!(validate_profile_id(name), Err(ProfileIdError::ReservedId(_))),
                "expected ReservedId for {name}"
            );
            assert!(resolve_profile_dir(Path::new("/tmp/profiles"), name).is_err());
        }
    }
}
