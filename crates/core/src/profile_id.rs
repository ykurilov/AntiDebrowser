//! Profile ID validation, generation, and canonical path containment inside `profiles_root`.

use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use uuid::Uuid;

/// Maximum permitted length of a profile identifier.
pub const MAX_PROFILE_ID_LEN: usize = 128;

/// Errors returned during profile ID validation or profile directory resolution.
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
    #[error("resolved profile path '{path}' escapes profiles root '{root}'")]
    PathEscapesRoot { path: PathBuf, root: PathBuf },
    #[error("filesystem error while resolving profile path: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates a profile identifier against `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`
/// and rejects Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`)
/// case-insensitively.
pub fn validate_profile_id(id: &str) -> Result<(), ProfileIdError> {
    if id.is_empty() {
        return Err(ProfileIdError::Empty);
    }
    if id.len() > MAX_PROFILE_ID_LEN {
        return Err(ProfileIdError::TooLong {
            len: id.len(),
            max: MAX_PROFILE_ID_LEN,
        });
    }

    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ProfileIdError::InvalidFormat(id.to_owned()));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(ProfileIdError::InvalidFormat(id.to_owned()));
    }

    if is_reserved_windows_device_name(id) {
        return Err(ProfileIdError::ReservedDeviceName(id.to_owned()));
    }

    Ok(())
}

/// Generates a unique safe profile ID of the form `p_<12_hex_chars>`.
pub fn generate_profile_id() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    format!("p_{}", &hex[..12])
}

/// Validates `profile_id` and returns a canonical absolute directory path
/// guaranteed to remain strictly contained inside `profiles_root`.
pub fn resolve_profile_dir(
    profiles_root: &Path,
    profile_id: &str,
) -> Result<PathBuf, ProfileIdError> {
    validate_profile_id(profile_id)?;

    // Ensure `profile_id` parses as a single normal path segment.
    let mut id_components = Path::new(profile_id).components();
    match (id_components.next(), id_components.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => return Err(ProfileIdError::InvalidFormat(profile_id.to_owned())),
    }

    let canonical_root = canonicalize_or_normalize_root(profiles_root)?;
    let candidate = canonical_root.join(profile_id);

    // If the entry already exists (or is a symlink, even dangling), verify it cannot escape root.
    match std::fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                match std::fs::canonicalize(&candidate) {
                    Ok(resolved) => {
                        if !resolved.starts_with(&canonical_root) || resolved == canonical_root {
                            return Err(ProfileIdError::PathEscapesRoot {
                                path: resolved,
                                root: canonical_root,
                            });
                        }
                        return Ok(resolved);
                    }
                    Err(_) => {
                        // Dangling symlink inside profiles_root is rejected to prevent escaping on creation.
                        return Err(ProfileIdError::PathEscapesRoot {
                            path: candidate,
                            root: canonical_root,
                        });
                    }
                }
            } else {
                let resolved = std::fs::canonicalize(&candidate)?;
                if !resolved.starts_with(&canonical_root) || resolved == canonical_root {
                    return Err(ProfileIdError::PathEscapesRoot {
                        path: resolved,
                        root: canonical_root,
                    });
                }
                return Ok(resolved);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(ProfileIdError::Io(err)),
    }

    if !candidate.starts_with(&canonical_root) || candidate.parent() != Some(canonical_root.as_path())
    {
        return Err(ProfileIdError::PathEscapesRoot {
            path: candidate,
            root: canonical_root,
        });
    }

    Ok(candidate)
}

fn is_reserved_windows_device_name(id: &str) -> bool {
    let bytes = id.as_bytes();
    match bytes.len() {
        3 => {
            let up = [
                bytes[0].to_ascii_uppercase(),
                bytes[1].to_ascii_uppercase(),
                bytes[2].to_ascii_uppercase(),
            ];
            matches!(&up, b"CON" | b"PRN" | b"AUX" | b"NUL")
        }
        4 => {
            let up = [
                bytes[0].to_ascii_uppercase(),
                bytes[1].to_ascii_uppercase(),
                bytes[2].to_ascii_uppercase(),
                bytes[3],
            ];
            matches!(
                (&up[0..3], up[3]),
                (b"COM" | b"LPT", b'1'..=b'9')
            )
        }
        _ => false,
    }
}

/// Resolves `profiles_root` to an absolute path, canonicalizing the deepest existing ancestor
/// so symlinks like `/var` -> `/private/var` on macOS are handled consistently even before
/// `profiles_root` itself is created on disk.
fn canonicalize_or_normalize_root(profiles_root: &Path) -> Result<PathBuf, ProfileIdError> {
    let abs = if profiles_root.is_absolute() {
        profiles_root.to_path_buf()
    } else {
        std::env::current_dir()?.join(profiles_root)
    };

    if abs.exists() {
        return Ok(std::fs::canonicalize(&abs)?);
    }

    let normalized = lexical_normalize(&abs);

    // Find deepest existing ancestor and canonicalize it, then append the missing tail.
    let mut missing_segments = Vec::new();
    let mut cursor = normalized.as_path();
    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            missing_segments.push(name.to_os_string());
        }
        match cursor.parent() {
            Some(parent) => cursor = parent,
            None => break,
        }
    }

    let mut base = if cursor.exists() {
        std::fs::canonicalize(cursor)?
    } else {
        cursor.to_path_buf()
    };

    for seg in missing_segments.into_iter().rev() {
        base.push(seg);
    }

    Ok(base)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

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
    fn valid_profile_ids_pass() {
        for valid in [
            "a",
            "0",
            "p_1234567890ab",
            "Profile-01_Main",
            "COM0",
            "COM10",
            "LPT0",
            "LPT10",
            "console",
            &"a".repeat(128),
        ] {
            assert!(
                validate_profile_id(valid).is_ok(),
                "expected '{valid}' to be valid"
            );
        }
    }

    #[test]
    fn invalid_profile_ids_and_path_traversal_are_rejected() {
        assert!(matches!(validate_profile_id(""), Err(ProfileIdError::Empty)));
        assert!(matches!(
            validate_profile_id(&"a".repeat(129)),
            Err(ProfileIdError::TooLong { len: 129, max: 128 })
        ));

        for invalid in [
            "-starts-with-dash",
            "_starts-with-underscore",
            "..",
            ".",
            "../escape",
            "a/../b",
            "a/b",
            "a\\b",
            "/abs/path",
            "has space",
            "dot.inside",
            "cyrillic_профиль",
            "null\0byte",
            "prof:1",
        ] {
            assert!(
                matches!(
                    validate_profile_id(invalid),
                    Err(ProfileIdError::InvalidFormat(_))
                ),
                "expected '{invalid}' to be rejected with InvalidFormat"
            );
        }
    }

    #[test]
    fn windows_reserved_device_names_are_rejected_case_insensitively() {
        let mut reserved = vec![
            "CON".to_string(),
            "con".to_string(),
            "Con".to_string(),
            "PRN".to_string(),
            "prn".to_string(),
            "AUX".to_string(),
            "aux".to_string(),
            "NUL".to_string(),
            "nul".to_string(),
        ];
        for n in 1..=9 {
            reserved.push(format!("COM{n}"));
            reserved.push(format!("com{n}"));
            reserved.push(format!("LPT{n}"));
            reserved.push(format!("lpt{n}"));
        }

        for name in reserved {
            assert!(
                matches!(
                    validate_profile_id(&name),
                    Err(ProfileIdError::ReservedDeviceName(_))
                ),
                "expected reserved name '{name}' to be rejected"
            );
        }
    }

    #[test]
    fn generate_profile_id_produces_unique_valid_ids() {
        let mut seen = HashSet::new();
        for _ in 0..100 {
            let id = generate_profile_id();
            assert!(id.starts_with("p_"), "id '{id}' must start with p_");
            assert_eq!(id.len(), 14, "id '{id}' must be p_ + 12 hex chars");
            assert!(
                id[2..].bytes().all(|b| b.is_ascii_hexdigit()),
                "id '{id}' suffix must be hex"
            );
            assert!(validate_profile_id(&id).is_ok());
            assert!(seen.insert(id), "generated duplicate profile id");
        }
    }

    #[test]
    fn resolve_profile_dir_enforces_containment_and_blocks_traversal() {
        let tmp = TempDirGuard::new("profile-id");
        let root = tmp.path().join("profiles");

        let resolved = resolve_profile_dir(&root, "p_abcdef123456").expect("valid dir");
        assert!(resolved.is_absolute());
        assert_eq!(
            resolved.file_name().and_then(|s| s.to_str()),
            Some("p_abcdef123456")
        );

        assert!(resolve_profile_dir(&root, "../outside").is_err());
        assert!(resolve_profile_dir(&root, "/etc/passwd").is_err());
        assert!(resolve_profile_dir(&root, "CON").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_profile_dir_rejects_symlink_escaping_root() {
        use std::os::unix::fs::symlink;

        let tmp = TempDirGuard::new("profile-id-symlink");
        let root = tmp.path().join("profiles");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let escaping_link = root.join("p_escape123456");
        symlink(&outside, &escaping_link).unwrap();

        let err = resolve_profile_dir(&root, "p_escape123456").unwrap_err();
        assert!(
            matches!(err, ProfileIdError::PathEscapesRoot { .. }),
            "expected PathEscapesRoot, got {err:?}"
        );

        let dangling_link = root.join("p_dangling1234");
        symlink(tmp.path().join("nonexistent_outside"), &dangling_link).unwrap();
        let err = resolve_profile_dir(&root, "p_dangling1234").unwrap_err();
        assert!(matches!(err, ProfileIdError::PathEscapesRoot { .. }));
    }
}
