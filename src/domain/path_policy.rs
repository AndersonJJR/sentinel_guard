//! Pure domain path validation and system directory protection policies.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::domain::errors::DomainError;

/// Hidden subdirectory inside `quarantine_dir` used to store rejected files safely.
pub const ISOLATED_SUBDIR_NAME: &str = ".isolated";

/// Critical operating system directories that Sentinel Guard must never inspect or mutate.
pub const FORBIDDEN_SYSTEM_DIRS: &[&str] = &[
    "/etc", "/bin", "/usr", "/root", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/boot",
];

/// Rejects the filesystem root `/` and any critical operating system directory prefix.
pub fn reject_forbidden_system_dir(path: &Path) -> Result<(), DomainError> {
    if path == Path::new("/") {
        return Err(DomainError::ForbiddenSystemDirectory(
            path.display().to_string(),
        ));
    }

    for forbidden in FORBIDDEN_SYSTEM_DIRS {
        if path.starts_with(forbidden) {
            return Err(DomainError::ForbiddenSystemDirectory(
                path.display().to_string(),
            ));
        }
    }

    Ok(())
}

/// Ensures that `quarantine_dir` and `approved_dir` are distinct and neither contains the other.
pub fn ensure_distinct_non_nested_dirs(
    quarantine_dir: &Path,
    approved_dir: &Path,
) -> Result<(), DomainError> {
    if quarantine_dir == approved_dir
        || approved_dir.starts_with(quarantine_dir)
        || quarantine_dir.starts_with(approved_dir)
    {
        return Err(DomainError::InvalidPath(
            "quarantine_dir and approved_dir must be distinct and must not contain each other"
                .to_string(),
        ));
    }

    Ok(())
}

/// Rejects paths that denote a directory or trailing `.` segment (`/`-suffix, `\`-suffix, `.`, `/.`, `\.`).
pub fn reject_directory_or_dot_suffix(path: &Path, label: &str) -> Result<(), DomainError> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.ends_with(b"/")
        || raw_bytes.ends_with(b"\\")
        || raw_bytes == b"."
        || raw_bytes.ends_with(b"/.")
        || raw_bytes.ends_with(b"\\.")
    {
        return Err(DomainError::InvalidPath(format!(
            "{label} path must reference a file rather than a directory or trailing '.': {}",
            path.display()
        )));
    }

    Ok(())
}

/// Rejects empty paths (`InvalidPath`) and paths containing embedded NUL bytes (`PathTraversalAttempt`).
pub fn reject_empty_and_null_bytes(path: &Path, label: &str) -> Result<(), DomainError> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() {
        return Err(DomainError::InvalidPath(format!(
            "{label} path must not be empty"
        )));
    }

    if raw_bytes.contains(&0) {
        return Err(DomainError::PathTraversalAttempt(format!(
            "{label} path contains null byte"
        )));
    }

    Ok(())
}

/// Validates an absolute, non-traversal, non-system path lexically without requiring a leaf file name.
pub fn validate_absolute_non_system_path(raw_path: &Path, label: &str) -> Result<(), DomainError> {
    reject_empty_and_null_bytes(raw_path, label)?;

    if !raw_path.is_absolute() {
        return Err(DomainError::InvalidPath(format!(
            "{label} path must be absolute: {}",
            raw_path.display()
        )));
    }

    for component in raw_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Parent directory traversal ('..') is not allowed in {label} path: {}",
                raw_path.display()
            )));
        }
    }

    reject_forbidden_system_dir(raw_path)
}

/// Validates an absolute, non-traversal, non-system file path lexically and returns its sanitized file name.
pub fn validate_absolute_non_system_file_path(
    raw_path: &Path,
    label: &str,
) -> Result<String, DomainError> {
    validate_absolute_non_system_path(raw_path, label)?;
    reject_directory_or_dot_suffix(raw_path, label)?;
    sanitize_file_name(raw_path)
}

/// Extracts and validates a safe UTF-8 file name from `source_path`, rejecting traversal vectors.
pub fn sanitize_file_name(source_path: &Path) -> Result<String, DomainError> {
    reject_empty_and_null_bytes(source_path, "Source")?;
    reject_directory_or_dot_suffix(source_path, "Source")?;

    for component in source_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Parent directory traversal ('..') is not allowed: {}",
                source_path.display()
            )));
        }
    }

    let raw_name = source_path.file_name().ok_or_else(|| {
        DomainError::InvalidPath(format!(
            "Source path does not contain a file name: {}",
            source_path.display()
        ))
    })?;

    let name = raw_name.to_str().ok_or_else(|| {
        DomainError::InvalidPath(format!(
            "File name is not valid UTF-8: {}",
            source_path.display()
        ))
    })?;

    if name.is_empty() || name == "." {
        return Err(DomainError::InvalidPath(format!(
            "Invalid file name '{name}' in path: {}",
            source_path.display()
        )));
    }

    if name == ".." {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Forbidden '..' file name in path: {}",
            source_path.display()
        )));
    }

    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(DomainError::PathTraversalAttempt(format!(
            "File name contains forbidden path separator or null byte: {}",
            source_path.display()
        )));
    }

    if name.chars().any(char::is_control) {
        return Err(DomainError::InvalidPath(format!(
            "File name contains control characters: {}",
            source_path.display()
        )));
    }

    Ok(name.to_string())
}

/// Resolves and validates the target path of an isolated file strictly inside `<quarantine_dir>/.isolated/`.
pub fn resolve_isolated_file_path(
    quarantine_dir: &Path,
    sanitized_name: &str,
) -> Result<PathBuf, DomainError> {
    validate_absolute_non_system_path(quarantine_dir, "Quarantine directory")?;

    if sanitized_name.contains('\0')
        || sanitized_name.contains('/')
        || sanitized_name.contains('\\')
    {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Isolated file name contains forbidden path separator or null byte: {sanitized_name}"
        )));
    }

    let validated_name = sanitize_file_name(Path::new(sanitized_name))?;
    if validated_name != sanitized_name {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Isolated file name failed strict normalization check: {sanitized_name}"
        )));
    }

    let isolated_dir = quarantine_dir.join(ISOLATED_SUBDIR_NAME);
    let target_path = isolated_dir.join(&validated_name);

    reject_forbidden_system_dir(&target_path)?;
    if target_path.parent() != Some(isolated_dir.as_path())
        || !target_path.starts_with(&isolated_dir)
    {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Resolved isolated file path escaped '.isolated' directory: {}",
            target_path.display()
        )));
    }

    Ok(target_path)
}

/// Validates and extracts a safe relative subpath strictly inside `quarantine_dir`.
///
/// Rejects traversal vectors (`..`, `.`, null bytes, backslashes, control chars),
/// forbidden system directories, the `.isolated` directory, and (on Unix) any symlink
/// along intermediate directories or the target file itself.
pub fn sanitize_relative_subpath(
    quarantine_dir: &Path,
    full_path: &Path,
) -> Result<PathBuf, DomainError> {
    reject_empty_and_null_bytes(quarantine_dir, "Quarantine directory")?;
    reject_empty_and_null_bytes(full_path, "Source")?;
    reject_directory_or_dot_suffix(full_path, "Source")?;

    for component in quarantine_dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Parent directory traversal ('..') is not allowed in Quarantine directory: {}",
                quarantine_dir.display()
            )));
        }
    }

    for component in full_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Parent directory traversal ('..') is not allowed: {}",
                full_path.display()
            )));
        }
    }

    reject_forbidden_system_dir(quarantine_dir)?;
    reject_forbidden_system_dir(full_path)?;

    let rel_path = full_path.strip_prefix(quarantine_dir).map_err(|_| {
        DomainError::PathTraversalAttempt(format!(
            "Source path '{}' is outside configured quarantine directory '{}'",
            full_path.display(),
            quarantine_dir.display()
        ))
    })?;

    if rel_path.as_os_str().is_empty() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Source path '{}' must be strictly inside quarantine directory '{}'",
            full_path.display(),
            quarantine_dir.display()
        )));
    }

    let rel_str = rel_path.to_str().ok_or_else(|| {
        DomainError::InvalidPath(format!(
            "Relative path is not valid UTF-8: {}",
            full_path.display()
        ))
    })?;

    for raw_seg in rel_str.split('/') {
        if raw_seg == ".." || raw_seg.contains('\\') || raw_seg.contains('\0') {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Relative path contains forbidden traversal segment '{raw_seg}': {}",
                full_path.display()
            )));
        }
        if raw_seg.is_empty() || raw_seg == "." {
            return Err(DomainError::InvalidPath(format!(
                "Relative path contains empty or '.' segment: {}",
                full_path.display()
            )));
        }
    }

    let mut sanitized_rel = PathBuf::new();
    for (idx, component) in rel_path.components().enumerate() {
        match component {
            Component::Normal(part) => {
                let seg = part.to_str().ok_or_else(|| {
                    DomainError::InvalidPath(format!(
                        "Path component is not valid UTF-8: {}",
                        full_path.display()
                    ))
                })?;

                if seg.is_empty() || seg == "." {
                    return Err(DomainError::InvalidPath(format!(
                        "Invalid path component '{seg}' in path: {}",
                        full_path.display()
                    )));
                }
                if seg == ".." || seg.contains('/') || seg.contains('\\') || seg.contains('\0') {
                    return Err(DomainError::PathTraversalAttempt(format!(
                        "Path component contains forbidden traversal character: {}",
                        full_path.display()
                    )));
                }
                if seg.chars().any(char::is_control) {
                    return Err(DomainError::InvalidPath(format!(
                        "Path component contains control characters: {}",
                        full_path.display()
                    )));
                }
                if idx == 0 && seg == ISOLATED_SUBDIR_NAME {
                    return Err(DomainError::PathTraversalAttempt(format!(
                        "Files inside '{ISOLATED_SUBDIR_NAME}' must never be reprocessed: {}",
                        full_path.display()
                    )));
                }

                sanitized_rel.push(seg);
            }
            Component::CurDir => {
                return Err(DomainError::InvalidPath(format!(
                    "Current directory component '.' is not allowed in relative path: {}",
                    full_path.display()
                )));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Forbidden non-normal component in relative path: {}",
                    full_path.display()
                )));
            }
        }
    }

    if sanitized_rel.as_os_str().is_empty() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Resolved relative path is empty: {}",
            full_path.display()
        )));
    }

    #[cfg(unix)]
    validate_no_symlinks_in_subpath(quarantine_dir, &sanitized_rel, true)?;

    Ok(sanitized_rel)
}

/// Traverses each segment of `rel_subpath` under `base_dir` on Unix, verifying via `symlink_metadata`
/// that no intermediate directory or leaf entry is a symbolic link or non-directory intermediate.
pub fn validate_no_symlinks_in_subpath(
    base_dir: &Path,
    rel_subpath: &Path,
    reject_leaf_dir: bool,
) -> Result<(), DomainError> {
    #[cfg(not(unix))]
    {
        let _ = (base_dir, rel_subpath, reject_leaf_dir);
        Ok(())
    }

    #[cfg(unix)]
    {
        let mut segments = Vec::new();
        for component in rel_subpath.components() {
            match component {
                Component::Normal(seg) => segments.push(seg),
                _ => {
                    return Err(DomainError::PathTraversalAttempt(format!(
                        "Non-normal component in relative subpath: {}",
                        rel_subpath.display()
                    )));
                }
            }
        }

        let last_idx = segments.len().saturating_sub(1);
        let mut current = base_dir.to_path_buf();

        for (idx, seg) in segments.into_iter().enumerate() {
            current.push(seg);
            match std::fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        if let Ok(target) = std::fs::read_link(&current) {
                            reject_forbidden_system_dir(&target)?;
                        }
                        if let Ok(canonical) = std::fs::canonicalize(&current) {
                            reject_forbidden_system_dir(&canonical)?;
                        }
                        return Err(DomainError::PathTraversalAttempt(format!(
                            "Symlink is not permitted in path component: {}",
                            current.display()
                        )));
                    }
                    let is_last = idx == last_idx;
                    if !is_last && !meta.file_type().is_dir() {
                        return Err(DomainError::InvalidPath(format!(
                            "Intermediate path component is not a directory: {}",
                            current.display()
                        )));
                    }
                    if is_last && reject_leaf_dir && meta.file_type().is_dir() {
                        return Err(DomainError::InvalidPath(format!(
                            "Target path is a directory rather than a regular file: {}",
                            current.display()
                        )));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => break,
                Err(err) if err.kind() == ErrorKind::NotADirectory => {
                    return Err(DomainError::InvalidPath(format!(
                        "Path traverses through a non-directory component: {}",
                        current.display()
                    )));
                }
                Err(err) => return Err(DomainError::IoError(err)),
            }
        }

        Ok(())
    }
}

/// Formats a validated relative subpath using forward slashes (e.g. `"curso_rust/modulo_1/aula.mp4"`).
pub fn format_relative_subpath(rel_subpath: &Path) -> Result<String, DomainError> {
    let mut parts = Vec::new();
    for component in rel_subpath.components() {
        match component {
            Component::Normal(part) => {
                let seg = part.to_str().ok_or_else(|| {
                    DomainError::InvalidPath(format!(
                        "Relative path component is not valid UTF-8: {}",
                        rel_subpath.display()
                    ))
                })?;
                parts.push(seg);
            }
            _ => {
                return Err(DomainError::PathTraversalAttempt(format!(
                    "Relative path contains non-normal component: {}",
                    rel_subpath.display()
                )));
            }
        }
    }

    if parts.is_empty() {
        return Err(DomainError::InvalidPath(
            "Relative subpath must not be empty".to_string(),
        ));
    }

    Ok(parts.join("/"))
}

/// Extracts and validates the flat file name from a persisted destination path inside `<quarantine_dir>/.isolated/`.
pub fn extract_isolated_filename_from_destination(
    quarantine_dir: &Path,
    destination_path: &Path,
) -> Result<String, DomainError> {
    validate_absolute_non_system_path(quarantine_dir, "Quarantine directory")?;
    reject_empty_and_null_bytes(destination_path, "Isolated destination")?;
    reject_directory_or_dot_suffix(destination_path, "Isolated destination")?;

    for component in destination_path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(DomainError::PathTraversalAttempt(format!(
                "Parent directory traversal ('..') is not allowed in isolated destination: {}",
                destination_path.display()
            )));
        }
    }
    reject_forbidden_system_dir(destination_path)?;

    let isolated_dir = quarantine_dir.join(ISOLATED_SUBDIR_NAME);
    let rel = destination_path.strip_prefix(&isolated_dir).map_err(|_| {
        DomainError::PathTraversalAttempt(format!(
            "Isolated destination '{}' escapes '.isolated' directory '{}'",
            destination_path.display(),
            isolated_dir.display()
        ))
    })?;

    let mut components = rel.components();
    let Some(Component::Normal(part)) = components.next() else {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Invalid isolated destination entry: {}",
            destination_path.display()
        )));
    };
    if components.next().is_some() {
        return Err(DomainError::PathTraversalAttempt(format!(
            "Isolated destination must be a direct child of '.isolated': {}",
            destination_path.display()
        )));
    }

    let name = part.to_str().ok_or_else(|| {
        DomainError::InvalidPath(format!(
            "Isolated file name is not valid UTF-8: {}",
            destination_path.display()
        ))
    })?;
    let _ = resolve_isolated_file_path(quarantine_dir, name)?;
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_forbidden_system_dir_blocks_root_and_system_prefixes() {
        assert!(matches!(
            reject_forbidden_system_dir(Path::new("/")),
            Err(DomainError::ForbiddenSystemDirectory(_))
        ));
        for dir in FORBIDDEN_SYSTEM_DIRS {
            assert!(matches!(
                reject_forbidden_system_dir(Path::new(dir)),
                Err(DomainError::ForbiddenSystemDirectory(_))
            ));
            let nested = Path::new(dir).join("sub/file");
            assert!(matches!(
                reject_forbidden_system_dir(&nested),
                Err(DomainError::ForbiddenSystemDirectory(_))
            ));
        }

        assert!(reject_forbidden_system_dir(Path::new("/var/sentinel/quarantine/a.pdf")).is_ok());
        assert!(reject_forbidden_system_dir(Path::new("/tmp/etc/a.pdf")).is_ok());
    }

    #[test]
    fn reject_directory_or_dot_suffix_blocks_trailing_separators_and_dots() {
        for invalid in [
            Path::new("/tmp/eve.json/"),
            Path::new("/tmp/eve.json\\"),
            Path::new("."),
            Path::new("/tmp/eve.json/."),
            Path::new("/tmp/eve.json\\."),
        ] {
            assert!(
                matches!(
                    reject_directory_or_dot_suffix(invalid, "Test"),
                    Err(DomainError::InvalidPath(_))
                ),
                "expected InvalidPath for {}",
                invalid.display()
            );
        }

        assert!(
            reject_directory_or_dot_suffix(Path::new("/var/log/suricata/eve.json"), "Test").is_ok()
        );
    }

    #[test]
    fn validate_absolute_non_system_file_path_enforces_all_lexical_policies() {
        assert_eq!(
            validate_absolute_non_system_file_path(
                Path::new("/var/log/suricata/eve.json"),
                "Suricata eve.json"
            )
            .expect("valid absolute file path"),
            "eve.json"
        );

        for invalid in [
            Path::new(""),
            Path::new("relative/eve.json"),
            Path::new("."),
            Path::new("/tmp/eve.json/"),
            Path::new("/tmp/eve.json/."),
            Path::new("/tmp/eve\n.json"),
        ] {
            assert!(
                matches!(
                    validate_absolute_non_system_file_path(invalid, "Test"),
                    Err(DomainError::InvalidPath(_))
                ),
                "expected InvalidPath for {}",
                invalid.display()
            );
        }

        for traversal in [
            Path::new("/tmp/eve\0.json"),
            Path::new("/tmp/../eve.json"),
            Path::new("/tmp/sub\\eve.json"),
        ] {
            assert!(
                matches!(
                    validate_absolute_non_system_file_path(traversal, "Test"),
                    Err(DomainError::PathTraversalAttempt(_))
                ),
                "expected PathTraversalAttempt for {}",
                traversal.display()
            );
        }

        for forbidden in [
            Path::new("/"),
            Path::new("/etc/"),
            Path::new("/etc/passwd"),
            Path::new("/proc/1/status"),
        ] {
            assert!(
                matches!(
                    validate_absolute_non_system_file_path(forbidden, "Test"),
                    Err(DomainError::ForbiddenSystemDirectory(_))
                ),
                "expected ForbiddenSystemDirectory for {}",
                forbidden.display()
            );
        }
    }

    #[test]
    fn reject_empty_and_null_bytes_validates_raw_bytes() {
        assert!(matches!(
            reject_empty_and_null_bytes(Path::new(""), "Test"),
            Err(DomainError::InvalidPath(_))
        ));
        assert!(matches!(
            reject_empty_and_null_bytes(Path::new("/tmp/foo\0bar"), "Test"),
            Err(DomainError::PathTraversalAttempt(_))
        ));
        assert!(reject_empty_and_null_bytes(Path::new("/tmp/foo"), "Test").is_ok());
    }

    #[test]
    fn validate_absolute_non_system_path_allows_directories_and_rejects_traversal_and_system_dirs()
    {
        assert!(validate_absolute_non_system_path(Path::new("/tmp/watch_dir/"), "Watch").is_ok());
        assert!(validate_absolute_non_system_path(Path::new("/tmp/watch_dir/."), "Watch").is_ok());

        assert!(matches!(
            validate_absolute_non_system_path(Path::new("relative/dir"), "Watch"),
            Err(DomainError::InvalidPath(_))
        ));
        assert!(matches!(
            validate_absolute_non_system_path(Path::new("/tmp/../other"), "Watch"),
            Err(DomainError::PathTraversalAttempt(_))
        ));
        assert!(matches!(
            validate_absolute_non_system_path(Path::new("/tmp/a\0b"), "Watch"),
            Err(DomainError::PathTraversalAttempt(_))
        ));
        assert!(matches!(
            validate_absolute_non_system_path(Path::new("/etc/"), "Watch"),
            Err(DomainError::ForbiddenSystemDirectory(_))
        ));
    }

    #[test]
    fn resolve_isolated_file_path_enforces_strict_containment_and_sanitization() {
        let q_dir = Path::new("/var/sentinel/quarantine");
        let resolved = resolve_isolated_file_path(q_dir, "malware_payload.exe")
            .expect("valid isolated file path");
        assert_eq!(
            resolved,
            PathBuf::from("/var/sentinel/quarantine/.isolated/malware_payload.exe")
        );

        for traversal in [
            "../secret.txt",
            "sub/malware.exe",
            "sub\\malware.exe",
            "..",
            "bad\0name.exe",
        ] {
            assert!(
                matches!(
                    resolve_isolated_file_path(q_dir, traversal),
                    Err(DomainError::PathTraversalAttempt(_))
                ),
                "expected PathTraversalAttempt for {traversal:?}"
            );
        }

        for invalid in ["", ".", "bad\nname.exe"] {
            assert!(
                matches!(
                    resolve_isolated_file_path(q_dir, invalid),
                    Err(DomainError::InvalidPath(_))
                ),
                "expected InvalidPath for {invalid:?}"
            );
        }

        assert!(matches!(
            resolve_isolated_file_path(Path::new("/etc/sentinel"), "malware.exe"),
            Err(DomainError::ForbiddenSystemDirectory(_))
        ));
        assert!(matches!(
            resolve_isolated_file_path(Path::new("relative/quarantine"), "malware.exe"),
            Err(DomainError::InvalidPath(_))
        ));
    }

    #[test]
    fn sanitize_relative_subpath_preserves_nested_hierarchy_and_blocks_traversal_and_isolated() {
        let q_dir = Path::new("/var/sentinel/quarantine");

        let root_file = sanitize_relative_subpath(q_dir, &q_dir.join("invoice.pdf"))
            .expect("root file must be valid");
        assert_eq!(root_file, PathBuf::from("invoice.pdf"));
        assert_eq!(
            format_relative_subpath(&root_file).expect("format root"),
            "invoice.pdf"
        );

        let nested =
            sanitize_relative_subpath(q_dir, &q_dir.join("curso_rust/modulo 1/Aula 01 - Ação.mp4"))
                .expect("nested unicode path must be valid");
        assert_eq!(
            nested,
            PathBuf::from("curso_rust/modulo 1/Aula 01 - Ação.mp4")
        );
        assert_eq!(
            format_relative_subpath(&nested).expect("format nested"),
            "curso_rust/modulo 1/Aula 01 - Ação.mp4"
        );

        // Reject .isolated, outside paths, '..', '\0', backslashes, and root equal to quarantine_dir.
        for traversal in [
            q_dir.to_path_buf(),
            q_dir.join(".isolated/evil.exe"),
            q_dir.join(".isolated/sub/evil.exe"),
            q_dir.join("../outside.pdf"),
            q_dir.join("curso/../outside.pdf"),
            q_dir.join("curso/sub\\evil.exe"),
            q_dir.join("curso/null\0byte.pdf"),
            PathBuf::from("/var/sentinel/quarantine_other/file.pdf"),
            PathBuf::from("/var/sentinel/approved/file.pdf"),
            PathBuf::from("relative.pdf"),
        ] {
            let err = sanitize_relative_subpath(q_dir, &traversal)
                .expect_err("traversal or isolated vector must be rejected");
            assert!(
                matches!(err, DomainError::PathTraversalAttempt(_)),
                "expected PathTraversalAttempt for {}, got {err:?}",
                traversal.display()
            );
        }

        // Reject '.', '/./', '//', trailing slash, empty, control characters.
        for invalid in [
            PathBuf::new(),
            q_dir.join("."),
            q_dir.join("curso/."),
            q_dir.join("curso/"),
            PathBuf::from("/var/sentinel/quarantine/curso/./aula.mp4"),
            PathBuf::from("/var/sentinel/quarantine/curso//aula.mp4"),
            q_dir.join("curso/bad\nname.mp4"),
            q_dir.join("curso\r/aula.mp4"),
        ] {
            let err = sanitize_relative_subpath(q_dir, &invalid)
                .expect_err("invalid relative path must be rejected");
            assert!(
                matches!(err, DomainError::InvalidPath(_)),
                "expected InvalidPath for {}, got {err:?}",
                invalid.display()
            );
        }

        // Forbidden system directory checks run before strip_prefix.
        for forbidden in [
            Path::new("/etc/passwd"),
            Path::new("/usr/bin/env"),
            Path::new("/proc/1/status"),
        ] {
            let err = sanitize_relative_subpath(q_dir, forbidden)
                .expect_err("forbidden system path must be rejected");
            assert!(matches!(err, DomainError::ForbiddenSystemDirectory(_)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn sanitize_relative_subpath_and_validate_no_symlinks_block_unix_symlink_escapes() {
        let root = tempfile::tempdir().expect("tempdir");
        let canonical_root = std::fs::canonicalize(root.path()).expect("canonical root");
        let q_dir = canonical_root.join("quarantine");
        let outside_dir = canonical_root.join("outside");
        let real_subdir = q_dir.join("curso_rust/modulo_1");
        std::fs::create_dir_all(&real_subdir).expect("create real_subdir");
        std::fs::create_dir_all(&outside_dir).expect("create outside_dir");

        let real_file = real_subdir.join("aula.mp4");
        let outside_file = outside_dir.join("secret.txt");
        std::fs::write(&real_file, b"mp4data").expect("write real_file");
        std::fs::write(&outside_file, b"secret").expect("write outside_file");

        // Real nested file passes.
        let rel = sanitize_relative_subpath(&q_dir, &real_file).expect("real nested file passes");
        assert_eq!(rel, PathBuf::from("curso_rust/modulo_1/aula.mp4"));

        // Intermediate directory symlink to /etc -> ForbiddenSystemDirectory.
        let etc_link = q_dir.join("curso_etc");
        std::os::unix::fs::symlink("/etc", &etc_link).expect("symlink /etc");
        let etc_err = sanitize_relative_subpath(&q_dir, &etc_link.join("passwd"))
            .expect_err("symlink to /etc must be rejected");
        assert!(matches!(etc_err, DomainError::ForbiddenSystemDirectory(_)));

        // Intermediate directory symlink to outside_dir -> PathTraversalAttempt.
        let out_link = q_dir.join("curso_out");
        std::os::unix::fs::symlink(&outside_dir, &out_link).expect("symlink outside");
        let out_err = sanitize_relative_subpath(&q_dir, &out_link.join("secret.txt"))
            .expect_err("intermediate symlink outside must be rejected");
        assert!(matches!(out_err, DomainError::PathTraversalAttempt(_)));

        // Leaf file symlink and dangling symlink -> PathTraversalAttempt.
        let leaf_link = real_subdir.join("stolen.pdf");
        std::os::unix::fs::symlink(&outside_file, &leaf_link).expect("leaf symlink");
        let leaf_err = sanitize_relative_subpath(&q_dir, &leaf_link)
            .expect_err("leaf symlink must be rejected");
        assert!(matches!(leaf_err, DomainError::PathTraversalAttempt(_)));

        let dangling_link = real_subdir.join("dangling.pdf");
        std::os::unix::fs::symlink(outside_dir.join("missing.pdf"), &dangling_link)
            .expect("dangling symlink");
        let dangling_err = sanitize_relative_subpath(&q_dir, &dangling_link)
            .expect_err("dangling symlink must be rejected");
        assert!(matches!(dangling_err, DomainError::PathTraversalAttempt(_)));

        // Calling on a directory leaf when reject_leaf_dir=true fails with InvalidPath.
        let dir_err = sanitize_relative_subpath(&q_dir, &real_subdir)
            .expect_err("directory target must be rejected");
        assert!(matches!(dir_err, DomainError::InvalidPath(_)));

        // validate_no_symlinks_in_subpath allows non-existent subdirs and existing real subdirs when reject_leaf_dir=false.
        assert!(
            validate_no_symlinks_in_subpath(
                &q_dir,
                Path::new("curso_rust/modulo_1/nova_pasta"),
                false,
            )
            .is_ok()
        );
        assert!(
            validate_no_symlinks_in_subpath(&q_dir, Path::new("curso_rust/modulo_1"), false,)
                .is_ok()
        );
    }

    #[test]
    fn extract_isolated_filename_from_destination_validates_strict_containment() {
        let q_dir = Path::new("/var/sentinel/quarantine");
        let valid = q_dir.join(".isolated/curso_rust__crack.pdf");
        assert_eq!(
            extract_isolated_filename_from_destination(q_dir, &valid)
                .expect("valid isolated destination"),
            "curso_rust__crack.pdf"
        );

        for bad in [
            q_dir.join(".isolated"),
            q_dir.join(".isolated/nested/crack.pdf"),
            q_dir.join("outside.pdf"),
            PathBuf::from("/tmp/other/.isolated/crack.pdf"),
            q_dir.join(".isolated/../secret.txt"),
        ] {
            let err = extract_isolated_filename_from_destination(q_dir, &bad)
                .expect_err("invalid isolated destination must be rejected");
            assert!(
                matches!(err, DomainError::PathTraversalAttempt(_)),
                "expected PathTraversalAttempt for {}, got {err:?}",
                bad.display()
            );
        }
    }
}
