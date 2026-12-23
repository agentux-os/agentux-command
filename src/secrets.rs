//! Loading secrets from environment variables or files (agentux ADR 0030, phase 2).
//!
//! File-backed secrets are checked against their metadata (modification time,
//! size, and inode on Unix) on every read so atomic renames by OpenBao Agent
//! or a configuration manager take effect without restarting Command. If a
//! reload fails (for example, an empty or malformed file), the previous valid
//! value stays in use and the error never includes secret contents.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    modified: Option<SystemTime>,
    len: u64,
    inode: Option<u64>,
}

fn fingerprint(path: &Path) -> Result<FileFingerprint, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        Some(meta.ino())
    };
    #[cfg(not(unix))]
    let inode = None;
    Ok(FileFingerprint {
        modified: meta.modified().ok(),
        len: meta.len(),
        inode,
    })
}

fn read_and_parse<T>(
    path: &Path,
    parse: fn(&str) -> Result<T, String>,
) -> Result<(FileFingerprint, T), String> {
    // Capture metadata before reading so a concurrent atomic rename after this
    // read still forces a reload on the next access.
    let fp = fingerprint(path)?;
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let value = parse(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((fp, value))
}

/// A parsed secret read from disk and reloaded automatically when the file changes.
pub struct ReloadingFile<T> {
    path: PathBuf,
    label: &'static str,
    parse: fn(&str) -> Result<T, String>,
    current: Mutex<(FileFingerprint, T)>,
}

impl<T> ReloadingFile<T> {
    /// Reads and parses `path` once at startup, failing fast on error.
    pub fn load(
        path: PathBuf,
        label: &'static str,
        parse: fn(&str) -> Result<T, String>,
    ) -> Result<Self, String> {
        let initial = read_and_parse(&path, parse)?;
        Ok(Self {
            path,
            label,
            parse,
            current: Mutex::new(initial),
        })
    }

    /// Returns the current value, reloading if the file changed on disk.
    pub fn get(&self) -> T
    where
        T: Clone,
    {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let seen = match fingerprint(&self.path) {
            Ok(fp) => fp,
            Err(e) => {
                eprintln!(
                    "agentux-command: {} not reloaded, keeping the previous value: {e}",
                    self.label
                );
                return current.1.clone();
            }
        };
        if seen != current.0 {
            match read_and_parse(&self.path, self.parse) {
                Ok(loaded) => *current = loaded,
                Err(e) => eprintln!(
                    "agentux-command: {} not reloaded, keeping the previous value: {e}",
                    self.label
                ),
            }
        }
        current.1.clone()
    }
}

/// A secret supplied either as a fixed in-memory value or a reloading file.
pub enum SecretSource<T> {
    Static(T),
    File(ReloadingFile<T>),
}

impl<T> SecretSource<T> {
    pub fn static_value(value: T) -> Self {
        Self::Static(value)
    }

    pub fn from_file(
        path: PathBuf,
        label: &'static str,
        parse: fn(&str) -> Result<T, String>,
    ) -> Result<Self, String> {
        ReloadingFile::load(path, label, parse).map(Self::File)
    }

    pub fn get(&self) -> T
    where
        T: Clone,
    {
        match self {
            Self::Static(value) => value.clone(),
            Self::File(file) => file.get(),
        }
    }
}

/// Outcome of resolving a mutually exclusive `VAR` / `VAR_FILE` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvOrFile {
    Unset,
    Value(String),
    File(PathBuf),
}

/// Reads either `value_var` or `file_var`, rejecting when both are set.
pub fn env_or_file(value_var: &str, file_var: &str) -> Result<EnvOrFile, String> {
    resolve_env_or_file(
        value_var,
        std::env::var(value_var).ok(),
        file_var,
        std::env::var(file_var).ok(),
    )
}

fn resolve_env_or_file(
    value_var: &str,
    value: Option<String>,
    file_var: &str,
    file: Option<String>,
) -> Result<EnvOrFile, String> {
    let value = value.filter(|v| !v.trim().is_empty());
    let file = file.filter(|v| !v.trim().is_empty());
    match (value, file) {
        (None, None) => Ok(EnvOrFile::Unset),
        (Some(v), None) => Ok(EnvOrFile::Value(v)),
        (None, Some(path)) => Ok(EnvOrFile::File(PathBuf::from(path.trim()))),
        (Some(_), Some(_)) => Err(format!("{value_var} and {file_var} cannot both be set")),
    }
}

/// Trims surrounding whitespace/newlines and rejects empty secrets.
pub fn parse_non_empty(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("secret is empty".into());
    }
    Ok(trimmed.to_string())
}

/// Trims surrounding whitespace/newlines and enforces the 32-byte metrics token minimum.
pub fn parse_metrics_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() < 32 {
        return Err("AGENTUX_COMMAND_METRICS_TOKEN must contain at least 32 bytes".into());
    }
    Ok(trimmed.to_string())
}

/// Resolves the PostgreSQL password from `PGPASSWORD` or `PGPASSWORD_FILE`.
pub fn resolve_pgpassword() -> Result<Option<String>, String> {
    match env_or_file("PGPASSWORD", "PGPASSWORD_FILE")? {
        EnvOrFile::Unset => Ok(None),
        EnvOrFile::Value(value) => Ok(Some(value)),
        EnvOrFile::File(path) => {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let secret = parse_non_empty(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(Some(secret))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_or_file_enforces_mutual_exclusion() {
        assert_eq!(
            resolve_env_or_file("A", None, "A_FILE", None).unwrap(),
            EnvOrFile::Unset
        );
        assert_eq!(
            resolve_env_or_file("A", Some("   ".into()), "A_FILE", Some("".into())).unwrap(),
            EnvOrFile::Unset
        );
        assert_eq!(
            resolve_env_or_file("A", Some("secret".into()), "A_FILE", None).unwrap(),
            EnvOrFile::Value("secret".into())
        );
        assert_eq!(
            resolve_env_or_file("A", None, "A_FILE", Some("/run/secret\n".into())).unwrap(),
            EnvOrFile::File(PathBuf::from("/run/secret"))
        );
        let err = resolve_env_or_file(
            "A",
            Some("super-secret-value".into()),
            "A_FILE",
            Some("/run/secret".into()),
        )
        .unwrap_err();
        assert!(err.contains("A and A_FILE cannot both be set"));
        assert!(!err.contains("super-secret-value"));
    }

    #[test]
    fn parsers_trim_and_hide_values_on_error() {
        assert_eq!(parse_non_empty("  token-1\n").unwrap(), "token-1");
        assert!(parse_non_empty("   \n\t ").is_err());

        let ok = "0123456789abcdef0123456789abcdef";
        assert_eq!(parse_metrics_token(&format!("{ok}\n")).unwrap(), ok);
        let err = parse_metrics_token("short-secret-value\n").unwrap_err();
        assert!(err.contains("at least 32 bytes"));
        assert!(!err.contains("short-secret-value"));
    }
}
