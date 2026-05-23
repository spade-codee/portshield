//! Boot-time configuration and key persistence.
//!
//! Two related concerns the server needs at startup:
//!
//! - **Config** — load `server.toml` (path overridable via env) and
//!   run [`ServerConfig::validate`].
//! - **Server WireGuard keypair** — read the persisted base64 private
//!   key from disk; if the file does not exist, generate a fresh
//!   keypair and persist it with mode `0600` so it survives restarts.
//!
//! The disk format is one base64-encoded private key per file. Keys
//! are sensitive — the file is created with restrictive permissions on
//! Unix, and the in-memory plaintext is wrapped in `Zeroizing` for as
//! short a lifetime as we can manage.

use std::path::{Path, PathBuf};

use portshield_common::config::ServerConfig;
use portshield_common::PortshieldError;
use portshield_core::WireGuardKeypair;

/// Environment variable for an out-of-tree config path.
pub const CONFIG_ENV: &str = "PORTSHIELD_CONFIG";
/// Default on-disk location for the server config.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/portshield/server.toml";
/// Default on-disk location for the persisted server WireGuard key.
pub const DEFAULT_KEY_PATH: &str = "/etc/portshield/server.key";

/// Resolve the config path, honoring [`CONFIG_ENV`] if set.
pub fn resolve_config_path() -> PathBuf {
    std::env::var(CONFIG_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_CONFIG_PATH))
}

/// Load and validate the server config from `path`.
pub fn load_config(path: impl AsRef<Path>) -> Result<ServerConfig, PortshieldError> {
    let cfg = ServerConfig::load_from_path(path.as_ref())?;
    cfg.validate()?;
    Ok(cfg)
}

/// Read the server's persisted WireGuard keypair, or generate and
/// persist a fresh one when the file does not yet exist.
///
/// The file is created with restrictive permissions on Unix (`0600`)
/// so other users on the host can't read the long-lived private key.
pub fn load_or_create_server_keys(
    path: impl AsRef<Path>,
) -> Result<WireGuardKeypair, PortshieldError> {
    let path = path.as_ref();
    if path.exists() {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            PortshieldError::Config(format!(
                "failed to read server key from {}: {e}",
                path.display()
            ))
        })?;
        WireGuardKeypair::from_private_base64(raw.trim())
    } else {
        let kp = WireGuardKeypair::generate();
        persist_server_keys(&kp, path)?;
        Ok(kp)
    }
}

/// Persist a keypair to disk in base64 form. Internal — called by
/// [`load_or_create_server_keys`].
fn persist_server_keys(
    kp: &WireGuardKeypair,
    path: &Path,
) -> Result<(), PortshieldError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            PortshieldError::Config(format!(
                "failed to create {}: {e}",
                parent.display()
            ))
        })?;
    }
    let b64 = kp.private_base64();
    write_secret(path, b64.as_bytes())?;
    Ok(())
}

/// Write `bytes` to `path` with `0600` permissions on Unix. Other
/// platforms get the platform-default permission; the secret-handling
/// expectation is documented and the operator must lock down the
/// directory.
#[cfg(unix)]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), PortshieldError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            PortshieldError::Config(format!(
                "failed to create {}: {e}",
                path.display()
            ))
        })?;
    f.write_all(bytes).map_err(|e| {
        PortshieldError::Config(format!("failed to write {}: {e}", path.display()))
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), PortshieldError> {
    std::fs::write(path, bytes).map_err(|e| {
        PortshieldError::Config(format!("failed to write {}: {e}", path.display()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::env;
    use std::fs;

    fn temp_path(suffix: &str) -> PathBuf {
        let mut p = env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        p.push(format!("portshield-{pid}-{nanos}-{suffix}"));
        p
    }

    #[test]
    fn resolve_config_path_uses_default_when_env_unset() {
        // Clear any test pollution; restore on drop.
        let prev = env::var(CONFIG_ENV).ok();
        env::remove_var(CONFIG_ENV);
        let p = resolve_config_path();
        assert_eq!(p, PathBuf::from(DEFAULT_CONFIG_PATH));
        if let Some(prev) = prev {
            env::set_var(CONFIG_ENV, prev);
        }
    }

    #[test]
    fn load_config_round_trip() {
        let dir = temp_path("cfg-dir");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.toml");
        let cfg = ServerConfig {
            auth_tokens: vec!["tok".into()],
            ..ServerConfig::default()
        };
        fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded, cfg);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_config_rejects_invalid_config() {
        let dir = temp_path("badcfg-dir");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.toml");
        let cfg = ServerConfig {
            tunnel_timeout_secs: 0, // invalid
            ..ServerConfig::default()
        };
        fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
        assert!(load_config(&path).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_or_create_server_keys_generates_then_persists() {
        let dir = temp_path("keys-dir");
        let path = dir.join("server.key");
        let first = load_or_create_server_keys(&path).unwrap();
        assert!(path.exists());
        // Reload and confirm we recovered the same public key.
        let again = load_or_create_server_keys(&path).unwrap();
        assert_eq!(first.public_base64(), again.public_base64());
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn persisted_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_path("perms-dir");
        let path = dir.join("server.key");
        load_or_create_server_keys(&path).unwrap();
        let meta = fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "server key file must be mode 0600");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_existing_corrupt_key_fails_clearly() {
        let dir = temp_path("corrupt-dir");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.key");
        fs::write(&path, "not-real-base64!").unwrap();
        let err = load_or_create_server_keys(&path).expect_err("must fail");
        // The file should NOT have been overwritten.
        assert!(path.exists());
        let raw = fs::read_to_string(&path).unwrap();
        assert_eq!(raw, "not-real-base64!");
        // And the error should be about the key, not anything else.
        let s = format!("{err}");
        assert!(s.contains("private key") || s.contains("base64"), "unexpected error: {s}");
        fs::remove_dir_all(&dir).ok();
    }
}
