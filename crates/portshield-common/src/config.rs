//! On-disk configuration for the server and the client.
//!
//! Configuration is plain TOML. The server reads
//! `/etc/portshield/server.toml` (overridable via `PORTSHIELD_CONFIG`);
//! the client reads `~/.portshield/config.toml`.
//!
//! Both shapes carry sensitive material (auth tokens), so callers
//! should ensure the on-disk files are owned by the right user and
//! mode `0600`.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::PortshieldError;

/// Server configuration, deserialized from `server.toml`.
///
/// All fields are required at runtime, but [`Default`] supplies safe
/// development defaults so a freshly extracted binary will boot — with
/// an empty `auth_tokens` list, which the server treats as
/// closed-by-default and refuses to register tunnels.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerConfig {
    /// Apex domain served by this instance (e.g. `portshield.dev`).
    /// Subdomains are concatenated as `{subdomain}.{domain}`.
    pub domain: String,
    /// Public IPv4/IPv6 address advertised to clients in the
    /// WireGuard `endpoint` field.
    pub public_ip: String,
    /// TCP port the control-plane HTTP API binds to.
    pub control_plane_port: u16,
    /// UDP port the WireGuard listener binds to.
    pub wg_port: u16,
    /// Public HTTP proxy port.
    pub http_proxy_port: u16,
    /// Public HTTPS proxy port.
    pub https_proxy_port: u16,
    /// Inclusive low end of the public TCP-tunnel port range.
    pub tcp_port_range_start: u16,
    /// Inclusive high end of the public TCP-tunnel port range.
    pub tcp_port_range_end: u16,
    /// Tunnels with no heartbeat within this window are evicted.
    pub tunnel_timeout_secs: u64,
    /// Maximum simultaneous tunnels permitted per auth token.
    pub max_tunnels_per_token: usize,
    /// Bearer tokens authorized to register tunnels. Empty == closed.
    pub auth_tokens: Vec<String>,
    /// Optional TLS certificate path for the HTTPS proxy port.
    pub tls_cert_path: Option<String>,
    /// Optional TLS private key path matching `tls_cert_path`.
    pub tls_key_path: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            domain: "portshield.dev".into(),
            public_ip: "0.0.0.0".into(),
            control_plane_port: 8080,
            wg_port: 51820,
            http_proxy_port: 80,
            https_proxy_port: 443,
            tcp_port_range_start: 10000,
            tcp_port_range_end: 10999,
            tunnel_timeout_secs: 60,
            max_tunnels_per_token: 3,
            auth_tokens: vec![],
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

impl ServerConfig {
    /// Read `server.toml` from `path` and return a `ServerConfig`.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, PortshieldError> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path).map_err(|e| {
            PortshieldError::Config(format!(
                "failed to read {}: {e}",
                path.display()
            ))
        })?;
        toml::from_str(&contents).map_err(|e| {
            PortshieldError::Config(format!(
                "failed to parse {}: {e}",
                path.display()
            ))
        })
    }

    /// Validate semantic invariants that can't be expressed in the
    /// type system. Returns `Err` with a precise message on the first
    /// violation found.
    pub fn validate(&self) -> Result<(), PortshieldError> {
        if self.domain.is_empty() {
            return Err(PortshieldError::Config(
                "domain must not be empty".into(),
            ));
        }
        if self.tcp_port_range_end < self.tcp_port_range_start {
            return Err(PortshieldError::Config(
                "tcp_port_range_end must be >= tcp_port_range_start".into(),
            ));
        }
        if self.tunnel_timeout_secs == 0 {
            return Err(PortshieldError::Config(
                "tunnel_timeout_secs must be > 0".into(),
            ));
        }
        if self.max_tunnels_per_token == 0 {
            return Err(PortshieldError::Config(
                "max_tunnels_per_token must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Client configuration, deserialized from `~/.portshield/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientConfig {
    /// Base URL of the control plane (e.g. `https://portshield.dev`).
    pub server_url: String,
    /// Bearer token issued by the server operator.
    pub auth_token: String,
    /// Optional preferred subdomain to request when none is passed on
    /// the command line.
    pub default_subdomain: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_url: "https://portshield.dev".into(),
            auth_token: String::new(),
            default_subdomain: None,
        }
    }
}

impl ClientConfig {
    /// Load the config file at `path`. If it does not exist, return
    /// the default. Other IO/parse errors propagate.
    pub fn load_or_default(path: impl AsRef<Path>) -> Result<Self, PortshieldError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let contents = std::fs::read_to_string(path).map_err(|e| {
            PortshieldError::Config(format!(
                "failed to read {}: {e}",
                path.display()
            ))
        })?;
        toml::from_str(&contents).map_err(|e| {
            PortshieldError::Config(format!(
                "failed to parse {}: {e}",
                path.display()
            ))
        })
    }

    /// Persist this config to `path`. Creates parent directories as
    /// needed; overwrites any existing file.
    pub fn save_to_path(&self, path: impl AsRef<Path>) -> Result<(), PortshieldError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                PortshieldError::Config(format!(
                    "failed to create {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let toml = toml::to_string_pretty(self).map_err(|e| {
            PortshieldError::Config(format!("failed to serialize config: {e}"))
        })?;
        std::fs::write(path, toml).map_err(|e| {
            PortshieldError::Config(format!(
                "failed to write {}: {e}",
                path.display()
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_config_defaults_validate() {
        // Defaults are usable for development.
        let cfg = ServerConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.control_plane_port, 8080);
        assert_eq!(cfg.wg_port, 51820);
    }

    #[test]
    fn server_config_validation_catches_bad_port_range() {
        let mut cfg = ServerConfig::default();
        cfg.tcp_port_range_end = cfg.tcp_port_range_start - 1;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn server_config_toml_round_trip() {
        let cfg = ServerConfig {
            auth_tokens: vec!["abc".into(), "def".into()],
            ..ServerConfig::default()
        };
        let s = toml::to_string(&cfg).unwrap();
        let back: ServerConfig = toml::from_str(&s).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn client_config_toml_round_trip() {
        let cfg = ClientConfig {
            server_url: "https://example.com".into(),
            auth_token: "tok".into(),
            default_subdomain: Some("myapp".into()),
        };
        let s = toml::to_string(&cfg).unwrap();
        let back: ClientConfig = toml::from_str(&s).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn client_config_load_missing_returns_default() {
        let tmp = std::env::temp_dir().join("portshield-test-nonexistent.toml");
        // Ensure clean slate.
        let _ = std::fs::remove_file(&tmp);
        let cfg = ClientConfig::load_or_default(&tmp).unwrap();
        assert_eq!(cfg, ClientConfig::default());
    }

    /// `deploy/server.toml.example` is the seed `install.sh` copies
    /// into a fresh deployment. If it ever drifts out of sync with the
    /// schema (a renamed key, a removed field, an invariant tightened),
    /// the operator's first install would fail with a parse error
    /// before they ever talk to the server. Catch that here instead.
    #[test]
    fn deploy_example_server_toml_parses_and_validates() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("deploy")
            .join("server.toml.example");
        let cfg = ServerConfig::load_from_path(&path)
            .expect("deploy/server.toml.example must parse");
        cfg.validate()
            .expect("deploy/server.toml.example must satisfy validate()");
    }

    #[test]
    fn client_config_save_then_load() {
        let dir = std::env::temp_dir().join("portshield-test-save");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");
        let cfg = ClientConfig {
            server_url: "https://t.example".into(),
            auth_token: "x".into(),
            default_subdomain: None,
        };
        cfg.save_to_path(&path).unwrap();
        let loaded = ClientConfig::load_or_default(&path).unwrap();
        assert_eq!(loaded, cfg);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
