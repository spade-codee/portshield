//! Portshield control-plane wire protocol.
//!
//! Every shape in this module is part of the public API contract
//! between the server and the CLI. Adding fields is allowed (clients
//! ignore unknown fields). Removing or renaming fields requires a bump
//! to [`crate::PROTOCOL_VERSION`].

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

// ─── Tunnel registration ──────────────────────────────────────────────

/// `POST /api/v1/tunnels` — client requests a new tunnel.
///
/// The server validates `auth_token` against its configured token list,
/// allocates a VPN IP and (optionally) a subdomain, and replies with
/// [`RegisterResponse`] on success or an [`ApiError`] envelope on
/// failure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterRequest {
    /// Client's WireGuard public key, base64-encoded (32 raw bytes).
    pub client_public_key: String,
    /// Requested subdomain, or `None` for a server-generated one.
    pub subdomain: Option<String>,
    /// HTTP reverse proxy or raw TCP forwarder.
    pub tunnel_type: TunnelType,
    /// Local port on the developer's machine that traffic forwards to.
    pub local_port: u16,
    /// Bearer token authenticating this tunnel registration.
    pub auth_token: String,
    /// Client binary version (`CARGO_PKG_VERSION`). Used for telemetry
    /// and to nudge clients that fall behind protocol upgrades.
    pub client_version: String,
}

/// `201 Created` response to a successful [`RegisterRequest`].
///
/// Contains everything the client needs to bring its WireGuard
/// interface up and learn its public URL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterResponse {
    /// Opaque tunnel identifier (UUID v4 as a string).
    pub tunnel_id: String,
    /// Assigned subdomain (without the parent domain).
    pub subdomain: String,
    /// Full public URL, e.g. `https://abc.portshield.dev`.
    pub public_url: String,
    /// Server WireGuard public key, base64-encoded.
    pub server_public_key: String,
    /// Server WireGuard endpoint as `host:port`.
    pub server_endpoint: String,
    /// VPN IP assigned to this client (e.g. `10.0.0.5`).
    pub client_vpn_ip: String,
    /// Server's VPN IP — always [`crate::SERVER_VPN_IP`].
    pub server_vpn_ip: String,
    /// Public TCP port the server bound for [`TunnelType::Tcp`]
    /// tunnels, or `None` for HTTP tunnels (which are demuxed by
    /// `Host` header on the shared HTTP proxy port). Clients display
    /// this as the connect address: `<server_endpoint host>:<public_port>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
}

/// `POST /api/v1/tunnels/{id}/heartbeat` — keep-alive sent by the
/// client every [`crate::DEFAULT_KEEPALIVE_SECS`] seconds. Tunnels with
/// no heartbeat older than `tunnel_timeout_secs` are evicted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeartbeatRequest {
    /// Echoed tunnel ID. Redundant with the URL path but explicit
    /// pairing helps catch routing mistakes server-side.
    pub tunnel_id: String,
    /// Bytes the client received from the public side since the last
    /// heartbeat.
    pub bytes_received: u64,
    /// Bytes the client sent to the public side since the last
    /// heartbeat.
    pub bytes_sent: u64,
}

/// Response to a [`HeartbeatRequest`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeartbeatResponse {
    /// `true` when the heartbeat was accepted.
    pub ok: bool,
    /// Server-side configuration changed; client should re-register or
    /// fetch updated peer info. (Reserved — unused in v1.)
    pub config_updated: bool,
}

/// `GET /api/v1/health` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
    /// Always `"ok"` when the server is healthy.
    pub status: String,
    /// Server binary version (`CARGO_PKG_VERSION`).
    pub version: String,
    /// Number of tunnels currently in the registry.
    pub active_tunnels: usize,
    /// Wall-clock seconds since the server started.
    pub uptime_secs: u64,
}

/// `GET /api/v1/info` response — public server metadata, queryable
/// without authentication. Lets clients discover the WireGuard
/// endpoint and protocol version before they hold a token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerInfo {
    /// Public domain (e.g. `portshield.dev`).
    pub domain: String,
    /// Server WireGuard public key, base64-encoded.
    pub server_public_key: String,
    /// Server WireGuard endpoint as `host:port`.
    pub server_endpoint: String,
    /// Wire-protocol version. Bumps signal breaking changes.
    pub protocol_version: u32,
    /// Server binary version.
    pub version: String,
}

// ─── Tunnel types ─────────────────────────────────────────────────────

/// What kind of traffic a tunnel carries.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum TunnelType {
    /// HTTP/HTTPS reverse proxy. The server demuxes by Host header.
    Http,
    /// Raw TCP forwarder. The server allocates a public port.
    Tcp,
}

impl fmt::Display for TunnelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelType::Http => f.write_str("http"),
            TunnelType::Tcp => f.write_str("tcp"),
        }
    }
}

impl FromStr for TunnelType {
    type Err = ParseTunnelTypeError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "http" | "https" => Ok(TunnelType::Http),
            "tcp" => Ok(TunnelType::Tcp),
            _ => Err(ParseTunnelTypeError(s.to_string())),
        }
    }
}

/// Error returned by [`TunnelType::from_str`] for unknown values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseTunnelTypeError(pub String);

impl fmt::Display for ParseTunnelTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown tunnel type: {}", self.0)
    }
}

impl std::error::Error for ParseTunnelTypeError {}

// ─── Subdomain validation ─────────────────────────────────────────────

/// Minimum subdomain length, in bytes.
pub const SUBDOMAIN_MIN_LEN: usize = 3;
/// Maximum subdomain length, in bytes. Bounded so the full host fits
/// well within DNS label limits (63 chars).
pub const SUBDOMAIN_MAX_LEN: usize = 32;

/// Why a candidate subdomain was rejected. Returned by
/// [`validate_subdomain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubdomainError {
    /// Shorter than [`SUBDOMAIN_MIN_LEN`].
    TooShort,
    /// Longer than [`SUBDOMAIN_MAX_LEN`].
    TooLong,
    /// Contains characters outside `[a-z0-9-]` or starts/ends with `-`.
    InvalidCharacters,
    /// Matches a reserved name (`www`, `api`, `admin`, …) that would
    /// collide with the control plane.
    Reserved,
}

impl fmt::Display for SubdomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SubdomainError::TooShort => write!(
                f,
                "subdomain must be at least {SUBDOMAIN_MIN_LEN} characters"
            ),
            SubdomainError::TooLong => write!(
                f,
                "subdomain must be at most {SUBDOMAIN_MAX_LEN} characters"
            ),
            SubdomainError::InvalidCharacters => f.write_str(
                "subdomain may only contain lowercase letters, digits, and \
                 internal hyphens",
            ),
            SubdomainError::Reserved => f.write_str("subdomain is reserved"),
        }
    }
}

impl std::error::Error for SubdomainError {}

const RESERVED_SUBDOMAINS: &[&str] = &[
    "www", "api", "admin", "portshield", "status", "dashboard", "docs",
    "blog", "mail", "ns", "ns1", "ns2", "mx",
];

/// Validate a subdomain candidate against the rules Portshield enforces
/// (length, RFC-1035-friendly charset, reserved names).
///
/// This is intentionally schema-level: it lives next to the types it
/// constrains so server and client share one source of truth.
pub fn validate_subdomain(sub: &str) -> std::result::Result<(), SubdomainError> {
    if sub.len() < SUBDOMAIN_MIN_LEN {
        return Err(SubdomainError::TooShort);
    }
    if sub.len() > SUBDOMAIN_MAX_LEN {
        return Err(SubdomainError::TooLong);
    }
    let bytes = sub.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(SubdomainError::InvalidCharacters);
    }
    for &b in bytes {
        let ok = b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if !ok {
            return Err(SubdomainError::InvalidCharacters);
        }
    }
    // `sub` is guaranteed lowercase by the charset check above.
    if RESERVED_SUBDOMAINS.contains(&sub) {
        return Err(SubdomainError::Reserved);
    }
    Ok(())
}

// ─── Error envelope ───────────────────────────────────────────────────

/// Stable JSON envelope returned by the control plane for any
/// non-2xx response.
///
/// `code` is a stable machine-readable identifier; `message` is the
/// human-friendly string; `hint` is an optional remediation tip the
/// CLI can surface verbatim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiError {
    /// Stable machine-readable code (e.g. `UNAUTHORIZED`).
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Optional remediation hint.
    pub hint: Option<String>,
}

impl ApiError {
    /// Construct a new `ApiError`. Prefer the named constructors below
    /// for any error that already has a stable code.
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint,
        }
    }

    /// `401 Unauthorized` — missing or invalid bearer token.
    pub fn unauthorized() -> Self {
        Self {
            code: "UNAUTHORIZED".into(),
            message: "Invalid or missing auth token".into(),
            hint: Some(
                "Run `portshield config set-token <token>` or get a \
                 token at portshield.dev"
                    .into(),
            ),
        }
    }

    /// `409 Conflict` — the requested subdomain is already in use.
    pub fn subdomain_taken(subdomain: &str) -> Self {
        Self {
            code: "SUBDOMAIN_TAKEN".into(),
            message: format!("Subdomain '{subdomain}' is already in use"),
            hint: Some(
                "Try a different subdomain or omit --subdomain for a \
                 random one"
                    .into(),
            ),
        }
    }

    /// `400 Bad Request` — the requested subdomain is malformed.
    pub fn subdomain_invalid(reason: SubdomainError) -> Self {
        Self {
            code: "SUBDOMAIN_INVALID".into(),
            message: reason.to_string(),
            hint: Some("Use 3–32 chars of [a-z0-9-]".into()),
        }
    }

    /// `404 Not Found` — no tunnel matches the requested identifier.
    pub fn tunnel_not_found() -> Self {
        Self {
            code: "TUNNEL_NOT_FOUND".into(),
            message: "No active tunnel for this identifier".into(),
            hint: None,
        }
    }

    /// `429 Too Many Requests` — token's per-hour quota exceeded.
    pub fn rate_limited() -> Self {
        Self {
            code: "RATE_LIMITED".into(),
            message: "Too many tunnel registrations".into(),
            hint: Some(
                "Free tier: 3 tunnels/hour. Upgrade at portshield.dev".into(),
            ),
        }
    }

    /// `503 Service Unavailable` — the VPN IP pool is exhausted.
    pub fn pool_exhausted() -> Self {
        Self {
            code: "POOL_EXHAUSTED".into(),
            message: "No VPN IPs available on this server".into(),
            hint: Some(
                "The server has reached its tunnel capacity. Try again \
                 later."
                    .into(),
            ),
        }
    }

    /// `500 Internal Server Error` — catch-all for unexpected failures.
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: "INTERNAL".into(),
            message: message.into(),
            hint: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_type_serializes_lowercase() {
        let json = serde_json::to_string(&TunnelType::Http).unwrap();
        assert_eq!(json, "\"http\"");
        let json = serde_json::to_string(&TunnelType::Tcp).unwrap();
        assert_eq!(json, "\"tcp\"");
    }

    #[test]
    fn tunnel_type_parses_from_str() {
        assert_eq!("http".parse::<TunnelType>().unwrap(), TunnelType::Http);
        assert_eq!("HTTPS".parse::<TunnelType>().unwrap(), TunnelType::Http);
        assert_eq!("tcp".parse::<TunnelType>().unwrap(), TunnelType::Tcp);
        assert!("udp".parse::<TunnelType>().is_err());
    }

    #[test]
    fn tunnel_type_round_trip() {
        for t in [TunnelType::Http, TunnelType::Tcp] {
            let s = serde_json::to_string(&t).unwrap();
            let back: TunnelType = serde_json::from_str(&s).unwrap();
            assert_eq!(back, t);
        }
    }

    #[test]
    fn register_request_round_trip() {
        let req = RegisterRequest {
            client_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                .to_string(),
            subdomain: Some("myapp".into()),
            tunnel_type: TunnelType::Http,
            local_port: 3000,
            auth_token: "secret".into(),
            client_version: "0.1.0".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: RegisterRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn register_response_round_trip() {
        let resp = RegisterResponse {
            tunnel_id: "abc".into(),
            subdomain: "myapp".into(),
            public_url: "https://myapp.portshield.dev".into(),
            server_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                .into(),
            server_endpoint: "1.2.3.4:51820".into(),
            client_vpn_ip: "10.0.0.5".into(),
            server_vpn_ip: "10.0.0.1".into(),
            public_port: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let back: RegisterResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back, resp);
    }

    #[test]
    fn register_response_with_public_port_round_trips() {
        let resp = RegisterResponse {
            tunnel_id: "abc".into(),
            subdomain: "myapp".into(),
            public_url: "tcp://1.2.3.4:10042".into(),
            server_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                .into(),
            server_endpoint: "1.2.3.4:51820".into(),
            client_vpn_ip: "10.0.0.5".into(),
            server_vpn_ip: "10.0.0.1".into(),
            public_port: Some(10042),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let back: RegisterResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back, resp);
        assert!(
            json.contains("\"public_port\":10042"),
            "json should include the port: {json}"
        );
    }

    #[test]
    fn register_response_omits_public_port_when_none() {
        let resp = RegisterResponse {
            tunnel_id: "abc".into(),
            subdomain: "myapp".into(),
            public_url: "https://myapp.portshield.dev".into(),
            server_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                .into(),
            server_endpoint: "1.2.3.4:51820".into(),
            client_vpn_ip: "10.0.0.5".into(),
            server_vpn_ip: "10.0.0.1".into(),
            public_port: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            !json.contains("public_port"),
            "expected key to be omitted: {json}"
        );
    }

    #[test]
    fn validate_subdomain_accepts_valid() {
        for s in ["myapp", "abc", "a-b", "test123", "n".repeat(32).as_str()] {
            assert!(
                validate_subdomain(s).is_ok(),
                "expected `{s}` to validate"
            );
        }
    }

    #[test]
    fn validate_subdomain_rejects_invalid() {
        assert_eq!(validate_subdomain("ab"), Err(SubdomainError::TooShort));
        let long = "a".repeat(33);
        assert_eq!(validate_subdomain(&long), Err(SubdomainError::TooLong));
        assert_eq!(
            validate_subdomain("ABC"),
            Err(SubdomainError::InvalidCharacters)
        );
        assert_eq!(
            validate_subdomain("-abc"),
            Err(SubdomainError::InvalidCharacters)
        );
        assert_eq!(
            validate_subdomain("abc-"),
            Err(SubdomainError::InvalidCharacters)
        );
        assert_eq!(
            validate_subdomain("ab.cd"),
            Err(SubdomainError::InvalidCharacters)
        );
        assert_eq!(validate_subdomain("www"), Err(SubdomainError::Reserved));
        assert_eq!(validate_subdomain("api"), Err(SubdomainError::Reserved));
        // Uppercase fails the charset check before reaching the reserved
        // list — that ordering is intentional, so document it here.
        assert_eq!(
            validate_subdomain("API"),
            Err(SubdomainError::InvalidCharacters)
        );
    }

    #[test]
    fn api_error_codes_are_stable() {
        assert_eq!(ApiError::unauthorized().code, "UNAUTHORIZED");
        assert_eq!(ApiError::tunnel_not_found().code, "TUNNEL_NOT_FOUND");
        assert_eq!(ApiError::rate_limited().code, "RATE_LIMITED");
        assert_eq!(ApiError::pool_exhausted().code, "POOL_EXHAUSTED");
        assert_eq!(
            ApiError::subdomain_taken("foo").code,
            "SUBDOMAIN_TAKEN"
        );
        assert_eq!(
            ApiError::subdomain_invalid(SubdomainError::TooShort).code,
            "SUBDOMAIN_INVALID"
        );
    }

    #[test]
    fn api_error_round_trip() {
        let e = ApiError::subdomain_taken("myapp");
        let json = serde_json::to_string(&e).unwrap();
        let back: ApiError = serde_json::from_str(&json).unwrap();
        assert_eq!(back, e);
    }
}
