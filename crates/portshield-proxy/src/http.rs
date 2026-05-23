//! HTTP reverse proxy.
//!
//! Builds an axum [`Router`] that catches every request, regardless
//! of path or method, resolves a tunnel by `Host`-header subdomain,
//! obtains a byte stream into that tunnel via the configured
//! [`TunnelTransport`], and proxies the HTTP/1.1 exchange byte-for-byte.
//!
//! ## Status-code contract
//!
//! Every public-facing error returned by this module maps onto a
//! fixed HTTP status and a stable [`ApiError`] body — the same
//! envelope the control plane uses. This is the contract the CLI and
//! end-users rely on:
//!
//! | Cause | Status | `code` |
//! |---|---|---|
//! | Host header absent or non-ASCII | `400` | `HOST_HEADER_MISSING` / `BAD_HOST` |
//! | Host equals the apex domain | `400` | `APEX_NOT_SERVED` |
//! | Host is not a `.{apex}` host or has nested labels | `400` | `BAD_HOST` |
//! | Subdomain not in the registry | `404` | `TUNNEL_NOT_FOUND` |
//! | Transport refused, peer unreachable, hyper error | `502` | `BAD_GATEWAY` |
//! | Transport reports data plane not ready | `503` | `DATA_PLANE_UNREADY` |
//! | Connect or request exceeded its deadline | `504` | `CONNECT_TIMEOUT` / `REQUEST_TIMEOUT` |
//!
//! ## Timeouts
//!
//! Two timeouts bracket every request:
//!
//! - `connect_timeout` — wraps [`TunnelTransport::connect`]; on
//!   elapse, returns `504` with code `CONNECT_TIMEOUT`.
//! - `request_timeout` — wraps the time-to-first-byte
//!   (`send_request`), not body streaming, so long downloads are
//!   not punished; on elapse, returns `504` with code `REQUEST_TIMEOUT`.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request, Response, StatusCode, Uri};
use axum::Router;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;

use portshield_common::protocol::ApiError;
use portshield_core::TunnelRegistry;

use crate::transport::{TransportError, TunnelTransport};

/// Static configuration for the HTTP proxy.
///
/// Configuration is intentionally minimal: everything that changes
/// per-request (Host, headers, body) is on the request itself, and
/// everything that depends on tunnel state (VPN IP, port) is on the
/// [`portshield_core::ActiveTunnel`] looked up at request time.
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    /// Apex domain this proxy serves (e.g. `portshield.dev`). Hosts
    /// must end with `.{apex_domain}`; the prefix before `.{apex}`
    /// is the subdomain looked up in the registry.
    pub apex_domain: String,

    /// Maximum time to wait for [`TunnelTransport::connect`] to
    /// yield a stream. Exceeding this returns `504` with code
    /// `CONNECT_TIMEOUT`.
    pub connect_timeout: Duration,

    /// Maximum time-to-first-byte for the upstream response (does
    /// not bound body streaming). Exceeding this returns `504` with
    /// code `REQUEST_TIMEOUT`.
    pub request_timeout: Duration,
}

/// Shared state handed to every proxy invocation.
///
/// Cheap to clone via `Arc` — the router stores one and axum hands
/// references to handlers. `transport` is `Arc<dyn TunnelTransport>`
/// so the same proxy can be built atop the mock (Step 7a) or the
/// real smoltcp/WireGuard bridge (Step 7b) without touching this
/// module.
#[derive(Clone)]
pub struct HttpProxyState {
    /// Registry the proxy consults to resolve subdomain → tunnel.
    pub registry: Arc<TunnelRegistry>,
    /// Transport used to open a byte stream into the tunnel peer.
    pub transport: Arc<dyn TunnelTransport>,
    /// Static configuration.
    pub config: HttpProxyConfig,
}

/// Build the axum router for the HTTP proxy.
///
/// The router has no explicit routes — a single catch-all
/// [`fallback`](Router::fallback) handles every request. The caller
/// is free to layer middleware (`TraceLayer`, rate limiting, etc.)
/// before serving.
pub fn router(state: Arc<HttpProxyState>) -> Router {
    Router::new().fallback(handle).with_state(state)
}

// ─── Handler ──────────────────────────────────────────────────────────

async fn handle(
    State(state): State<Arc<HttpProxyState>>,
    req: Request<Body>,
) -> Response<Body> {
    match proxy(&state, req).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

async fn proxy(
    state: &HttpProxyState,
    mut req: Request<Body>,
) -> Result<Response<Body>, ProxyError> {
    // 1. Resolve subdomain → tunnel from the Host header.
    let host = host_header(&req)?;
    let subdomain = parse_subdomain(&host, &state.config.apex_domain)?;
    let tunnel = state
        .registry
        .by_subdomain(&subdomain)
        .ok_or_else(|| ProxyError::TunnelNotFound(subdomain.clone()))?;

    // 2. Connect via the transport, bounded by `connect_timeout`.
    let stream = tokio::time::timeout(
        state.config.connect_timeout,
        state
            .transport
            .connect(tunnel.client_vpn_ip, tunnel.local_port),
    )
    .await
    .map_err(|_| ProxyError::ConnectTimeout)?
    .map_err(map_transport_err)?;

    // 3. Speak HTTP/1.1 over that stream. Drive the connection on a
    //    detached task so the `send_request` future below can make
    //    forward progress.
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake::<_, Body>(io)
        .await
        .map_err(|e| ProxyError::Upstream(format!("handshake: {e}")))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = ?e, "upstream connection closed with error");
        }
    });

    // 4. Rewrite request-line URI to the path+query form HTTP/1.1
    //    expects on the wire. The Host header itself is preserved so
    //    the tunneled app sees the original public hostname.
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let new_uri: Uri = path_and_query
        .parse()
        .map_err(|e| ProxyError::Upstream(format!("invalid request uri: {e}")))?;
    *req.uri_mut() = new_uri;

    // 5. Send, bounded by `request_timeout` (headers only, not body
    //    streaming). Map the incoming response body back into an
    //    axum body so the surrounding stack sees one consistent
    //    type.
    let resp = tokio::time::timeout(
        state.config.request_timeout,
        sender.send_request(req),
    )
    .await
    .map_err(|_| ProxyError::RequestTimeout)?
    .map_err(|e| ProxyError::Upstream(format!("send_request: {e}")))?;

    Ok(resp.map(Body::new))
}

// ─── Host / subdomain parsing ────────────────────────────────────────

fn host_header(req: &Request<Body>) -> Result<String, ProxyError> {
    let raw = req
        .headers()
        .get(header::HOST)
        .ok_or(ProxyError::HostMissing)?;
    let s = raw
        .to_str()
        .map_err(|_| ProxyError::BadHost("<non-ascii>".into()))?;
    Ok(s.to_ascii_lowercase())
}

fn parse_subdomain(host: &str, apex: &str) -> Result<String, ProxyError> {
    // Strip the optional `:port` suffix. `Host` may include it.
    let host = host.split(':').next().unwrap_or("");
    let apex = apex.to_ascii_lowercase();

    if host.is_empty() {
        return Err(ProxyError::BadHost(host.to_string()));
    }
    if host == apex {
        return Err(ProxyError::ApexNotServed);
    }
    let needle = format!(".{apex}");
    let prefix = host
        .strip_suffix(&needle)
        .ok_or_else(|| ProxyError::BadHost(host.to_string()))?;
    if prefix.is_empty() {
        return Err(ProxyError::BadHost(host.to_string()));
    }
    // Only single-label subdomains. Nested hosts (`a.b.portshield.dev`)
    // are rejected at parse rather than passed to the registry as a
    // dotted lookup key.
    if prefix.contains('.') {
        return Err(ProxyError::BadHost(host.to_string()));
    }
    Ok(prefix.to_string())
}

// ─── Error type ───────────────────────────────────────────────────────

#[derive(Debug)]
enum ProxyError {
    HostMissing,
    BadHost(String),
    ApexNotServed,
    TunnelNotFound(String),
    ConnectTimeout,
    RequestTimeout,
    DataPlaneUnready,
    BadGateway(TransportError),
    Upstream(String),
}

fn map_transport_err(e: TransportError) -> ProxyError {
    match e {
        TransportError::DataPlaneUnready => ProxyError::DataPlaneUnready,
        TransportError::ConnectionRefused { .. }
        | TransportError::PeerUnreachable
        | TransportError::Other(_) => ProxyError::BadGateway(e),
    }
}

impl ProxyError {
    fn into_response(self) -> Response<Body> {
        let (status, code, message) = match &self {
            ProxyError::HostMissing => (
                StatusCode::BAD_REQUEST,
                "HOST_HEADER_MISSING",
                "Request is missing a Host header".to_string(),
            ),
            ProxyError::BadHost(h) => (
                StatusCode::BAD_REQUEST,
                "BAD_HOST",
                format!("Host '{h}' is not served by this Portshield instance"),
            ),
            ProxyError::ApexNotServed => (
                StatusCode::BAD_REQUEST,
                "APEX_NOT_SERVED",
                "The apex domain is not served — request a subdomain".to_string(),
            ),
            ProxyError::TunnelNotFound(sub) => (
                StatusCode::NOT_FOUND,
                "TUNNEL_NOT_FOUND",
                format!("No active tunnel for subdomain '{sub}'"),
            ),
            ProxyError::ConnectTimeout => (
                StatusCode::GATEWAY_TIMEOUT,
                "CONNECT_TIMEOUT",
                "Timed out connecting to the tunneled peer".to_string(),
            ),
            ProxyError::RequestTimeout => (
                StatusCode::GATEWAY_TIMEOUT,
                "REQUEST_TIMEOUT",
                "Timed out waiting for the tunneled peer's response".to_string(),
            ),
            ProxyError::DataPlaneUnready => (
                StatusCode::SERVICE_UNAVAILABLE,
                "DATA_PLANE_UNREADY",
                "The tunnel data plane is not ready — retry shortly".to_string(),
            ),
            ProxyError::BadGateway(e) => {
                tracing::debug!(error = %e, "upstream transport error");
                (
                    StatusCode::BAD_GATEWAY,
                    "BAD_GATEWAY",
                    e.to_string(),
                )
            }
            ProxyError::Upstream(msg) => {
                tracing::debug!(error = %msg, "upstream protocol error");
                (
                    StatusCode::BAD_GATEWAY,
                    "BAD_GATEWAY",
                    "Upstream protocol error".to_string(),
                )
            }
        };

        let body = ApiError::new(code, message, None);
        let json = serde_json::to_vec(&body).unwrap_or_else(|_| {
            br#"{"code":"INTERNAL","message":"serialization failure","hint":null}"#
                .to_vec()
        });
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json))
            .expect("static response always builds")
    }
}

// ─── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;

    use axum::body::to_bytes;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use tokio::io::DuplexStream;
    use tower::ServiceExt;

    use portshield_common::protocol::TunnelType;
    use portshield_core::{TunnelRegistry, TunnelSpec, WireGuardKeypair};

    use crate::mock::MockTransport;
    use crate::transport::TunnelStream;

    const APEX: &str = "portshield.dev";

    fn make_state(transport: Arc<dyn TunnelTransport>) -> Arc<HttpProxyState> {
        Arc::new(HttpProxyState {
            registry: Arc::new(TunnelRegistry::new()),
            transport,
            config: HttpProxyConfig {
                apex_domain: APEX.into(),
                connect_timeout: Duration::from_millis(200),
                request_timeout: Duration::from_millis(500),
            },
        })
    }

    fn register_tunnel(state: &HttpProxyState, sub: &str, ip_octet: u8, port: u16) {
        let server_keys = WireGuardKeypair::generate();
        let client = WireGuardKeypair::generate();
        let spec = TunnelSpec {
            id: format!("test-{sub}"),
            subdomain: sub.into(),
            tunnel_type: TunnelType::Http,
            client_public_b64: client.public_base64(),
            client_vpn_ip: Ipv4Addr::new(10, 0, 0, ip_octet),
            local_port: port,
        };
        state
            .registry
            .register(&server_keys, spec)
            .expect("register tunnel");
    }

    /// Stand up a fresh hyper HTTP/1.1 server on `server_io` that
    /// answers every request via `handler`. The connection task
    /// terminates when the peer closes its half of the duplex.
    fn spawn_upstream<F, Fut>(server_io: DuplexStream, handler: F)
    where
        F: Fn(Request<hyper::body::Incoming>) -> Fut
            + Send
            + Sync
            + Clone
            + 'static,
        Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        tokio::spawn(async move {
            let io = TokioIo::new(server_io);
            let svc = hyper::service::service_fn(move |req| {
                let h = handler.clone();
                async move { Ok::<_, std::convert::Infallible>(h(req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await;
        });
    }

    fn req(host: &str) -> Request<Body> {
        let mut b = Request::builder().method("GET").uri("/");
        if !host.is_empty() {
            b = b.header(header::HOST, host);
        }
        b.body(Body::empty()).unwrap()
    }

    async fn parse_body_code(resp: Response<Body>) -> (StatusCode, String) {
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let api: ApiError = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("invalid ApiError body: {bytes:?}"));
        (status, api.code)
    }

    #[tokio::test]
    async fn host_header_missing_returns_400() {
        let state = make_state(Arc::new(MockTransport::hang_forever()));
        let app = router(state);
        // Build a request with no Host header. axum's
        // Request::builder doesn't add one by default.
        let r = Request::builder()
            .method("GET")
            .uri("/")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(r).await.unwrap();
        let (status, code) = parse_body_code(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "HOST_HEADER_MISSING");
    }

    #[tokio::test]
    async fn host_header_with_no_subdomain_returns_400() {
        // A host that doesn't end with the apex at all.
        let state = make_state(Arc::new(MockTransport::hang_forever()));
        let app = router(state);
        let resp = app.oneshot(req("evil.example.com")).await.unwrap();
        let (status, code) = parse_body_code(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "BAD_HOST");
    }

    #[tokio::test]
    async fn apex_domain_request_returns_400() {
        let state = make_state(Arc::new(MockTransport::hang_forever()));
        let app = router(state);
        let resp = app.oneshot(req(APEX)).await.unwrap();
        let (status, code) = parse_body_code(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "APEX_NOT_SERVED");
    }

    #[tokio::test]
    async fn host_header_subdomain_not_registered_returns_404() {
        let state = make_state(Arc::new(MockTransport::hang_forever()));
        let app = router(state);
        let resp = app
            .oneshot(req(&format!("ghost.{APEX}")))
            .await
            .unwrap();
        let (status, code) = parse_body_code(resp).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(code, "TUNNEL_NOT_FOUND");
    }

    #[tokio::test]
    async fn connect_refused_returns_502() {
        let transport = MockTransport::always_err(|| {
            TransportError::ConnectionRefused {
                vpn_ip: Ipv4Addr::new(10, 0, 0, 7),
                port: 3000,
            }
        });
        let state = make_state(Arc::new(transport));
        register_tunnel(&state, "app", 7, 3000);
        let app = router(state);
        let resp = app
            .oneshot(req(&format!("app.{APEX}")))
            .await
            .unwrap();
        let (status, code) = parse_body_code(resp).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(code, "BAD_GATEWAY");
    }

    #[tokio::test]
    async fn data_plane_unready_returns_503() {
        let transport = MockTransport::always_err(|| TransportError::DataPlaneUnready);
        let state = make_state(Arc::new(transport));
        register_tunnel(&state, "app", 7, 3000);
        let app = router(state);
        let resp = app
            .oneshot(req(&format!("app.{APEX}")))
            .await
            .unwrap();
        let (status, code) = parse_body_code(resp).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(code, "DATA_PLANE_UNREADY");
    }

    #[tokio::test]
    async fn connect_timeout_returns_504() {
        let state = make_state(Arc::new(MockTransport::hang_forever()));
        register_tunnel(&state, "app", 7, 3000);
        let app = router(state);
        let resp = app
            .oneshot(req(&format!("app.{APEX}")))
            .await
            .unwrap();
        let (status, code) = parse_body_code(resp).await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(code, "CONNECT_TIMEOUT");
    }

    #[tokio::test]
    async fn happy_path_request_response_round_trip() {
        let transport = MockTransport::new(|_ip, _port| async {
            let (client, server) = tokio::io::duplex(8 * 1024);
            spawn_upstream(server, |_req| async {
                Response::builder()
                    .status(200)
                    .body(Full::new(Bytes::from_static(b"hello from upstream")))
                    .unwrap()
            });
            Ok(Box::new(client) as TunnelStream)
        });
        let state = make_state(Arc::new(transport));
        register_tunnel(&state, "app", 7, 3000);
        let app = router(state);
        let resp = app
            .oneshot(req(&format!("app.{APEX}")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"hello from upstream");
    }

    #[tokio::test]
    async fn request_body_is_forwarded() {
        let transport = MockTransport::new(|_ip, _port| async {
            let (client, server) = tokio::io::duplex(8 * 1024);
            spawn_upstream(server, |req| async move {
                // Echo the request body back verbatim.
                let collected = req
                    .into_body()
                    .collect()
                    .await
                    .expect("collect request body")
                    .to_bytes();
                Response::builder()
                    .status(200)
                    .body(Full::new(collected))
                    .unwrap()
            });
            Ok(Box::new(client) as TunnelStream)
        });
        let state = make_state(Arc::new(transport));
        register_tunnel(&state, "app", 7, 3000);
        let app = router(state);

        let r = Request::builder()
            .method("POST")
            .uri("/echo")
            .header(header::HOST, format!("app.{APEX}"))
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("ping-from-client"))
            .unwrap();
        let resp = app.oneshot(r).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"ping-from-client");
    }

    #[tokio::test]
    async fn response_status_code_is_preserved() {
        let transport = MockTransport::new(|_ip, _port| async {
            let (client, server) = tokio::io::duplex(8 * 1024);
            spawn_upstream(server, |_req| async {
                Response::builder()
                    .status(418) // I'm a teapot — distinctive, non-default.
                    .body(Full::new(Bytes::from_static(b"teapot")))
                    .unwrap()
            });
            Ok(Box::new(client) as TunnelStream)
        });
        let state = make_state(Arc::new(transport));
        register_tunnel(&state, "app", 7, 3000);
        let app = router(state);
        let resp = app
            .oneshot(req(&format!("app.{APEX}")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT);
    }

    // ─── Direct unit tests for the parser ──────────────────────────

    #[test]
    fn parse_subdomain_accepts_simple_prefix() {
        assert_eq!(parse_subdomain("foo.portshield.dev", APEX).unwrap(), "foo");
    }

    #[test]
    fn parse_subdomain_strips_port_suffix() {
        assert_eq!(
            parse_subdomain("foo.portshield.dev:8443", APEX).unwrap(),
            "foo"
        );
    }

    #[test]
    fn parse_subdomain_rejects_apex() {
        assert!(matches!(
            parse_subdomain("portshield.dev", APEX),
            Err(ProxyError::ApexNotServed)
        ));
    }

    #[test]
    fn parse_subdomain_rejects_nested_label() {
        assert!(matches!(
            parse_subdomain("a.b.portshield.dev", APEX),
            Err(ProxyError::BadHost(_))
        ));
    }

    #[test]
    fn parse_subdomain_rejects_foreign_apex() {
        assert!(matches!(
            parse_subdomain("foo.example.com", APEX),
            Err(ProxyError::BadHost(_))
        ));
    }
}
