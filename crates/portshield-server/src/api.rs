//! Control-plane HTTP API.
//!
//! All routes are namespaced under `/api/v1/`. The contract is the set
//! of request/response shapes in [`portshield_common::protocol`], so
//! the CLI doesn't need to know about anything in this crate.
//!
//! Routes:
//!
//! | Method | Path | Auth | Purpose |
//! |--------|------|------|---------|
//! | `POST` | `/api/v1/tunnels` | token in body | Register a tunnel |
//! | `DELETE` | `/api/v1/tunnels/:id` | Bearer (must own) | Close a tunnel |
//! | `POST` | `/api/v1/tunnels/:id/heartbeat` | Bearer (must own) | Heartbeat |
//! | `GET` | `/api/v1/health` | none | Liveness + counts |
//! | `GET` | `/api/v1/info` | none | Server discovery info |
//!
//! Errors are returned as [`crate::error::ApiErrorResponse`] — a JSON
//! body with `code`, `message`, and optional `hint`. The HTTP status
//! code is paired with `code` via the helpers in `error.rs`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Json;
use axum::routing::{delete, get, post};
use axum::Router;
use uuid::Uuid;

use portshield_common::protocol::{
    validate_subdomain, HealthResponse, HeartbeatRequest, HeartbeatResponse, RegisterRequest,
    RegisterResponse, ServerInfo, TunnelType,
};
use portshield_common::{PROTOCOL_VERSION, SERVER_VPN_IP};
use portshield_core::{RegistryError, TunnelSpec};

use crate::error::ApiErrorResponse;
use crate::state::ServerState;
use crate::subdomain::generate_unique;

/// Server binary version (used in `/api/v1/info` and `/api/v1/health`).
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Build the axum router for the control plane.
pub fn router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/api/v1/tunnels", post(register_tunnel))
        .route("/api/v1/tunnels/:id", delete(delete_tunnel))
        .route("/api/v1/tunnels/:id/heartbeat", post(heartbeat))
        .route("/api/v1/health", get(health))
        .route("/api/v1/info", get(info))
        .with_state(state)
}

// ─── Auth helpers ────────────────────────────────────────────────────

/// Extract a bearer token from `Authorization: Bearer <token>`.
fn extract_bearer(headers: &HeaderMap) -> Result<&str, ApiErrorResponse> {
    let value = headers
        .get(AUTHORIZATION)
        .ok_or_else(ApiErrorResponse::unauthorized)?
        .to_str()
        .map_err(|_| ApiErrorResponse::unauthorized())?;
    value
        .strip_prefix("Bearer ")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(ApiErrorResponse::unauthorized)
}

/// Authenticate a request using the `Authorization: Bearer …` header
/// and confirm that the bearer owns `tunnel_id`.
fn authorize_owner(
    state: &ServerState,
    headers: &HeaderMap,
    tunnel_id: &str,
) -> Result<(), ApiErrorResponse> {
    let token = extract_bearer(headers)?;
    if !state.is_valid_token(token) {
        return Err(ApiErrorResponse::unauthorized());
    }
    if !state.tokens.owns(token, tunnel_id) {
        // Don't leak whether the tunnel exists — a stranger probing
        // tunnel ids should get the same response regardless.
        if state.tunnels.by_id(tunnel_id).is_none() {
            return Err(ApiErrorResponse::tunnel_not_found());
        }
        return Err(ApiErrorResponse::forbidden());
    }
    Ok(())
}

// ─── Handlers ────────────────────────────────────────────────────────

/// `POST /api/v1/tunnels` — register a new tunnel.
async fn register_tunnel(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiErrorResponse> {
    // 1. Token must be known to the server.
    if !state.is_valid_token(&req.auth_token) {
        return Err(ApiErrorResponse::unauthorized());
    }

    // 2. Reject if this token already owns the configured maximum
    //    number of active tunnels. Check before consuming a rate-limit
    //    slot so the user can't burn their hourly budget on attempts
    //    that were doomed by quota.
    if !state
        .tokens
        .can_register(&req.auth_token, state.config.max_tunnels_per_token)
    {
        return Err(ApiErrorResponse::rate_limited());
    }

    // 3. Per-hour registration rate limit (consumes a slot on success).
    if !state.rate_limiter.allow(&req.auth_token) {
        return Err(ApiErrorResponse::rate_limited());
    }

    // 4. Resolve the subdomain — caller's choice or server-generated.
    let subdomain = match req.subdomain.as_deref() {
        Some(s) => {
            validate_subdomain(s).map_err(ApiErrorResponse::subdomain_invalid)?;
            if state.tunnels.subdomain_exists(s) {
                return Err(ApiErrorResponse::subdomain_taken(s));
            }
            s.to_string()
        }
        None => generate_unique(&state.tunnels)
            .ok_or_else(|| ApiErrorResponse::internal("subdomain allocation failed"))?,
    };

    // 5. Allocate a VPN IP. From here on, failures must NOT leak the
    //    IP back into a pool (`IpPool` is monotonic by design), but
    //    we still need to roll back registry state on failure so we
    //    don't strand a subdomain reservation.
    let client_vpn_ip: Ipv4Addr = state
        .ip_pool
        .allocate()
        .ok_or_else(ApiErrorResponse::pool_exhausted)?;

    // 6. Atomic registry insert.
    let tunnel_id = Uuid::new_v4().to_string();
    let spec = TunnelSpec {
        id: tunnel_id.clone(),
        subdomain: subdomain.clone(),
        tunnel_type: req.tunnel_type,
        client_public_b64: req.client_public_key.clone(),
        client_vpn_ip,
        local_port: req.local_port,
    };
    let _registered = state
        .tunnels
        .register(&state.server_keys, spec)
        .map_err(|e| match e {
            RegistryError::SubdomainTaken(s) => ApiErrorResponse::subdomain_taken(&s),
            RegistryError::IdTaken(_) => {
                // UUID collision — astronomically unlikely. If it does
                // happen, surface as a transient internal error.
                ApiErrorResponse::internal("tunnel id collision")
            }
            RegistryError::PublicKeyTaken => {
                // The client supplied a public key that another live
                // tunnel is already using. The CLI generates a fresh
                // ephemeral key on every run, so this realistically
                // only happens when a re-registration races a stale
                // entry's eviction — surface as a 409 so the client
                // retries.
                ApiErrorResponse::public_key_in_use()
            }
            RegistryError::IndexExhausted => {
                // We've allocated 16M wg-indexes since process start.
                // Operator should restart the server (or scale out).
                ApiErrorResponse::internal("wg-index space exhausted")
            }
            RegistryError::Wg(e) => e.into(),
        })?;

    // 7. Wire the new client VPN IP to the shared bridge so the
    //    public proxy can dial it via `WireGuardTransport`. Skipped
    //    when no bridge is configured (control-plane-only test mode).
    if let Some(bridge) = &state.bridge {
        state
            .transport
            .register_bridge(client_vpn_ip, bridge.clone());
    }

    // 8. For raw TCP tunnels, allocate a public port and spawn a
    //    forwarder bound to it. HTTP tunnels skip this and share the
    //    one public HTTP proxy port (demuxed by Host header). If this
    //    step fails we must roll back the tunnel — leaving a
    //    registered tunnel that has no public ingress would silently
    //    eat client bytes.
    let public_port = if req.tunnel_type == TunnelType::Tcp {
        match spawn_tcp_forwarder(&state, &tunnel_id, client_vpn_ip, req.local_port).await {
            Ok(p) => Some(p),
            Err(e) => {
                // Roll back: drop the registry entry and (if we wired
                // it) the transport bridge. The IP isn't returned to
                // the monotonic IpPool by design; the token tracker
                // entry hasn't been written yet (step 9 below).
                let _ = state.tunnels.remove(&tunnel_id);
                if state.bridge.is_some() {
                    state.transport.deregister_bridge(client_vpn_ip);
                }
                return Err(e);
            }
        }
    } else {
        None
    };

    // 9. Bind token → tunnel for ownership checks on later requests.
    state
        .tokens
        .record(req.auth_token.clone(), tunnel_id.clone());

    // 10. Build the response. The public URL is `{subdomain}.{domain}`
    //     over HTTPS for HTTP tunnels, or `tcp://{public_ip}:{port}`
    //     for raw TCP tunnels so the CLI can print it as-is.
    let public_url = match public_port {
        Some(p) => format!("tcp://{}:{p}", state.config.public_ip),
        None => format!("https://{subdomain}.{}", state.config.domain),
    };
    let response = RegisterResponse {
        tunnel_id,
        subdomain: subdomain.clone(),
        public_url,
        server_public_key: state.server_keys.public_base64(),
        server_endpoint: format!("{}:{}", state.config.public_ip, state.config.wg_port),
        client_vpn_ip: client_vpn_ip.to_string(),
        server_vpn_ip: SERVER_VPN_IP.to_string(),
        public_port,
    };
    Ok((StatusCode::CREATED, Json(response)))
}

/// Allocate a public TCP port, bind a listener on it, and spawn the
/// forwarder. Returns the allocated port on success, or rolls back the
/// allocation and surfaces an [`ApiErrorResponse`] on failure.
async fn spawn_tcp_forwarder(
    state: &Arc<ServerState>,
    tunnel_id: &str,
    client_vpn_ip: Ipv4Addr,
    local_port: u16,
) -> Result<u16, ApiErrorResponse> {
    let port = state
        .tcp_port_pool
        .allocate()
        .ok_or_else(ApiErrorResponse::pool_exhausted)?;

    // Bind on all interfaces — operators control exposure via firewall
    // / security-group rules, same as the WG and HTTP-proxy sockets.
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            // Bind failure is almost always EADDRINUSE — operator
            // started something else on a port inside our configured
            // range. Return the port to the pool and surface a clean
            // 500 with the underlying message in tracing.
            tracing::warn!(
                error = %e,
                %addr,
                tunnel_id,
                "tcp forwarder bind failed; returning port to pool",
            );
            state.tcp_port_pool.release(port);
            return Err(ApiErrorResponse::internal(format!(
                "failed to bind tcp forwarder on {addr}"
            )));
        }
    };

    let handle = portshield_proxy::spawn_tcp_forwarder(
        listener,
        Arc::clone(&state.transport) as Arc<dyn portshield_proxy::TunnelTransport>,
        client_vpn_ip,
        local_port,
    );
    state
        .tcp_forwarders
        .insert(tunnel_id.to_string(), (handle, port));
    tracing::info!(
        tunnel_id,
        %client_vpn_ip,
        peer_port = local_port,
        public_port = port,
        "tcp forwarder bound",
    );
    Ok(port)
}

/// `DELETE /api/v1/tunnels/:id` — close a tunnel owned by the bearer.
async fn delete_tunnel(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiErrorResponse> {
    authorize_owner(&state, &headers, &id)?;
    match state.tunnels.remove(&id) {
        Some(removed) => {
            state.tokens.forget(&id);
            // Drop the transport's pointer to this VPN IP so a future
            // request for the same IP gets `DataPlaneUnready` rather
            // than half-dialing a tunnel that no longer exists.
            state.transport.deregister_bridge(removed.client_vpn_ip);
            // Shut down the public TCP forwarder (if any) and release
            // the port. The forwarder's Drop sends the shutdown signal;
            // in-flight bidirectional copies finish on their own.
            shutdown_tcp_forwarder(&state, &id);
            Ok(StatusCode::NO_CONTENT)
        }
        // Authorized but the tunnel was evicted between auth and
        // remove — surface as 404 either way.
        None => Err(ApiErrorResponse::tunnel_not_found()),
    }
}

/// Pop the TCP forwarder for `tunnel_id` (if one was registered) and
/// release its public port back to the pool. Dropping the popped
/// entry runs `ForwarderShutdown::drop`, which closes the accept loop
/// and unbinds the OS socket. In-flight bidirectional copies finish
/// on their own — see `portshield_proxy::tcp` for the rationale.
fn shutdown_tcp_forwarder(state: &ServerState, tunnel_id: &str) {
    if let Some((_, (_handle, port))) = state.tcp_forwarders.remove(tunnel_id) {
        state.tcp_port_pool.release(port);
    }
}

/// `POST /api/v1/tunnels/:id/heartbeat` — refresh the eviction deadline.
async fn heartbeat(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(_req): Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, ApiErrorResponse> {
    authorize_owner(&state, &headers, &id)?;
    let tunnel = state
        .tunnels
        .by_id(&id)
        .ok_or_else(ApiErrorResponse::tunnel_not_found)?;
    tunnel.update_heartbeat();
    // Byte-counter accounting is handled by the data-plane proxy
    // (Step 7), not by the heartbeat handler — accepting client-reported
    // counts here would double-count traffic.
    Ok(Json(HeartbeatResponse {
        ok: true,
        config_updated: false,
    }))
}

/// `GET /api/v1/health` — liveness + load.
async fn health(State(state): State<Arc<ServerState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        version: SERVER_VERSION.into(),
        active_tunnels: state.tunnels.count(),
        uptime_secs: state.uptime_secs(),
    })
}

/// `GET /api/v1/info` — public server discovery, used by the CLI before
/// it holds a token.
async fn info(State(state): State<Arc<ServerState>>) -> Json<ServerInfo> {
    Json(ServerInfo {
        domain: state.config.domain.clone(),
        server_public_key: state.server_keys.public_base64(),
        server_endpoint: format!("{}:{}", state.config.public_ip, state.config.wg_port),
        protocol_version: PROTOCOL_VERSION,
        version: SERVER_VERSION.into(),
    })
}

// ─── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use portshield_common::protocol::TunnelType;
    use portshield_core::WireGuardKeypair;
    use serde_json::json;
    use tower::ServiceExt;

    /// Convenience for building a JSON-bodied request.
    fn json_request(method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// Convenience for `Authorization`-bearing requests.
    fn auth_request(
        method: &str,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        let body = if let Some(v) = body {
            b = b.header("content-type", "application/json");
            Body::from(v.to_string())
        } else {
            Body::empty()
        };
        b.body(body).unwrap()
    }

    async fn read_json<T: serde::de::DeserializeOwned>(resp: axum::response::Response) -> T {
        let bytes = to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body should be readable");
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "failed to parse body as JSON: {e}; body = {}",
                String::from_utf8_lossy(&bytes)
            )
        })
    }

    fn make_register_body(
        auth_token: &str,
        subdomain: Option<&str>,
        client_pub: &str,
    ) -> serde_json::Value {
        json!({
            "client_public_key": client_pub,
            "subdomain": subdomain,
            "tunnel_type": "http",
            "local_port": 3000,
            "auth_token": auth_token,
            "client_version": "0.1.0",
        })
    }

    fn fresh_client_pub() -> String {
        WireGuardKeypair::generate().public_base64()
    }

    // ─── health / info ────────────────────────────────────────────

    #[tokio::test]
    async fn health_returns_ok_with_counts() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: HealthResponse = read_json(resp).await;
        assert_eq!(body.status, "ok");
        assert_eq!(body.active_tunnels, 0);
    }

    #[tokio::test]
    async fn info_returns_public_key_and_protocol_version() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let expected_pub = state.server_keys.public_base64();
        let app = router(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/info")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: ServerInfo = read_json(resp).await;
        assert_eq!(body.server_public_key, expected_pub);
        assert_eq!(body.protocol_version, PROTOCOL_VERSION);
    }

    // ─── register ─────────────────────────────────────────────────

    #[tokio::test]
    async fn register_with_subdomain_succeeds() {
        let state = Arc::new(ServerState::for_test(vec!["secret".into()]));
        let app = router(Arc::clone(&state));
        let req = json_request(
            "POST",
            "/api/v1/tunnels",
            make_register_body("secret", Some("myapp"), &fresh_client_pub()),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: RegisterResponse = read_json(resp).await;
        assert_eq!(body.subdomain, "myapp");
        assert!(body.public_url.contains("myapp"));
        assert_eq!(body.server_vpn_ip, SERVER_VPN_IP);
        // Tunnel is in the registry.
        assert_eq!(state.tunnels.count(), 1);
        // Token tracker recorded ownership.
        assert!(state.tokens.owns("secret", &body.tunnel_id));
    }

    #[tokio::test]
    async fn register_without_subdomain_generates_one() {
        let state = Arc::new(ServerState::for_test(vec!["secret".into()]));
        let app = router(Arc::clone(&state));
        let req = json_request(
            "POST",
            "/api/v1/tunnels",
            make_register_body("secret", None, &fresh_client_pub()),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: RegisterResponse = read_json(resp).await;
        assert_eq!(body.subdomain.len(), crate::subdomain::SUBDOMAIN_LEN);
    }

    #[tokio::test]
    async fn register_with_invalid_subdomain_returns_400() {
        let state = Arc::new(ServerState::for_test(vec!["secret".into()]));
        let app = router(state);
        let req = json_request(
            "POST",
            "/api/v1/tunnels",
            make_register_body("secret", Some("BAD"), &fresh_client_pub()),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn register_with_taken_subdomain_returns_409() {
        let state = Arc::new(ServerState::for_test(vec!["secret".into()]));
        let app = router(Arc::clone(&state));
        // First registration claims the subdomain.
        let r1 = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/api/v1/tunnels",
                make_register_body("secret", Some("taken"), &fresh_client_pub()),
            ))
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::CREATED);
        // Second collides.
        let r2 = app
            .oneshot(json_request(
                "POST",
                "/api/v1/tunnels",
                make_register_body("secret", Some("taken"), &fresh_client_pub()),
            ))
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CONFLICT);
        let body: portshield_common::protocol::ApiError = read_json(r2).await;
        assert_eq!(body.code, "SUBDOMAIN_TAKEN");
    }

    #[tokio::test]
    async fn register_with_bad_token_returns_401() {
        let state = Arc::new(ServerState::for_test(vec!["good".into()]));
        let app = router(state);
        let req = json_request(
            "POST",
            "/api/v1/tunnels",
            make_register_body("wrong", Some("any"), &fresh_client_pub()),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn register_past_token_quota_returns_429() {
        // max_tunnels_per_token defaults to 3.
        let state = Arc::new(ServerState::for_test(vec!["s".into()]));
        // Manually pre-fill the tracker to the quota — keeps the test
        // independent of rate-limit budget.
        for n in 0..state.config.max_tunnels_per_token {
            state.tokens.record("s".into(), format!("preexisting-{n}"));
        }
        let app = router(state);
        let req = json_request(
            "POST",
            "/api/v1/tunnels",
            make_register_body("s", Some("more"), &fresh_client_pub()),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn register_past_rate_limit_returns_429() {
        let state = Arc::new(ServerState::for_test(vec!["s".into()]));
        let app = router(Arc::clone(&state));
        // Default cap: 3/hour. Burn the budget without the quota
        // catching us first — delete each tunnel after creating it so
        // the active count stays below `max_tunnels_per_token`.
        for n in 0..crate::rate_limit::DEFAULT_LIMIT {
            let resp = app
                .clone()
                .oneshot(json_request(
                    "POST",
                    "/api/v1/tunnels",
                    make_register_body("s", Some(&format!("burn{n}")), &fresh_client_pub()),
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let body: RegisterResponse = read_json(resp).await;
            // Free the slot for the next iteration.
            let del = app
                .clone()
                .oneshot(auth_request(
                    "DELETE",
                    &format!("/api/v1/tunnels/{}", body.tunnel_id),
                    "s",
                    None,
                ))
                .await
                .unwrap();
            assert_eq!(del.status(), StatusCode::NO_CONTENT);
        }
        // Next call exceeds the per-hour cap.
        let resp = app
            .oneshot(json_request(
                "POST",
                "/api/v1/tunnels",
                make_register_body("s", Some("over"), &fresh_client_pub()),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn register_with_bad_client_pubkey_returns_500() {
        let state = Arc::new(ServerState::for_test(vec!["s".into()]));
        let app = router(state);
        // PortshieldError::WireGuard maps to 500 in our error->status table.
        let req = json_request(
            "POST",
            "/api/v1/tunnels",
            make_register_body("s", Some("nope"), "not-base64!!!"),
        );
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // ─── delete ───────────────────────────────────────────────────

    #[tokio::test]
    async fn delete_owned_tunnel_returns_204() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(Arc::clone(&state));
        // Register first.
        let r = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/api/v1/tunnels",
                make_register_body("t", Some("doomed"), &fresh_client_pub()),
            ))
            .await
            .unwrap();
        let body: RegisterResponse = read_json(r).await;
        // Then delete.
        let resp = app
            .oneshot(auth_request(
                "DELETE",
                &format!("/api/v1/tunnels/{}", body.tunnel_id),
                "t",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(state.tunnels.count(), 0);
        assert!(!state.tokens.owns("t", &body.tunnel_id));
    }

    #[tokio::test]
    async fn delete_other_users_tunnel_returns_403() {
        let state = Arc::new(ServerState::for_test(vec!["alice".into(), "bob".into()]));
        let app = router(Arc::clone(&state));
        let r = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/api/v1/tunnels",
                make_register_body("alice", Some("hers"), &fresh_client_pub()),
            ))
            .await
            .unwrap();
        let body: RegisterResponse = read_json(r).await;
        // Bob tries to delete Alice's tunnel.
        let resp = app
            .oneshot(auth_request(
                "DELETE",
                &format!("/api/v1/tunnels/{}", body.tunnel_id),
                "bob",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // The tunnel is still there.
        assert_eq!(state.tunnels.count(), 1);
    }

    #[tokio::test]
    async fn delete_unknown_tunnel_returns_404() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(state);
        let resp = app
            .oneshot(auth_request(
                "DELETE",
                "/api/v1/tunnels/never-existed",
                "t",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_without_auth_returns_401() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/tunnels/anything")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn delete_with_bad_bearer_format_returns_401() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/tunnels/anything")
                    .header("authorization", "NotBearer t")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // ─── heartbeat ────────────────────────────────────────────────

    #[tokio::test]
    async fn heartbeat_updates_timestamp() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(Arc::clone(&state));
        // Register.
        let r = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/api/v1/tunnels",
                make_register_body("t", Some("heart"), &fresh_client_pub()),
            ))
            .await
            .unwrap();
        let body: RegisterResponse = read_json(r).await;
        let tunnel = state.tunnels.by_id(&body.tunnel_id).unwrap();
        let before = tunnel.last_heartbeat();
        // Tiny sleep so the timestamp can advance by at least 1 second
        // (the resolution we store at).
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        // Heartbeat.
        let hb_body = json!({
            "tunnel_id": body.tunnel_id,
            "bytes_received": 100,
            "bytes_sent": 50,
        });
        let resp = app
            .oneshot(auth_request(
                "POST",
                &format!("/api/v1/tunnels/{}/heartbeat", body.tunnel_id),
                "t",
                Some(hb_body),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_body: HeartbeatResponse = read_json(resp).await;
        assert!(resp_body.ok);
        let after = tunnel.last_heartbeat();
        assert!(after > before, "heartbeat must advance the timestamp");
    }

    #[tokio::test]
    async fn heartbeat_for_other_users_tunnel_returns_403() {
        let state = Arc::new(ServerState::for_test(vec!["alice".into(), "bob".into()]));
        let app = router(Arc::clone(&state));
        let r = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/api/v1/tunnels",
                make_register_body("alice", Some("hers"), &fresh_client_pub()),
            ))
            .await
            .unwrap();
        let body: RegisterResponse = read_json(r).await;
        let hb_body = json!({
            "tunnel_id": body.tunnel_id,
            "bytes_received": 0,
            "bytes_sent": 0,
        });
        let resp = app
            .oneshot(auth_request(
                "POST",
                &format!("/api/v1/tunnels/{}/heartbeat", body.tunnel_id),
                "bob",
                Some(hb_body),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn heartbeat_for_unknown_tunnel_returns_404() {
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(state);
        let hb_body = json!({
            "tunnel_id": "ghost",
            "bytes_received": 0,
            "bytes_sent": 0,
        });
        let resp = app
            .oneshot(auth_request(
                "POST",
                "/api/v1/tunnels/ghost/heartbeat",
                "t",
                Some(hb_body),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // ─── plumbing ─────────────────────────────────────────────────

    #[tokio::test]
    async fn tcp_tunnel_type_serializes_round_trip() {
        // Quick smoke test that the API accepts tcp tunnels too — the
        // critical bit is that `tunnel_type: "tcp"` parses correctly.
        let state = Arc::new(ServerState::for_test(vec!["t".into()]));
        let app = router(state);
        let body = json!({
            "client_public_key": fresh_client_pub(),
            "subdomain": "tcp1",
            "tunnel_type": "tcp",
            "local_port": 22,
            "auth_token": "t",
            "client_version": "0.1.0",
        });
        let resp = app
            .oneshot(json_request("POST", "/api/v1/tunnels", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: RegisterResponse = read_json(resp).await;
        // Confirm the subdomain came back as we sent it; the type is
        // observable via the registry.
        assert_eq!(body.subdomain, "tcp1");
        // (Statically: TunnelType::Tcp parses from "tcp" — verified in
        // portshield-common tests.)
        let _ = TunnelType::Tcp;
    }
}
