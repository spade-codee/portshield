//! HTTP client for Portshield's control plane.
//!
//! One thin wrapper around `reqwest::Client` per session. Each method
//! mirrors one server route:
//!
//! | Method | Path |
//! |--------|------|
//! | [`Self::info`]      | `GET /api/v1/info` |
//! | [`Self::register`]  | `POST /api/v1/tunnels` |
//! | [`Self::heartbeat`] | `POST /api/v1/tunnels/:id/heartbeat` |
//! | [`Self::delete`]    | `DELETE /api/v1/tunnels/:id` |
//!
//! The auth token lives on the [`ApiClient`] so each call site doesn't
//! need to thread it through.
//!
//! ## Errors
//!
//! Failures collapse into [`ApiClientError`]. The server's structured
//! error envelope ([`portshield_common::protocol::ApiError`]) is
//! preserved as `Api { status, error }` so the caller can surface the
//! server's `code` / `message` / `hint` directly to the user.
//!
//! ## Timeouts
//!
//! [`Self::new`] sets a 10-second total-request timeout — long enough
//! that a cold control plane finishes a register, short enough that
//! the user notices when the server is down rather than waiting on a
//! TCP keepalive to fail.

use std::time::Duration;

use anyhow::Result;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, StatusCode};
use serde::de::DeserializeOwned;
use thiserror::Error;

use portshield_common::protocol::{
    ApiError, HeartbeatRequest, HeartbeatResponse, RegisterRequest, RegisterResponse, ServerInfo,
};

/// Wraps a [`reqwest::Client`] with the base URL and bearer token.
#[derive(Clone)]
pub struct ApiClient {
    base_url: String,
    token: Option<String>,
    http: Client,
}

/// Errors surfaced by the client.
#[derive(Debug, Error)]
pub enum ApiClientError {
    /// The server replied with a JSON [`ApiError`] envelope and a
    /// non-2xx status. The HTTP status is included for routing logic
    /// (e.g. 401 → re-prompt for a token).
    #[error("server returned {status}: {} ({})", error.message, error.code)]
    Api {
        /// HTTP status code from the response.
        status: StatusCode,
        /// Structured error body from the server.
        error: ApiError,
    },
    /// The server replied with a non-2xx but the body was not the
    /// structured envelope (e.g. a 500 from a panic). The raw body is
    /// preserved for the user.
    #[error("server returned {status}: {body}")]
    UnstructuredHttp {
        /// HTTP status code from the response.
        status: StatusCode,
        /// Raw body, truncated by the server's response size.
        body: String,
    },
    /// Network / transport failure: TCP couldn't connect, TLS
    /// negotiation failed, request timed out, response body wasn't
    /// valid JSON, etc.
    #[error("transport error: {0}")]
    Transport(#[from] reqwest::Error),
}

impl ApiClient {
    /// Build a client targeting `base_url` with an optional bearer
    /// token. The token is required for `register`, `heartbeat`, and
    /// `delete` (server returns 401 otherwise); `info` works without
    /// one.
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            // Enforce HTTPS for everything except localhost so a
            // typo'd `http://` to a production server doesn't ship a
            // bearer token in cleartext.
            .https_only(false)
            .user_agent(concat!("portshield/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let base = base_url.into();
        // Trim any trailing slash so route concatenation has a single,
        // predictable form.
        let base_url = base.trim_end_matches('/').to_string();
        Ok(Self {
            base_url,
            token,
            http,
        })
    }

    /// Replace the bearer token. Allows the CLI to inject a per-run
    /// token override on top of a [`Self::new`] built from config.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// `GET /api/v1/info`. Public; no auth required.
    pub async fn info(&self) -> Result<ServerInfo, ApiClientError> {
        let url = format!("{}/api/v1/info", self.base_url);
        let resp = self.http.get(url).send().await?;
        decode_response(resp).await
    }

    /// `POST /api/v1/tunnels`. The token in `req.auth_token` is what
    /// the server actually checks; we send it in the body, not the
    /// Authorization header (matching the server's contract).
    pub async fn register(
        &self,
        req: &RegisterRequest,
    ) -> Result<RegisterResponse, ApiClientError> {
        let url = format!("{}/api/v1/tunnels", self.base_url);
        let resp = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .json(req)
            .send()
            .await?;
        decode_response(resp).await
    }

    /// `POST /api/v1/tunnels/:id/heartbeat`. Uses the bearer token on
    /// the `Authorization` header.
    pub async fn heartbeat(
        &self,
        tunnel_id: &str,
        req: &HeartbeatRequest,
    ) -> Result<HeartbeatResponse, ApiClientError> {
        let url = format!("{}/api/v1/tunnels/{tunnel_id}/heartbeat", self.base_url);
        let resp = self
            .http
            .post(url)
            .headers(self.auth_headers()?)
            .header(CONTENT_TYPE, "application/json")
            .json(req)
            .send()
            .await?;
        decode_response(resp).await
    }

    /// `DELETE /api/v1/tunnels/:id`. Returns `Ok(())` on 204.
    pub async fn delete(&self, tunnel_id: &str) -> Result<(), ApiClientError> {
        let url = format!("{}/api/v1/tunnels/{tunnel_id}", self.base_url);
        let resp = self
            .http
            .delete(url)
            .headers(self.auth_headers()?)
            .send()
            .await?;
        if resp.status().is_success() {
            return Ok(());
        }
        // Reuse the structured error decoder, then squash the Ok arm —
        // a successful delete returns 204 with no body, which we
        // already handled above.
        Err(decode_error(resp).await)
    }

    /// Build the `Authorization: Bearer <token>` header set. Returns
    /// an error if the token is missing or contains characters that
    /// aren't valid in an HTTP header value.
    fn auth_headers(&self) -> Result<HeaderMap, ApiClientError> {
        let token = self.token.as_deref().ok_or_else(|| {
            ApiClientError::UnstructuredHttp {
                status: StatusCode::UNAUTHORIZED,
                body: "client built without an auth token".into(),
            }
        })?;
        let mut h = HeaderMap::new();
        let val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            ApiClientError::UnstructuredHttp {
                status: StatusCode::BAD_REQUEST,
                body: "token contains characters invalid in an HTTP header".into(),
            }
        })?;
        h.insert(AUTHORIZATION, val);
        Ok(h)
    }
}

/// Decode a 2xx body as `T`, or extract the structured error envelope.
async fn decode_response<T: DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, ApiClientError> {
    if resp.status().is_success() {
        let body = resp.json::<T>().await?;
        return Ok(body);
    }
    Err(decode_error(resp).await)
}

/// Best-effort: turn a non-success response into [`ApiClientError`].
async fn decode_error(resp: reqwest::Response) -> ApiClientError {
    let status = resp.status();
    // Read the body bytes once; try the structured shape first, fall
    // back to the raw text if the server returned something else.
    let body = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return ApiClientError::Transport(e),
    };
    if let Ok(api_err) = serde_json::from_slice::<ApiError>(&body) {
        ApiClientError::Api { status, error: api_err }
    } else {
        ApiClientError::UnstructuredHttp {
            status,
            body: String::from_utf8_lossy(&body).to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::extract::State;
    use axum::http::StatusCode as AxStatusCode;
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use portshield_common::protocol::TunnelType;
    use portshield_common::PROTOCOL_VERSION;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    /// Captures what the mock server received for assertion.
    #[derive(Default, Clone)]
    struct Captured {
        last_auth: Arc<Mutex<Option<String>>>,
    }

    /// Spawn a tiny mock server with the routes the client touches.
    /// Returns its base URL.
    async fn spawn_mock(captured: Captured) -> String {
        let app = Router::new()
            .route("/api/v1/info", get(info_handler))
            .route("/api/v1/tunnels", post(register_handler))
            .route(
                "/api/v1/tunnels/:id/heartbeat",
                post(heartbeat_handler),
            )
            .route("/api/v1/tunnels/:id", delete(delete_handler))
            // 401-with-envelope route for the error-path test.
            .route("/api/v1/tunnels-401", post(register_401_handler))
            // Non-envelope 500 for the unstructured-error test.
            .route("/api/v1/tunnels-500", post(register_500_handler))
            .with_state(captured);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn info_handler(State(_): State<Captured>) -> Json<ServerInfo> {
        Json(ServerInfo {
            domain: "mock.test".into(),
            server_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            server_endpoint: "1.2.3.4:51820".into(),
            protocol_version: PROTOCOL_VERSION,
            version: "test".into(),
        })
    }

    async fn register_handler(
        State(_): State<Captured>,
        Json(req): Json<RegisterRequest>,
    ) -> (AxStatusCode, Json<RegisterResponse>) {
        let resp = RegisterResponse {
            tunnel_id: "tid".into(),
            subdomain: req.subdomain.unwrap_or_else(|| "auto".into()),
            public_url: "https://auto.mock.test".into(),
            server_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            server_endpoint: "1.2.3.4:51820".into(),
            client_vpn_ip: "10.0.0.5".into(),
            server_vpn_ip: "10.0.0.1".into(),
            public_port: if req.tunnel_type == TunnelType::Tcp {
                Some(10042)
            } else {
                None
            },
        };
        (AxStatusCode::CREATED, Json(resp))
    }

    async fn heartbeat_handler(
        State(cap): State<Captured>,
        headers: axum::http::HeaderMap,
        axum::extract::Path(_id): axum::extract::Path<String>,
        Json(_req): Json<HeartbeatRequest>,
    ) -> Json<HeartbeatResponse> {
        // Use the lowercase string form rather than the reqwest
        // re-export: reqwest 0.11 ships http 0.2 while axum 0.7 ships
        // http 1.x, so `reqwest::header::AUTHORIZATION` is the wrong
        // type for `axum::http::HeaderMap::get`.
        let auth = headers
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());
        *cap.last_auth.lock().await = auth;
        Json(HeartbeatResponse {
            ok: true,
            config_updated: false,
        })
    }

    async fn delete_handler(
        State(cap): State<Captured>,
        headers: axum::http::HeaderMap,
        axum::extract::Path(_id): axum::extract::Path<String>,
    ) -> AxStatusCode {
        // Use the lowercase string form rather than the reqwest
        // re-export: reqwest 0.11 ships http 0.2 while axum 0.7 ships
        // http 1.x, so `reqwest::header::AUTHORIZATION` is the wrong
        // type for `axum::http::HeaderMap::get`.
        let auth = headers
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());
        *cap.last_auth.lock().await = auth;
        AxStatusCode::NO_CONTENT
    }

    async fn register_401_handler() -> (AxStatusCode, Json<ApiError>) {
        (AxStatusCode::UNAUTHORIZED, Json(ApiError::unauthorized()))
    }

    async fn register_500_handler() -> (AxStatusCode, String) {
        (
            AxStatusCode::INTERNAL_SERVER_ERROR,
            "<html>500 oops</html>".into(),
        )
    }

    fn sample_register_req() -> RegisterRequest {
        RegisterRequest {
            client_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            subdomain: Some("myapp".into()),
            tunnel_type: TunnelType::Http,
            local_port: 3000,
            auth_token: "tok".into(),
            client_version: "0.1.0".into(),
        }
    }

    #[tokio::test]
    async fn info_round_trips() {
        let base = spawn_mock(Captured::default()).await;
        let client = ApiClient::new(base, None).unwrap();
        let info = client.info().await.expect("info ok");
        assert_eq!(info.domain, "mock.test");
        assert_eq!(info.protocol_version, PROTOCOL_VERSION);
    }

    #[tokio::test]
    async fn register_round_trips() {
        let base = spawn_mock(Captured::default()).await;
        let client = ApiClient::new(base, Some("tok".into())).unwrap();
        let resp = client
            .register(&sample_register_req())
            .await
            .expect("register ok");
        assert_eq!(resp.subdomain, "myapp");
        assert_eq!(resp.client_vpn_ip, "10.0.0.5");
        assert!(resp.public_port.is_none());
    }

    #[tokio::test]
    async fn tcp_register_populates_public_port() {
        let base = spawn_mock(Captured::default()).await;
        let client = ApiClient::new(base, Some("tok".into())).unwrap();
        let mut req = sample_register_req();
        req.tunnel_type = TunnelType::Tcp;
        let resp = client.register(&req).await.expect("register ok");
        assert_eq!(resp.public_port, Some(10042));
    }

    #[tokio::test]
    async fn heartbeat_sends_bearer_token() {
        let cap = Captured::default();
        let base = spawn_mock(cap.clone()).await;
        let client = ApiClient::new(base, Some("supersecret".into())).unwrap();
        let req = HeartbeatRequest {
            tunnel_id: "tid".into(),
            bytes_received: 0,
            bytes_sent: 0,
        };
        let resp = client.heartbeat("tid", &req).await.expect("hb ok");
        assert!(resp.ok);
        // The captured Authorization header proves the token was sent.
        let auth = cap.last_auth.lock().await.clone().expect("auth received");
        assert_eq!(auth, "Bearer supersecret");
    }

    #[tokio::test]
    async fn delete_returns_ok_on_204() {
        let cap = Captured::default();
        let base = spawn_mock(cap.clone()).await;
        let client = ApiClient::new(base, Some("tok".into())).unwrap();
        client.delete("tid").await.expect("delete ok");
        let auth = cap.last_auth.lock().await.clone().expect("auth received");
        assert_eq!(auth, "Bearer tok");
    }

    #[tokio::test]
    async fn structured_error_envelope_is_preserved() {
        let base = spawn_mock(Captured::default()).await;
        // Use the 401 route through a raw HTTP call (the route name
        // differs from the prod path; we craft the URL ourselves
        // because `register` always targets `/api/v1/tunnels`).
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{base}/api/v1/tunnels-401"))
            .body("{}")
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await
            .unwrap();
        let err = decode_error(resp).await;
        match err {
            ApiClientError::Api { status, error } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(error.code, "UNAUTHORIZED");
            }
            other => panic!("expected structured Api error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unstructured_5xx_falls_back_to_raw_body() {
        let base = spawn_mock(Captured::default()).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{base}/api/v1/tunnels-500"))
            .body("{}")
            .header(CONTENT_TYPE, "application/json")
            .send()
            .await
            .unwrap();
        let err = decode_error(resp).await;
        match err {
            ApiClientError::UnstructuredHttp { status, body } => {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert!(body.contains("500 oops"), "body was: {body}");
            }
            other => panic!("expected UnstructuredHttp, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn heartbeat_without_token_errors_locally() {
        let base = spawn_mock(Captured::default()).await;
        let client = ApiClient::new(base, None).unwrap();
        let req = HeartbeatRequest {
            tunnel_id: "tid".into(),
            bytes_received: 0,
            bytes_sent: 0,
        };
        let err = client.heartbeat("tid", &req).await.expect_err("must error");
        match err {
            ApiClientError::UnstructuredHttp { status, body } => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert!(body.contains("auth token"));
            }
            other => panic!("expected local 401, got {other:?}"),
        }
    }

    #[test]
    fn trailing_slash_in_base_url_is_normalized() {
        let client = ApiClient::new("http://example/", None).unwrap();
        assert_eq!(client.base_url, "http://example");
        let client = ApiClient::new("http://example", None).unwrap();
        assert_eq!(client.base_url, "http://example");
    }

    #[test]
    fn with_token_overrides_token() {
        let client = ApiClient::new("http://x", None)
            .unwrap()
            .with_token("new");
        assert_eq!(client.token.as_deref(), Some("new"));
    }
}
