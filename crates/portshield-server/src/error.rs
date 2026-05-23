//! HTTP error wrapper for the control plane.
//!
//! Handlers return `Result<T, ApiErrorResponse>`. Axum turns the `Err`
//! arm into a JSON `ApiError` body with the appropriate status code via
//! the [`IntoResponse`] impl. The status-code-to-error-code mapping is
//! the contract the CLI relies on.
//!
//! Helper constructors are provided for every error shape the API can
//! produce; using these rather than building responses ad-hoc keeps the
//! mapping uniform.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};

use portshield_common::protocol::{ApiError, SubdomainError};
use portshield_common::PortshieldError;

/// HTTP response envelope produced when a handler returns `Err`.
#[derive(Debug, Clone)]
pub struct ApiErrorResponse {
    /// Status code surfaced to the client.
    pub status: StatusCode,
    /// JSON body. Always serialized as an [`ApiError`] envelope so the
    /// CLI can parse it by `code`.
    pub body: ApiError,
}

impl ApiErrorResponse {
    /// New error envelope from an explicit status and body.
    pub fn new(status: StatusCode, body: ApiError) -> Self {
        Self { status, body }
    }

    /// `401 Unauthorized` — missing or unrecognized bearer token.
    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ApiError::unauthorized())
    }

    /// `403 Forbidden` — token is valid but does not own this tunnel.
    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ApiError::new(
                "FORBIDDEN",
                "This token does not own that tunnel",
                None,
            ),
        )
    }

    /// `429 Too Many Requests` — per-hour quota or active-tunnel cap.
    pub fn rate_limited() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, ApiError::rate_limited())
    }

    /// `409 Conflict` — subdomain already in use.
    pub fn subdomain_taken(sub: &str) -> Self {
        Self::new(StatusCode::CONFLICT, ApiError::subdomain_taken(sub))
    }

    /// `400 Bad Request` — subdomain failed schema validation.
    pub fn subdomain_invalid(reason: SubdomainError) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ApiError::subdomain_invalid(reason))
    }

    /// `404 Not Found` — no tunnel matches the id.
    pub fn tunnel_not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, ApiError::tunnel_not_found())
    }

    /// `503 Service Unavailable` — VPN IP pool is empty.
    pub fn pool_exhausted() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, ApiError::pool_exhausted())
    }

    /// `409 Conflict` — the supplied client public key is already
    /// bound to a live tunnel. The client should retry with a fresh
    /// keypair.
    pub fn public_key_in_use() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            ApiError::new(
                "PUBLIC_KEY_IN_USE",
                "Another live tunnel is using that client public key — retry with a fresh keypair",
                None,
            ),
        )
    }

    /// `500 Internal Server Error` — catch-all for unexpected errors.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::internal(msg),
        )
    }
}

impl IntoResponse for ApiErrorResponse {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

impl From<PortshieldError> for ApiErrorResponse {
    fn from(e: PortshieldError) -> Self {
        let body = e.as_api_error();
        let status = match &e {
            PortshieldError::AuthFailed => StatusCode::UNAUTHORIZED,
            PortshieldError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            PortshieldError::PoolExhausted => StatusCode::SERVICE_UNAVAILABLE,
            PortshieldError::TunnelNotFound(_) => StatusCode::NOT_FOUND,
            PortshieldError::SubdomainTaken(_) => StatusCode::CONFLICT,
            PortshieldError::SubdomainInvalid(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self { status, body }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthorized_maps_to_401_and_known_code() {
        let r = ApiErrorResponse::unauthorized();
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(r.body.code, "UNAUTHORIZED");
    }

    #[test]
    fn forbidden_maps_to_403_with_stable_code() {
        let r = ApiErrorResponse::forbidden();
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.body.code, "FORBIDDEN");
    }

    #[test]
    fn rate_limited_maps_to_429() {
        let r = ApiErrorResponse::rate_limited();
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.body.code, "RATE_LIMITED");
    }

    #[test]
    fn subdomain_taken_includes_name_in_message() {
        let r = ApiErrorResponse::subdomain_taken("myapp");
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.body.code, "SUBDOMAIN_TAKEN");
        assert!(r.body.message.contains("myapp"));
    }

    #[test]
    fn subdomain_invalid_maps_to_400() {
        let r = ApiErrorResponse::subdomain_invalid(SubdomainError::TooShort);
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.body.code, "SUBDOMAIN_INVALID");
    }

    #[test]
    fn portshield_error_round_trip_preserves_codes() {
        let cases = [
            (PortshieldError::AuthFailed, StatusCode::UNAUTHORIZED),
            (PortshieldError::RateLimited, StatusCode::TOO_MANY_REQUESTS),
            (PortshieldError::PoolExhausted, StatusCode::SERVICE_UNAVAILABLE),
            (
                PortshieldError::TunnelNotFound("x".into()),
                StatusCode::NOT_FOUND,
            ),
            (
                PortshieldError::SubdomainTaken("foo".into()),
                StatusCode::CONFLICT,
            ),
            (
                PortshieldError::Proxy("boom".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];
        for (e, expected) in cases {
            let r: ApiErrorResponse = e.into();
            assert_eq!(r.status, expected);
        }
    }
}
