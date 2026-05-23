//! Portshield server library.
//!
//! The server splits into three concerns:
//!
//! - **Control plane** ([`api`]) — REST API the CLI talks to over HTTP:
//!   tunnel registration, heartbeat, deletion, health, and discovery.
//! - **Data plane** — the WireGuard UDP listener (Step 5) and the
//!   public HTTP/TCP proxy (Steps 7 & 8). Both share the same
//!   [`state::ServerState`] handed out as an axum `State` to the API.
//! - **Lifecycle** — config loading and key persistence ([`config_loader`]),
//!   token tracking ([`auth`]), per-token rate limiting ([`rate_limit`]),
//!   and random subdomain allocation ([`subdomain`]).
//!
//! The binary entry point ([`crate::main`]) is intentionally thin:
//! load + validate config, build the [`state::ServerState`], spawn the
//! data plane (later steps), and serve the [`api::router`].

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms, missing_docs)]

pub mod api;
pub mod auth;
pub mod config_loader;
pub mod error;
pub mod eviction;
pub mod outbound_router;
pub mod rate_limit;
pub mod state;
pub mod subdomain;
pub mod wg;

pub use state::ServerState;
pub use wg::WireGuardListener;
