//! Portshield client library.
//!
//! Split into a library + a thin `main.rs` so the modules are
//! reachable from integration tests in `tests/` and from any future
//! embedding host (e.g. a desktop UI shell).
//!
//! ## Module map
//!
//! - [`cli`] — `clap` definitions. No behavior; just the shape of
//!   parsed arguments.
//! - [`api_client`] — `reqwest`-based wrapper around the control
//!   plane's REST surface. One method per server route.
//! - [`datapath`] — boringtun + UDP plumbing. Owns the per-session
//!   `Tunn`, the UDP socket, the encap-on-outbound loop, the
//!   decap-on-inbound loop, and the timer driver.
//! - [`forwarder`] — accepts incoming connections on the in-process
//!   smoltcp bridge and relays the bytes to `127.0.0.1:<local_port>`.
//!   This is what makes the developer's local app reachable from the
//!   public side.
//! - [`commands`] — subcommand orchestration. `start` ties datapath +
//!   forwarder + heartbeat into one lifecycle; the others are short.
//! - [`config_path`] — resolves the on-disk config location
//!   (`~/.portshield/config.toml`) without pulling in `dirs` as a
//!   workspace dep.
//! - [`output`] — small printing helpers so the user-facing banner
//!   is centralized rather than scattered.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms, missing_docs)]

pub mod api_client;
pub mod cli;
pub mod commands;
pub mod config_path;
pub mod datapath;
pub mod forwarder;
pub mod output;

use anyhow::Result;
use clap::Parser;

/// Library entry point. Parses CLI args and dispatches to the matching
/// command handler. Returns `Err` only for unrecoverable failures —
/// expected error paths (bad token, server unreachable) are surfaced as
/// formatted output and a non-zero exit.
pub async fn run() -> Result<()> {
    let cli = cli::Cli::parse();
    commands::dispatch(cli).await
}
