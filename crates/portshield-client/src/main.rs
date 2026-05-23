//! `portshield` CLI binary entry point.
//!
//! Intentionally thin: initialize logging, then hand off to the
//! library so all real behavior is reachable from tests.

use anyhow::Result;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    portshield::run().await
}

/// `RUST_LOG`-aware subscriber. Defaults to `warn` so the CLI is quiet
/// during normal use — the user-facing banner is what's expected to
/// communicate state, not log lines. `RUST_LOG=portshield=info` (or
/// `=debug`) opts in to the operational tracing.
fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("warn,portshield=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        // stderr so the binary can be redirected to a file without
        // capturing log noise into the user's pipeline.
        .with_writer(std::io::stderr)
        .compact()
        .init();
}
