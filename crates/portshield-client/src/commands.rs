//! Subcommand dispatch.
//!
//! One function per subcommand. The [`dispatch`] entry point matches
//! on the parsed [`crate::cli::Command`] and forwards. Keeping the
//! lifecycle wiring (config load → API client → datapath → forwarder
//! → heartbeat → shutdown) in `cmd_start` rather than scattering it
//! through helpers makes the order of operations auditable at a
//! glance, which matters because the wrong order leaks tunnels on the
//! server (e.g. spawning the data plane before `register` would
//! succeed leaves no way to free the IP).

use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use portshield_common::config::ClientConfig;
use portshield_common::protocol::{
    HeartbeatRequest, RegisterRequest, RegisterResponse, TunnelType,
};
use portshield_core::{public_from_base64, WireGuardKeypair};
use portshield_proxy::spawn_bridge;

use crate::api_client::{ApiClient, ApiClientError};
use crate::cli::{Cli, Command, ConfigAction, InfoArgs, StartArgs};
use crate::config_path;
use crate::datapath;
use crate::forwarder::spawn_local_forwarder;
use crate::output::{print_error, print_tunnel_closed, print_tunnel_ready, print_warn};

/// How often the client sends a heartbeat to the server. Matches the
/// server's `DEFAULT_KEEPALIVE_SECS` cadence, which keeps tunnels from
/// being evicted under the default `tunnel_timeout_secs = 60`.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// CLI version string included in `RegisterRequest::client_version`.
/// Pulled from Cargo so version bumps don't drift.
const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Top-level dispatch. Each arm corresponds to one user-visible
/// subcommand.
pub async fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Start(args) => cmd_start(args).await,
        Command::Info(args) => cmd_info(args).await,
        Command::Config { action } => cmd_config(action),
    }
}

/// `portshield start <port> [--subdomain ...] [--tcp] [...]`.
///
/// Lifecycle, in order — the comments here document the *intent* of
/// each step, since the wiring is otherwise spread across three
/// modules:
///
/// 1. Load config; merge in `--token` / `--server` overrides.
/// 2. Build API client; call `register` (this also fetches the
///    server's WG public key + endpoint).
/// 3. Generate an ephemeral keypair; spawn the in-process smoltcp
///    bridge for our assigned VPN IP.
/// 4. Spawn the WireGuard data plane (boringtun + UDP RX/TX/timer
///    tasks). Eagerly kick the handshake so first-byte latency is
///    spent at startup rather than on the first proxy request.
/// 5. Spawn the local forwarder so inbound bridge connections get
///    relayed to `127.0.0.1:<local_port>`.
/// 6. Print the ready banner; loop on heartbeat + Ctrl-C.
/// 7. On shutdown, send DELETE to the control plane so the server
///    frees the IP and the public URL without waiting for eviction.
async fn cmd_start(args: StartArgs) -> Result<()> {
    let config = load_effective_config(args.token.clone(), args.server.clone())?;
    if config.auth_token.is_empty() {
        bail!("no auth token set. Run `portshield config set-token <token>` or pass --token.");
    }
    let api = ApiClient::new(config.server_url.clone(), Some(config.auth_token.clone()))?;

    // ── register ──────────────────────────────────────────────────────
    let client_keys = WireGuardKeypair::generate();
    let tunnel_type = if args.tcp {
        TunnelType::Tcp
    } else {
        TunnelType::Http
    };
    let req = RegisterRequest {
        client_public_key: client_keys.public_base64(),
        subdomain: args.subdomain.clone().or(config.default_subdomain.clone()),
        tunnel_type,
        local_port: args.local_port,
        auth_token: config.auth_token.clone(),
        client_version: CLIENT_VERSION.into(),
    };
    let resp = match api.register(&req).await {
        Ok(r) => r,
        Err(e) => {
            surface_api_error(&e);
            return Err(anyhow!("registration failed"));
        }
    };
    info!(
        tunnel_id = %resp.tunnel_id,
        subdomain = %resp.subdomain,
        client_vpn_ip = %resp.client_vpn_ip,
        "tunnel registered"
    );

    // From here on, any error path must DELETE before returning, or
    // we'll leak a tunnel on the server. The `run_session` helper
    // owns that responsibility.
    let outcome = run_session(&api, &resp, &client_keys, args.local_port).await;

    // Always attempt cleanup — even if `run_session` returned Err.
    // Best-effort: a delete failure on shutdown is annoying but the
    // server will reap us via the heartbeat-timeout path within
    // `tunnel_timeout_secs`.
    if let Err(e) = api.delete(&resp.tunnel_id).await {
        debug!(error = ?e, "delete-on-shutdown failed (server will reap us)");
    }
    print_tunnel_closed();
    outcome
}

/// Owns the running tunnel between handshake and shutdown. Split out
/// so `cmd_start` can issue DELETE unconditionally on the way out.
async fn run_session(
    api: &ApiClient,
    resp: &RegisterResponse,
    client_keys: &WireGuardKeypair,
    local_port: u16,
) -> Result<()> {
    // Parse the server's WG endpoint (host:port). The control plane
    // gives us this as a string; in the common case it's already an
    // IPv4 socket addr, but accept hostnames too — we just rely on
    // the resolver in `to_socket_addrs` to pick the first option.
    let server_addr = resolve_endpoint(&resp.server_endpoint)?;
    let server_pub = public_from_base64(&resp.server_public_key)
        .context("decode server_public_key from RegisterResponse")?;
    let client_vpn_ip = resp
        .client_vpn_ip
        .parse()
        .with_context(|| format!("parse client_vpn_ip `{}`", resp.client_vpn_ip))?;

    let (bridge, bridge_out) = spawn_bridge(client_vpn_ip);

    // Datapath spawn does the handshake kick before returning, so by
    // the time we move on, the WG init is on the wire.
    let _datapath = datapath::spawn(
        server_addr,
        client_keys,
        server_pub,
        bridge.clone(),
        bridge_out,
    )
    .await
    .context("bring up WireGuard data plane")?;

    // Forwarder relays local-port bridge connections to 127.0.0.1.
    let _forwarder = spawn_local_forwarder(bridge.clone(), local_port);

    print_tunnel_ready(&resp.public_url, local_port, &resp.server_endpoint);

    // Heartbeat loop runs concurrently with the Ctrl-C wait. We hold
    // both futures in a `select!` so whichever resolves first wins —
    // Ctrl-C is normal, heartbeat-loop-exiting is fatal (the server
    // will evict us if it returns a 4xx, which we surface to the
    // user).
    let tunnel_id = resp.tunnel_id.clone();
    let api_for_hb = api.clone();
    let hb_task = tokio::spawn(async move { heartbeat_loop(api_for_hb, tunnel_id).await });

    let result = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("ctrl-c received; tearing down");
            Ok(())
        }
        r = wait_for_task(hb_task) => r,
    };

    // _datapath and _forwarder drop here, which:
    // - aborts the WG RX/TX/timer tasks (releases UDP socket)
    // - signals the local forwarder accept loop to stop
    result
}

/// Drives `api.heartbeat(...)` every [`HEARTBEAT_INTERVAL`]. Returns
/// `Err` if the server replies with a hard error (404, 401, etc.) —
/// transport errors get logged and retried, because a brief network
/// blip shouldn't kill a long-lived tunnel.
async fn heartbeat_loop(api: ApiClient, tunnel_id: String) -> Result<()> {
    let mut tick = tokio::time::interval(HEARTBEAT_INTERVAL);
    // Skip the immediate first tick — we just registered, the server
    // already saw us. Subsequent ticks happen at the normal cadence.
    tick.tick().await;
    loop {
        tick.tick().await;
        // Counters are reserved for v2 (the smoltcp bridge doesn't
        // expose per-tunnel byte stats yet). Send zeros — the server
        // accepts them as a keepalive ping.
        let req = HeartbeatRequest {
            tunnel_id: tunnel_id.clone(),
            bytes_received: 0,
            bytes_sent: 0,
        };
        match api.heartbeat(&tunnel_id, &req).await {
            Ok(resp) if resp.ok => {
                debug!("heartbeat ok");
            }
            Ok(resp) => {
                warn!(?resp, "heartbeat returned ok=false");
            }
            Err(ApiClientError::Transport(e)) => {
                // Network blip — keep going. The server will evict us
                // after `tunnel_timeout_secs` if it persists.
                warn!(error = %e, "heartbeat transport error; will retry");
            }
            Err(e @ ApiClientError::Api { .. })
            | Err(e @ ApiClientError::UnstructuredHttp { .. }) => {
                // Hard error (e.g. 404 tunnel evicted, 401 token
                // revoked). Surface and quit so cmd_start can DELETE
                // and bail.
                return Err(anyhow!("heartbeat rejected by server: {e}"));
            }
        }
    }
}

/// Unwrap a `JoinHandle<Result<()>>` future. Translates a join panic
/// into an `anyhow` error so the caller sees something other than
/// "background task vanished".
async fn wait_for_task(handle: tokio::task::JoinHandle<Result<()>>) -> Result<()> {
    match handle.await {
        Ok(r) => r,
        Err(join_err) => Err(anyhow!("background task panicked: {join_err}")),
    }
}

/// `portshield info` — fetch and pretty-print the server's
/// `/api/v1/info` response.
async fn cmd_info(args: InfoArgs) -> Result<()> {
    let config = load_effective_config(None, args.server)?;
    let api = ApiClient::new(config.server_url.clone(), None)?;
    let info = match api.info().await {
        Ok(i) => i,
        Err(e) => {
            surface_api_error(&e);
            return Err(anyhow!("info request failed"));
        }
    };
    println!("server URL:        {}", config.server_url);
    println!("apex domain:       {}", info.domain);
    println!("server version:    {}", info.version);
    println!("protocol version:  {}", info.protocol_version);
    println!("WG endpoint:       {}", info.server_endpoint);
    println!("WG public key:     {}", info.server_public_key);
    Ok(())
}

/// `portshield config <action>`. Pure I/O — no network calls.
fn cmd_config(action: ConfigAction) -> Result<()> {
    let path = config_path::resolve()?;
    let mut cfg = ClientConfig::load_or_default(&path).map_err(anyhow::Error::from)?;
    match action {
        ConfigAction::Show => {
            let redacted = redacted_token(&cfg.auth_token);
            println!("config file:       {}", path.display());
            println!("server URL:        {}", cfg.server_url);
            println!("auth token:        {redacted}");
            println!(
                "default subdomain: {}",
                cfg.default_subdomain.as_deref().unwrap_or("<unset>"),
            );
        }
        ConfigAction::SetToken { token } => {
            cfg.auth_token = token;
            cfg.save_to_path(&path).map_err(anyhow::Error::from)?;
            println!("token saved to {}", path.display());
        }
        ConfigAction::SetServer { url } => {
            cfg.server_url = url;
            cfg.save_to_path(&path).map_err(anyhow::Error::from)?;
            println!("server URL saved to {}", path.display());
        }
    }
    Ok(())
}

/// Load `~/.portshield/config.toml`, then overlay any per-run
/// overrides from the command line.
fn load_effective_config(
    token_override: Option<String>,
    server_override: Option<String>,
) -> Result<ClientConfig> {
    let path = config_path::resolve()?;
    let mut cfg = ClientConfig::load_or_default(&path).map_err(anyhow::Error::from)?;
    if let Some(t) = token_override {
        cfg.auth_token = t;
    }
    if let Some(s) = server_override {
        cfg.server_url = s;
    }
    Ok(cfg)
}

/// Resolve `host:port` to a [`SocketAddr`]. Accepts dotted-quad and
/// hostnames; takes the first resolved address (consistent with how
/// the boringtun reference client behaves).
fn resolve_endpoint(s: &str) -> Result<SocketAddr> {
    if let Ok(direct) = SocketAddr::from_str(s) {
        return Ok(direct);
    }
    // Hostname:port → resolve. `to_socket_addrs` blocks; for the
    // single startup call we tolerate it rather than pulling in
    // tokio's net-resolver utilities.
    use std::net::ToSocketAddrs;
    s.to_socket_addrs()
        .with_context(|| format!("resolve server endpoint `{s}`"))?
        .next()
        .ok_or_else(|| anyhow!("no addresses for endpoint `{s}`"))
}

/// Surface an `ApiClientError` to the user with the right framing.
fn surface_api_error(e: &ApiClientError) {
    match e {
        ApiClientError::Api { status, error } => {
            print_error(&format!(
                "server returned {status} ({code}): {msg}",
                code = error.code,
                msg = error.message,
            ));
            if let Some(hint) = &error.hint {
                print_warn(hint);
            }
        }
        ApiClientError::UnstructuredHttp { status, body } => {
            print_error(&format!("server returned {status}: {body}"));
        }
        ApiClientError::Transport(t) => {
            print_error(&format!("transport error: {t}"));
        }
    }
}

/// Print the first four characters of the token, then a fixed mask.
/// Empty input prints `<unset>` so `config show` doesn't display an
/// ambiguous blank line.
fn redacted_token(token: &str) -> String {
    if token.is_empty() {
        return "<unset>".into();
    }
    // The boundary check protects against the unlikely token under
    // 4 chars — we'd otherwise risk a multibyte split panic.
    let prefix_end = token
        .char_indices()
        .nth(4)
        .map(|(i, _)| i)
        .unwrap_or(token.len());
    format!("{}…", &token[..prefix_end])
}

// We import this only for the heartbeat counters — silence the unused
// import warning when the tx/rx side gets wired in (Step 9+ extension).
#[allow(dead_code)]
type _ChannelMarker = mpsc::Receiver<Vec<u8>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_short_tokens_without_panic() {
        // Each of these is a borderline case for the slicing index.
        assert_eq!(redacted_token(""), "<unset>");
        assert_eq!(redacted_token("a"), "a…");
        assert_eq!(redacted_token("abcd"), "abcd…");
        assert_eq!(redacted_token("abcdef"), "abcd…");
        // Multibyte input — must split on a char boundary.
        let multi = "α".repeat(10);
        let r = redacted_token(&multi);
        assert!(r.ends_with('…'));
        // 4 chars × 2 bytes each = 8 bytes of prefix.
        assert_eq!(&r[..8], &"α".repeat(4));
    }

    #[test]
    fn resolve_endpoint_accepts_socketaddr() {
        let s = resolve_endpoint("1.2.3.4:51820").unwrap();
        assert_eq!(s.port(), 51820);
        assert_eq!(s.to_string(), "1.2.3.4:51820");
    }

    #[test]
    fn resolve_endpoint_rejects_garbage() {
        assert!(resolve_endpoint("not a hostport").is_err());
    }
}
