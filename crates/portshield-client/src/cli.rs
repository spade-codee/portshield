//! `clap` argument definitions for the `portshield` CLI.
//!
//! The shape here is the public surface of the binary; renaming a flag
//! or a subcommand is a breaking change for users' shell scripts and
//! docs. Adding flags is allowed; defaults should match what users
//! reasonably expect from "the obvious behavior".

use clap::{Args, Parser, Subcommand};

/// `portshield` — secure tunnels from a public URL to your localhost.
#[derive(Debug, Parser)]
#[command(
    name = "portshield",
    version,
    about = "Tunnel a local port to a public URL over WireGuard",
    long_about = None,
)]
pub struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Register a tunnel and forward traffic to a local port.
    Start(StartArgs),
    /// Inspect server discovery info (`/api/v1/info`).
    Info(InfoArgs),
    /// Manage the on-disk client config.
    Config {
        /// What to do.
        #[command(subcommand)]
        action: ConfigAction,
    },
}

/// Arguments for `portshield start`.
///
/// Defaults are tuned for the most common shape — `portshield start
/// 3000` is a complete invocation when the config file already has a
/// token.
#[derive(Debug, Args)]
pub struct StartArgs {
    /// Local TCP port the tunnel should forward to (your app's port).
    pub local_port: u16,
    /// Preferred subdomain. Server picks a random one if omitted.
    #[arg(short, long)]
    pub subdomain: Option<String>,
    /// Open a raw TCP tunnel instead of HTTP. Useful for SSH, custom
    /// protocols, anything that isn't HTTP/1.1 or HTTP/2.
    #[arg(long)]
    pub tcp: bool,
    /// Override the auth token from config for this invocation only.
    #[arg(long)]
    pub token: Option<String>,
    /// Override the server URL from config for this invocation only.
    #[arg(long)]
    pub server: Option<String>,
}

/// Arguments for `portshield info`.
#[derive(Debug, Args)]
pub struct InfoArgs {
    /// Override the server URL from config for this invocation only.
    #[arg(long)]
    pub server: Option<String>,
}

/// `portshield config <action>` subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Print the current config (with the token redacted).
    Show,
    /// Persist a new auth token to `~/.portshield/config.toml`.
    SetToken {
        /// The bearer token to save.
        token: String,
    },
    /// Persist a new server URL to `~/.portshield/config.toml`.
    SetServer {
        /// The control-plane URL (e.g. `https://portshield.dev`).
        url: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn debug_assert_cli_is_well_formed() {
        // `Command::debug_assert` panics if the clap definition has
        // anything internally inconsistent (duplicate flag, missing
        // help, etc.). Cheap insurance against typo-grade regressions.
        Cli::command().debug_assert();
    }

    #[test]
    fn start_parses_minimal_form() {
        // The "obvious" form must parse: bare port, no flags.
        let cli = Cli::try_parse_from(["portshield", "start", "3000"]).unwrap();
        match cli.command {
            Command::Start(a) => {
                assert_eq!(a.local_port, 3000);
                assert!(a.subdomain.is_none());
                assert!(!a.tcp);
                assert!(a.token.is_none());
                assert!(a.server.is_none());
            }
            other => panic!("expected Start, got {other:?}"),
        }
    }

    #[test]
    fn start_parses_full_form() {
        let cli = Cli::try_parse_from([
            "portshield",
            "start",
            "22",
            "--subdomain",
            "myapp",
            "--tcp",
            "--token",
            "secret",
            "--server",
            "https://t.example",
        ])
        .unwrap();
        match cli.command {
            Command::Start(a) => {
                assert_eq!(a.local_port, 22);
                assert_eq!(a.subdomain.as_deref(), Some("myapp"));
                assert!(a.tcp);
                assert_eq!(a.token.as_deref(), Some("secret"));
                assert_eq!(a.server.as_deref(), Some("https://t.example"));
            }
            other => panic!("expected Start, got {other:?}"),
        }
    }

    #[test]
    fn start_rejects_missing_port() {
        // The port is positional and required — `start` alone must
        // fail, not silently default.
        assert!(Cli::try_parse_from(["portshield", "start"]).is_err());
    }

    #[test]
    fn config_subcommands_parse() {
        let show = Cli::try_parse_from(["portshield", "config", "show"]).unwrap();
        assert!(matches!(
            show.command,
            Command::Config { action: ConfigAction::Show }
        ));

        let set = Cli::try_parse_from([
            "portshield",
            "config",
            "set-token",
            "abc",
        ])
        .unwrap();
        match set.command {
            Command::Config { action: ConfigAction::SetToken { token } } => {
                assert_eq!(token, "abc");
            }
            other => panic!("expected SetToken, got {other:?}"),
        }

        let svr = Cli::try_parse_from([
            "portshield",
            "config",
            "set-server",
            "https://x",
        ])
        .unwrap();
        match svr.command {
            Command::Config { action: ConfigAction::SetServer { url } } => {
                assert_eq!(url, "https://x");
            }
            other => panic!("expected SetServer, got {other:?}"),
        }
    }

    #[test]
    fn info_parses_with_and_without_server_override() {
        let bare = Cli::try_parse_from(["portshield", "info"]).unwrap();
        match bare.command {
            Command::Info(a) => assert!(a.server.is_none()),
            other => panic!("expected Info, got {other:?}"),
        }
        let over = Cli::try_parse_from([
            "portshield",
            "info",
            "--server",
            "https://t",
        ])
        .unwrap();
        match over.command {
            Command::Info(a) => assert_eq!(a.server.as_deref(), Some("https://t")),
            other => panic!("expected Info, got {other:?}"),
        }
    }
}
