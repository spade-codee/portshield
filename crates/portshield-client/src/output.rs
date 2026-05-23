//! Console output helpers.
//!
//! Centralized so the visual style of the CLI's user-facing messages
//! stays consistent across subcommands. Color is suppressed when
//! stdout is not a TTY by the `colored` crate's defaults, so piped
//! output stays clean.
//!
//! Anything operational (timestamps, log lines, peer events) goes
//! through `tracing` instead.

use colored::Colorize;

/// Print the post-registration banner the user sees after a successful
/// `portshield start`. The format is intentionally compact — one line
/// per piece of information, headers aligned for scannability.
pub fn print_tunnel_ready(
    public_url: &str,
    forwarding_to_local_port: u16,
    server_endpoint: &str,
) {
    println!();
    println!("{}", "  Tunnel ready".green().bold());
    println!(
        "  {}    {}",
        "Public URL".dimmed(),
        public_url.bold(),
    );
    println!(
        "  {}      127.0.0.1:{}",
        "Forwards to".dimmed(),
        forwarding_to_local_port,
    );
    println!(
        "  {}   {}",
        "WG endpoint".dimmed(),
        server_endpoint,
    );
    println!();
    println!(
        "  {}",
        "Press Ctrl-C to close the tunnel.".dimmed(),
    );
}

/// Print the goodbye line after a clean shutdown.
pub fn print_tunnel_closed() {
    println!("{}", "Tunnel closed.".dimmed());
}

/// Print a non-fatal warning. Goes to stderr.
pub fn print_warn(msg: &str) {
    eprintln!("{} {msg}", "warning:".yellow().bold());
}

/// Print a fatal error and return. Caller is expected to exit with
/// non-zero status after this.
pub fn print_error(msg: &str) {
    eprintln!("{} {msg}", "error:".red().bold());
}
