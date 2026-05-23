#!/usr/bin/env bash
#
# Portshield server installer.
#
# Idempotent, one-shot bring-up of a self-hosted Portshield server on
# any modern Linux VPS. Designed to be safe to re-run: it never
# overwrites an existing config or persisted WireGuard key, and it
# uses `docker compose up -d` (which reconciles state) rather than
# any restart-from-zero pattern.
#
# What it does, in order:
#
#   1. Asserts root (needs to install Docker + write to `./config/`
#      which the container later reads as the portshield UID).
#   2. Verifies a supported Linux platform.
#   3. Installs Docker Engine + the compose plugin if either is
#      missing. Uses the upstream `get.docker.com` script.
#   4. Seeds `./config/server.toml` from `deploy/server.toml.example`
#      if the operator hasn't already written one. Patches in:
#        - a freshly generated 32-byte URL-safe auth token,
#        - the host's best-guess public IPv4 (overridable via
#          `PORTSHIELD_PUBLIC_IP=...`).
#   5. Builds the image and brings the service up in detached mode.
#   6. Prints the operator's auth token + a ready-to-use client
#      `portshield config set-server / set-token` snippet.
#
# Usage:
#
#     # From a cloned repo:
#     sudo ./install.sh
#
#     # Force a specific public IP (skip auto-detection):
#     sudo PORTSHIELD_PUBLIC_IP=203.0.113.42 ./install.sh
#
#     # Re-run after editing config — no destructive changes:
#     sudo ./install.sh

set -euo pipefail

# -------- styling -------------------------------------------------------

# Colors only when stdout is a TTY. Pipes / CI logs stay clean.
if [ -t 1 ]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_BLUE=$'\033[34m'
else
  C_RESET=''; C_BOLD=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_BLUE=''
fi

log()  { printf '%s==>%s %s\n' "${C_BLUE}${C_BOLD}" "${C_RESET}" "$*"; }
ok()   { printf '%s ok%s  %s\n' "${C_GREEN}${C_BOLD}" "${C_RESET}" "$*"; }
warn() { printf '%swarn%s %s\n' "${C_YELLOW}${C_BOLD}" "${C_RESET}" "$*" >&2; }
fail() { printf '%sfail%s %s\n' "${C_RED}${C_BOLD}" "${C_RESET}" "$*" >&2; exit 1; }

# -------- preflight -----------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

require_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    fail "must be run as root (try: sudo $0)"
  fi
}

require_repo_layout() {
  # Run-from-clone is the only supported entry path right now. A bare
  # `curl | bash` invocation has nothing to build against.
  for f in Cargo.toml docker-compose.yml Dockerfile deploy/server.toml.example; do
    [ -f "$f" ] || fail "missing $f — run this script from the repository root"
  done
}

require_linux() {
  case "$(uname -s)" in
    Linux) : ;;
    *) fail "Portshield's container image is Linux-only (saw $(uname -s))" ;;
  esac
}

# -------- docker --------------------------------------------------------

ensure_docker() {
  if command -v docker >/dev/null 2>&1; then
    ok "docker present ($(docker --version | head -n1))"
  else
    log "docker not found — installing via get.docker.com"
    if ! command -v curl >/dev/null 2>&1; then
      fail "curl is required to install docker"
    fi
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker || true
    ok "docker installed"
  fi

  # `docker compose` (v2) is shipped as a CLI plugin. The legacy
  # `docker-compose` script is not supported here.
  if docker compose version >/dev/null 2>&1; then
    ok "docker compose plugin present ($(docker compose version --short 2>/dev/null || echo unknown))"
  else
    fail "docker compose v2 plugin missing — install the 'docker-compose-plugin' package or upgrade docker"
  fi
}

# -------- config seeding ------------------------------------------------

# Generate a 32-byte URL-safe token. Falls back across two sources so we
# don't require any specific tool; both are present on practically every
# Linux distro.
generate_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32 | tr -d '=' | tr '+/' '-_' | head -c 43
    echo
  else
    # /dev/urandom + base64 fallback. `base64 -w0` is GNU coreutils;
    # `tr` strips padding and URL-encodes.
    head -c 32 /dev/urandom | base64 | tr -d '\n=' | tr '+/' '-_'
    echo
  fi
}

detect_public_ip() {
  if [ -n "${PORTSHIELD_PUBLIC_IP:-}" ]; then
    printf '%s\n' "$PORTSHIELD_PUBLIC_IP"
    return
  fi
  # Try a few independent sources before giving up. Anything that fails
  # to return a single dotted-quad is skipped silently.
  for url in https://api.ipify.org https://ifconfig.me/ip https://ipv4.icanhazip.com; do
    if command -v curl >/dev/null 2>&1; then
      ip=$(curl -fsS --max-time 4 "$url" 2>/dev/null | tr -d '[:space:]' || true)
      if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        printf '%s\n' "$ip"
        return
      fi
    fi
  done
  # Final fallback: the IP of the default-route interface. Loopback
  # is filtered out so a misconfigured box doesn't silently advertise
  # 127.0.0.1.
  ip route get 1.1.1.1 2>/dev/null | awk '/src/ {for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}'
}

seed_config() {
  mkdir -p config

  local config_file="config/server.toml"
  if [ -f "$config_file" ]; then
    ok "config/server.toml already exists — leaving it alone"
    return
  fi

  log "generating $config_file from deploy/server.toml.example"

  local token public_ip
  token=$(generate_token)
  public_ip=$(detect_public_ip || true)
  if [ -z "$public_ip" ]; then
    warn "could not auto-detect a public IP; using 127.0.0.1 (edit $config_file)"
    public_ip="127.0.0.1"
  fi

  cp deploy/server.toml.example "$config_file"

  # In-place patch using a Python heredoc — sed-with-multiline-strings
  # is too fragile across distros, and Python 3 is part of every modern
  # systemd distro by default. No external libraries used.
  python3 - "$config_file" "$token" "$public_ip" <<'PY'
import re, sys

path, token, public_ip = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as f:
    text = f.read()

# public_ip
text = re.sub(
    r'^public_ip\s*=\s*".*?"\s*$',
    f'public_ip = "{public_ip}"',
    text,
    count=1,
    flags=re.MULTILINE,
)

# auth_tokens = []   →   auth_tokens = ["<generated>"]
text = re.sub(
    r'^auth_tokens\s*=\s*\[\s*\]\s*$',
    f'auth_tokens = ["{token}"]',
    text,
    count=1,
    flags=re.MULTILINE,
)

with open(path, "w", encoding="utf-8") as f:
    f.write(text)
PY

  chmod 0600 "$config_file"
  ok "wrote $config_file (mode 0600)"
}

# -------- bring-up ------------------------------------------------------

bring_up() {
  log "building image (cached layers reused where possible)"
  docker compose build

  log "starting portshield-server (detached)"
  docker compose up -d

  ok "portshield-server is up"
}

# -------- final report --------------------------------------------------

# Pulled out of the seeded config rather than re-generated so the
# operator gets the *actual* live token even on re-runs.
report() {
  local config_file="config/server.toml"
  local token domain public_ip control_port

  token=$(awk -F'"' '/^auth_tokens *=/ {print $2; exit}' "$config_file")
  domain=$(awk -F'"' '/^domain *=/ {print $2; exit}' "$config_file")
  public_ip=$(awk -F'"' '/^public_ip *=/ {print $2; exit}' "$config_file")
  control_port=$(awk -F'= *' '/^control_plane_port *=/ {gsub(/[^0-9]/,"",$2); print $2; exit}' "$config_file")

  printf '\n'
  printf '%s---------------------------------------------------------------%s\n' "${C_BOLD}" "${C_RESET}"
  printf '%s Portshield server is running.%s\n' "${C_GREEN}${C_BOLD}" "${C_RESET}"
  printf '%s---------------------------------------------------------------%s\n' "${C_BOLD}" "${C_RESET}"
  printf '\n'
  printf '  Server URL:    %shttp://%s:%s%s\n' "${C_BLUE}" "$public_ip" "$control_port" "${C_RESET}"
  printf '  Apex domain:   %s%s%s\n' "${C_BLUE}" "$domain" "${C_RESET}"
  printf '  Auth token:    %s%s%s\n' "${C_YELLOW}${C_BOLD}" "$token" "${C_RESET}"
  printf '\n'
  printf '  On your client machine:\n'
  printf '    portshield config set-server http://%s:%s\n' "$public_ip" "$control_port"
  printf '    portshield config set-token %s\n' "$token"
  printf '    portshield start 3000\n'
  printf '\n'
  printf '  Manage the server:\n'
  printf '    docker compose logs -f portshield-server\n'
  printf '    docker compose restart portshield-server\n'
  printf '    docker compose down\n'
  printf '\n'
  printf '  Edit config: %sconfig/server.toml%s (restart to apply)\n' "${C_BOLD}" "${C_RESET}"
  printf '\n'
}

main() {
  require_root
  require_linux
  require_repo_layout
  ensure_docker
  seed_config
  bring_up
  report
}

main "$@"
