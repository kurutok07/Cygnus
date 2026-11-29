#!/bin/bash
#
# Siaga collector agent installer.
#
# Read this file before running it. It is short on purpose. A security product
# that asks you to pipe a URL into bash has not earned your trust.
#
# Usage:
#   sudo ./install.sh --endpoint https://siaga.example.com --token ENROLMENT_TOKEN \
#                     [--ca-cert /path/to/ca.crt] [--interval 10min]
#
# What it does:
#   - copies one Python file to /opt/siaga/
#   - creates /etc/siaga/agent.conf (mode 0600) and /var/lib/siaga/ (mode 0700)
#   - installs a systemd timer, or a cron entry where systemd is unavailable
#   - enrols with the control plane, receiving a per-server credential
#
# What it does not do:
#   - install any package or dependency
#   - open any port
#   - modify any existing service, firewall rule, or configuration
#   - phone anywhere except the endpoint you passed above

set -euo pipefail

ENDPOINT=""; TOKEN=""; FINGERPRINT=""; CA_CERT=""; INTERVAL="10min"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --endpoint) ENDPOINT="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --cert-fingerprint) FINGERPRINT="$2"; shift 2 ;;
    --ca-cert) CA_CERT="$2"; shift 2 ;;
    --interval) INTERVAL="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$ENDPOINT" && -n "$TOKEN" ]] || { echo "--endpoint and --token are required" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root: the agent reads /proc for all users" >&2; exit 1; }

PY=$(command -v python3 || true)
[[ -n "$PY" ]] || { echo "python3 not found; install it and re-run" >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)' \
  || { echo "python3 >= 3.8 required, found $($PY -V)" >&2; exit 1; }

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

install -d -m 0755 /opt/siaga
install -d -m 0700 /var/lib/siaga
install -d -m 0700 /etc/siaga
install -m 0755 "$SRC_DIR/siaga_agent.py" /opt/siaga/siaga_agent.py

# The executor is the only component that can change this server. It is a
# separate program from the collector so that the collector's read-only claim
# can be checked by reading one file, and it refuses every destructive action
# until someone on THIS machine says otherwise.
if [[ -f "$SRC_DIR/siaga_executor.py" ]]; then
  install -m 0755 "$SRC_DIR/siaga_executor.py" /opt/siaga/siaga_executor.py

  # Written once and never overwritten: an update must not silently re-enable
  # or disable something the server's administrator decided.
  if [[ ! -f /etc/siaga/executor.conf ]]; then
    cat > /etc/siaga/executor.conf <<'EXECCONF'
[executor]
# Destructive actions: kill_process, quarantine_file, disable_cron_entry.
#
# Off by default, and deliberately set HERE rather than in the dashboard.
# The control plane cannot change this file, so even a fully compromised
# control plane cannot make this server destroy anything. Investigative
# actions (hash, stat, read cron, list open files, process tree) are always
# permitted once a human approves them in the dashboard.
#
# Set to true only when you want this server to accept them.
allow_destructive = false
EXECCONF
    chmod 0600 /etc/siaga/executor.conf
  fi
fi

cat > /opt/siaga/OWNER-NOTE.txt <<'NOTE'
Siaga collector agent.

This is monitoring software, installed deliberately by the administrator of
this server. It reads process, cron, listening-port and file-integrity
information and reports changes to a control plane. The collector itself is
read-only: it does not kill processes, delete files, or modify configuration.

A second program, /opt/siaga/siaga_executor.py, can act on this server — but
only actions from a fixed list compiled into that file, only after a human
approves each one in the dashboard, and only ever one job at a time. Anything
that would destroy or move a file is refused unless allow_destructive is set
in /etc/siaga/executor.conf on this machine. Run
  sudo /opt/siaga/siaga_executor.py list-actions
to see exactly what this server will and will not accept.

The operator note set from the dashboard appears below once the agent has
checked in.

To remove it entirely:  sudo /opt/siaga/uninstall.sh
NOTE
chmod 0644 /opt/siaga/OWNER-NOTE.txt
[[ -f "$SRC_DIR/uninstall.sh" ]] && install -m 0755 "$SRC_DIR/uninstall.sh" /opt/siaga/uninstall.sh

ENROLL_ARGS=(--endpoint "$ENDPOINT" --token "$TOKEN")
[[ -n "$FINGERPRINT" ]] && ENROLL_ARGS+=(--cert-fingerprint "$FINGERPRINT")
if [[ -n "$CA_CERT" ]]; then
  [[ -r "$CA_CERT" ]] || { echo "cannot read CA certificate: $CA_CERT" >&2; exit 1; }
  if [[ "$(readlink -f "$CA_CERT")" != "/etc/siaga/ca.crt" ]]; then
    install -m 0644 "$CA_CERT" /etc/siaga/ca.crt
  fi
  ENROLL_ARGS+=(--ca-cert /etc/siaga/ca.crt)
fi
"$PY" /opt/siaga/siaga_agent.py enroll "${ENROLL_ARGS[@]}"
chmod 0600 /etc/siaga/agent.conf

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  install -m 0644 "$SRC_DIR/siaga-agent.service" /etc/systemd/system/siaga-agent.service
  sed "s|OnUnitActiveSec=10min|OnUnitActiveSec=$INTERVAL|" \
    "$SRC_DIR/siaga-agent.timer" > /etc/systemd/system/siaga-agent.timer
  systemctl daemon-reload
  systemctl enable --now siaga-agent.timer
  echo "installed: systemd timer siaga-agent.timer (every $INTERVAL)"

  if [[ -f "$SRC_DIR/siaga-executor.service" ]]; then
    install -m 0644 "$SRC_DIR/siaga-executor.service" /etc/systemd/system/siaga-executor.service
    install -m 0644 "$SRC_DIR/siaga-executor.timer" /etc/systemd/system/siaga-executor.timer
    systemctl daemon-reload
    systemctl enable --now siaga-executor.timer
    echo "installed: systemd timer siaga-executor.timer (every 2 minutes)"
    echo "           destructive actions are OFF; see /etc/siaga/executor.conf"
  fi
  systemctl start siaga-agent.service || true
else
  # cPanel boxes and containers where editing systemd is restricted.
  CRON_LINE="*/10 * * * * root $PY /opt/siaga/siaga_agent.py run >/dev/null 2>&1"
  echo "$CRON_LINE" > /etc/cron.d/siaga-agent
  chmod 0644 /etc/cron.d/siaga-agent
  echo "installed: cron entry /etc/cron.d/siaga-agent (every 10 minutes)"
  if [[ -f /opt/siaga/siaga_executor.py ]]; then
    echo "*/2 * * * * root $PY /opt/siaga/siaga_executor.py run >/dev/null 2>&1" \
      > /etc/cron.d/siaga-executor
    chmod 0644 /etc/cron.d/siaga-executor
    echo "installed: cron entry /etc/cron.d/siaga-executor (every 2 minutes)"
    echo "           destructive actions are OFF; see /etc/siaga/executor.conf"
  fi
  "$PY" /opt/siaga/siaga_agent.py run || true
fi

echo
echo "Done. Check in with:  journalctl -u siaga-agent -n 50"
echo "Config: /etc/siaga/agent.conf    State: /var/lib/siaga/state.db"
echo "Actions this server accepts:  sudo /opt/siaga/siaga_executor.py list-actions"
