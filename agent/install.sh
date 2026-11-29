#!/bin/bash
#
# Cygnus collector agent installer.
#
# Read this file before running it. It is short on purpose. A security product
# that asks you to pipe a URL into bash has not earned your trust.
#
# Usage:
#   sudo ./install.sh --endpoint https://cygnus.example.com \
#                     --token ENROLMENT_TOKEN \
#                     [--ca-cert /path/to/ca.crt] [--interval 10min] \
#                     [--contact "Bintang <bintang@example.ac.id>"]
#
#   ...or --token-stdin in place of --token, reading it from stdin so the
#   token never appears in `ps`. cygnus-enroll always uses that form.
#
#   sudo ./install.sh --endpoint https://cygnus.example.com
#       ...on a host that already runs the siaga-era agent. No token is
#       needed: the existing credential, the executor's local opt-in and the
#       learned baseline are carried across in place. See MIGRATION below.
#
# What it does:
#   - copies two Python files to /opt/cygnus/
#   - creates /etc/cygnus/agent.conf (mode 0600) and /var/lib/cygnus/ (0700)
#   - installs a systemd timer, or a cron entry where systemd is unavailable
#   - enrols with the control plane, receiving a per-server credential
#   - leaves a notice at login saying what this is and who runs it
#
# What it does not do:
#   - install any package or dependency
#   - open any port
#   - modify any existing service, firewall rule, or configuration
#   - phone anywhere except the endpoint you passed above
#
# MIGRATION
#
# If /etc/siaga/agent.conf exists, this installs alongside it and then runs
# `cygnus_agent.py migrate`, which stops the old timers, carries the config
# and state database across, and verifies the control plane still recognises
# this server before removing anything.
#
# It does NOT uninstall-then-reinstall, and that distinction matters. The old
# uninstall.sh deletes /etc/siaga and /var/lib/siaga, which holds the server's
# id, its HMAC secret and everything the agent has learned here. A fresh
# enrolment would issue a new server_id, duplicate this host in the dashboard,
# restart the observation window, and rebuild the baseline from scratch -- on
# an already-compromised host, recording the attacker as normal, permanently.

set -euo pipefail

ENDPOINT=""; TOKEN=""; FINGERPRINT=""; CA_CERT=""; INTERVAL="10min"; CONTACT=""
TOKEN_STDIN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --endpoint) ENDPOINT="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    # Read the token from stdin instead of an argument. A command
    # line is world-readable in `ps` for as long as the process
    # lives, and an enrolment token is enough to add a machine to
    # the fleet. cygnus-enroll always uses this.
    --token-stdin) TOKEN_STDIN=1; shift ;;
    --cert-fingerprint) FINGERPRINT="$2"; shift 2 ;;
    --ca-cert) CA_CERT="$2"; shift 2 ;;
    --interval) INTERVAL="$2"; shift 2 ;;
    --contact) CONTACT="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ $TOKEN_STDIN -eq 1 ]]; then
  IFS= read -r TOKEN || true
  [[ -n "$TOKEN" ]] || { echo "--token-stdin given but stdin was empty" >&2; exit 2; }
fi

LEGACY_CONF=/etc/siaga/agent.conf
NEW_CONF=/etc/cygnus/agent.conf

# Three modes, decided by what is already on this machine.
#
#   enroll    nothing here yet; get a credential from the control plane
#   migrate   a siaga-era install; carry its credential and state across
#   upgrade   already enrolled as Cygnus; replace files, keep the identity
#
# upgrade exists because both alternatives are worse. If a second install
# enrolled again, the host would get a NEW server_id and appear twice with
# its history split, its observation window restarted and its baseline
# rebuilt -- and re-running an install across a fleet, which is exactly what
# you do after some hosts fail, would duplicate every host that succeeded.
# If instead it simply refused, an agent could never be updated in place.
#
# So a re-run is a file-level upgrade, and is safe to repeat.
MODE=enroll
if [[ -f "$NEW_CONF" ]] && grep -qE '^[[:space:]]*server_id[[:space:]]*=' "$NEW_CONF" 2>/dev/null; then
  MODE=upgrade
elif [[ -f "$LEGACY_CONF" ]]; then
  MODE=migrate
fi

[[ -n "$ENDPOINT" ]] || { echo "--endpoint is required" >&2; exit 2; }
if [[ "$MODE" == "enroll" && -z "$TOKEN" ]]; then
  echo "--token is required to enrol a new server." >&2
  echo "(No siaga-era install was found at $LEGACY_CONF, so there is" >&2
  echo " no existing credential to carry across.)" >&2
  exit 2
fi
if [[ "$MODE" == "migrate" && -n "$TOKEN" ]]; then
  echo "This host already has a siaga-era agent at $LEGACY_CONF." >&2
  echo "Migrating carries its existing credential across, so --token would" >&2
  echo "enrol it a second time under a new server_id. Re-run without it." >&2
  exit 2
fi
if [[ "$MODE" == "upgrade" && -n "$TOKEN" ]]; then
  echo "This host is already enrolled; $NEW_CONF has a server_id." >&2
  echo "Upgrading in place keeps it. A token would enrol it a second time" >&2
  echo "under a new server_id, so this refuses rather than quietly" >&2
  echo "duplicating the host. Re-run without a token." >&2
  exit 2
fi

[[ $EUID -eq 0 ]] || { echo "run as root: the agent reads /proc for all users" >&2; exit 1; }

PY=$(command -v python3 || true)
[[ -n "$PY" ]] || { echo "python3 not found; install it and re-run" >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)' \
  || { echo "python3 >= 3.8 required, found $($PY -V)" >&2; exit 1; }

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

install -d -m 0755 /opt/cygnus
install -d -m 0700 /var/lib/cygnus
install -d -m 0700 /etc/cygnus
install -m 0755 "$SRC_DIR/cygnus_agent.py" /opt/cygnus/cygnus_agent.py

# The executor is the only component that can change this server. It is a
# separate program from the collector so that the collector's read-only claim
# can be checked by reading one file, and it refuses every destructive action
# until someone on THIS machine says otherwise.
if [[ -f "$SRC_DIR/cygnus_executor.py" ]]; then
  install -m 0755 "$SRC_DIR/cygnus_executor.py" /opt/cygnus/cygnus_executor.py

  # Written once and never overwritten: an update must not silently re-enable
  # or disable something the server's administrator decided. On a migrating
  # host this file is not created at all -- `migrate` copies the existing one
  # across, preserving whatever was set there.
  if [[ ! -f /etc/cygnus/executor.conf && "$MODE" != "migrate" ]]; then
    cat > /etc/cygnus/executor.conf <<'EXECCONF'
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
    chmod 0600 /etc/cygnus/executor.conf
  fi
fi

CONTACT_LINE="The operator note set from the dashboard appears below once the agent has"
[[ -n "$CONTACT" ]] && CONTACT_LINE="Maintained by: $CONTACT"

cat > /opt/cygnus/OWNER-NOTE.txt <<NOTE
Cygnus collector agent.

This is monitoring software, installed deliberately by the administrator of
this server. It reads process, cron, listening-port and file-integrity
information and reports changes to a control plane. The collector itself is
read-only: it does not kill processes, delete files, or modify configuration.

$CONTACT_LINE

A second program, /opt/cygnus/cygnus_executor.py, can act on this server --
but only actions from a fixed list compiled into that file, only after a
human approves each one in the dashboard, and only ever one job at a time.
Anything that would destroy or move a file is refused unless
allow_destructive is set in /etc/cygnus/executor.conf on this machine. Run
  sudo /opt/cygnus/cygnus_executor.py list-actions
to see exactly what this server will and will not accept.

PLEASE DO NOT DISABLE THIS WITHOUT TELLING WHOEVER RUNS IT. If it stops
reporting, the fleet page shows this host as stale rather than healthy, and
somebody will come looking. To remove it properly:
  sudo /opt/cygnus/uninstall.sh
NOTE
chmod 0644 /opt/cygnus/OWNER-NOTE.txt
[[ -f "$SRC_DIR/uninstall.sh" ]] && install -m 0755 "$SRC_DIR/uninstall.sh" /opt/cygnus/uninstall.sh

# ---------------------------------------------------------------------------
# a notice where somebody will actually see it
# ---------------------------------------------------------------------------
#
# OWNER-NOTE.txt is only found by someone who already found the directory.
# An engineer meeting an unexplained root process meets it in `ps`, in
# `systemctl status`, or at the login banner -- and the banner is the one
# nobody thinks to add.
#
# A drop-in FILE, not an edit to /etc/motd, so the promise at the top of this
# script holds: no existing configuration is modified. Only written where the
# directory already exists, because creating it on a host whose pam stack does
# not read motd.d would be a file that silently does nothing.
if [[ -d /etc/motd.d ]]; then
  {
    echo "Cygnus SIEM agent active on this host (read-only monitoring)."
    [[ -n "$CONTACT" ]] && echo "Maintained by $CONTACT. Please do not disable it."
    echo "What it is and what it can do:  cat /opt/cygnus/OWNER-NOTE.txt"
  } > /etc/motd.d/99-cygnus
  chmod 0644 /etc/motd.d/99-cygnus
  echo "notice: /etc/motd.d/99-cygnus (shown at login)"
else
  echo "notice: /etc/motd.d does not exist here; no login banner was added."
  echo "        Add one yourself if people share root on this box."
fi

# ---------------------------------------------------------------------------
# enrol, or migrate an existing install
# ---------------------------------------------------------------------------

if [[ -n "$CA_CERT" ]]; then
  [[ -r "$CA_CERT" ]] || { echo "cannot read CA certificate: $CA_CERT" >&2; exit 1; }
  if [[ "$(readlink -f "$CA_CERT")" != "/etc/cygnus/ca.crt" ]]; then
    install -m 0644 "$CA_CERT" /etc/cygnus/ca.crt
  fi
fi

if [[ "$MODE" == "upgrade" ]]; then
  echo
  echo "=== Already enrolled. Upgrading files, keeping the identity. ==="
  echo "    server_id, credential, baseline and executor settings untouched."
elif [[ "$MODE" == "migrate" ]]; then
  echo
  echo "=== A siaga-era agent is installed here. Migrating in place. ==="
  echo
  "$PY" /opt/cygnus/cygnus_agent.py migrate
  chmod 0600 "$NEW_CONF"
else
  # Handed over on stdin, never as an argument: this runs on a box
  # that may have other users, and `ps` would show them the token.
  ENROLL_ARGS=(--endpoint "$ENDPOINT" --token-stdin)
  [[ -n "$FINGERPRINT" ]] && ENROLL_ARGS+=(--cert-fingerprint "$FINGERPRINT")
  [[ -n "$CA_CERT" ]] && ENROLL_ARGS+=(--ca-cert /etc/cygnus/ca.crt)
  printf '%s\n' "$TOKEN" |
    "$PY" /opt/cygnus/cygnus_agent.py enroll "${ENROLL_ARGS[@]}"
  chmod 0600 "$NEW_CONF"
fi

# ---------------------------------------------------------------------------
# schedule it
# ---------------------------------------------------------------------------

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  install -m 0644 "$SRC_DIR/cygnus-agent.service" /etc/systemd/system/cygnus-agent.service
  sed "s|OnUnitActiveSec=10min|OnUnitActiveSec=$INTERVAL|" \
    "$SRC_DIR/cygnus-agent.timer" > /etc/systemd/system/cygnus-agent.timer
  systemctl daemon-reload
  systemctl enable --now cygnus-agent.timer
  echo "installed: systemd timer cygnus-agent.timer (every $INTERVAL)"

  if [[ -f "$SRC_DIR/cygnus-executor.service" ]]; then
    install -m 0644 "$SRC_DIR/cygnus-executor.service" /etc/systemd/system/cygnus-executor.service
    install -m 0644 "$SRC_DIR/cygnus-executor.timer" /etc/systemd/system/cygnus-executor.timer
    systemctl daemon-reload
    systemctl enable --now cygnus-executor.timer
    echo "installed: systemd timer cygnus-executor.timer (every 2 minutes)"
    if [[ "$MODE" == "migrate" ]]; then
      echo "           destructive actions: carried over from /etc/siaga/executor.conf"
    else
      echo "           destructive actions are OFF; see /etc/cygnus/executor.conf"
    fi
  fi
  systemctl start cygnus-agent.service || true
else
  # cPanel boxes and containers where editing systemd is restricted.
  CRON_LINE="*/10 * * * * root $PY /opt/cygnus/cygnus_agent.py run >/dev/null 2>&1"
  {
    echo "# Cygnus collector agent. Read-only monitoring, installed deliberately."
    echo "# What it is and what it can do: cat /opt/cygnus/OWNER-NOTE.txt"
    [[ -n "$CONTACT" ]] && echo "# Maintained by $CONTACT -- please do not remove without telling them."
    echo "# Remove properly with: sudo /opt/cygnus/uninstall.sh"
    echo "$CRON_LINE"
  } > /etc/cron.d/cygnus-agent
  chmod 0644 /etc/cron.d/cygnus-agent
  echo "installed: cron entry /etc/cron.d/cygnus-agent (every 10 minutes)"
  if [[ -f /opt/cygnus/cygnus_executor.py ]]; then
    {
      echo "# Cygnus executor. Runs only jobs a human approved in the dashboard."
      echo "*/2 * * * * root $PY /opt/cygnus/cygnus_executor.py run >/dev/null 2>&1"
    } > /etc/cron.d/cygnus-executor
    chmod 0644 /etc/cron.d/cygnus-executor
    echo "installed: cron entry /etc/cron.d/cygnus-executor (every 2 minutes)"
  fi
  "$PY" /opt/cygnus/cygnus_agent.py run || true
fi

echo
echo "Done. Check in with:  journalctl -u cygnus-agent -n 50"
echo "Config: /etc/cygnus/agent.conf    State: /var/lib/cygnus/state.db"
echo "Actions this server accepts:  sudo /opt/cygnus/cygnus_executor.py list-actions"

if [[ "$MODE" == "upgrade" ]]; then
  echo
  echo "Upgraded in place. This host kept its server_id, so its history and"
  echo "baseline carried over and no new observation window was opened."
fi

if [[ "$MODE" == "migrate" ]]; then
  echo
  echo "The old install is disabled but still on disk at /opt/siaga,"
  echo "/etc/siaga and /var/lib/siaga. Leave it for a week, confirm this host"
  echo "is still reporting, then remove those three directories yourself."
  echo
  echo "The auditd rule still carries the old key. This agent reads both, so"
  echo "exec collection keeps working; re-run ./enable-auditd.sh when"
  echo "convenient to move it over."
fi
