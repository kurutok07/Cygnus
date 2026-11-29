#!/usr/bin/env bash
#
# Turn on short-lived process visibility for Cygnus.
#
# WHY THIS IS A SEPARATE SCRIPT AND NOT PART OF THE AGENT
# -------------------------------------------------------
# cygnus_agent.py claims, at the top of the file, that it never writes outside
# its own state directory. That claim is the main thing a client's engineer
# can check in an afternoon, and it is worth more than the convenience of
# having the agent configure itself.
#
# Loading an audit rule writes to /etc/audit/rules.d and changes the kernel's
# configuration. So it happens here, deliberately, by someone who decided to,
# and it can be undone with --disable.
#
# WHAT IT BUYS
# ------------
# The agent polls /proc every few minutes. A process that lives two seconds is
# invisible to it — and two seconds is how long the interesting ones live: the
# dropper that writes a binary and exits, `curl … | sh`, the beacon that
# reconnects each minute. Without this, that whole class of activity happens
# on a server that goes on reporting itself healthy.
#
# WHAT IT COSTS — READ THIS PART
# ------------------------------
# One audit record per execve, system-wide. On a busy shared-hosting box that
# is millions of lines a day. The defaults below cap the log at 8 files of
# 8MB and rotate, so the ceiling is 64MB and it cannot fill the disk — but if
# that disk is already tight, decide before you run this rather than after.
#
# The agent reads at most 8MB of it per collection and reports any gap rather
# than silently skipping; see MAX_AUDIT_BYTES in cygnus_agent.py.
#
# Usage:
#   sudo ./enable-auditd.sh            # install the rule
#   sudo ./enable-auditd.sh --disable  # remove it, leaving auditd as it was
#   sudo ./enable-auditd.sh --status   # what is loaded right now
set -euo pipefail

RULE_FILE=/etc/audit/rules.d/99-cygnus-exec.rules
KEY=cygnus_exec

# The rule this one replaces. Both would otherwise stay loaded, and the
# cost is not cosmetic: every execve on the box would produce TWO audit
# records instead of one, doubling a log that already runs to millions
# of lines a day on a busy shared-hosting host. The agent matches
# either key -- see AUDIT_KEYS in cygnus_agent.py -- so retiring the
# old rule loses no visibility at all.
LEGACY_RULE_FILE=/etc/audit/rules.d/99-siaga-exec.rules
LEGACY_KEY=siaga_exec
MODE="${1:---enable}"

die() { echo "error: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root"

have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------

status() {
  echo "auditd:      $(systemctl is-active auditd 2>/dev/null || echo 'not running')"
  echo "rule file:   $([[ -f $RULE_FILE ]] && echo "$RULE_FILE" || echo 'not installed')"
  echo "legacy rule: $([[ -f $LEGACY_RULE_FILE ]] && echo PRESENT || echo gone)"
  if have auditctl; then
    local n m
    n=$(auditctl -l 2>/dev/null | grep -c "$KEY" || true)
    m=$(auditctl -l 2>/dev/null | grep -c "$LEGACY_KEY" || true)
    echo "rules loaded: $n (plus $m still keyed $LEGACY_KEY)"
  fi
  if [[ -r /var/log/audit/audit.log ]]; then
    echo "log size:    $(du -h /var/log/audit/audit.log | cut -f1)"
    local recs
    recs=$(grep -c "key=\"$KEY\"" /var/log/audit/audit.log 2>/dev/null || true)
    echo "our records: ${recs:-0} in the current file"
  else
    echo "log:         /var/log/audit/audit.log not readable"
  fi
}

if [[ "$MODE" == "--status" ]]; then status; exit 0; fi

if [[ "$MODE" == "--disable" ]]; then
  rm -f "$RULE_FILE" "$LEGACY_RULE_FILE"
  if have auditctl; then
    # Delete our two rules by name, with -d and the same specification used
    # to add them. NOT `auditctl -D`, which deletes every rule on the box:
    # other rules here belong to somebody else — a compliance baseline, the
    # distro's own STIG profile — and removing them while uninstalling a
    # monitoring tool would be a genuinely bad surprise.
    for k in "$KEY" "$LEGACY_KEY"; do
      auditctl -d always,exit -F arch=b64 -S execve -F success=1 -k "$k" \
        >/dev/null 2>&1 || true
      auditctl -d always,exit -F arch=b32 -S execve -F success=1 -k "$k" \
        >/dev/null 2>&1 || true
    done
  fi
  echo "removed: $RULE_FILE and our two loaded rules"
  if have auditctl && auditctl -l 2>/dev/null | grep -q "$KEY"; then
    echo
    echo "NOTE: a rule keyed $KEY is still loaded in the kernel. Some auditd"
    echo "      versions will not delete a rule while it is in use. It will"
    echo "      be gone after the next reboot, or run: augenrules --load"
  fi
  echo "auditd itself was left exactly as it was."
  echo
  echo "The agent will report exec_monitor=idle:no_matching_records from its"
  echo "next run, so the blind spot shows on the fleet page rather than"
  echo "looking like a quiet server."
  exit 0
fi

[[ "$MODE" == "--enable" ]] || die "unknown option: $MODE (try --status or --disable)"

# ---------------------------------------------------------------------------
# install auditd if it is missing
# ---------------------------------------------------------------------------

if ! have auditctl; then
  echo "auditd is not installed on this server."
  if have dnf;  then PKG="dnf install -y audit"
  elif have yum;  then PKG="yum install -y audit"
  elif have apt-get; then PKG="apt-get update && apt-get install -y auditd"
  else die "no supported package manager found; install auditd yourself and re-run"
  fi
  echo "About to run: $PKG"
  read -r -p "Proceed? [y/N] " ans
  [[ "${ans,,}" == "y" ]] || die "aborted"
  eval "$PKG"
fi

# ---------------------------------------------------------------------------
# the rule
# ---------------------------------------------------------------------------
#
# Both architectures, because a 32-bit binary on a 64-bit kernel uses the b32
# table and an execve there is exactly as interesting. success=1 only: a
# failed execve means nothing ran.
#
# No -F auid!=-1 filter, deliberately. That is the common recipe and it drops
# everything started by a daemon rather than a logged-in human — which is
# most of what an exploited web application does.

mkdir -p /etc/audit/rules.d
cat > "$RULE_FILE" <<EOF
## Cygnus — short-lived process visibility.
## Installed by enable-auditd.sh. Remove with: enable-auditd.sh --disable
##
## One record per successful execve, both syscall tables. The agent reads
## these, aggregates identical commands, and reports only the ones that ran
## from a temporary directory, a webroot, a deleted file, an unpackaged
## binary, or an interpreter given code on its command line.
-a always,exit -F arch=b64 -S execve -F success=1 -k $KEY
-a always,exit -F arch=b32 -S execve -F success=1 -k $KEY
EOF
chmod 0640 "$RULE_FILE"
echo "installed: $RULE_FILE"

# Retire the siaga-era rule if this host still carries it. Leaving both
# loaded doubles every execve record for no extra visibility.
if [[ -f "$LEGACY_RULE_FILE" ]]; then
  rm -f "$LEGACY_RULE_FILE"
  if have auditctl; then
    for a in b64 b32; do
      auditctl -d always,exit -F arch=$a -S execve -F success=1 -k "$LEGACY_KEY" \
        >/dev/null 2>&1 || true
    done
  fi
  echo "retired:   the old $LEGACY_KEY rule (it would have doubled every record)"
fi

# ---------------------------------------------------------------------------
# keep the log bounded
# ---------------------------------------------------------------------------
#
# Only touched if the operator has not set these themselves. Overwriting
# somebody's tuned audit configuration would be exactly the kind of surprise
# this tool exists to avoid.

AUDITD_CONF=/etc/audit/auditd.conf
if [[ -f "$AUDITD_CONF" ]]; then
  changed=0
  set_if_default() {           # key, our value, the distro default
    local key="$1" want="$2" dflt="$3" cur
    cur=$(awk -F= -v k="$key" '$1 ~ "^"k"[ \t]*$" {gsub(/ /,"",$2); print $2}' \
          "$AUDITD_CONF" | tail -1)
    if [[ -z "$cur" || "$cur" == "$dflt" ]]; then
      sed -i "s/^${key}[[:space:]]*=.*/${key} = ${want}/" "$AUDITD_CONF" && changed=1
    else
      echo "left alone: ${key} = ${cur} (you set this; not overriding)"
    fi
  }
  set_if_default max_log_file 8 8
  set_if_default num_logs 8 5
  set_if_default max_log_file_action ROTATE ROTATE
  [[ $changed -eq 1 ]] && echo "capped: audit log at 8 files x 8MB (64MB ceiling)"
fi

systemctl enable auditd >/dev/null 2>&1 || true
# auditd deliberately refuses `systemctl restart` on RHEL; augenrules is the
# supported way to load new rules without stopping the daemon.
if have augenrules; then
  augenrules --load >/dev/null 2>&1 || service auditd restart >/dev/null 2>&1 || true
else
  auditctl -R "$RULE_FILE" >/dev/null 2>&1 || true
fi

echo
status
echo
echo "Short-lived process visibility is on."
echo
echo "Verify it end to end — this should appear as a finding within one"
echo "collection, and will not appear in 'ps' because it has already exited:"
echo
echo "    mkdir -p /tmp/.cygnustest && printf '#!/bin/sh\\necho hi\\n' > /tmp/.cygnustest/t"
echo "    chmod +x /tmp/.cygnustest/t && /tmp/.cygnustest/t && rm -rf /tmp/.cygnustest"
echo
echo "Watch the volume for a day:  ls -lh /var/log/audit/"
echo "Turn it off at any time:     $0 --disable"
