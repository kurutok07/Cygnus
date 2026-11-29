#!/bin/bash
# Complete removal. A security tool you cannot cleanly remove is one nobody
# should trust, so this leaves nothing behind.
#
# Removes the siaga-era install too, if it is still on disk. A host that went
# through `cygnus_agent.py migrate` has both: the migration deliberately
# disables the old one rather than deleting it, so that a failed migration can
# be rolled back. Once you are uninstalling, there is nothing to roll back to.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

for unit in cygnus-agent cygnus-executor siaga-agent siaga-executor; do
  systemctl disable --now "$unit.timer" 2>/dev/null || true
  rm -f "/etc/systemd/system/$unit.service" "/etc/systemd/system/$unit.timer"
done
systemctl daemon-reload 2>/dev/null || true
rm -f /etc/cron.d/cygnus-agent /etc/cron.d/cygnus-executor
rm -f /etc/cron.d/siaga-agent /etc/cron.d/siaga-executor
rm -f /etc/cron.d/siaga-agent.migrated /etc/cron.d/siaga-executor.migrated
rm -f /etc/motd.d/99-cygnus

# Quarantined files are the one thing worth not deleting silently. They were
# moved there because somebody thought they mattered, and removing the tool is
# not a decision to destroy the evidence it collected. Both locations are
# checked: a host that migrated has its quarantine under /var/lib/cygnus, and
# one that never did has it under /var/lib/siaga.
KEEP="/root/cygnus-quarantine-$(date -u +%Y%m%dT%H%M%SZ)"
kept=0
for q in /var/lib/cygnus/quarantine /var/lib/siaga/quarantine; do
  if [[ -d "$q" ]] && [[ -n "$(ls -A "$q" 2>/dev/null)" ]]; then
    install -d -m 0700 "$KEEP"
    cp -a "$q/." "$KEEP/"
    kept=1
  fi
done
if [[ $kept -eq 1 ]]; then
  chmod 0700 "$KEEP"
  echo "Quarantined files kept at: $KEEP"
  echo "They are not deleted here. Review them, then remove them yourself."
fi

rm -rf /opt/cygnus /etc/cygnus /var/lib/cygnus
rm -rf /opt/siaga  /etc/siaga  /var/lib/siaga

echo "Cygnus removed. Deactivate the server in the dashboard as well."
echo
echo "The auditd rule is NOT removed by this script, because loading it was a"
echo "separate decision and so is undoing it:"
echo "    sudo ./enable-auditd.sh --disable"
