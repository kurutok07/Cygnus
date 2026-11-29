#!/bin/bash
# Complete removal. A security tool you cannot cleanly remove is one nobody
# should trust, so this leaves nothing behind.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

systemctl disable --now siaga-agent.timer 2>/dev/null || true
systemctl disable --now siaga-executor.timer 2>/dev/null || true
rm -f /etc/systemd/system/siaga-agent.service /etc/systemd/system/siaga-agent.timer
rm -f /etc/systemd/system/siaga-executor.service /etc/systemd/system/siaga-executor.timer
systemctl daemon-reload 2>/dev/null || true
rm -f /etc/cron.d/siaga-agent /etc/cron.d/siaga-executor

# Quarantined files are the one thing worth not deleting silently. They were
# moved here because somebody thought they mattered, and removing the tool is
# not a decision to destroy the evidence it collected.
if [[ -d /var/lib/siaga/quarantine ]] && \
   [[ -n "$(ls -A /var/lib/siaga/quarantine 2>/dev/null)" ]]; then
  KEEP="/root/siaga-quarantine-$(date -u +%Y%m%dT%H%M%SZ)"
  mv /var/lib/siaga/quarantine "$KEEP"
  chmod 0700 "$KEEP"
  echo "Quarantined files kept at: $KEEP"
  echo "They are not deleted here. Review them, then remove them yourself."
fi

rm -rf /opt/siaga /etc/siaga /var/lib/siaga
echo "Siaga removed. Deactivate the server in the dashboard as well."
