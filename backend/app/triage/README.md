# Triage (P2)

Deterministic scoring, no LLM. This is what makes the analyzer affordable and
what keeps the product working when the API key is revoked.

Rules to encode first, drawn from the zsvc incident:
  - short generic process name (non-dictionary, <= 6 chars)
  - N identical instances of the same cmdline (identical_siblings)
  - high RSS for a process with no legitimate reason
  - relative-path execution
  - execution from, or cwd inside, a webroot (under_webroot, cwd_under_webroot)
  - exe_deleted: binary unlinked while still running
  - non-root user spawning long-lived network processes
  - new listening port with no known package owning the binary
  - cron mutation outside a change window
  - hash change on a watched critical file
  - auth_success from a new source IP shortly before any of the above

Suppression: baselines table, per server, per dimension. A new server records
for SIAGA_LEARNING_HOURS before anything scores.

Rules live in code, not the database. Rule outcomes go in
incidents.triage_reasons so a score can always be explained.
