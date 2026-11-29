-- Siaga — 006: analyzer support and the first knowledge-base entries
--
-- The zsvc entry is written from the real incident on 172.16.40.170: ten-plus
-- identical processes as a non-root user, multi-GB resident each, relative
-- path execution, and binaries unlinked while still running. The second entry
-- covers the webshell-dropped tooling found under a separate account on the
-- same host.

BEGIN;

ALTER TABLE analyses
  ADD COLUMN IF NOT EXISTS verdict text,
  ADD COLUMN IF NOT EXISTS likely_persistence jsonb NOT NULL DEFAULT '[]'::jsonb;

-- Analyses are written before an incident's severity can change, so index by
-- incident and recency for the "latest analysis" lookup the UI does.
CREATE INDEX IF NOT EXISTS analyses_latest_idx
  ON analyses (incident_id, created_at DESC) WHERE error IS NULL;

-- ---------------------------------------------------------------------------
-- seeded knowledge
-- ---------------------------------------------------------------------------
-- detection_signature.triage_signals lists the rule codes this family tends to
-- fire. That is what kb.retrieve() matches on: a shared filename may be
-- coincidence, a shared behavioural fingerprint rarely is.

INSERT INTO malware_kb (
  slug, name, family, summary, components, detection_signature,
  relationships, recommended_response, confidence, source, first_seen
) VALUES (
  'zsvc-cryptominer-v1',
  'zsvc cryptominer',
  'generic-linux-miner',
  'Cryptominer dropped through a compromised WordPress installation on '
  'cPanel-managed AlmaLinux. Runs as the hosting account rather than root. '
  'Spawns ten or more identical processes, each holding several gigabytes '
  'resident, launched by relative path from the account webroot. The binary '
  'is unlinked from disk while still running, so it is invisible to file '
  'scanners and to ls. Restoring index.php does not remove it: the entry '
  'point and the payload are separate problems.',
  '[
    {"role": "miner_binary", "filename": "zsvc",
     "typical_path": ["~/public_html/", "/tmp/"],
     "notes": "generic four-character name, no vowels, unlinked after exec"},
    {"role": "entry_point", "filename": "compromised WordPress",
     "notes": "theme files, mu-plugins, or an injected database siteurl"},
    {"role": "persistence", "filename": "cron entry",
     "notes": "re-drops and relaunches the binary after a kill"}
  ]'::jsonb,
  '{
    "triage_signals": ["exe_deleted", "relative_path_exec", "exec_from_webroot",
                       "generic_process_name", "mass_parallel_unknown",
                       "high_memory_nonroot"],
    "name_patterns": ["short, four to six characters, no vowels"],
    "resource_pattern": "multi-GB resident set per instance, many instances",
    "path_pattern": "relative path execution from an account webroot"
  }'::jsonb,
  'The cron entry is the part that matters. Killing the processes without '
  'removing it means they return on the next scheduled run. Look for the '
  'dropper before touching the miner, and recover the binary from '
  '/proc/<pid>/exe before killing anything, since a deleted binary exists '
  'only in memory.',
  '[
    "recover the running binary from /proc/<pid>/exe before killing it",
    "check crontab for the owning account and /etc/cron.d",
    "check the account webroot for the WordPress entry point",
    "check outbound connections for the mining pool",
    "assume the account password and any reused credentials are compromised"
  ]'::jsonb,
  'confirmed', 'seeded', '2026-09-17'
) ON CONFLICT (slug) DO NOTHING;

INSERT INTO malware_kb (
  slug, name, family, summary, components, detection_signature,
  relationships, recommended_response, confidence, source, first_seen
) VALUES (
  'webshell-dropped-tooling-v1',
  'Webshell-dropped network tooling',
  'generic-webshell-payload',
  'Network tooling placed inside WordPress core and content directories by '
  'something that reached the web application. Observed as a statically '
  'named netcat-style binary in wp-includes and in a theme assets directory, '
  'plus a short-named process taking a connection argument. Redundant copies '
  'in unrelated directories are deliberate: removing one leaves the other. '
  'Binaries are unlinked while running.',
  '[
    {"role": "network_tool", "filename": "x64_nc",
     "typical_path": ["wp-includes/", "wp-content/"],
     "notes": "placed in core directories to look native"},
    {"role": "connector", "filename": "ms",
     "notes": "short name, takes a remote endpoint argument"},
    {"role": "redundancy", "filename": "second copy",
     "notes": "duplicate in an unrelated directory so one removal is not enough"}
  ]'::jsonb,
  '{
    "triage_signals": ["exe_deleted", "exec_from_webroot", "generic_process_name"],
    "name_patterns": ["binary names inside wp-includes or wp-content",
                      "executables in directories meant for assets or fonts"],
    "path_pattern": "executable inside a WordPress core or content directory"
  }'::jsonb,
  'A webroot directory containing an executable is the finding. Fonts, '
  'uploads and block-bindings directories hold no binaries in a clean '
  'install. Expect more than one copy.',
  '[
    "enumerate all executables under the account webroot",
    "compare wp-includes and wp-content against a clean WordPress of the same version",
    "recover binaries from /proc/<pid>/exe before killing",
    "check for a web shell in uploads and theme directories",
    "treat the whole account as compromised, not just the files found"
  ]'::jsonb,
  'confirmed', 'seeded', '2026-09-18'
) ON CONFLICT (slug) DO NOTHING;

COMMIT;
