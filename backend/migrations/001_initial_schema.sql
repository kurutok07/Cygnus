-- Siaga — initial schema
-- Postgres 16+
--
-- Design rules encoded here:
--   1. events are immutable facts; interpretation lives in incidents/analyses
--   2. at-least-once delivery from agents is absorbed by dedupe keys, not app logic
--   3. every LLM request is stored post-redaction for audit
--   4. action jobs are nonce'd and expiring; they are signed instructions to run as root
--   5. audit_log is append-only enforced by trigger + grants, not by convention

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- users.email below is citext, so the extension has to exist before this file
-- reaches that line. It used to be created by scripts/create_superadmin.py,
-- which runs AFTER migrate.py — meaning a genuinely fresh database failed on
-- this migration and never got far enough to reach the script that would have
-- fixed it. Existing deployments already have the extension and IF NOT EXISTS
-- makes this a no-op for them.
CREATE EXTENSION IF NOT EXISTS citext;

-- ---------------------------------------------------------------------------
-- enums
-- ---------------------------------------------------------------------------

CREATE TYPE server_status    AS ENUM ('enrolling','learning','active','stale','disabled');
CREATE TYPE os_family        AS ENUM ('rhel','debian','other');

CREATE TYPE event_type AS ENUM (
  'process_started','process_stopped',
  'cron_added','cron_removed','cron_modified',
  'port_opened','port_closed',
  'file_created','file_changed','file_deleted',
  'auth_failure','auth_success',
  'agent_started','agent_error'
);

CREATE TYPE baseline_dimension AS ENUM ('process','cron','port','file');
CREATE TYPE baseline_state     AS ENUM ('learning','benign','watch','suppressed');

CREATE TYPE incident_status   AS ENUM ('open','analyzing','awaiting_review','resolved','false_positive');
CREATE TYPE severity          AS ENUM ('info','low','medium','high','critical');
CREATE TYPE incident_origin   AS ENUM ('triage','manual');

CREATE TYPE kb_confidence     AS ENUM ('confirmed','suspected');
CREATE TYPE kb_source         AS ENUM ('seeded','learned_from_incident','manual');

CREATE TYPE report_audience   AS ENUM ('engineer','client');

CREATE TYPE action_kind       AS ENUM ('investigative','destructive');
CREATE TYPE job_status        AS ENUM ('proposed','approved','dispatched','running','succeeded','failed','expired','cancelled');
CREATE TYPE proposer          AS ENUM ('llm','user');

CREATE TYPE actor_type        AS ENUM ('user','system','agent');
CREATE TYPE user_role         AS ENUM ('owner','operator','viewer');

-- ---------------------------------------------------------------------------
-- identity
-- ---------------------------------------------------------------------------

CREATE TABLE users (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email           citext UNIQUE,
  password_hash   text        NOT NULL,          -- argon2id
  totp_secret_enc bytea,                         -- AES-GCM, key from env
  totp_enabled    boolean     NOT NULL DEFAULT false,
  role            user_role   NOT NULL DEFAULT 'viewer',
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_login_at   timestamptz,
  disabled_at     timestamptz
);

CREATE TABLE sessions (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  bytea       NOT NULL UNIQUE,       -- sha256 of the cookie value
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  ip          inet,
  user_agent  text,
  revoked_at  timestamptz
);

CREATE INDEX sessions_user_idx ON sessions (user_id) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- server registry + agent credentials
-- ---------------------------------------------------------------------------

CREATE TABLE servers (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  hostname       text          NOT NULL,
  display_name   text,
  os_family      os_family     NOT NULL DEFAULT 'other',
  os_version     text,
  agent_version  text,
  status         server_status NOT NULL DEFAULT 'enrolling',
  learning_until timestamptz,                   -- no alerting before this
  last_seen_at   timestamptz,
  tags           jsonb         NOT NULL DEFAULT '{}'::jsonb,
  notes          text,
  created_at     timestamptz   NOT NULL DEFAULT now()
);

CREATE INDEX servers_status_idx ON servers (status);

-- Rotation-friendly: multiple rows allowed, one active.
CREATE TABLE agent_credentials (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id        uuid        NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  secret_encrypted bytea       NOT NULL,        -- AES-GCM; HMAC needs plaintext at verify time
  created_at       timestamptz NOT NULL DEFAULT now(),
  revoked_at       timestamptz
);

CREATE UNIQUE INDEX agent_credentials_one_active
  ON agent_credentials (server_id) WHERE revoked_at IS NULL;

CREATE TABLE enrollment_tokens (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash        bytea       NOT NULL UNIQUE,
  created_by        uuid        REFERENCES users(id),
  created_at        timestamptz NOT NULL DEFAULT now(),
  expires_at        timestamptz NOT NULL,
  used_at           timestamptz,
  used_by_server_id uuid        REFERENCES servers(id)
);

-- ---------------------------------------------------------------------------
-- telemetry
-- ---------------------------------------------------------------------------

-- One agent run. agent_run_id is generated agent-side; the unique constraint
-- makes retries idempotent without the API having to reason about it.
CREATE TABLE collections (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id      uuid        NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  agent_run_id   uuid        NOT NULL,
  collected_at   timestamptz NOT NULL,          -- agent clock
  received_at    timestamptz NOT NULL DEFAULT now(),
  agent_version  text,
  schema_version int         NOT NULL,
  payload_sha256 bytea       NOT NULL,
  signature_ok   boolean     NOT NULL,
  event_count    int         NOT NULL DEFAULT 0,
  UNIQUE (server_id, agent_run_id)
);

CREATE INDEX collections_server_time_idx ON collections (server_id, collected_at DESC);

CREATE TABLE events (
  id            bigserial PRIMARY KEY,
  server_id     uuid        NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  collection_id uuid        NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
  event_type    event_type  NOT NULL,
  observed_at   timestamptz NOT NULL,
  subject       text        NOT NULL,           -- process name, file path, port, cron id
  dedupe_key    text        NOT NULL,
  payload       jsonb       NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX events_dedupe_idx        ON events (server_id, dedupe_key);
CREATE INDEX        events_server_time_idx   ON events (server_id, observed_at DESC);
CREATE INDEX        events_type_time_idx     ON events (event_type, observed_at DESC);
CREATE INDEX        events_payload_gin       ON events USING gin (payload jsonb_path_ops);

-- Known-normal, per server. The thing that stops PHP-FPM churn from paging you.
CREATE TABLE baselines (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id          uuid               NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  dimension          baseline_dimension NOT NULL,
  key                text               NOT NULL,   -- normalized identity (e.g. cmdline hash)
  sample             jsonb              NOT NULL DEFAULT '{}'::jsonb,
  state              baseline_state     NOT NULL DEFAULT 'learning',
  first_seen         timestamptz        NOT NULL,
  last_seen          timestamptz        NOT NULL,
  occurrence_count   bigint             NOT NULL DEFAULT 1,
  suppressed_by      uuid               REFERENCES users(id),
  suppress_reason    text,
  UNIQUE (server_id, dimension, key)
);

CREATE INDEX baselines_state_idx ON baselines (server_id, dimension, state);

-- ---------------------------------------------------------------------------
-- malware knowledge base
-- ---------------------------------------------------------------------------

CREATE TABLE malware_kb (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug                text          NOT NULL UNIQUE,  -- 'zsvc-cryptominer-v1'
  name                text          NOT NULL,
  family              text,
  summary             text          NOT NULL,
  components          jsonb         NOT NULL DEFAULT '[]'::jsonb,
  detection_signature jsonb         NOT NULL DEFAULT '{}'::jsonb,
  relationships       text,
  recommended_response jsonb        NOT NULL DEFAULT '[]'::jsonb,
  confidence          kb_confidence NOT NULL DEFAULT 'suspected',
  source              kb_source     NOT NULL DEFAULT 'manual',
  origin_incident_id  uuid,                           -- FK added after incidents
  first_seen          date,
  updated_at          timestamptz   NOT NULL DEFAULT now(),
  created_at          timestamptz   NOT NULL DEFAULT now(),
  search_vector       tsvector GENERATED ALWAYS AS (
    setweight(to_tsvector('simple', coalesce(name,'')), 'A') ||
    setweight(to_tsvector('simple', coalesce(family,'')), 'A') ||
    setweight(to_tsvector('english', coalesce(summary,'')), 'B') ||
    setweight(to_tsvector('simple', coalesce(components::text,'')), 'C')
  ) STORED
  -- embedding vector(1024)  -- add with pgvector in P7
);

CREATE INDEX malware_kb_search_idx ON malware_kb USING gin (search_vector);

-- ---------------------------------------------------------------------------
-- incidents
-- ---------------------------------------------------------------------------

CREATE TABLE incidents (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id     uuid            NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  title         text            NOT NULL,
  status        incident_status NOT NULL DEFAULT 'open',
  severity      severity        NOT NULL DEFAULT 'info',
  triage_score  numeric(6,2)    NOT NULL DEFAULT 0,
  triage_reasons jsonb          NOT NULL DEFAULT '[]'::jsonb,  -- which heuristics fired
  origin        incident_origin NOT NULL DEFAULT 'triage',
  kb_id         uuid            REFERENCES malware_kb(id),
  opened_at     timestamptz     NOT NULL DEFAULT now(),
  closed_at     timestamptz,
  closed_by     uuid            REFERENCES users(id),
  resolution_note text
);

CREATE INDEX incidents_server_idx ON incidents (server_id, opened_at DESC);
CREATE INDEX incidents_open_idx   ON incidents (status, severity) WHERE closed_at IS NULL;

ALTER TABLE malware_kb
  ADD CONSTRAINT malware_kb_origin_fk
  FOREIGN KEY (origin_incident_id) REFERENCES incidents(id) ON DELETE SET NULL;

CREATE TABLE incident_events (
  incident_id uuid   NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  event_id    bigint NOT NULL REFERENCES events(id)    ON DELETE CASCADE,
  PRIMARY KEY (incident_id, event_id)
);

-- ---------------------------------------------------------------------------
-- LLM analysis
-- ---------------------------------------------------------------------------

CREATE TABLE analyses (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id         uuid        NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  model               text        NOT NULL,
  prompt_version      text        NOT NULL,
  kb_matches          jsonb       NOT NULL DEFAULT '[]'::jsonb,  -- [{kb_id, score, method}]
  request_redacted    jsonb       NOT NULL,      -- exactly what left the building
  response_raw        jsonb       NOT NULL,
  severity            severity,
  confidence          numeric(3,2),              -- 0.00–1.00
  summary             text,
  reasoning           text,
  indicators          jsonb       NOT NULL DEFAULT '[]'::jsonb,
  recommended_actions jsonb       NOT NULL DEFAULT '[]'::jsonb,  -- [{action_id, params, rationale}]
  needs_human_review  boolean     NOT NULL DEFAULT false,
  input_tokens        int,
  output_tokens       int,
  latency_ms          int,
  error               text,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX analyses_incident_idx ON analyses (incident_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- reports
-- ---------------------------------------------------------------------------

CREATE TABLE reports (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id  uuid            NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  analysis_id  uuid            REFERENCES analyses(id) ON DELETE SET NULL,
  audience     report_audience NOT NULL,
  title        text            NOT NULL,
  content_md   text            NOT NULL,
  content_html text,
  created_at   timestamptz     NOT NULL DEFAULT now(),
  published_at timestamptz
);

CREATE INDEX reports_incident_idx ON reports (incident_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- allow-listed actions
-- ---------------------------------------------------------------------------
-- The action LIBRARY lives in code (backend/app/actions/registry.py) so it is
-- versioned and testable. Only instances are stored here. action_id is
-- validated against the registry before insert; params are validated against
-- that action's pydantic schema. No shell strings are ever stored or sent.

CREATE TABLE action_jobs (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id           uuid        NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  incident_id         uuid        REFERENCES incidents(id) ON DELETE SET NULL,
  action_id           text        NOT NULL,       -- must exist in the code registry
  params              jsonb       NOT NULL DEFAULT '{}'::jsonb,
  kind                action_kind NOT NULL,
  status              job_status  NOT NULL DEFAULT 'proposed',
  proposed_by         proposer    NOT NULL,
  proposed_by_analysis uuid       REFERENCES analyses(id) ON DELETE SET NULL,
  rationale           text,
  approved_by         uuid        REFERENCES users(id),
  approved_at         timestamptz,
  nonce               bytea       NOT NULL,       -- replay protection
  expires_at          timestamptz NOT NULL,       -- short, e.g. now() + 15 min
  dispatched_at       timestamptz,
  started_at          timestamptz,
  completed_at        timestamptz,
  exit_code           int,
  result              jsonb,
  created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX action_jobs_nonce_idx ON action_jobs (nonce);
CREATE INDEX action_jobs_pending_idx
  ON action_jobs (server_id, status) WHERE status IN ('approved','dispatched');

-- A destructive job must have a human approver. Enforced in the database
-- because "human in the loop" is a hard requirement, not a UI convention.
ALTER TABLE action_jobs ADD CONSTRAINT destructive_requires_approver
  CHECK (
    kind <> 'destructive'
    OR status IN ('proposed','cancelled','expired')
    OR approved_by IS NOT NULL
  );

-- ---------------------------------------------------------------------------
-- audit log (append-only, hash-chained)
-- ---------------------------------------------------------------------------

CREATE TABLE audit_log (
  id          bigserial PRIMARY KEY,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  actor_type  actor_type  NOT NULL,
  actor_id    uuid,
  action      text        NOT NULL,      -- 'job.approve', 'server.enroll', ...
  target_type text,
  target_id   text,
  detail      jsonb       NOT NULL DEFAULT '{}'::jsonb,
  ip          inet,
  prev_hash   bytea,
  entry_hash  bytea       NOT NULL
);

CREATE INDEX audit_log_time_idx   ON audit_log (occurred_at DESC);
CREATE INDEX audit_log_target_idx ON audit_log (target_type, target_id);

CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- Belt and braces. Run as superuser during provisioning:
--   REVOKE UPDATE, DELETE ON audit_log FROM siaga_app;
--   REVOKE TRUNCATE ON audit_log FROM siaga_app;

COMMIT;
