-- Siaga — 004: LLM provider settings, server trust state, endpoint rotation
--
-- Three additions, all driven by the decision to point this at a server that
-- is already compromised:
--   1. a server can be marked untrusted, and untrusted telemetry never gets
--      to write back into the knowledge base or close an incident
--   2. LLM provider + API key are configurable from the dashboard, encrypted
--      at rest, superadmin only
--   3. endpoint rotation is recorded so a redirect nobody authorised is
--      visible rather than silent

BEGIN;

-- ---------------------------------------------------------------------------
-- trust state
-- ---------------------------------------------------------------------------
-- An agent on an owned box is a hostile client. It can forge everything it
-- sends. We still want its telemetry (that is the point), but it must never
-- be treated as fact.

CREATE TYPE trust_level AS ENUM (
  'trusted',       -- baseline established on known-good infrastructure
  'provisional',   -- enrolled, still in learning mode
  'untrusted'      -- known or suspected compromise; testimony from a suspect
);

ALTER TABLE servers
  ADD COLUMN trust          trust_level NOT NULL DEFAULT 'provisional',
  ADD COLUMN trust_note     text,
  ADD COLUMN trust_set_by   uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN trust_set_at   timestamptz,
  ADD COLUMN owner_note     text,          -- shown on the box itself
  ADD COLUMN previous_endpoint text,
  ADD COLUMN endpoint_locked bool NOT NULL DEFAULT false;

CREATE INDEX servers_trust_idx ON servers (trust);

-- Enforced rather than documented: knowledge-base entries may not be derived
-- from an incident on an untrusted host. Otherwise an attacker feeds you
-- fabricated events and poisons your detection knowledge for every other
-- client you monitor.
CREATE OR REPLACE FUNCTION kb_origin_must_be_trusted() RETURNS trigger AS $$
DECLARE
  origin_trust trust_level;
BEGIN
  IF NEW.origin_incident_id IS NULL THEN
    RETURN NEW;
  END IF;

  SELECT s.trust INTO origin_trust
  FROM incidents i JOIN servers s ON s.id = i.server_id
  WHERE i.id = NEW.origin_incident_id;

  IF origin_trust = 'untrusted' THEN
    RAISE EXCEPTION
      'refusing to derive knowledge-base entry from an untrusted server';
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER malware_kb_trusted_origin
  BEFORE INSERT OR UPDATE OF origin_incident_id ON malware_kb
  FOR EACH ROW EXECUTE FUNCTION kb_origin_must_be_trusted();

-- ---------------------------------------------------------------------------
-- LLM providers
-- ---------------------------------------------------------------------------

CREATE TYPE llm_vendor AS ENUM ('anthropic','openai','google','deepseek','openai_compatible');

CREATE TABLE llm_providers (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label             text        NOT NULL,      -- "Claude (production)"
  vendor            llm_vendor  NOT NULL,
  model             text        NOT NULL,      -- "claude-haiku-4-5-20251001"
  base_url          text,                      -- for openai_compatible / self-host
  api_key_encrypted bytea       NOT NULL,      -- AES-GCM, key held outside Postgres
  api_key_last4     text        NOT NULL,      -- all the UI is ever shown
  role              text        NOT NULL DEFAULT 'standard',  -- standard | escalation
  enabled           boolean     NOT NULL DEFAULT true,
  last_ok_at        timestamptz,
  last_error        text,
  created_by        uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (label)
);

-- At most one default per role, so routing is never ambiguous.
CREATE UNIQUE INDEX llm_providers_one_per_role
  ON llm_providers (role) WHERE enabled;

-- ---------------------------------------------------------------------------
-- enrolment tokens gain a scope
-- ---------------------------------------------------------------------------
-- So a token handed to a client to install on their own box cannot be reused
-- to enrol fifty servers.

ALTER TABLE enrollment_tokens
  ADD COLUMN label       text,
  ADD COLUMN max_uses    int NOT NULL DEFAULT 1,
  ADD COLUMN use_count   int NOT NULL DEFAULT 0;

ALTER TABLE enrollment_tokens
  ADD CONSTRAINT enrollment_token_uses CHECK (use_count <= max_uses);

COMMIT;
