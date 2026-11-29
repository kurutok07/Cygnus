-- Siaga — 007: finish P3
--
-- Three unrelated things that all had to happen before the analyzer meets a
-- real API key:
--
--   1. "learning mode" renamed. It never learned anything: it is a recording
--      window that writes strings into a table, and there is no model in it.
--      With P3's actual model now in the product, one of the two had to give
--      up the word before a conversation about "the learning system" started
--      meaning two different things to two people in the same room.
--
--   2. Retry bookkeeping. A single 429 used to fail an analysis permanently
--      and leave an open incident with nothing attached to it.
--
--   3. A write path for the knowledge base. Until now entries existed only
--      because they were typed into migration 006 by hand.

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. learning -> observation
-- ---------------------------------------------------------------------------
-- Postgres renames enum values and columns in place, so no data moves and no
-- backfill is needed. Anything still sending the old names breaks loudly at
-- the type boundary, which is the desired failure: a silent compatibility
-- shim here would keep the old vocabulary alive indefinitely.

ALTER TYPE server_status   RENAME VALUE 'learning' TO 'observing';
ALTER TYPE baseline_state  RENAME VALUE 'learning' TO 'observing';
ALTER TABLE servers RENAME COLUMN learning_until TO observation_until;

COMMENT ON COLUMN servers.observation_until IS
  'End of the initial recording window. While set and in the future, triage '
  'scores nothing and every identity seen is written to the baseline. No '
  'model and no machine learning are involved.';

-- ---------------------------------------------------------------------------
-- 2. analyzer durability and spend
-- ---------------------------------------------------------------------------

ALTER TABLE analyses
  -- How many provider calls this analysis cost, successful or not. A row with
  -- attempts > 1 and no error is a provider that needed retrying, which is
  -- the signal that a model or endpoint is becoming unreliable.
  ADD COLUMN IF NOT EXISTS attempts int NOT NULL DEFAULT 1,
  -- Coarse failure class: transport, rate_limit, auth, server_error,
  -- bad_response, refused. `error` keeps the detail; this is what you can
  -- group by. "It failed 40 times" is not actionable; "38 of them were
  -- rate_limit" is.
  ADD COLUMN IF NOT EXISTS error_kind text;

CREATE INDEX IF NOT EXISTS analyses_error_kind_idx
  ON analyses (error_kind, created_at DESC) WHERE error IS NOT NULL;

-- Optional pricing, per million tokens, as published by the vendor. Null
-- means "not configured", and cost is then reported as unknown rather than
-- as zero. A dashboard that quietly shows $0.00 for a paid API is worse than
-- one that admits it does not know.
ALTER TABLE llm_providers
  ADD COLUMN IF NOT EXISTS input_cost_per_mtok  numeric(12,4),
  ADD COLUMN IF NOT EXISTS output_cost_per_mtok numeric(12,4);

-- ---------------------------------------------------------------------------
-- 3. knowledge base authorship
-- ---------------------------------------------------------------------------
-- The KB does not affect detection. Triage never reads it; only the analyzer
-- retrieves entries into the prompt. A bigger KB improves the prose and the
-- suggested next steps, not the catch rate — worth saying here because the
-- name invites the opposite assumption.

ALTER TABLE malware_kb
  ADD COLUMN IF NOT EXISTS created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS updated_by uuid REFERENCES users(id) ON DELETE SET NULL;

CREATE OR REPLACE FUNCTION malware_kb_touch() RETURNS trigger AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS malware_kb_set_updated_at ON malware_kb;
CREATE TRIGGER malware_kb_set_updated_at
  BEFORE UPDATE ON malware_kb
  FOR EACH ROW EXECUTE FUNCTION malware_kb_touch();

-- The trust trigger from migration 004 already refuses an entry derived from
-- an incident on an untrusted host. It fires on INSERT and on UPDATE OF
-- origin_incident_id, which covers the promotion path added in this phase:
-- promoting an incident on a hostile box into shared detection knowledge is
-- how one compromised client poisons every other client's analysis.

COMMIT;
