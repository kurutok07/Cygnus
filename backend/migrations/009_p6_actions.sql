-- Siaga — 009: action execution
--
-- The schema for action_jobs has been in place since migration 001, unused.
-- This adds only what executing them needs, and changes none of the gates:
-- the destructive_requires_approver CHECK and the check_destructive_approver
-- trigger from 001-003 stay exactly as they are and remain the real
-- enforcement.

BEGIN;

ALTER TABLE action_jobs
  -- proposed_by already says 'llm' or 'user'; this says which user, so the
  -- audit trail names a person rather than a category.
  ADD COLUMN IF NOT EXISTS proposed_by_user uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS cancelled_by     uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS cancel_reason    text,
  -- Separate from result so "why did this fail" is queryable without digging
  -- through JSON. result holds whatever the action produced.
  ADD COLUMN IF NOT EXISTS error            text,
  -- How many times an agent has been handed this job. A job dispatched
  -- repeatedly without a result is an agent that keeps dying mid-execution,
  -- which is worth seeing before it becomes a loop.
  ADD COLUMN IF NOT EXISTS dispatch_count   int NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS action_jobs_incident_idx
  ON action_jobs (incident_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- a job may never change what it does after it was approved
-- ---------------------------------------------------------------------------
-- The approval is a human saying "run THIS on THAT server". If action_id,
-- params or server_id could be edited afterwards, the approval would be
-- transferable to an action nobody agreed to — which is the whole point of
-- requiring one.
--
-- Enforced here rather than in the endpoint, for the same reason the
-- destructive approver check lives in the database: it has to hold even when
-- the caller is a bug, or an endpoint nobody has reviewed yet.

CREATE OR REPLACE FUNCTION action_jobs_immutable_after_approval() RETURNS trigger AS $$
BEGIN
  IF OLD.approved_at IS NULL THEN
    RETURN NEW;
  END IF;

  IF NEW.action_id IS DISTINCT FROM OLD.action_id
     OR NEW.params    IS DISTINCT FROM OLD.params
     OR NEW.server_id IS DISTINCT FROM OLD.server_id
     OR NEW.kind      IS DISTINCT FROM OLD.kind
     OR NEW.nonce     IS DISTINCT FROM OLD.nonce THEN
    RAISE EXCEPTION
      'an approved job cannot change what it does (job %)', OLD.id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS action_jobs_no_edit_after_approval ON action_jobs;
CREATE TRIGGER action_jobs_no_edit_after_approval
  BEFORE UPDATE ON action_jobs
  FOR EACH ROW EXECUTE FUNCTION action_jobs_immutable_after_approval();

-- ---------------------------------------------------------------------------
-- results are written once
-- ---------------------------------------------------------------------------
-- A terminal job is a record of something that happened on a server. Letting
-- it be rewritten would let a second report overwrite the first, which is
-- both a way to hide an action and a way to lose the only evidence it ran.

CREATE OR REPLACE FUNCTION action_jobs_terminal_is_final() RETURNS trigger AS $$
BEGIN
  IF OLD.status IN ('succeeded','failed','expired','cancelled')
     AND NEW.status IS DISTINCT FROM OLD.status THEN
    RAISE EXCEPTION
      'job % already finished as %, refusing to change it to %',
      OLD.id, OLD.status, NEW.status;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS action_jobs_final_state ON action_jobs;
CREATE TRIGGER action_jobs_final_state
  BEFORE UPDATE ON action_jobs
  FOR EACH ROW EXECUTE FUNCTION action_jobs_terminal_is_final();

COMMIT;
