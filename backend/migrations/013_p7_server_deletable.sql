-- Siaga — 013: a server can be deleted
--
-- THE OMISSION
--
-- Every foreign key pointing at servers(id) carries ON DELETE CASCADE —
-- agent_credentials, collections, events, baselines, incidents, analyses,
-- reports, action_jobs. Every one except this:
--
--     used_by_server_id uuid REFERENCES servers(id)
--
-- No ON DELETE clause means RESTRICT, and every server is enrolled with a
-- token, so every server on every deployment has been undeletable since P1.
-- Decommissioning a host, or clearing the duplicate row left by a double
-- enrolment, failed with a foreign key error and no obvious remedy.
--
-- It surfaced while removing exactly that: a stale 0.1.0 record for a host
-- that had enrolled twice.
--
-- WHY SET NULL RATHER THAN CASCADE
--
-- The token row is the record of who enrolled what, and when. That is worth
-- keeping after the server it enrolled has gone — cascading would erase the
-- enrolment history along with the host, which is the opposite of what an
-- audit trail is for. Nulling the pointer keeps the history and releases
-- the server.

BEGIN;

ALTER TABLE enrollment_tokens
  DROP CONSTRAINT IF EXISTS enrollment_tokens_used_by_server_id_fkey;

ALTER TABLE enrollment_tokens
  ADD CONSTRAINT enrollment_tokens_used_by_server_id_fkey
  FOREIGN KEY (used_by_server_id) REFERENCES servers(id) ON DELETE SET NULL;

COMMENT ON COLUMN enrollment_tokens.used_by_server_id IS
  'The server this token enrolled, or NULL if that server has since been '
  'removed. The token row itself is kept either way: it records who enrolled '
  'what and when, which outlives the host.';

COMMIT;
