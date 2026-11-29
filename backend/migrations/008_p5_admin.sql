-- Siaga — 008: remove an ambiguous function overload
--
-- Migration 002 created:
--     grant_default_permissions(target uuid, granter uuid)
--
-- Migration 003 then wrote CREATE OR REPLACE FUNCTION with a third parameter
-- carrying a DEFAULT:
--     grant_default_permissions(target uuid, granter uuid, p_scope uuid[] DEFAULT NULL)
--
-- That is not a replacement. A different argument list makes a new function,
-- so both have existed side by side ever since — and because the three-arg
-- version can be called with two arguments, every two-argument call is
-- ambiguous and fails:
--
--     ERROR: function grant_default_permissions(uuid, uuid) is not unique
--
-- Nothing had ever hit this. The only caller is the invite flow, which was
-- built in P5, and the deployment had exactly one account — created by
-- scripts/create_superadmin.py, which does not call this function. The first
-- person ever invited would have got a 500.
--
-- The three-arg version subsumes the old one exactly: with p_scope NULL it
-- unnests ARRAY[NULL::uuid], yielding one fleet-wide read grant per resource,
-- which is what the two-arg version did. So the old one is simply dropped.

BEGIN;

DROP FUNCTION IF EXISTS grant_default_permissions(uuid, uuid);

COMMIT;

-- ---------------------------------------------------------------------------
-- the observation-window blackout
-- ---------------------------------------------------------------------------
-- Found on the first live deployment, and the most consequential bug so far.
--
-- While a server's observation window is open, triage() returns an empty list
-- without scoring anything — and the cursor advances past those events
-- regardless. Events behind the cursor are never re-examined. So an infection
-- that is already running when a host is enrolled gets ingested during the
-- window, scored as nothing, and left behind forever. The host reports clean
-- while visibly compromised.
--
-- That is exactly the case an incident-response tool is pointed at: you enrol
-- the box because you already suspect it.
--
-- This column records where the cursor stood when observation began. When the
-- window closes, the engine rewinds to it once, so the first real scan sees
-- everything recorded during the blackout.

BEGIN;

ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS observation_cursor bigint NOT NULL DEFAULT 0;

COMMENT ON COLUMN servers.observation_cursor IS
  'Event id the triage cursor stood at when the observation window opened. '
  'The engine rewinds triage_cursor to this once, when the window closes, so '
  'events recorded during the scoring blackout are still examined.';

COMMIT;
