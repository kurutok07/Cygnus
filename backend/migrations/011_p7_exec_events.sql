-- Siaga — 011: short-lived process events, and keeping agent health
--
-- TWO THINGS, BOTH OF WHICH WOULD HAVE BITTEN
--
-- 1. event_type is a Postgres enum, so a new event type is not just a
--    Pydantic class. `process_exec` has to exist here or every collection
--    carrying one is accepted by validation and then fails on INSERT — the
--    worst shape of bug, because the agent believes it reported and the
--    control plane believes it received nothing.
--
--    `endpoint_changed` goes in at the same time. It has been declared in the
--    schemas since P1 and has never existed in this enum; nothing emits it
--    today, so it has never fired, and it would have been a 500 on the first
--    day somebody implemented endpoint rotation.
--
-- 2. AgentHealth has been validated on every ingest since P1 and then
--    discarded. truncated_by_stage was added specifically so an operator
--    could see which collector hit its ceiling, and it has never been stored
--    anywhere they could look at it. Same for package_manager, and now for
--    exec_monitor, which says whether a server has any visibility into
--    short-lived processes at all.
--
--    A blind spot nobody can see on the fleet page is not much better than
--    the blind spot itself.

-- ALTER TYPE ... ADD VALUE is kept out of the transaction below. Postgres 12+
-- permits it inside one as long as the new value is not used in the same
-- transaction, but that is a subtlety worth not depending on.
ALTER TYPE event_type ADD VALUE IF NOT EXISTS 'process_exec';
ALTER TYPE event_type ADD VALUE IF NOT EXISTS 'endpoint_changed';

BEGIN;

-- The whole health block, as sent. Stored as jsonb rather than as columns
-- because it is diagnostic telemetry that changes shape with every agent
-- version, and a migration per field would guarantee the next field is
-- dropped again rather than added.
ALTER TABLE collections ADD COLUMN IF NOT EXISTS health jsonb;

-- Denormalised onto the server for the fleet page, which needs to answer
-- "which of my servers cannot see short-lived processes" without a
-- correlated subquery per row.
ALTER TABLE servers ADD COLUMN IF NOT EXISTS exec_monitor text;

COMMENT ON COLUMN servers.exec_monitor IS
  'From the agent''s last collection. ''auditd'' means short-lived processes '
  'are being watched. ''unavailable:*'' or ''idle:*'' means this server has a '
  'blind spot where its transient processes should be. NULL means the agent '
  'predates 0.3.0 and cannot answer.';

COMMIT;
