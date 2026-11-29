-- Cygnus — 016: entities, so a value can be looked up instead of hunted for
--
-- THE PROBLEM THIS SOLVES
--
-- Everything in this schema is reachable from a server or from an incident,
-- and nothing is reachable from a value. "Which hosts has 203.0.113.9 touched,
-- ever?" has no query. You pick a server, open its events, filter, read, note
-- what you found, pick the next server, and repeat forty times -- which is the
-- job this system was built to stop doing by hand.
--
-- The payload is jsonb with a jsonb_path_ops GIN index, so an existence
-- search is possible, but it cannot answer the question either: source_ip,
-- exe_sha256 and path live under different keys in different event types,
-- and ILIKE over payload::text (which is what /events does today) matches a
-- hash that happens to be a substring of a cmdline and cannot tell a path
-- that was executed from a path that was merely written.
--
-- WHY A DERIVED TABLE AND NOT EXPRESSION INDEXES
--
-- Indexing (payload->>'source_ip') and friends would need one partial index
-- per key, and every query becomes a UNION over however many keys that type
-- can hide under -- five, for sha256. It also leaves "what entities does this
-- event mention?" unanswerable, which is the direction the incident view
-- needs.
--
-- This table costs two to four rows per event on ingest and makes both
-- directions a single index lookup. It is strictly derived: dropping and
-- rebuilding it loses nothing, which is why it carries no id of its own and
-- cascades from events.
--
-- WHAT IT DELIBERATELY DOES NOT DO
--
-- No normalisation beyond discarding blanks. Unix usernames and paths are
-- case-sensitive, so folding case would merge two different things. IPs are
-- stored as text, not inet: the agent emits one form per address and a
-- subnet query is not a question anyone has asked yet. If it becomes one,
-- this is the place to add an inet column, not to reinterpret this one.

BEGIN;

CREATE TYPE entity_type AS ENUM ('ip', 'user', 'sha256', 'path', 'port');

CREATE TABLE event_entities (
  event_id    bigint      NOT NULL REFERENCES events(id)  ON DELETE CASCADE,
  server_id   uuid        NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  entity_type entity_type NOT NULL,
  value       text        NOT NULL,

  -- The payload key it came from, which IS the role: 'exe_path' is a path
  -- that ran, 'path' is a path that changed, 'cwd' is a path something sat
  -- in. Collapsing those to "a path" would answer the question wrongly.
  role        text        NOT NULL,

  -- Copied from the event so the common query -- this value, newest first,
  -- fleet-wide -- never has to join back.
  observed_at timestamptz NOT NULL,

  PRIMARY KEY (event_id, entity_type, value, role)
);

-- The pivot: one value, every server, newest first.
CREATE INDEX event_entities_value_idx
  ON event_entities (entity_type, value, observed_at DESC);

-- "What has this host seen of this value", and the per-server rollup.
CREATE INDEX event_entities_server_idx
  ON event_entities (server_id, entity_type, value, observed_at DESC);

-- Substring search, for the box you type a half-remembered path into.
--
-- A btree cannot serve LIKE '%x%', and the values people search for are
-- fragments: the middle of a path, the last six characters of a hash. pg_trgm
-- is in every stock Postgres contrib build, including the alpine image this
-- deploys on.
--
-- The cost is real -- this index covers long path strings and will be the
-- largest thing on the table. It is one index rather than one per type
-- because a search by fragment rarely knows the type yet; that is the whole
-- reason for searching.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX event_entities_value_trgm_idx
  ON event_entities USING gin (value gin_trgm_ops);

COMMENT ON TABLE event_entities IS
  'Derived from events.payload. Safe to TRUNCATE and rebuild with '
  'event_entity_rows() over every event id.';

-- ---------------------------------------------------------------------------
-- extraction, defined exactly once
-- ---------------------------------------------------------------------------
--
-- Ingest and the backfill below both go through this function. The
-- alternative was extraction in Python for new events and the same rules
-- written again in SQL for the backfill, which is two definitions of one
-- rule and drifts the first time a payload key is added.
--
-- Set-returning rather than per-event: a collection can carry hundreds of
-- events and one call per event would be hundreds of round trips.

CREATE FUNCTION event_entity_rows(ids bigint[])
RETURNS TABLE (
  event_id    bigint,
  server_id   uuid,
  entity_type entity_type,
  value       text,
  role        text,
  observed_at timestamptz
)
LANGUAGE sql
STABLE
AS $fn$
  SELECT e.id, e.server_id, m.etype, v.val, m.key, e.observed_at
  FROM events e
  CROSS JOIN (VALUES
      ('ip'::entity_type,     'source_ip'),

      -- 'username' covers process, exec, port and both auth events;
      -- 'owner' is the crontab or timer owner.
      ('user'::entity_type,   'username'),
      ('user'::entity_type,   'owner'),

      -- Five keys, one entity. This is the case that makes a UNION over
      -- expression indexes unpleasant.
      ('sha256'::entity_type, 'exe_sha256'),
      ('sha256'::entity_type, 'sha256'),
      ('sha256'::entity_type, 'sha256_before'),
      ('sha256'::entity_type, 'sha256_after'),
      ('sha256'::entity_type, 'content_sha256'),

      ('path'::entity_type,   'exe_path'),
      ('path'::entity_type,   'path'),
      ('path'::entity_type,   'cwd'),
      ('path'::entity_type,   'file_path'),

      ('port'::entity_type,   'local_port')
  ) AS m(etype, key)
  CROSS JOIN LATERAL (SELECT e.payload ->> m.key AS val) v
  WHERE e.id = ANY(ids)
    AND v.val IS NOT NULL
    AND v.val <> ''
$fn$;

COMMENT ON FUNCTION event_entity_rows(bigint[]) IS
  'The single definition of which payload keys are entities. Add a key here '
  'and both ingest and a rebuild pick it up.';

-- ---------------------------------------------------------------------------
-- backfill
-- ---------------------------------------------------------------------------
--
-- Every event that already exists, in batches of ten thousand ids.
--
-- Batched rather than one statement because the function takes an id array,
-- and array_agg over the whole events table would materialise every id in
-- memory at once -- fine at a thousand events, not something to find out
-- about during an upgrade. This way the peak is one batch regardless of how
-- long the deployment has been running.
--
-- It is still one transaction, so an interrupted upgrade leaves the table
-- absent rather than half-filled. If this ever grows too slow to sit inside
-- an upgrade, ship the table empty and rebuild it afterwards: the pivot
-- degrades to "no history yet" rather than breaking.

DO $backfill$
DECLARE
  batch   bigint[];
  cursor_ bigint := 0;
  done    bigint := 0;
BEGIN
  LOOP
    SELECT coalesce(array_agg(id), '{}'::bigint[]) INTO batch
    FROM (
      SELECT id FROM events WHERE id > cursor_ ORDER BY id LIMIT 10000
    ) AS t;

    EXIT WHEN cardinality(batch) = 0;

    INSERT INTO event_entities
      (event_id, server_id, entity_type, value, role, observed_at)
    SELECT * FROM event_entity_rows(batch)
    ON CONFLICT DO NOTHING;

    cursor_ := batch[cardinality(batch)];
    done := done + cardinality(batch);
  END LOOP;

  RAISE NOTICE 'event_entities: backfilled from % events', done;
END
$backfill$;

COMMIT;
