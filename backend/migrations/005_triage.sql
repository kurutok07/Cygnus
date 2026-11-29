-- Siaga — 005: triage state
--
-- Adds the cursor that stops triage re-scoring history, and the cluster key
-- that stops a respawning miner from opening a new incident every ten minutes.

BEGIN;

ALTER TABLE servers
  ADD COLUMN triage_cursor bigint NOT NULL DEFAULT 0;

ALTER TABLE incidents
  ADD COLUMN cluster_key   text,
  ADD COLUMN last_seen_at  timestamptz;

-- One open incident per distinct thing per server. A miner that respawns
-- every collection updates its incident rather than creating another.
CREATE UNIQUE INDEX incidents_open_cluster_idx
  ON incidents (server_id, cluster_key)
  WHERE closed_at IS NULL AND cluster_key IS NOT NULL;

CREATE INDEX baselines_key_lookup ON baselines (server_id, dimension, key, state);

COMMIT;
