-- Siaga — 015: the record of a decision, kept separately from the decision
--
-- 014 added the words. This adds the columns that make them auditable and
-- makes `examined` behave differently from the closing states.
--
-- WHY examined_at IS NOT closed_at
--
-- The tabs need three groups, not two: what is still open, what has been
-- looked at, and what has been closed. `examined` belongs in the middle —
-- off the live queue, because a queue nobody can clear is a queue people stop
-- reading, but not filed away as finished either, because it is precisely the
-- set somebody comes back to when writing the incident up.
--
-- Reusing closed_at for it would make an examined incident indistinguishable
-- from a resolved one in every query, and the middle tab would be impossible
-- to build without string-matching on status.
--
-- WHY kb_entry_id LIVES HERE
--
-- Promoting an incident to the knowledge base is the thing that turns one
-- investigation into future detection, and doing it twice produces two
-- entries that both match and neither supersedes. This records that it has
-- been done and which entry resulted, so the button can say "already written
-- up" and link to it instead of silently creating a duplicate.
--
-- malware_kb.origin_incident_id already points the other way. That is the
-- provenance of an entry; this is the state of an incident. They are updated
-- together and neither is derivable from the other once an entry is deleted.

BEGIN;

ALTER TABLE incidents
  ADD COLUMN IF NOT EXISTS examined_at  timestamptz,
  ADD COLUMN IF NOT EXISTS examined_by  uuid REFERENCES users(id),
  ADD COLUMN IF NOT EXISTS kb_entry_id  uuid REFERENCES malware_kb(id) ON DELETE SET NULL;

COMMENT ON COLUMN incidents.examined_at IS
  'When a person confirmed this incident is real and understood. Distinct '
  'from closed_at: an examined incident has left the live queue but is not '
  'finished, and is the set somebody returns to when writing it up.';

COMMENT ON COLUMN incidents.kb_entry_id IS
  'The knowledge-base entry written from this incident, if any. Set so the '
  'promote button can refuse to create a second entry for the same '
  'investigation. ON DELETE SET NULL: deleting the entry releases the '
  'incident to be written up again rather than blocking it forever.';

-- The middle tab's query, and the "what still needs writing up" question
-- that the knowledge button exists to answer.
CREATE INDEX IF NOT EXISTS incidents_examined_idx
  ON incidents (server_id, examined_at DESC)
  WHERE examined_at IS NOT NULL;

COMMIT;
