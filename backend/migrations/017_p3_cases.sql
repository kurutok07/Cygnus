-- Cygnus — 017: cases, because an intrusion is not an incident
--
-- THE PROBLEM
--
-- incidents.server_id is NOT NULL, and correctly so: an incident is a
-- cluster of findings on one host, matched by cluster_key, superseded when
-- it closes. That is the right unit for triage and the wrong unit for an
-- investigation.
--
-- One intrusion produces nine incidents on nine hosts. Each gets examined,
-- resolved and written up separately; the fact that they are one event is
-- held in somebody's head and in the titles they happened to type. There is
-- nowhere to record "these nine are the same thing", nowhere to put the
-- working notes, and nowhere for the conclusion to live that is not inside
-- one of the nine -- so when the tenth host turns up a month later, the
-- reason the first nine were connected has to be reconstructed from
-- resolution notes.
--
-- A case is that missing object: fleet-wide, analyst-owned, and made
-- entirely of references. It holds no detection state and no findings of its
-- own, so nothing in it can contradict the incidents it points at.
--
-- WHY IT REUSES THE `incidents` PERMISSION RESOURCE
--
-- The obvious move is a new perm_resource value. It would mean an
-- ALTER TYPE outside the transaction, a new column in the permission grid,
-- and every existing user holding no grant on it until somebody re-grants --
-- in exchange for governing an object that contains nothing but incidents
-- and references to them. There is no information in a case that a reader of
-- its incidents cannot already see, so `incidents` is the honest resource.

BEGIN;

CREATE TYPE case_status AS ENUM ('open', 'contained', 'closed');

CREATE TABLE cases (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title           text        NOT NULL,
  summary         text,
  status          case_status NOT NULL DEFAULT 'open',

  -- Set by a person, not derived from the incidents. A case of nine 'medium'
  -- incidents on nine hosts is not a medium problem, and the whole point of
  -- the object is to record a judgement the per-host rows cannot reach.
  -- The derived maximum is still available to the API, which returns both.
  severity        severity    NOT NULL DEFAULT 'info',

  opened_by       uuid        REFERENCES users(id) ON DELETE SET NULL,
  opened_at       timestamptz NOT NULL DEFAULT now(),
  closed_at       timestamptz,
  closed_by       uuid        REFERENCES users(id) ON DELETE SET NULL,
  resolution_note text,

  CONSTRAINT closed_cases_say_when CHECK (
    (status = 'closed') = (closed_at IS NOT NULL)
  )
);

CREATE INDEX cases_open_idx ON cases (status, severity) WHERE closed_at IS NULL;
CREATE INDEX cases_opened_idx ON cases (opened_at DESC);

-- ---------------------------------------------------------------------------
-- membership
-- ---------------------------------------------------------------------------
--
-- An incident may belong to several cases. That is not a mistake to prevent:
-- a host compromised through a web shell in June and reused as a jump box in
-- August is genuinely part of two investigations, and forcing a choice would
-- make one of them incomplete.

CREATE TABLE case_incidents (
  case_id     uuid        NOT NULL REFERENCES cases(id)     ON DELETE CASCADE,
  incident_id uuid        NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  added_by    uuid        REFERENCES users(id) ON DELETE SET NULL,
  added_at    timestamptz NOT NULL DEFAULT now(),
  -- Why this one belongs. Optional, and worth having: six months later
  -- "because the same key was used" is the entire value of the link.
  rationale   text,
  PRIMARY KEY (case_id, incident_id)
);

-- "Which cases is this incident in", for the incident view.
CREATE INDEX case_incidents_incident_idx ON case_incidents (incident_id);

-- ---------------------------------------------------------------------------
-- the values the case is about
-- ---------------------------------------------------------------------------
--
-- The bridge between the pivot and the case. An investigation is usually
-- "these two addresses, this hash, that key" long before it is a set of
-- incidents, and pinning them here means the case's timeline can include an
-- event that no incident has picked up yet -- which is exactly where the
-- next affected host shows up first.
--
-- Deliberately NOT a foreign key to event_entities: a value worth watching
-- for is worth pinning before it has ever been seen, and an indicator that
-- stopped appearing must not vanish from the case when old events are
-- pruned.

CREATE TABLE case_entities (
  case_id     uuid        NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  entity_type entity_type NOT NULL,
  value       text        NOT NULL,
  note        text,
  added_by    uuid        REFERENCES users(id) ON DELETE SET NULL,
  added_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (case_id, entity_type, value)
);

-- "Which cases care about this value", which is what the pivot asks.
CREATE INDEX case_entities_value_idx ON case_entities (entity_type, value);

-- ---------------------------------------------------------------------------
-- working notes
-- ---------------------------------------------------------------------------
--
-- Separate from incident_findings on purpose. A finding is a claim about one
-- incident that goes into that incident's report; a note is the running
-- account of an investigation -- what was tried, what was ruled out, who was
-- called -- and most of it belongs in no report at all. Putting notes in
-- incident_findings would mean choosing which host to file "rang the network
-- team" against.

CREATE TABLE case_notes (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id      uuid        NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  body         text        NOT NULL,
  author_id    uuid        REFERENCES users(id) ON DELETE SET NULL,
  -- Denormalised, like incident_findings.author_label: the case outlives the
  -- account, and an unattributed note in an investigation is worthless.
  author_label text,
  -- When the thing being described happened, where that is not when it was
  -- typed. Null means "no claim about a time", which is different from
  -- claiming it happened when the note was written.
  occurred_at  timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX case_notes_case_idx ON case_notes (case_id, created_at DESC);

COMMENT ON TABLE cases IS
  'A fleet-wide investigation. Made of references only: it holds no '
  'detection state, so nothing in it can disagree with the incidents it '
  'points at.';

COMMIT;
