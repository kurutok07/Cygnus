-- Siaga — 012: what the human found
--
-- THE GAP THIS CLOSES
--
-- Every report this system can produce is assembled from three things: the
-- triage signals, the attack map, and the model's prose. All three are
-- machine output. There has never been anywhere to put what a person
-- discovered by investigating, which is most of what an incident report
-- actually consists of.
--
-- The first real investigation on this deployment made that obvious. The
-- rules correctly found a process running from an unlinked binary. The
-- engineer then found: that the binary was a copy of a file disguised as a
-- core dump and relaunched by a crontab entry; that a second account was
-- running an obfuscated Go build of a relay backdoor disguised as sshd;
-- three relay addresses; nine web shells including two in directories named
-- "..."; and an escalation path to reading /etc/shadow. None of that could
-- be recorded against the incident, so a report generated from it would have
-- described a suspicious process and stopped.
--
-- PROVENANCE IS THE POINT
--
-- The reports already distinguish what the rules concluded from what the
-- model said, because those deserve different amounts of trust. A human
-- conclusion is a third kind and gets the same treatment: every row here
-- carries its author, and the renderer attributes it in the document. A
-- report that blurs "the kernel recorded this" with "an analyst believes
-- this" is worth less than one that separates them, however confident the
-- analyst is.

BEGIN;

CREATE TYPE finding_kind AS ENUM (
  'observation',   -- what was found, and how
  'indicator',     -- an IoC: hash, address, path, filename
  'action_taken',  -- containment or eradication, with when
  'attribution'    -- what the thing is, with a source
);

CREATE TABLE incident_findings (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id  uuid         NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  kind         finding_kind NOT NULL,

  title        text         NOT NULL,
  detail       text,

  -- Indicators only. Kept as separate columns rather than inside `detail`
  -- so they can be listed, deduplicated, and one day matched against future
  -- events without parsing prose.
  ioc_type     text,        -- sha256 | ipv4 | ipv6 | domain | url | path | filename
  ioc_value    text,

  -- Actions only: when it happened, which is rarely when it was recorded.
  occurred_at  timestamptz,

  -- Who said so. NULL only for rows imported by a script, which the
  -- renderer labels differently — an unattributed claim in an incident
  -- report is a claim nobody stands behind.
  author_id    uuid REFERENCES users(id) ON DELETE SET NULL,
  author_label text,        -- denormalised: the report outlives the account

  -- 'analyst' typed it, 'imported' came from a file. Both are human-origin
  -- and neither is machine detection; the distinction is about how much the
  -- reader should expect the author to remember it.
  source       text         NOT NULL DEFAULT 'analyst',

  created_at   timestamptz  NOT NULL DEFAULT now(),

  -- An indicator with no value is not an indicator, and an action with no
  -- time cannot go on a timeline. Enforced here rather than in the API so
  -- the import path cannot bypass it.
  CONSTRAINT indicator_has_a_value CHECK (
    kind <> 'indicator' OR (ioc_type IS NOT NULL AND ioc_value IS NOT NULL)
  )
);

CREATE INDEX incident_findings_incident_idx
  ON incident_findings (incident_id, kind, created_at);

-- The same hash or address recorded twice against one incident is a
-- duplicate row in a report, and an IoC list with duplicates gets
-- distrusted quickly.
CREATE UNIQUE INDEX incident_findings_ioc_uniq
  ON incident_findings (incident_id, ioc_type, ioc_value)
  WHERE kind = 'indicator';

-- And the same for everything that is not an indicator, keyed on the title.
--
-- Without this, only IoCs deduplicated, so re-importing an investigation
-- file after extending it — which the import endpoint explicitly invites —
-- silently doubled every observation and every action already recorded. The
-- report then said the same thing twice, which reads as sloppiness in the
-- one document a client may forward to their insurer.
--
-- Two observations on one incident sharing a title are the same observation.
-- If they are genuinely different, they deserve different titles.
CREATE UNIQUE INDEX incident_findings_title_uniq
  ON incident_findings (incident_id, kind, title)
  WHERE kind <> 'indicator';

COMMIT;
