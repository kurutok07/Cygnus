-- Cygnus — 018: what the config said, not just that it changed
--
-- THE GAP
--
-- /etc/ssh/sshd_config is on the file-integrity watch list, so a change to it
-- produces a file_changed event carrying sha256_before and sha256_after, and
-- score_file gives it 30 points for being a critical file. That is the whole
-- of what this system knows about it.
--
-- Which means two things are indistinguishable: somebody reflowing a comment,
-- and PermitRootLogin going from no to yes. Both are "contents changed:
-- /etc/ssh/sshd_config", both score 30, and the only way to tell them apart
-- is to SSH in and read the file -- which is the work this system exists to
-- remove. It is also a false-positive source of exactly the kind that made
-- the triage engine tiring to use: a package upgrade rewrites four config
-- files, four incidents open, none of them mean anything.
--
-- STORAGE: CONTENT ONCE, REFERENCES MANY
--
-- Forty hosts in a tier run the same nginx.conf. Storing the text per host
-- per snapshot would be forty copies that change together, and the question
-- people actually ask -- "which of these hosts does NOT match?" -- would be a
-- text comparison across forty rows instead of a GROUP BY.
--
-- So content is addressed by its own hash in config_blobs and referenced by
-- config_snapshots. Fleet drift becomes "group by blob, show me the small
-- group". A host whose config never changes adds one snapshot row per change,
-- not per collection.
--
-- WHAT IS IN A BLOB
--
-- Redacted text, never the file. The agent replaces secret-looking values
-- with a marker carrying a short digest of the value, so a diff can report
-- that a credential rotated without the credential being here. The hash is
-- of the redacted text, because that is what is compared and what is stored;
-- hashing the real file would make two hosts with identical configs and
-- different passwords look like drift, and would also mean the hash could
-- confirm a guessed secret.
--
-- Files the agent refuses to capture never reach this table. /etc/shadow is
-- watched for integrity and is not capturable, and that refusal lives in the
-- agent where it cannot be configured away from here.

BEGIN;

-- ---------------------------------------------------------------------------
-- content, once
-- ---------------------------------------------------------------------------

CREATE TABLE config_blobs (
  sha256      bytea       PRIMARY KEY,          -- of `content`, not of the file
  content     text        NOT NULL,
  byte_length int         NOT NULL,
  line_count  int         NOT NULL,
  first_seen  timestamptz NOT NULL DEFAULT now(),

  -- Set when the agent hit MAX_CONFIG_BYTES. A diff against a truncated blob
  -- is a diff of a prefix, and the UI has to say so rather than implying the
  -- rest is unchanged.
  truncated   boolean     NOT NULL DEFAULT false
);

COMMENT ON TABLE config_blobs IS
  'Redacted configuration text, addressed by hash. Shared across every host '
  'and snapshot with identical content.';

-- ---------------------------------------------------------------------------
-- what each host had, when
-- ---------------------------------------------------------------------------
--
-- One row per (server, path) per CHANGE, not per collection. An unchanged
-- file updates last_seen_at on the newest row and writes nothing.

CREATE TABLE config_snapshots (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id    uuid        NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  path         text        NOT NULL,
  sha256       bytea       NOT NULL REFERENCES config_blobs(sha256),

  -- File metadata, which changes independently of content. A config whose
  -- mode goes 600 -> 644 has not changed a byte and is still news.
  size         int         NOT NULL,
  mode         int         NOT NULL,
  uid          int         NOT NULL,
  gid          int         NOT NULL,
  mtime        timestamptz NOT NULL,
  redactions   int         NOT NULL DEFAULT 0,

  captured_at  timestamptz NOT NULL DEFAULT now(),
  -- Bumped on every collection that reports the same content, so "this is
  -- still what the host has" is distinguishable from "nobody has looked
  -- since March".
  last_seen_at timestamptz NOT NULL DEFAULT now(),

  -- Replaced by a newer snapshot of the same file on the same host. The
  -- live row is the one where this is null, which is what makes "the
  -- current config of this host" an index hit rather than a DISTINCT ON
  -- over its whole history.
  superseded_at timestamptz,

  -- Set when the path stops being reported at all. Distinct from
  -- superseded_at: a superseded row was replaced by a newer version of the
  -- file, a gone row IS the newest thing known and the file is no longer
  -- there. Kept rather than deleted, because a config file disappearing is
  -- a finding and what it used to say is what somebody will want.
  gone_at      timestamptz
);

-- The history of one file on one host, newest first. Also the lookup that
-- decides whether an arriving snapshot is a change.
CREATE INDEX config_snapshots_history_idx
  ON config_snapshots (server_id, path, captured_at DESC);

-- "Who else has this exact content" and the fleet-drift grouping.
CREATE INDEX config_snapshots_blob_idx ON config_snapshots (sha256);

-- "Which hosts have this path right now", for the drift page's path list.
CREATE INDEX config_snapshots_path_idx
  ON config_snapshots (path)
  WHERE superseded_at IS NULL AND gone_at IS NULL;

-- At most one live snapshot per file per host.
--
-- This is the constraint that keeps history a line rather than a fork. Two
-- collections racing -- a retry arriving beside the original, which this
-- system expects, because at-least-once delivery is absorbed by dedupe keys
-- rather than by app logic -- would otherwise each insert a live row, and
-- every later diff would pick one of them arbitrarily.
--
-- A deleted file keeps its live row and gains gone_at: it is still the
-- newest thing known about that path. If the file comes back, that row is
-- superseded like any other.
CREATE UNIQUE INDEX config_snapshots_current_idx
  ON config_snapshots (server_id, path)
  WHERE superseded_at IS NULL;

COMMENT ON COLUMN config_snapshots.sha256 IS
  'References config_blobs. Equal hashes across hosts mean identical '
  'redacted content, which is what fleet drift compares.';

COMMIT;
