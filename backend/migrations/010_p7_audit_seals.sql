-- Siaga — 010: audit seals
--
-- WHAT THIS DOES AND DOES NOT CLAIM
-- --------------------------------
-- The audit log has been hash-chained and trigger-protected since migration
-- 001, which makes alteration detectable. It has never been durable: root on
-- this control plane can DROP TABLE audit_log, or restore a database backup
-- from before something inconvenient happened, and the chain verifies
-- perfectly afterwards because it is internally consistent. A shorter honest
-- chain looks exactly like a complete one.
--
-- That matters more since P6, because the log now records who approved what
-- ran as root on a production server.
--
-- A seal is a periodic commitment to the chain's state: the range of entries
-- it covers, a hash of the whole segment, and the chain head at that point.
-- Segments are written OUTSIDE the database — to a separate volume, to the
-- process log, and optionally to a remote endpoint — so the record survives
-- losing the database.
--
-- What this buys: restoring an old backup, truncating the table, or removing
-- entries becomes detectable by comparing the database against the exported
-- seals, and the exported segments still contain the entries themselves.
--
-- What it does not buy: an attacker with root on this host, at leisure, can
-- destroy the database AND the local segments AND stop the exporter. The
-- point of shipping each seal off the box is that they then also have to
-- reach wherever it went. "Provably altered" is still not "cannot be
-- destroyed", and this migration does not pretend otherwise.

BEGIN;

CREATE TABLE IF NOT EXISTS audit_seals (
  id             bigserial PRIMARY KEY,
  from_id        bigint      NOT NULL,
  to_id          bigint      NOT NULL,
  entry_count    int         NOT NULL,
  -- sha256 over the canonical serialisation of every entry in the range.
  segment_sha256 bytea       NOT NULL,
  -- The chain's entry_hash at to_id. This is what makes a restored backup
  -- detectable: an older database cannot produce a head that a later seal
  -- already committed to.
  head_hash      bytea       NOT NULL,
  -- Ties this seal to the one before it, so the seals themselves form a
  -- chain and one cannot be quietly removed from the middle.
  prev_seal_hash bytea,
  seal_hash      bytea       NOT NULL,
  signature      bytea       NOT NULL,
  export_path    text,
  exported_at    timestamptz,
  shipped_at     timestamptz,
  ship_error     text,
  sealed_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS audit_seals_range_idx ON audit_seals (to_id DESC);

-- Same protection the audit log itself has: a seal that could be rewritten
-- would be a commitment that commits to nothing.
CREATE OR REPLACE FUNCTION audit_seals_immutable() RETURNS trigger AS $$
BEGIN
  -- Delivery bookkeeping is the one thing allowed to change after the fact,
  -- because shipping happens after the seal is computed and may be retried.
  IF TG_OP = 'UPDATE'
     AND NEW.from_id        IS NOT DISTINCT FROM OLD.from_id
     AND NEW.to_id          IS NOT DISTINCT FROM OLD.to_id
     AND NEW.entry_count    IS NOT DISTINCT FROM OLD.entry_count
     AND NEW.segment_sha256 IS NOT DISTINCT FROM OLD.segment_sha256
     AND NEW.head_hash      IS NOT DISTINCT FROM OLD.head_hash
     AND NEW.prev_seal_hash IS NOT DISTINCT FROM OLD.prev_seal_hash
     AND NEW.seal_hash      IS NOT DISTINCT FROM OLD.seal_hash
     AND NEW.signature      IS NOT DISTINCT FROM OLD.signature
     AND NEW.sealed_at      IS NOT DISTINCT FROM OLD.sealed_at THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'audit seals are immutable';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_seals_no_rewrite ON audit_seals;
CREATE TRIGGER audit_seals_no_rewrite
  BEFORE UPDATE OR DELETE ON audit_seals
  FOR EACH ROW EXECUTE FUNCTION audit_seals_immutable();

COMMIT;
