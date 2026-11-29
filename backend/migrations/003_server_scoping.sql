-- Siaga — 003: per-server scoping on permission grants
--
-- Grant semantics:
--   server_id IS NULL     -> fleet-wide, including servers enrolled later
--   server_id = <uuid>    -> that server only
--   no row                -> denied
--
-- Union semantics. A user is allowed if ANY matching grant exists. There are
-- no deny rows, so there is no allow/deny precedence to get wrong.

BEGIN;

-- ---------------------------------------------------------------------------
-- denormalise server_id onto analyses and reports
-- ---------------------------------------------------------------------------
-- So that every scoped table filters on one local column instead of joining
-- back through incidents. Also what makes row-level security a drop-in later.

ALTER TABLE analyses ADD COLUMN server_id uuid REFERENCES servers(id) ON DELETE CASCADE;
ALTER TABLE reports  ADD COLUMN server_id uuid REFERENCES servers(id) ON DELETE CASCADE;

UPDATE analyses a SET server_id = i.server_id FROM incidents i WHERE i.id = a.incident_id;
UPDATE reports  r SET server_id = i.server_id FROM incidents i WHERE i.id = r.incident_id;

ALTER TABLE analyses ALTER COLUMN server_id SET NOT NULL;
ALTER TABLE reports  ALTER COLUMN server_id SET NOT NULL;

CREATE INDEX analyses_server_idx ON analyses (server_id, created_at DESC);
CREATE INDEX reports_server_idx  ON reports  (server_id, created_at DESC);

-- Keep the denormalised column honest.
CREATE OR REPLACE FUNCTION sync_server_id_from_incident() RETURNS trigger AS $$
DECLARE
  parent_server uuid;
BEGIN
  SELECT server_id INTO parent_server FROM incidents WHERE id = NEW.incident_id;
  IF parent_server IS NULL THEN
    RAISE EXCEPTION 'incident % not found', NEW.incident_id;
  END IF;
  NEW.server_id := parent_server;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER analyses_sync_server BEFORE INSERT OR UPDATE OF incident_id ON analyses
  FOR EACH ROW EXECUTE FUNCTION sync_server_id_from_incident();
CREATE TRIGGER reports_sync_server  BEFORE INSERT OR UPDATE OF incident_id ON reports
  FOR EACH ROW EXECUTE FUNCTION sync_server_id_from_incident();

-- ---------------------------------------------------------------------------
-- scoped grants
-- ---------------------------------------------------------------------------

ALTER TABLE user_permissions DROP CONSTRAINT user_permissions_pkey;

ALTER TABLE user_permissions
  ADD COLUMN id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ADD COLUMN server_id uuid REFERENCES servers(id) ON DELETE CASCADE;

-- NULL is not equal to NULL in a unique index, so the two cases need separate
-- partial indexes or duplicate fleet-wide grants slip through.
CREATE UNIQUE INDEX user_permissions_global_idx
  ON user_permissions (user_id, resource, verb)
  WHERE server_id IS NULL;

CREATE UNIQUE INDEX user_permissions_scoped_idx
  ON user_permissions (user_id, resource, verb, server_id)
  WHERE server_id IS NOT NULL;

CREATE INDEX user_permissions_lookup_idx ON user_permissions (user_id, resource, verb);

-- The knowledge base is fleet-wide knowledge. Scoping it makes no sense and
-- would silently create grants that never match anything.
ALTER TABLE user_permissions ADD CONSTRAINT kb_grants_are_global CHECK (
  resource <> 'knowledge_base' OR server_id IS NULL
);

-- ---------------------------------------------------------------------------
-- single source of truth for "may this user do this here"
-- ---------------------------------------------------------------------------
-- p_server NULL asks the fleet-wide question, which only a fleet-wide grant
-- (or superadmin) can satisfy. That fall-through is intentional.

CREATE OR REPLACE FUNCTION has_permission(
  p_user     uuid,
  p_resource perm_resource,
  p_verb     perm_verb,
  p_server   uuid DEFAULT NULL
) RETURNS boolean AS $$
  SELECT EXISTS (
           SELECT 1 FROM users
           WHERE id = p_user AND role = 'superadmin' AND disabled_at IS NULL
         )
      OR EXISTS (
           SELECT 1 FROM user_permissions up
           JOIN users u ON u.id = up.user_id
           WHERE up.user_id = p_user
             AND u.disabled_at IS NULL
             AND up.resource = p_resource
             AND up.verb = p_verb
             AND (up.server_id IS NULL OR up.server_id = p_server)
         );
$$ LANGUAGE sql STABLE;

-- Drives every list endpoint's WHERE clause. No router builds a scoped list
-- query without going through this.
CREATE OR REPLACE FUNCTION visible_server_ids(
  p_user     uuid,
  p_resource perm_resource,
  p_verb     perm_verb DEFAULT 'read'
) RETURNS TABLE (server_id uuid) AS $$
  SELECT s.id
  FROM servers s
  WHERE EXISTS (
    SELECT 1 FROM users
    WHERE id = p_user AND role = 'superadmin' AND disabled_at IS NULL
  )
  UNION
  SELECT s.id
  FROM servers s
  JOIN user_permissions up
    ON up.user_id = p_user
   AND up.resource = p_resource
   AND up.verb = p_verb
   AND (up.server_id IS NULL OR up.server_id = s.id)
  JOIN users u ON u.id = up.user_id AND u.disabled_at IS NULL;
$$ LANGUAGE sql STABLE;

-- ---------------------------------------------------------------------------
-- default grants, now scope-aware
-- ---------------------------------------------------------------------------
-- p_scope NULL  -> fleet-wide read (single-operator default)
-- p_scope {...} -> read on those servers only (contractor / per-client default)

CREATE OR REPLACE FUNCTION grant_default_permissions(
  target  uuid,
  granter uuid,
  p_scope uuid[] DEFAULT NULL
) RETURNS void AS $$
  INSERT INTO user_permissions (user_id, resource, verb, server_id, granted_by)
  SELECT target, r, 'read'::perm_verb, sid, granter
  FROM unnest(enum_range(NULL::perm_resource)) AS r
  CROSS JOIN LATERAL (
    SELECT CASE
             WHEN p_scope IS NULL OR r = 'knowledge_base' THEN NULL::uuid
             ELSE s
           END AS sid
    FROM unnest(COALESCE(p_scope, ARRAY[NULL::uuid])) AS s
  ) scope
  ON CONFLICT DO NOTHING;
$$ LANGUAGE sql;

-- ---------------------------------------------------------------------------
-- destructive approvals are now scoped to the target server
-- ---------------------------------------------------------------------------
-- Previously this checked for a grant anywhere. A user scoped to a staging box
-- must not be able to approve a kill on production.

CREATE OR REPLACE FUNCTION check_destructive_approver() RETURNS trigger AS $$
DECLARE
  approver users%ROWTYPE;
BEGIN
  IF NEW.kind <> 'destructive' OR NEW.approved_by IS NULL THEN
    RETURN NEW;
  END IF;

  SELECT * INTO approver FROM users WHERE id = NEW.approved_by;

  IF approver.id IS NULL OR approver.disabled_at IS NOT NULL THEN
    RAISE EXCEPTION 'destructive approval by unknown or disabled user';
  END IF;

  IF NOT approver.totp_enabled THEN
    RAISE EXCEPTION 'destructive approval requires MFA on the approving account';
  END IF;

  IF NOT has_permission(NEW.approved_by, 'action_jobs', 'approve_destructive', NEW.server_id) THEN
    RAISE EXCEPTION 'approver lacks action_jobs:approve_destructive on server %', NEW.server_id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

COMMIT;
