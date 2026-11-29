-- Siaga — 002: users, roles and per-user permissions
--
-- Model:
--   superadmin : all permissions implicitly, plus an exclusive set of
--                capabilities that are NOT grantable to anyone else
--                (create users, grant permissions, rotate agent credentials,
--                 issue enrollment tokens)
--   member     : holds only what is explicitly granted; default is read-only
--
-- Absence of a grant row = denied. There is no "deny" row, so there is no
-- allow/deny precedence puzzle to get wrong.

BEGIN;

-- ---------------------------------------------------------------------------
-- role: owner/operator/viewer -> superadmin/member
-- ---------------------------------------------------------------------------

CREATE TYPE user_role_new AS ENUM ('superadmin','member');

ALTER TABLE users ALTER COLUMN role DROP DEFAULT;
ALTER TABLE users
  ALTER COLUMN role TYPE user_role_new
  USING (CASE role::text WHEN 'owner' THEN 'superadmin' ELSE 'member' END)::user_role_new;

DROP TYPE user_role;
ALTER TYPE user_role_new RENAME TO user_role;
ALTER TABLE users ALTER COLUMN role SET DEFAULT 'member';

-- ---------------------------------------------------------------------------
-- invite flow
-- ---------------------------------------------------------------------------
-- A superadmin never sets another person's password. They create the account,
-- the system issues a single-use invite link, and the invitee sets their own
-- password and enrols TOTP before the account activates.

ALTER TABLE users
  ADD COLUMN invited_by         uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN invite_token_hash  bytea UNIQUE,
  ADD COLUMN invite_expires_at  timestamptz,
  ADD COLUMN activated_at       timestamptz;

ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;  -- null until activation

-- ---------------------------------------------------------------------------
-- permission matrix
-- ---------------------------------------------------------------------------

CREATE TYPE perm_resource AS ENUM (
  'servers',
  'incidents',
  'analyses',
  'reports',
  'knowledge_base',
  'baselines',
  'action_jobs'
);

CREATE TYPE perm_verb AS ENUM (
  'read',
  'create',
  'update',
  'delete',
  'approve_investigative',   -- action_jobs only
  'approve_destructive'      -- action_jobs only
);

CREATE TABLE user_permissions (
  user_id    uuid          NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resource   perm_resource NOT NULL,
  verb       perm_verb     NOT NULL,
  granted_by uuid          REFERENCES users(id) ON DELETE SET NULL,
  granted_at timestamptz   NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, resource, verb),

  -- approval verbs are meaningless outside the action panel
  CONSTRAINT approve_verbs_only_on_action_jobs CHECK (
    verb NOT IN ('approve_investigative','approve_destructive')
    OR resource = 'action_jobs'
  )
);

CREATE INDEX user_permissions_user_idx ON user_permissions (user_id);

-- Default grant set applied at account creation: read everything, change nothing.
CREATE OR REPLACE FUNCTION grant_default_permissions(target uuid, granter uuid)
RETURNS void AS $$
  INSERT INTO user_permissions (user_id, resource, verb, granted_by)
  SELECT target, r, 'read'::perm_verb, granter
  FROM unnest(enum_range(NULL::perm_resource)) AS r
  ON CONFLICT DO NOTHING;
$$ LANGUAGE sql;

-- ---------------------------------------------------------------------------
-- guard: never lose the last superadmin
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION protect_last_superadmin() RETURNS trigger AS $$
DECLARE
  remaining int;
BEGIN
  SELECT count(*) INTO remaining
  FROM users
  WHERE role = 'superadmin'
    AND disabled_at IS NULL
    AND id <> OLD.id;

  IF remaining = 0 THEN
    RAISE EXCEPTION 'cannot remove or demote the last active superadmin';
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER users_protect_last_superadmin
  BEFORE UPDATE OF role, disabled_at OR DELETE ON users
  FOR EACH ROW
  WHEN (OLD.role = 'superadmin')
  EXECUTE FUNCTION protect_last_superadmin();

-- ---------------------------------------------------------------------------
-- destructive approvals: permission + MFA, enforced in the database
-- ---------------------------------------------------------------------------
-- 001 already requires approved_by to be non-null for destructive jobs.
-- This adds the two conditions that actually matter about that person.

CREATE OR REPLACE FUNCTION check_destructive_approver() RETURNS trigger AS $$
DECLARE
  approver users%ROWTYPE;
  has_perm boolean;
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

  IF approver.role <> 'superadmin' THEN
    SELECT EXISTS (
      SELECT 1 FROM user_permissions
      WHERE user_id = NEW.approved_by
        AND resource = 'action_jobs'
        AND verb = 'approve_destructive'
    ) INTO has_perm;

    IF NOT has_perm THEN
      RAISE EXCEPTION 'approver lacks action_jobs:approve_destructive';
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER action_jobs_check_destructive_approver
  BEFORE INSERT OR UPDATE OF approved_by, kind ON action_jobs
  FOR EACH ROW EXECUTE FUNCTION check_destructive_approver();

COMMIT;

-- ---------------------------------------------------------------------------
-- Superadmin-exclusive capabilities (NOT in the matrix above, by design):
--
--   users.create / users.update / users.disable
--   permissions.grant / permissions.revoke
--   servers.enroll          (issue enrollment tokens)
--   credentials.rotate      (rotate agent HMAC secrets)
--
-- These are checked by role in backend/app/api/deps.py::require_superadmin.
-- They are deliberately absent from perm_resource so that no grant row can
-- ever confer them. A member who could grant permissions could grant itself
-- anything.
-- ---------------------------------------------------------------------------
