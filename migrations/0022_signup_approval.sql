-- 0022_signup_approval.sql
-- SIGN-UP APPROVAL (a waitlist) — lib/approval.js. With AUTH_SIGNUP_APPROVAL
-- on, an account that signs itself up (register, or Google with no account
-- yet) is made `approvalState = 'pending'`: it activates and signs in as
-- before, but every request it makes to an app is refused with
-- AWAITING_APPROVAL until the Super Admin approves it. Declined →
-- ACCESS_DECLINED. Accounts an admin made (invites, a company's own sign-in
-- system) and every account that exists before this migration stay NULL,
-- which means approved: nobody already in is shut out.
--
--   GET  /auth/api/admin/access-requests                    system
--   POST /auth/api/admin/access-requests/:userId/approve    system
--   POST /auth/api/admin/access-requests/:userId/decline    system
--
-- System scope, locked (0010): Super Admin only, never granted to a role —
-- approving a sign-up opens the whole install to that person.
--
-- Idempotent.

ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "approvalState" varchar(20);
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "approvalRequestedOn" timestamp;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "approvalDecidedOn" timestamp;
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "approvalDecidedBy" varchar(25);
ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "approvalNote" varchar(500);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_approval_state') THEN
    ALTER TABLE "users" ADD CONSTRAINT "users_approval_state"
      CHECK ("approvalState" IS NULL OR "approvalState" IN ('pending', 'approved', 'declined'));
  END IF;
END $$;

-- The Super Admin's list of requests, newest first, without reading every user.
CREATE INDEX IF NOT EXISTS "users_approval_waiting"
  ON "users" ("approvalState", "approvalRequestedOn") WHERE "approvalState" IS NOT NULL;

INSERT INTO "apis" (id, name, "apiGroup", "isPublic", "isActive", scope, "scopeLocked", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, 'users:approve', false, true, 'system', true, '*', now(), now()
FROM (VALUES
  ('GET /auth/api/admin/access-requests'),
  ('POST /auth/api/admin/access-requests/:userId/approve'),
  ('POST /auth/api/admin/access-requests/:userId/decline')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name);

INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), r.id, a.id, true, '*', now(), now()
FROM "roles" r CROSS JOIN "apis" a
WHERE r.name = 'Super Admin'
  AND a.name IN ('GET /auth/api/admin/access-requests',
                 'POST /auth/api/admin/access-requests/:userId/approve',
                 'POST /auth/api/admin/access-requests/:userId/decline')
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" m WHERE m."roleId" = r.id AND m."apiId" = a.id);
