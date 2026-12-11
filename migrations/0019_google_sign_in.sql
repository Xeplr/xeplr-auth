-- 0019_google_sign_in.sql
-- Signing in with Google (AUTH_LOGIN_METHODS google), and the rule behind it:
-- one person, one account, whichever way they come in.
--
-- users.emailProvenOn  when this account last PROVED it holds its email: the
--                      activation link, an accepted invite, a password reset,
--                      or a Google sign-in whose email Google has verified.
--                      Changing the email on the profile clears it. Google
--                      links to an existing account by email only when this
--                      is set, so an address typed onto someone's account
--                      never opens it to the address's real owner.
--
-- userLogins           a way in held outside this database: one row per
--                      (provider, subject). Google: subject = Google's account
--                      id (`sub`), which stays when the person changes their
--                      Gmail address. One per provider per account.

ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "emailProvenOn" timestamp;

-- Accounts activated by their own link or invite proved their email then. An
-- account an admin activated by hand did not (activatedBy = that admin).
UPDATE "users" SET "emailProvenOn" = COALESCE("activatedOn", "recordCreatedDate", now())
WHERE "isActivated" = true AND "emailProvenOn" IS NULL
  AND ("activatedBy" IS NULL OR "activatedBy" = "id");

CREATE TABLE IF NOT EXISTS "userLogins" (
  "id" varchar(25) PRIMARY KEY,
  "userId" varchar(25) NOT NULL REFERENCES "users"("id") ON DELETE CASCADE,
  "provider" varchar(50) NOT NULL,
  "subject" varchar(255) NOT NULL,
  "email" varchar(255),
  "linkedOn" timestamp NOT NULL DEFAULT now(),
  "lastUsedOn" timestamp,
  "isActive" boolean NOT NULL DEFAULT true,
  "recordCreatedDate" timestamp,
  "recordModifiedDate" timestamp
);
CREATE UNIQUE INDEX IF NOT EXISTS "userLogins_provider_subject_unique" ON "userLogins" ("provider", "subject");
CREATE UNIQUE INDEX IF NOT EXISTS "userLogins_user_provider_unique" ON "userLogins" ("userId", "provider");

-- ONE ACCOUNT PER EMAIL. The code has always refused a second one; this holds
-- it in the database too, so two first Google sign-ins at the same moment
-- cannot make two accounts. An install that already has duplicates is not
-- stopped from starting — it is told, and the code's check still applies.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM "users" WHERE "normalizedEmail" IS NOT NULL
    GROUP BY "normalizedEmail" HAVING count(*) > 1
  ) THEN
    RAISE NOTICE 'users: some emails belong to more than one account; unique index not created. Merge or rename the duplicates (SELECT "normalizedEmail" FROM users GROUP BY 1 HAVING count(*) > 1), then create users_normalized_email_unique.';
  ELSE
    CREATE UNIQUE INDEX IF NOT EXISTS "users_normalized_email_unique" ON "users" ("normalizedEmail");
  END IF;
END $$;

-- ROUTES.
--
--   public (how a caller gets a token, so no group):
--     GET    /auth/api/login/google/start      Google's address to send the browser to
--     POST   /auth/api/login/google            { code, state } back from Google → tokens
--   account:* (my own ways in):
--     GET    /auth/api/sign-in-ways            account:view  password? Google? phone?
--     POST   /auth/api/set-password            account:edit  a first password (none yet)
--     DELETE /auth/api/sign-in-ways/:provider  account:edit  unlink Google

INSERT INTO "apis" (id, name, "apiGroup", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, v.grp, v.pub, true, '*', now(), now()
FROM (VALUES
  ('GET /auth/api/login/google/start', '', true),
  ('POST /auth/api/login/google', '', true),
  ('GET /auth/api/sign-in-ways', 'account:view', false),
  ('POST /auth/api/set-password', 'account:edit', false),
  ('DELETE /auth/api/sign-in-ways/:provider', 'account:edit', false)
) AS v(name, grp, pub)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name AND a."apiGroup" = v.grp);

-- WHO GETS THEM: every role that already opens its own profile (auth's
-- default roles AND each app's own — BI's CompanyAdmin, Creator, Viewer —
-- mapped by their own migrations long before these routes existed), as 0015
-- did for the second step.
INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT DISTINCT ON (m."roleId", a.id) encode(gen_random_bytes(12), 'hex'), m."roleId", a.id, true, '*', now(), now()
FROM "apisRolesMapping" m
JOIN "apis" have ON have.id = m."apiId" AND have.name = '/auth/api/profile' AND have."apiGroup" = 'account:view'
CROSS JOIN "apis" a
WHERE m."isActive" = true
  AND a.name IN ('GET /auth/api/sign-in-ways', 'POST /auth/api/set-password', 'DELETE /auth/api/sign-in-ways/:provider')
  AND a."apiGroup" IN ('account:view', 'account:edit')
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" x WHERE x."roleId" = m."roleId" AND x."apiId" = a.id);

-- Auth's base roles by name as well, in case a fresh install's profile
-- mapping is still to come.
INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), r.id, a.id, true, '*', now(), now()
FROM "roles" r CROSS JOIN "apis" a
WHERE r.name IN ('Super Admin', 'Admin', 'Editor', 'Viewer')
  AND a.name IN ('GET /auth/api/sign-in-ways', 'POST /auth/api/set-password', 'DELETE /auth/api/sign-in-ways/:provider')
  AND a."apiGroup" IN ('account:view', 'account:edit')
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" m WHERE m."roleId" = r.id AND m."apiId" = a.id);

-- The UI page Google sends people back to (/auth/google), public like Login.
INSERT INTO "uiPages" (id, name, "uiPagesGroup", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), 'Google Sign In', '', true, true, '*', now(), now()
WHERE NOT EXISTS (SELECT 1 FROM "uiPages" p WHERE p.name = 'Google Sign In' AND p."uiPagesGroup" = '');
