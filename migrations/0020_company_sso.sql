-- 0020_company_sso.sql
-- Company SSO: a company's own system manages its people over an API, with a
-- key that belongs to that company (lib/sso.js, lib/ssoRouter.js).
--
-- ssoKeys    a company's keys. Only a SHA-256 hash is kept; the key itself is
--            shown once, when made. `companyId` is the mtId1 every call made
--            with the key is held to — never taken from the request. Two live
--            keys per company at most, so one can be swapped for the next
--            without a gap.
-- ssoCalls   every call made with a key: which key, which operation, which
--            person, the answer. The admin screen shows the latest.
--
-- A person made or linked by a company's system has a userLogins row with
-- provider 'sso:<companyId>' and subject = that system's own id for them.

CREATE TABLE IF NOT EXISTS "ssoKeys" (
  "id" varchar(25) PRIMARY KEY,
  "companyId" varchar(255) NOT NULL,
  "name" varchar(255) NOT NULL,
  "keyHash" varchar(64) NOT NULL,
  "keyPrefix" varchar(20) NOT NULL,
  "lastUsedOn" timestamp,
  "revokedOn" timestamp,
  "revokedBy" varchar(25),
  "isActive" boolean NOT NULL DEFAULT true,
  "recordCreatedDate" timestamp,
  "recordModifiedDate" timestamp,
  "recordCreatedBy" varchar(25),
  "recordModifiedBy" varchar(25)
);
CREATE UNIQUE INDEX IF NOT EXISTS "ssoKeys_hash_unique" ON "ssoKeys" ("keyHash");
CREATE INDEX IF NOT EXISTS "ssoKeys_company_index" ON "ssoKeys" ("companyId");

CREATE TABLE IF NOT EXISTS "ssoCalls" (
  "id" varchar(25) PRIMARY KEY,
  "keyId" varchar(25),
  "companyId" varchar(255),
  "operation" varchar(50) NOT NULL,
  "externalId" varchar(255),
  "userId" varchar(25),
  "status" integer NOT NULL,
  "code" varchar(50),
  "at" timestamp NOT NULL DEFAULT now(),
  "isActive" boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS "ssoCalls_company_at_index" ON "ssoCalls" ("companyId", "at" DESC);

-- ROUTES.
--
--   the company's system (the company key in x-xeplr-sso-key, no person's
--   token — so public in the catalog; the key is checked in the handler):
--     POST   /auth/api/sso/users                          register (or link) a person
--     GET    /auth/api/sso/users/:externalId              the person, their memberships and roles here
--     POST   /auth/api/sso/users/:externalId/roles        give a role
--     DELETE /auth/api/sso/users/:externalId/roles/:role  take one away
--     POST   /auth/api/sso/users/:externalId/sign-out     end every session
--     POST   /auth/api/sso/sign-in                        a one-time sign-in ticket
--   the browser (public, like /login):
--     POST   /auth/api/sso/redeem                         the ticket → tokens
--   sso:manage (the company's admin: keys and the calls made with them):
--     GET    /auth/api/admin/sso/keys
--     POST   /auth/api/admin/sso/keys
--     DELETE /auth/api/admin/sso/keys/:id
--     GET    /auth/api/admin/sso/calls

INSERT INTO "apis" (id, name, "apiGroup", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, v.grp, v.pub, true, '*', now(), now()
FROM (VALUES
  ('POST /auth/api/sso/users', '', true),
  ('GET /auth/api/sso/users/:externalId', '', true),
  ('POST /auth/api/sso/users/:externalId/roles', '', true),
  ('DELETE /auth/api/sso/users/:externalId/roles/:role', '', true),
  ('POST /auth/api/sso/users/:externalId/sign-out', '', true),
  ('POST /auth/api/sso/sign-in', '', true),
  ('POST /auth/api/sso/redeem', '', true),
  ('GET /auth/api/admin/sso/keys', 'sso:manage', false),
  ('POST /auth/api/admin/sso/keys', 'sso:manage', false),
  ('DELETE /auth/api/admin/sso/keys/:id', 'sso:manage', false),
  ('GET /auth/api/admin/sso/calls', 'sso:manage', false)
) AS v(name, grp, pub)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name AND a."apiGroup" = v.grp);

-- WHO MANAGES KEYS: every role that can already activate a person by hand
-- (users:edit) — auth's Admin, and each app's company admin role (BI's
-- CompanyAdmin) without a migration in the app — plus Super Admin and Admin
-- by name for a fresh install. A company's admin acts only in their own
-- company (adminRouter reachOf).
INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT DISTINCT ON (m."roleId", a.id) encode(gen_random_bytes(12), 'hex'), m."roleId", a.id, true, '*', now(), now()
FROM "apisRolesMapping" m
JOIN "apis" have ON have.id = m."apiId" AND have.name = 'POST /auth/api/admin/users/:id/activate' AND have."apiGroup" = 'users:edit'
CROSS JOIN "apis" a
WHERE m."isActive" = true
  AND a."apiGroup" = 'sso:manage'
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" x WHERE x."roleId" = m."roleId" AND x."apiId" = a.id);

INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), r.id, a.id, true, '*', now(), now()
FROM "roles" r CROSS JOIN "apis" a
WHERE r.name IN ('Super Admin', 'Admin')
  AND a."apiGroup" = 'sso:manage'
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" m WHERE m."roleId" = r.id AND m."apiId" = a.id);
