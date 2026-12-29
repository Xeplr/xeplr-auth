-- 0023_sso_companies.sql
-- Company SSO is switched on per company, by the Super Admin, and each
-- company may be linked to its own code — a provider the host app registers
-- by name (lib/sso.js provider()).
--
-- ssoCompanies   one row per company the Super Admin has decided about.
--                enabled  — off (or no row): its keys are refused, no key can
--                           be made, and nobody signs in through it; people
--                           fall back to email + forgot password.
--                provider — the name of the code written for this company
--                           (null: the common steps alone). A name, not the
--                           company id, because the id is made on each server:
--                           the same client has a different one on dev and on
--                           production.
--
-- A company that already has a live key keeps working: it is switched on here.

CREATE TABLE IF NOT EXISTS "ssoCompanies" (
  "companyId" varchar(255) PRIMARY KEY,
  "enabled" boolean NOT NULL DEFAULT false,
  "provider" varchar(40),
  "recordCreatedDate" timestamp,
  "recordModifiedDate" timestamp,
  "recordCreatedBy" varchar(25),
  "recordModifiedBy" varchar(25)
);

INSERT INTO "ssoCompanies" ("companyId", "enabled", "recordCreatedDate", "recordModifiedDate")
SELECT DISTINCT k."companyId", true, now(), now()
FROM "ssoKeys" k
WHERE k."isActive" = true AND k."revokedOn" IS NULL
  AND NOT EXISTS (SELECT 1 FROM "ssoCompanies" c WHERE c."companyId" = k."companyId");

-- ROUTES.
--
--   the company's system (its key, no person's token — public in the
--   catalog; the key is checked in the handler):
--     DELETE /auth/api/sso/users/:externalId   take the person out of the company
--     GET    /auth/api/sso/roles               the roles this company can give
--     *      /auth/api/sso/own/*               routes the company's own code adds
--   the Super Admin (system):
--     GET    /auth/api/admin/sso/companies             every company's switch + the providers loaded
--     PUT    /auth/api/admin/sso/companies/:companyId  { enabled, provider }

INSERT INTO "apis" (id, name, "apiGroup", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, '', true, true, '*', now(), now()
FROM (VALUES
  ('DELETE /auth/api/sso/users/:externalId'),
  ('GET /auth/api/sso/roles'),
  ('GET /auth/api/sso/own/*'),
  ('POST /auth/api/sso/own/*'),
  ('PUT /auth/api/sso/own/*'),
  ('DELETE /auth/api/sso/own/*')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name AND a."apiGroup" = '');

INSERT INTO "apis" (id, name, "apiGroup", "isPublic", "isActive", scope, "scopeLocked", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, 'sso:switch', false, true, 'system', true, '*', now(), now()
FROM (VALUES
  ('GET /auth/api/admin/sso/companies'),
  ('PUT /auth/api/admin/sso/companies/:companyId')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name AND a."apiGroup" = 'sso:switch');

INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), r.id, a.id, true, '*', now(), now()
FROM "roles" r CROSS JOIN "apis" a
WHERE r.name = 'Super Admin'
  AND a."apiGroup" = 'sso:switch'
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" m WHERE m."roleId" = r.id AND m."apiId" = a.id);
