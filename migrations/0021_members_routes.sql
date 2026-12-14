-- 0021_members_routes.sql
-- People in a company (lib/members.js): an admin adds someone by email —
-- invited when they have no account — to the company and its workspaces,
-- with the roles they hold in each; sees where they belong; takes them out.
--
--   POST   /auth/api/admin/members            users:edit
--   GET    /auth/api/admin/members/:userId    users:view
--   DELETE /auth/api/admin/members/:userId    users:edit
--
-- Mapped as 0014: to Super Admin and Admin. An app's own admin role
-- (CompanyAdmin) is mapped in the app's migrations-auth/.

INSERT INTO "apis" (id, name, "apiGroup", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, v.grp, false, true, '*', now(), now()
FROM (VALUES
  ('POST /auth/api/admin/members', 'users:edit'),
  ('GET /auth/api/admin/members/:userId', 'users:view'),
  ('DELETE /auth/api/admin/members/:userId', 'users:edit')
) AS v(name, grp)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name AND a."apiGroup" = v.grp);

INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), r.id, a.id, true, '*', now(), now()
FROM "roles" r CROSS JOIN "apis" a
WHERE r.name IN ('Super Admin', 'Admin')
  AND a.name IN ('POST /auth/api/admin/members', 'GET /auth/api/admin/members/:userId', 'DELETE /auth/api/admin/members/:userId')
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" m WHERE m."roleId" = r.id AND m."apiId" = a.id);
