-- 0016_catalog_complete.sql
-- Every auth route has a row, and every row a role — before the gate starts
-- refusing what has neither (NOT_IN_CATALOG / NOT_MAPPED). Found by
-- test/catalogComplete.test.js, which lists the real routers.
--
--   /auth/api/admin/menu-items (GET, POST, add, remove)
--       shipped with no row: open to anyone signed in at the gate, held back
--       only by requireSuperAdmin in the route. System scope, Super Admin only.
--
--   The system rows from 0010 (POST master/roles, master/roles/copy,
--   master/apis/scope) were mapped to NO role, which used to mean "open":
--   Super Admin reached them only through that. Mapped to Super Admin now,
--   and every other system row the same way, so a closed gate keeps them his.

INSERT INTO "apis" (id, name, "apiGroup", "scope", "scopeLocked", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, v.grp, 'system', true, false, true, '*', now(), now()
FROM (VALUES
  ('GET /auth/api/admin/menu-items', 'menus:view'),
  ('POST /auth/api/admin/menu-items', 'menus:edit'),
  ('POST /auth/api/admin/menu-items/add', 'menus:edit'),
  ('POST /auth/api/admin/menu-items/remove', 'menus:edit')
) AS v(name, grp)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name AND a."apiGroup" = v.grp);

INSERT INTO "apisRolesMapping" (id, "roleId", "apiId", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), r.id, a.id, true, '*', now(), now()
FROM "roles" r CROSS JOIN "apis" a
WHERE r.name = 'Super Admin'
  AND a.scope = 'system'
  AND NOT EXISTS (SELECT 1 FROM "apisRolesMapping" m WHERE m."roleId" = r.id AND m."apiId" = a.id);
