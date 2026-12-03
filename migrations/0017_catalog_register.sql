-- 0017_catalog_register.sql
-- POST /auth/api/catalog/register: an app tells auth what it serves, at
-- startup (lib/catalogRegister.js).
--
-- Public to the gate, with no group: it is called with no signed-in user, so
-- no role could hold it. The route checks its own token instead: only a
-- catalog token (createCatalogToken, scope catalog:register) gets in, and a
-- sign-in token is refused.

INSERT INTO "apis" (id, name, "apiGroup", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), v.name, '', true, true, '*', now(), now()
FROM (VALUES ('POST /auth/api/catalog/register')) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM "apis" a WHERE a.name = v.name AND a."apiGroup" = '');
