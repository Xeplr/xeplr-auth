-- 0018_several_company_roles.sql
-- A PERSON MAY HOLD SEVERAL ROLES IN ONE COMPANY (decided 2026-12-09).
--
-- A role given in a company (or workspace) sits on a userTenantsMapping row:
-- user, level, the company's id, roleId. 0005 allowed ONE row per user and
-- company, so one role there. But roles are also the groups people share with
-- and write data rules for, and one person belongs to several. Now:
--
--   one row per role a person holds there   (roleId set: unique per role)
--   or one bare row: a member with no role  (roleId null: one such row)
--
-- Membership is "any active row". Taking away a person's last role keeps
-- them a member (the row's roleId becomes null) — adminRouter.js
-- companyUserRole. Readers that count people count DISTINCT users.
--
-- Idempotent: the old constraint is dropped by its columns, whatever it is
-- called; the indexes are IF NOT EXISTS.

DO $$
DECLARE c record;
BEGIN
  FOR c IN
    SELECT con.conname
    FROM pg_constraint con
    JOIN pg_class t ON t.oid = con.conrelid
    WHERE t.relname = 'userTenantsMapping' AND con.contype = 'u'
      AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text)
           FROM unnest(con.conkey) k JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k)
          = ARRAY['level', 'userId', 'value']
  LOOP
    EXECUTE format('ALTER TABLE "userTenantsMapping" DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS "userTenantsMapping_one_row_per_role"
  ON "userTenantsMapping" ("userId", "level", "value", "roleId") WHERE "roleId" IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS "userTenantsMapping_one_bare_row"
  ON "userTenantsMapping" ("userId", "level", "value") WHERE "roleId" IS NULL;
