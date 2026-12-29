# @xeplr/auth — map

The auth service: users, sign-up/activation/invite, password + code + Google sign-in + second step, company SSO (a company's system by key), JWT access
tokens with Redis sessions, the access catalog (`apis`, `menus`, `uiPages`, `uiElements` + role mappings,
licence modules, system scope, company/workspace roles) and `GET /verify`, which every other app's gate
(`@xeplr/base-apis` `remoteAuth`) calls per request. Runs standalone (`xeplr-auth-server` → `boot()`) or
in-process (`init()` + routers, or `attach()` for models). Used by BI, suite workflow, workflow-api/engine,
monitor, x-doit, the CLI app template. UI is `@xeplr/ui-account`.

## Where things are
- `index.js` — `init()`, `start()` (createApp with `auth: false`, mounts `/auth/api` + `/auth/api/admin`), `boot()` (env-driven: redis probe → `sqlMigrator.up` with `migrationsFor('auth')` → `clearAllAccess()` when any ran → email → `signInSteps.checkSettings()` → `start()` → `banner()`), `attach()` (unbound conn + `model()` + `internalTokenFor()`), `requiredEnv`
- `lib/authRouter.js` → `createAuthRouter()` — public: register, resend-activation, activate, invite-preview/accept, login (+ `/login/code*`, `/login/second-step/*`, `/login/google/start`, `/login/google`), sign-in-options, forgot/reset-password, refresh, logout. Gated by `signedInAndAllowed` (= authMiddleware + accessGate): me, profile, avatar, change-password, sign-in-ways, set-password, phone OTP, two-factor, sse-ticket. `/verify` (authMiddleware only); `/catalog/register` (catalog token only → `lib/catalogRegister.js`)
- `lib/adminRouter.js` → `createAdminRouter()` — `authMiddleware` → `systemScopeGuard()` → `accessGate()` on all; users, roles, access-items, user-role, access-role, module-role/states, `master/*` CRUD, menu-items, `master/apis/scope`; `requireSuperAdmin()`, `refuseSystemRole()`
- `lib/authMiddleware.js` (token → `req.user`, sliding refresh) + `lib/tokenDecision.js → decide()` (pure)
- `lib/authHelper.js` — JWT sign/verify, bcrypt, ids; `lib/sessionService.js` — Redis sessions (create/rotate/slide/evict/destroy); `lib/redisPrefix.js` — `REDIS_PREFIX` required, shared default refused
- `lib/accessService.js` — `getUserAccess()` (the access object, Redis-cached 5 min), `requestApiState()` (via `lib/apiMatch.js → matchApi()`), `userApiState()`, `tenantRoleIdsOf()`, `clearUserAccess()/clearAllAccess()`
- `lib/accessMiddleware.js` — `accessGate()` (auth's own routes), `accessMiddleware()` (in-process apps), `requireRole()`
- `lib/catalogRegister.js` — `checkCatalog()` (pure: groups `a:b` or deeper, methods, paths, every route has a declared group or is public), `registerCatalog(knex, catalog)` (insert-only; a route's optional `label` = the label row guarding it today → its new row copies that row's roles; else the roles already holding its group — state + company kept — plus Super Admin, and the group's system scope; advisory lock so processes take turns)
- `lib/catalogCheck.js` — for apps' tests: `recordRoutes(express)`, `listRoutes(app)`, `buildCatalog({ connectionName, dirs })`, `loadCatalog(knex)`, `findGaps({ routes, catalog, publicPaths })`
- `lib/systemScope.js` — `isSuperAdmin()`, `systemScopeGuard()` (`apis.scope = 'system'`)
- `lib/mtMembershipMiddleware.js` — `readTenants()` (`x-verify-tenant` JSON), `refusedTenant()` (a `'*'` value opens a level: needs its own `'*'` grant at that level AND a real granted id at another, or every registered level `'*'` — `everyLevelOpen()`), `tenantsOfRequest()`; `lib/tenant.js` — `AUTH_TENANT_HEADER` → company a role is created in
- `lib/authService.js` — register, activate, invite, login, forgot/reset, phone OTP, activation link building (`linkFor()`), `configureWorkflowResume()`; ways in held outside: `signInWithLogin()` (→ `signInTarget()` → `linkByEmail()`), `signInWays()`, `setPassword()`, `unlinkLogin()`
- `lib/google.js` — Google's OpenID Connect protocol only: `start()` (state + PKCE + nonce in Redis), `finish()` (GETDEL state, code → ID token, verify with Google's keys), `returnUrl()` (origin of the activation link + `/auth/google`), `missing()`, `useEndpoints()` (tests' stand-in)
- `lib/sso.js` — company SSO model: keys (`makeKey`/`revokeKey`/`readKey`, SHA-256, 2 live), `register` (link only a member: ACCOUNT_ELSEWHERE), `getUser`, `giveRole`/`takeRole` (`ensureMembership` on userTenantsMapping, stamped mtId1), `signOutEverywhere`, `signIn` (ticket in Redis 60 s) / `redeem` (GETDEL → `afterFirstStep`), `forCompany()` hooks + `mapRequest()` (drops mtId1/companyId), `checkTenancy()`, `recordCall`/`listCalls`
- `lib/ssoRouter.js` — `/auth/api/sso/*` for the company's system: `withKey(operation, run)` = key → mapRequest → run → answer, recorded on `finish`; `/sso/redeem` lives in authRouter (uses `sendStepError`); key admin routes `/sso/keys`, `/sso/calls` in adminRouter (`ssoCompany()` → reachOf)
- `lib/signInSteps.js` — `AUTH_LOGIN_METHODS` / `AUTH_2FA*` settings, emailed/SMS codes, authenticator, trusted devices
- `lib/approval.js` — sign-up approval (a waitlist, `AUTH_SIGNUP_APPROVAL`): `stateForSignUp()` (register + Google's new account), `heldState()` (cached as `access:user:<id>:approval`, read first in `accessService.requestApiState` and `getUserAccess`), `isSelfRequest()` (`SELF`: the person's own account), `refusalFor()` (`AWAITING_APPROVAL`/`ACCESS_DECLINED`), `summaryOf()` (`/me` + sign-in `approval`), `requested()` (at activation: `AUTH_SIGNUP_APPROVAL_NOTIFY` + hook), `list`/`approve` (emailed)/`decline`; routes `/admin/access-requests*` (Super Admin, system, 0022)
- `lib/menuService.js` (menu key/label/order), `lib/licence.js` (`use()`, `modulesFor()`, `allows()`), `lib/userRoles.js` (`grantRoles()`, `AUTH_REGISTER_ROLES`), `lib/hooks.js` (`on/fire`), `lib/ticketService.js` (SSE tickets, GETDEL), `lib/internalToken.js` (server-made tokens, library only; `createCatalogToken()` = no user, scope `catalog:register`, refused by authMiddleware), `lib/seed.js`
- `models/` — Objection models for every table (`UserLogin` = `userLogins`); `migrations/0001…0022_*.sql` (README → Migrations lists each); `bin/migrate.js` (`xeplr-auth-migrate up|status`), `bin/server.js`
- `_archived-js-migrations/`, `tests/` — old; not shipped / not run

## Flow
Auth's own routes: `accessGate` tenants = `x-verify-tenant` → MT headers → `AUTH_TENANT_HEADER` company (`companyTenants`), so a company-held role counts.
App request → base-apis gate → `GET /auth/api/verify` → `authMiddleware` → `refusedTenant()` (if `x-verify-tenant`) → `requestApiState(method, path)` → `matchApi()` over catalog names → `userApiState()` (licence → public → role mappings, incl. tenant roles) → 200 `{ user, access, state, tenant }` or 403 `DISABLED|HIDDEN|UNLICENSED|NOT_A_MEMBER`.

## To change X, edit Y
- New auth route → `lib/authRouter.js` / `lib/adminRouter.js` AND a NEW `migrations/00NN_*.sql` with its `apis` row, group and role mappings (idempotent `WHERE NOT EXISTS`) — same change; see `0012`/`0014` for the pattern
- What an app may register / how → `lib/catalogRegister.js` (rows) + the route in `lib/authRouter.js` (token)
- What `/me` / `/verify` return → `accessService.getUserAccess()`
- How a request maps to a catalog row → `lib/apiMatch.js` (`:params`; a last `*` = the rest of the path, any depth)
- Token lifetime / sliding → `lib/tokenDecision.js`, `lib/sessionService.js`
- Sign-in methods / 2FA → `lib/signInSteps.js`; emails + links → `lib/authService.js`
- Who waits for approval, what they may still reach, the approval mail → `lib/approval.js` (a new way to make an account by itself → `approvalState: approval.stateForSignUp()` + `approval.requested()`)
- Which account an outside sign-in opens (link / make / refuse) → `authService.linkByEmail()`; Google's checks → `lib/google.js` `finish()`
- What a company key may do → `lib/sso.js` (one function per operation); a new operation → `lib/ssoRouter.js` `withKey()` + its `apis` row in a NEW migration
- New required env → `requiredEnv` in `index.js` + README → Environment
- Table change → NEW migration (never edit an applied one; `status` reports edited files)

## Rules and traps
- `userTenantsMapping`: one row PER ROLE a person holds in a company/workspace, or one bare row (no role) — several per person (0018). Count people with DISTINCT userId; membership = any active row.
- Paths match like Express: case-insensitive, trailing slash optional, `//` = `/` (`apiMatch.js` `cleanPath()` + `fit()`, `systemScope.js` `isSystemRequest()`). Never compare a request path to a row exactly — `/Reports/save/` reaches the handler and, matching no row, would be enabled.
- Fails OPEN: a request matching no catalog row, a row with `isPublic`, or a row with NO role mappings is `enabled` for everyone (`requestApiState()`, `apiStateFor()`). A missing row or mapping produces no error — so every app keeps a test on `lib/catalogCheck.js` (`recordRoutes` → `listRoutes` → `buildCatalog` → `findGaps`) that fails on a route with no row, no group or no role besides Super Admin. `AUTH_ROUTES` (`accessService.routesMode`, checked at boot) changes that: `report` logs each gap once (`gapState`), `closed` refuses it as `not_in_catalog` / `not_mapped` (403 `NOT_IN_CATALOG` / `NOT_MAPPED`; base-apis 3.3.4 knows both codes). `closed` by default is planned for 2.0.
- Workspace rule: every non-public API needs a group and a role besides Super Admin; Super Admin + CompanyAdmin get everything.
- Admin routes act on install-wide rows (catalog, role mappings, accounts). Anyone but the Super Admin (multi-tenant) is held to the company in `AUTH_TENANT_HEADER` by `adminRouter.js` `reachOf()`: member + route held IN that company, checked in the handler (the gate's company comes from `x-verify-tenant`, which the caller sends). Users = members; roles given on `userTenantsMapping`; grants only for the company's own roles; catalog edits Super Admin only. A new admin route that writes MUST call `reachOf`/`installWideOnly`/`refuseOtherRolesGrants` (`test/companyAdminScope.test.js`).
- Migration ledger is keyed by filename across all `XEPLR_AUTH_MIGRATIONS` dirs — app files must have distinct names. `${VAR}` in SQL is substituted from env.
- Sign-up approval is checked BEFORE the catalog in `requestApiState` (a route with no row is open to everyone else). Never clear `access:*` to reset it: sessions' token keys start with `access:` too — `clearUserAccess(id)`.
- `REDIS_PREFIX` is required and must not be the shared `xeplr:`; `boot()` refuses to start without Redis.
- Access is cached in Redis (5 min user, 10 min rules): after changing mappings call `clearUserAccess()`/`clearAllAccess()`. `boot()` does it after running migrations (Redis outlives a restart).
- `/auth/api/admin` role routes keep `requireSuperAdmin` as a second line even though `systemScopeGuard` covers them.
- `AUTH_DB_NAME` falls back to `'auth'` in `init()`/`boot()`/`attach()` (it is in `requiredEnv`, so `checkEnv` catches it if spread).
- `attach()` uses `bind: false`; don't bind auth models globally in a host app.
- `User.query()` hides `isActive = false` rows (BaseModel): to refuse a deactivated account as one, look it up with raw knex (`authService.anyUser()`).
- Company SSO: the company is the KEY's (`readKey`), never the body's; linking an existing account needs it to be a member already (else a key takes over anyone by email). Auth cannot tell a workspace's company — `checkTenancy` is the app's.
- Every way an account becomes activated grants the `AUTH_REGISTER_ROLES` roles: activation link, admin activate (`markActivated`), invite accept, a reset of a never-activated account, Google linking an unactivated one; `members.add` repairs an account in use with none. An invite's own roles are company/workspace roles and do not open `/me` before a company is picked (`AUTH_ROUTES=closed`). A new activation path must grant them too.
- `users.emailProvenOn`: set by activation link, invite accept, reset, Google; cleared by a profile email change; NOT set by admin activate. An outside sign-in links to an existing account by email only when it is set. A new path that proves or changes an email must keep this.

## Test
- `npm test` (`node --test test/*.test.js`). Most files need local Postgres (via `pg` defaults / `PG*` env — the current OS user on localhost works) and Redis on localhost:6379; each creates and drops its own database and skips when either is missing. `signInSteps`/`signUpFlow` run real SMTP/SMS listeners in-process. `tokenDecision`, `redisPrefix` need nothing. `googleSignIn` stands in a local server for Google's token + keys endpoints (`google.useEndpoints`); `companySso` runs two companies with real tokens; `authRoutesAccess` loads every migration and fails on a route with no catalog row. `tests/` is not run.
