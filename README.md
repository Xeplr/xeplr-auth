# @xeplr/auth

**The sign-in service for xeplr apps.** Register, activate, log in, forgot / reset password, invites, and sessions made of a short-lived access token plus a refresh token — kept in Redis, with an optional sliding refresh that hands back a new token in the `X-New-Token` response header. It also owns the RBAC catalog — `roles`, `apis`, `uiPages`, `uiElements` and `menus`, each mapped to roles and each (except elements) with an `isPublic` flag — and records multi-tenant membership in `userTenantsMapping`, which `mtMembershipMiddleware` enforces. Data lives in PostgreSQL; sessions and the access cache live in Redis.

```
POST /auth/api/login   { email, password }
→ { accessToken, refreshToken, user, access: { roles, pages, apis, menus, menuItems, elements } }
```

## Install

```sh
npm i @xeplr/auth
```

Peer: `express ^4 || ^5`. Needs PostgreSQL (migration `0001` runs `CREATE EXTENSION pgcrypto`) and Redis.

> **`REDIS_PREFIX` is required.** Set one of your own, e.g. `REDIS_PREFIX=myapp:`. It may not be unset, and may not be the shared default `xeplr:` — [why](#redis_prefix-is-required). Apps upgrading from an earlier version must add it, or the service will not start.

## Two ways to run it

### As its own service: `xeplr-auth-server`

```json
"start-auth": "dotenv -e development.env -- xeplr-auth-server"
```

`bin/server.js` calls `boot()`. It reads `process.env` only and loads no `.env` file — the launcher provides the environment. `boot()`:

1. checks `REDIS_PREFIX` ([refuses](#redis_prefix-is-required) if missing or `xeplr:`);
2. checks Redis is reachable ([refuses](#startup) if not);
3. runs auth's own migrations, then the directories in `XEPLR_AUTH_MIGRATIONS`;
4. configures email from env and checks it can send (never fatal);
5. starts Express on `AUTH_PORT` (default `19001`) with `/auth/api` and `/auth/api/admin` mounted;
6. prints a [banner](#startup) of the effective configuration.

When run under a parent process (`process.send` exists), it sends `{ status: 'ready' }` once listening.

To register [hooks](#hooks), write your own boot file — hooks only fire in the process that does the work:

```js
var auth = require('@xeplr/auth')
auth.hooks.on('user', 'create', async function(userId) { /* … */ })
auth.boot()
```

### In your own process

```js
var auth = require('@xeplr/auth')

await auth.init({
  database: 'myapp_auth',                                  // or AUTH_DB_NAME, default 'auth'
  connection: process.env.XEPLR_DB_CONNECTION,             // encrypted string, or { host, port, user, password }
  jwt: { secret: process.env.AUTH_JWT_SECRET, accessTokenExpiresIn: '15m' },
  email: { provider: 'smtp', smtp: { /* … */ } }           // optional
})

app.use('/auth/api', auth.router({ resetBaseUrl: 'https://app.example.com' }))
app.use('/auth/api/admin', auth.adminRouter())
```

`init()` checks `REDIS_PREFIX` but does **not** check Redis, run migrations, or print the banner — run [`xeplr-auth-migrate`](#migrations) yourself. It binds the auth models as the **process-wide** default connection; a process with its own database should use `attach()` instead, which opens a secondary connection. Pass `jwt.accessTokenExpiresIn` to match `AUTH_ACCESS_TOKEN_TTL_MINUTES` — without `jwt` the token lifetime is `15m` while the session entry in Redis follows the env value.

To act on auth tables from another service (invite a user, assign roles) while auth itself runs standalone:

```js
var auth = require('@xeplr/auth').attach()           // AUTH_DB_NAME + the connection env
await auth.ready()
await auth.model('UserRolesMapping').query().insert({ /* … */ })
await auth.service.invite({ email, name, invitedBy, inviterName, appName })  // → { id, isNew, isActivated, resent? } — not yet activated: the invite goes again
```

## Exports

| export | |
|---|---|
| `boot()` | the standalone service, env-driven, as above; resolves to the `http.Server` |
| `start(config)` | `init(config)` + Express on `config.port` with both routers; no Redis check, no migrations, no banner |
| `init(config)` | connect and bind the models, configure JWT and email; checks `REDIS_PREFIX` |
| `attach()` | secondary connection to the auth database from another process: `{ ready, conn, model(name), service, internalTokenFor(userId, { ttl }) }` |
| `createInternalToken(user, { ttl })` | an [internal token](#internal-tokens): the server calling its own API as `user` (`{ id, email, name, roles }`) |
| `createCatalogToken(app, { ttl })` | a token for [`POST /catalog/register`](#an-app-registers-what-it-serves) only: acts as no user, opens nothing else |
| `router(options)` | the `/auth/api` router; `options.resetBaseUrl` sets where reset links point |
| `adminRouter()` | the `/auth/api/admin` router |
| `authMiddleware` | Bearer token check against the Redis session; sets `req.user`; slides within tolerance. An [internal token](#internal-tokens) is served as the user it acts as |
| `accessMiddleware(options)` | per-API RBAC from the `apis` catalog — see [Access checks](#access-checks) |
| `requireRole(...names)` | 403 unless `req.user.roles` holds one of the names; use after `authMiddleware` |
| `mtMembershipMiddleware(options)` | 403 when a tenant header names a value the caller has no membership for |
| `authService` | `register`, `activate`, `invite`, `previewInvite`, `acceptInvite`, `login`, `forgotPassword`, `resetPassword`, profile, phone OTP, `changePassword`, `configureActivation`, `configureEmail` |
| `signInSteps` | [other ways in](#other-ways-in-a-code-and-the-second-step): `settings`, `checkSettings`, `signInOptions`, `requestSignInCode`, `verifySignInCode`, `afterFirstStep`, `sendSecondStepCode`, `verifySecondStep`, `twoFactorStatus`, `startAuthenticator`, `confirmAuthenticator`, `chooseMethod`, `resetTwoFactor(userId, adminId)`, `cleanPhone`, `findByVerifiedPhone` |
| `catalogCheck` | `recordRoutes`, `listRoutes`, `buildCatalog`, `loadCatalog`, `findGaps` — [is every route in the catalog?](#is-every-route-in-the-catalog) |
| `accessService` | `getUserAccess`, `userApiState`, `userHasApiAccess`, `apiStateFor`, `ACCESS_STATES`, `getApiRule`, `getPublicItems`, `clearUserAccess`, `clearAccessRules`, `clearAllAccess` |
| `sessionService` | `createSession`, `getSession`, `validateAccessToken`, `slideAccessToken`, `rotateSession`, `destroySession`, `destroyAllUserSessions` |
| `ticketService` | `issueTicket`, `consumeTicket` — single-use 30-second tickets for SSE / WebSocket |
| `authHelper` | `configure`, `hashPassword`, `comparePassword`, `generateAccessToken`, `verifyToken`, `decodeVerified`, `generateId`, … |
| `hooks` | `on(identifier, event, fn)`, `fire`, `setHooksEnabled` |
| `sso` | [company SSO](#company-sso): `forCompany(companyId, { mapRequest, mapUser, beforeRegister, afterSignIn })` — a company's own code; `checkTenancy(fn)` — the app's workspace check; `forget(companyId?)` |
| `licence` | `use({ modulesFor })`: which sold modules a user may use — see [Licensed modules](#licensed-modules) |
| `seedSuperAdmin(knex, { email, password, name? })` | insert-if-absent super admin user + role mapping, for apps seeding from JS |
| `configureWorkflowResume(fn)` | hand in `@xeplr-workflow/api`'s `resumeByKey`; activation with a `workflowKey` then resumes that workflow (best-effort) |
| `requiredEnv` | the env names this package needs, for an app's `env.required.js`; `requiredEnv.activationLinkVar` names the activation-link variable in use |
| `models` | Objection models: `User`, `Role`, `Api`, `UiPage`, `UiElement`, `Menu`, the five `*RolesMapping`, `UserTenantsMapping`, `UserLogin` |

## Environment

### Required

Everything in `requiredEnv`, plus a connection. `requiredEnv` includes the sign-up settings — `AUTH_REGISTER_ROLES`, `AUTH_ACTIVATION_URL` and `AUTH_RESET_URL` — so an app that spreads it into its `env.required.js` refuses to start (and `check-env` fails) without them: the sign-in service would run, but nobody new could get in. The two link settings are asked for as `AUTH_ACTIVATION_BASE_URL` instead when an install uses that older form. Started without them anyway, each flow refuses with `503` naming the variable, and the banner shows `✗ NOT SET`.

| variable | default in code | meaning |
|---|---|---|
| `REDIS_PREFIX` | — (refused) | namespace for every auth key in Redis; not `xeplr:` — [why](#redis_prefix-is-required) |
| `ENCRYPTION_KEY` | — | decrypts the connection string |
| `XEPLR_DB_CONNECTION` or `AUTH_DB_CONNECTION_INFO_ENCRYPTED` | — | encrypted `{ host, port, user, password }`. The shared `XEPLR_DB_CONNECTION` is used unless `AUTH_DB_CONNECTION_INFO_ENCRYPTED` overrides it for this service. Not in `requiredEnv`, since either one is correct |
| `AUTH_DB_NAME` | `auth` | the auth database — the server comes from the connection, the database from here |
| `AUTH_JWT_SECRET` | `change_me_in_production` | signs access tokens; the banner shows `✗ INSECURE DEFAULT` when unset |
| `AUTH_PORT` | `19001` | port for `boot()` / `start()` |
| `AUTH_SUPER_ADMIN_EMAIL` | — | the first account, used by migration `0008` — [details](#the-first-account) |
| `AUTH_SUPER_ADMIN_PASSWORD` | — | its password; no quotes, spaces, `$` or `#` (substituted into SQL) |
| `XEPLR_AUTH_MIGRATIONS` | none | comma-separated app migration directories, run after auth's own — [details](#migrations) |
| `AUTH_TENANT_HEADER` | — | the header that names the company a role is created in (e.g. `x-company-id`), or `none` for a single-tenant app. No default: a multi-tenant app that forgot it would make every role visible to every company — [details](#roles-belong-to-a-company) |
| `AUTH_ACTIVATION_URL` | — | full address of your activation page, e.g. `http://localhost:19100/auth/activate`; `?token=…` is appended. The older `AUTH_ACTIVATION_BASE_URL` (below) also satisfies it — `requiredEnv.activationLinkVar` names whichever the install uses. Without it registration and resend-activation are refused |
| `AUTH_REGISTER_ROLES` | — (refused) | the role(s) a self-registered account gets when it is activated, comma-separated, e.g. `Viewer` — **any case** (`viewer` is Viewer; two roles differing only in case cannot be created). **No default, on purpose:** an account with no role has every role-mapped API hidden — its own profile included — so it can sign in and do nothing. Which role fits is each app's decision. Unset, a name that is not a generic (`mtId1 = '*'`) role, or a system role (Super Admin) → registration is refused |
| `AUTH_RESET_URL` | — (refused) | full address of your reset-password page, e.g. `http://localhost:19100/auth/reset-password`; `?token=…` is appended. Derived from `AUTH_ACTIVATION_BASE_URL` when only that is set. **Never taken from the request:** a link built from the `Host` header lets anyone have us mail a real user a reset link to their own site. Unset → forgot-password is refused |
| email (`EMAIL_PROVIDER` + its settings, below) | — | registration, resend-activation, invites and password reset all send a link. `boot()` checks mail at startup; when it is known not to work those routes refuse up front (`503`, `EMAIL_NOT_SET_UP`) rather than create an account whose link never goes out |

### Optional

| variable | default | meaning |
|---|---|---|
| `AUTH_INVITE_URL` | derived | full address of your accept-invite page; `?token=…` is appended |
| `AUTH_ACTIVATION_BASE_URL` | — | older form: an origin; `/auth/activate`, `/auth/accept-invite` and `/auth/reset-password` are appended when the URLs above are unset |
| `AUTH_ACCESS_TOKEN_TTL_MINUTES` | `15` | access token lifetime |
| `AUTH_REFRESH_TOKEN_TTL_DAYS` | `7` | refresh token (session) lifetime |
| `AUTH_ACCESS_TOKEN_TOLERANCE_SECONDS` | `0` | grace after expiry during which a token is still served and slid; `0` turns sliding refresh off |
| `AUTH_MAX_SESSIONS_PER_USER` | `5` | concurrent sessions; the oldest are evicted |
| `AUTH_RESET_TOKEN_EXPIRY_MINUTES` | `30` | password reset link lifetime |
| `AUTH_ENABLE_HOOKS` | on | `false` turns every hook off |
| `AUTH_SIGNUP_APPROVAL` | `off` | `on` (or `true`/`yes`/`1`): a **waitlist** — someone who signs themselves up waits for the Super Admin before they can use anything. See [Sign-up approval](#sign-up-approval-a-waitlist) |
| `AUTH_SIGNUP_APPROVAL_NOTIFY` | — | comma-separated emails told of each new request (when the account is activated); with none, only the `user` `approval-requested` hook fires |
| `REDIS_HOST` / `REDIS_PORT` | `127.0.0.1` / `6379` | the session store |
| `REDIS_PASSWORD` / `REDIS_DB` | none / `0` | read by `@xeplr/utils`' cache |
| `UPLOAD_DIR` | `./uploads` | where avatar uploads are written |
| `AUTH_ROUTES` | `open` | a route with no `apis` row, or a row no role is mapped to: `open` lets it through (as always), `report` lets it through and logs each once with what `closed` would refuse, `closed` refuses it — `403 NOT_IN_CATALOG` / `403 NOT_MAPPED`, for everyone, Super Admin too. Any other value stops the start, named — [details](#is-every-route-in-the-catalog) |
| `AUTH_LOGIN_METHODS` | `password` | the ways in, comma-separated: `password`, `email_otp` (a code by email instead of a password), `phone_otp` (a code by text to a **verified** mobile number), `google` ([Sign in with Google](#signing-in-with-google)) — [details](#other-ways-in-a-code-and-the-second-step) |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | — | **required when `AUTH_LOGIN_METHODS` has `google`**: the service refuses to start without them, naming the one missing. From the Google Cloud console (an OAuth client of type *Web application*) |
| `AUTH_2FA` | `off` | the second step: `off`, `optional` (each person turns it on in their profile) or `required` (everyone; with nothing set up, an emailed code). `required` refuses to start when mail is known not to work |
| `AUTH_2FA_METHODS` | `authenticator,email` | what a second step may use: `authenticator`, `email`, `sms`. **`email` is always offered**, listed or not — the way back in for someone who cannot open their app |
| `AUTH_2FA_TRUST_DAYS` | `0` | "Trust this device" for this many days; `0` never offers it |
| `EMAIL_PROVIDER` | not configured | `smtp`, `brevo`, `aws` or `azure` |
| `SMTP_HOST`, `SMTP_PORT` (587), `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `SMTP_SECURE`, … | | SMTP settings, read by `@xeplr/utils` |
| `BREVO_API_KEY`, `BREVO_FROM_EMAIL`, `BREVO_FROM_NAME` | | Brevo |
| `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SES_FROM` | | Amazon SES |
| `AZURE_COMMUNICATION_CONNECTION_STRING`, `AZURE_EMAIL_FROM` | | Azure Communication Services |

## REDIS_PREFIX is required

Every key auth writes to Redis — sessions, the access-token whitelist, SSE tickets and the access cache — is written under `REDIS_PREFIX`. `@xeplr/utils` falls back to `xeplr:` when it is unset, so **two apps on one Redis** (any developer machine running more than one) read and write the same keys.

Most of those keys contain a token or a user id and never collide. The access cache does not: `access:public` (the menus and pages everyone may see) and `access:api:<name>` (whether an API is open, and to which roles) are named by content. One app fills them from its database and the other serves them as its own:

- the drawer shows another product's menus and drops its own;
- an API the other app never registered is cached as open to everyone, so a guarded route answers any signed-in caller for up to ten minutes — no error, no log line.

So `init()` and `boot()` (and therefore `start()` and `xeplr-auth-server`) **refuse to start**, naming the variable, when `REDIS_PREFIX` is unset, blank, or exactly `xeplr:`. `xeplr:` is refused even when written out, because it is exactly what an env file copied from another project carries.

```
REDIS_PREFIX is not set. Give this app its own, e.g. REDIS_PREFIX=myapp: — apps sharing a Redis without one serve each other's sessions, menus and API permissions.
```

Fix: `REDIS_PREFIX=myapp:` — one value per app, the same in every process of that app.

## Startup

**Redis must be reachable.** `boot()` writes, reads and deletes a probe key before anything else, and exits with instructions if it cannot. Without Redis, login still *succeeds* (minting a token needs no Redis) but the session write fails silently, and every following request answers `Invalid or expired token` — which points at clocks and secrets rather than the missing service.

**The banner** shows the effective configuration, defaults resolved, secrets masked:

```
┌─────────────────────────────────────────────────────────────┐
│ xeplr-auth · running                                        │
├─────────────────────────────────────────────────────────────┤
│ port               19001                                    │
│ database           myapp_auth                               │
│ XEPLR_AUTH_MIGRATIONS./migrations-auth                      │
│ activation url     http://localhost:19100/auth/activate     │
│ invite url         (derived)                                │
│ access token ttl   15m                                      │
│ refresh token ttl  7d                                       │
│ slide tolerance    0s                                       │
│ max sessions/user  5                                        │
│ redis              localhost:6379                           │
│ redis prefix       myapp:                                   │
│ email              ✓ smtp — smtp.example.com:587, connected │
│ connection         XEPLR_DB_CONNECTION                      │
│ encryption key     ✓ set                                    │
│ jwt secret         ✓ set                                    │
└─────────────────────────────────────────────────────────────┘
```

`connection` names the variable the connection was resolved through.

**The email row is a real check**, made by `@xeplr/utils`' `checkEmail` with a 5-second timeout — SMTP connects and authenticates, Brevo has its API key checked, AWS and Azure have their settings checked (not contacted):

| row | meaning |
|---|---|
| `✓ smtp — host:port, connected` | mail can go out |
| `✗ NOT WORKING — reason` | e.g. `not configured (EMAIL_PROVIDER is not set)`, `SMTP_HOST is not set`, a connection error; a warning follows the banner |
| `? not checked — @xeplr/utils is too old to check` | the installed `@xeplr/utils` has no `checkEmail` |

SMTP needs `nodemailer` installed in the app.

**Email is never fatal.** Sign-in, refresh and everything behind a token work without it. What cannot work is anything that sends a link:

- **Registration currently errors without email.** The account row is inserted first; then a missing activation URL, or a failed send, answers `500` — and the unactivated account stays, so registering again answers `409`.
- **Invites** (`authService.invite`) throw the same way.
- **Forgot password** answers `500` for an address that exists (and the usual message for one that does not).

## Migrations

Hand-written `.sql` files, applied once each in their own transaction, tracked by filename in `xeplr_migrations`. No `down()`. `boot()` runs them itself; in-process apps run the CLI.

```sh
AUTH_DB_NAME=myapp_auth xeplr-auth-migrate up --connection-env XEPLR_DB_CONNECTION
xeplr-auth-migrate status --connection-env XEPLR_DB_CONNECTION     # completed, pending, and edited-after-applying
```

| option | |
|---|---|
| `--db <name>` | database; default `AUTH_DB_NAME` |
| `--extDir <dir>[,<dir>…]` | app migration directories; default `XEPLR_AUTH_MIGRATIONS` |
| `--connection-env <VAR>` | read the encrypted connection from that variable |
| `--connection <encrypted>` | the encrypted connection itself |

Without `--connection` or `--connection-env`, the CLI reads `AUTH_CONNECTION` — it does not look at `XEPLR_DB_CONNECTION` or `AUTH_DB_CONNECTION_INFO_ENCRYPTED` on its own. It reads `process.env` only.

**`XEPLR_AUTH_MIGRATIONS`** is a comma-separated list of directories. Auth's own migrations run first, then each directory in order — this is how an app adds its own `apis`, `menus` and role mappings to the auth database, and how several apps (BI, workflow, jobs) land theirs in one database:

```
XEPLR_AUTH_MIGRATIONS=./migrations-auth,./node_modules/@xeplr/factory/migrations-auth
```

- **Filenames must be unique across all the directories.** The ledger is keyed by filename alone: a second `0003_menus.sql` in another directory is treated as already applied and silently skipped.
- A directory that does not exist is an error, not an empty contribution.
- `${VAR}` in a file is replaced with `process.env.VAR`; an unset variable fails the migration by name.

Auth's own migrations:

| file | |
|---|---|
| `0001_extensions` | `pgcrypto` |
| `0002_users` | `users` |
| `0003_catalog_tables` | `roles`, `apis`, `uiPages`, `uiElements`, `menus` |
| `0004_role_mappings` | `apisRolesMapping`, `uiPagesRolesMapping`, `uiElementsRolesMapping`, `menuRolesMapping`, `userRolesMapping` |
| `0005_user_tenants_mapping` | `userTenantsMapping` |
| `0006_seed_catalog` | roles Super Admin, Admin, Editor, Viewer; auth's own apis, pages, elements, menus; Super Admin and Admin mapped to all of them |
| `0007_license_module` | `licenseModule` column (default `core`) on apis, menus, uiPages, uiElements |
| `0008_super_admin` | the first account |
| `0009_menu_labels` | `label`, `sortOrder`, `isHidden` on `menus` |
| `0010_system_scope` | `scope` (`system` / `company`) on `apis` and `roles`, `scopeLocked` on `apis`. Super Admin, the role-management routes and the scope switch become `system`; the routes are locked |
| `0011_verify_api` | the `GET /auth/api/verify` row, public in the catalog |
| `0012_default_role_access` | auth's own routes mapped to its default roles: `account:*` to every role, `users:*` `access:*` `settings:*` to Admin, system APIs to nobody but Super Admin |
| `0013_mapping_state` | `state` (`enabled` / `disabled`) on the four role-mapping tables, default `enabled`; the `module-states` and `module-state` rows, mapped to Super Admin and Admin |
| `0014_activation_routes` | rows for `resend-activation` (public) and `admin/users/:id/activate` (`users:edit` → Super Admin, Admin), plus three routes that shipped without one: `invite-preview` and `invite-accept` (public) and `sse-ticket` (`account:view` → every base role — before this it was open to anyone); the public `Resend Activation` and `Accept Invite` pages |
| `0017_catalog_register` | the `POST /auth/api/catalog/register` row, public to the gate (the route checks its own catalog token) |
| `0018_several_company_roles` | **a person may hold several roles in one company** (or workspace): one `userTenantsMapping` row per role held there, or one bare row for a member with no role. Replaces 0005's one-row-per-company rule. Code that counts people counts distinct users |
| `0019_google_sign_in` | [Sign in with Google](#signing-in-with-google): `users.emailProvenOn` (filled from activation for accounts that activated themselves), `userLogins` (provider + subject → user), a unique index on `users.normalizedEmail` (left out, with a notice, when duplicates exist), the five new routes with their role mappings, the `Google Sign In` page |
| `0020_company_sso` | [Company SSO](#company-sso): `ssoKeys` (hashed, per company), `ssoCalls` (the record), the `sso/*` routes (public: the key is checked in the handler) and the `sso:manage` admin routes, mapped to every role that can activate a person by hand plus Super Admin and Admin |
| `0021_members_routes` | the `members` admin routes (add a person to the company and its workspaces, see where they belong, take them out), mapped to Super Admin and Admin; an app maps its own admin role |
| `0022_signup_approval` | sign-up approval: `users.approvalState` (`pending` \| `approved` \| `declined`; NULL = never asked, i.e. in — every account from before), `approvalRequestedOn`, `approvalDecidedOn`, `approvalDecidedBy`, `approvalNote`; the three `access-requests` admin routes, system scope and locked |
| `0023_sso_companies` | company SSO switched on per company by the Super Admin, and linked to its own code: `ssoCompanies` (`companyId`, `enabled`, `provider`); companies that already had a live key are switched on; routes `DELETE /sso/users/:externalId`, `GET /sso/roles`, `/sso/own/*` (public, key checked in the handler) and `GET\|PUT /admin/sso/companies[/:companyId]` (`sso:switch`, system scope, Super Admin) |
| `0016_catalog_complete` | rows for the `menu-items` routes (shipped without one; system scope, Super Admin), and Super Admin mapped to every system row — 0010's had no mapping at all, which meant open to anyone signed in |

## The first account

Migration `0008` creates a user from `AUTH_SUPER_ADMIN_EMAIL` / `AUTH_SUPER_ADMIN_PASSWORD` — name `Super Admin`, activated, bcrypt password, tenant `*` — and maps it to the `Super Admin` role. The migrator refuses to run `0008` while either variable is unset, because an install that migrates cleanly with nobody able to sign in fails much later than its cause.

It is created **once**, when migrations first run on that database:

- Changing the variables later creates nothing — `0008` is already in the ledger and never runs again. The old account and its password stay.
- Pointing at an existing database keeps its accounts. If a user with that email already exists when `0008` runs, it keeps its password.

To add or change an account afterwards, use the app (or `seedSuperAdmin(knex, { email, password })` from your own migration code).

## Other ways in: a code, and the second step

Off unless turned on: with none of the settings below, signing in is email and password, as before. `lib/signInSteps.js`; codes are `@xeplr/utils` `otp` (Redis, 5 minutes, 5 wrong tries) and authenticator codes `@xeplr/utils` `totp`.

**A code instead of a password** — `AUTH_LOGIN_METHODS=password,email_otp,phone_otp`.

- The email or number finds an **existing** account. A code never creates one: someone who signed up with email, adds their mobile number and later signs in with it is signed in to that same account.
- **Only a verified number signs in.** A number is verified from the profile (`/request-phone-otp`, `/verify-phone-otp`), signed in. Otherwise anyone could type another person's number onto their own account and sign in as them.
- **One account per verified number** — refused with `409 PHONE_TAKEN`, and held in the database by a unique index (`users_verified_phone_unique`, migration `0015`). An install that already has duplicates starts anyway, with a notice, and the check in code still applies.
- A number typed **without its country code** (`9876543210`) finds the verified number ending in those digits — only when exactly one account has such a number.
- `/login/code` answers the same whether or not anything matched, so it cannot be used to learn who has an account.
- **Five codes per person per 15 minutes**, every kind counted together.

**The second step** — `AUTH_2FA=optional|required`, `AUTH_2FA_METHODS=authenticator,email,sms`.

- The first step answers `{ secondStep: { ticket, method, methods, sentTo, trustDays } }` instead of tokens. When the method is email or text, the code has already gone out. The ticket lives 10 minutes.
- `/login/second-step/verify` turns the ticket into the usual tokens.
- **Email is always offered.** Someone who cannot open their authenticator app asks for a code by email instead (`/login/second-step/send`).
- **The second step never asks again for what the first step proved.** Signing in with an emailed code is not followed by another email. If nothing else is set up, the sign-in code counts. If an authenticator app is set up, it is asked.
- `required` with nothing set up uses an emailed code.
- An authenticator code works **once**: the same six digits are refused a second time.
- **10 wrong authenticator codes per person per 15 minutes**, counted across every sign-in, lock the app out for the rest of that window. Each sign-in also allows only 5 wrong codes. An emailed code still works during the lockout. Without this limit, someone holding the password could keep starting new sign-ins to get more guesses.
- The authenticator secret is stored **encrypted with `ENCRYPTION_KEY`**.
- **No backup codes.** A person who lost their phone gets a code by email. If that fails too, an admin resets their second step (`POST /admin/users/:id/two-factor/reset`).
- **Trust this device** (`AUTH_2FA_TRUST_DAYS`): the device keeps a random `trustToken` and sends it with the first step.
  - Redis keeps only its hash, the user, and when their second step last changed.
  - Changing method, setting up the app again, or an admin reset makes every trusted device ask again.

**Text messages need an SMS provider**, registered by the host with `@xeplr/utils` `sms.register()` before `boot()`. With `phone_otp`, or `sms` as a second step, and no provider, the service **refuses to start**, naming the setting. An unknown value in any of these settings is refused the same way (`AUTH_SETTING_INVALID`), so a typo cannot quietly turn the second step off.

**Who reaches the routes** (migration `0015`):
- The public ones carry no group.
- The `account:*` ones go to every role that can already open its own profile.
- The reset goes to every role that can already activate a user by hand.
- This covers each app's own roles (BI's CompanyAdmin, Creator, Viewer) without a migration in the app.

`@xeplr/ui-account` 1.6 draws all of this on its sign-in and profile pages. **Turn `AUTH_2FA` on only with that version or newer**, because an older sign-in page does not know what to do with `{ secondStep }`.

## Signing in with Google

`AUTH_LOGIN_METHODS=password,google`, plus `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`. Standard OpenID Connect: the code flow with PKCE (`lib/google.js`). It ends in the same tokens and session as a password, so `/verify`, every app's gate and the access catalog work unchanged.

**Where Google sends people back is not a setting.** It is the UI's `/auth/google` page, on the site the activation link points at (`AUTH_ACTIVATION_URL`): `https://app.example.com/auth/activate` → `https://app.example.com/auth/google`. Register that address with Google as an *Authorised redirect URI*; the startup banner prints it (`google returns to`). Without `AUTH_ACTIVATION_URL` the service refuses to start with `google` on.

1. The sign-in page asks `/sign-in-options`; `methods` has `google`, so it shows the button.
2. The button asks `GET /login/google/start` → `{ url }`. A one-time `state`, the PKCE secret and a nonce wait in Redis for 10 minutes.
3. The person signs in at Google, which sends them to `/auth/google?code=…&state=…`.
4. That page posts `{ code, state }` to `POST /login/google`.
5. Auth uses the state once, swaps the code for Google's ID token, and checks it: Google's signature (its published keys), issuer, audience (our client id), expiry and the nonce.
6. Auth finds the account (below). A second step is asked exactly as after a password; otherwise the usual tokens.

**One person, one account.** An email, or a verified phone number, belongs to one account, and every way in leads to it:

| Google says | We have | Result |
|---|---|---|
| the same Google account as before | a linked account | signed in, even if the Gmail address changed (the link is Google's account id, `sub`) |
| a verified email | an account with that email, its email proven | Google is linked to it; the password keeps working |
| a verified email | an account signed up and **never activated** | activated with the sign-up roles, Google linked — and **the password is dropped**: whoever chose it never proved the email. The owner sets a new one from the profile |
| a verified email | an account invited and not yet accepted | activated with the `AUTH_REGISTER_ROLES` roles, as accepting the invite does; Google linked |
| a verified email | nothing | a new account, activated, with the `AUTH_REGISTER_ROLES` roles; the `user` `create` hook fires as for sign-up |
| a verified email | an account whose email was **changed on the profile** and not proven since | `409 EMAIL_NOT_PROVEN`. "Forgot password" once proves it, then Google links |
| an email Google has **not** verified | — | `403 EMAIL_NOT_VERIFIED`; nothing made, nothing linked |
| a verified email | an account already linked to another Google account | `409 OTHER_ACCOUNT_LINKED` |
| anything | a deactivated account | `401 DEACTIVATED` |

**Why "proven".** `users.emailProvenOn` is set when a link from the inbox is opened (activation, invite, reset) or Google vouches for the address, and cleared when the profile changes the email — a typed address proves nothing. An account an admin activated by hand has none until one of those happens. Google links to an existing account by email only when it is set. Without that rule, someone could type another person's Gmail onto their own account, or sign up with it and never activate, and the real owner's Google sign-in would land in an account the other person holds the password to.

**One account per email in the database too**: migration `0019` adds a unique index on `users.normalizedEmail`. An install that already has duplicates starts anyway, with a notice naming the query that finds them, and the check in code still applies.

**On the profile** (`/sign-in-ways`): whether there is a password, the linked Google account, the phone. A Google account sets a first password with `POST /set-password` (no old password; `409 HAS_PASSWORD` once one exists — then it is `/change-password`). Signing in with a password on an account that has none answers `401 NO_PASSWORD`, saying it signs in with Google. Unlinking Google is refused with `409 LAST_WAY_IN` when nothing else would let the person in (no password, no sign-in code turned on).

**Who reaches the routes** (migration `0019`): the two Google routes are public; the three `account:*` ones go to every role that already opens its own profile, as `0015` did. The new `uiPages` row is `Google Sign In`.

`@xeplr/ui-account` draws the button, the `/auth/google` page and "Ways you sign in". **Turn `google` on only with that version or newer.**

## Company SSO

A company's own system — its HR system, its intranet — manages that company's people over an API, server to server, with a **key that belongs to the company** (`lib/sso.js`, routes `lib/ssoRouter.js`). **The Super Admin switches it on, per company** (`PUT /admin/sso/companies/:companyId { enabled, provider }`); until then no key can be made for the company (`409 SSO_OFF`). Switched off later, every call with its keys is refused (`403 SSO_OFF`, recorded), a ticket already made no longer signs in, and its people fall back to email + forgot password.

**The key is the company.** Every call is held to the key's company (`mtId1`); nothing in a request can name another — an `mtId1` or `companyId` in the body is dropped. One company's key cannot see, change or sign in another company's people.

**Keys.** The company's admin makes them (`POST /admin/sso/keys { name }`): `xsso_…`, **shown once**; only a SHA-256 hash is kept. Two live keys per company, so one can be swapped for the next without a gap; a revoked key is refused at once (`401 SSO_KEY_INVALID`). The company's system sends it as `x-xeplr-sso-key`. A person's token is not a key.

| # | the company's system calls | body / answer |
|---|---|---|
| 7a | `POST /sso/users` | `{ externalId, email?, phone?, name?, mtId2?, mtId3?, mtId4?, roles?: ['Viewer', …] }` → `201 { user, created: true }`, or `200` the same person again. A new account is **activated**, has **no password** and gets the sign-up roles (`AUTH_REGISTER_ROLES`, as sign-up and Google do; unset → `503 REGISTER_ROLES_NOT_SET`), plus `roles` in the company and a membership of each workspace named. No email → an address that can never receive mail (`<id>@<company>.sso.invalid`). |
| 7b | `POST /sso/sign-in` | `{ login }` — their id for the person, an email, or a phone number → `{ ticket, url, expiresIn: 60 }`. Send the browser to `url` (the UI's `/auth/sso`, on the activation page's site); it redeems the ticket once with `POST /sso/redeem`. Tokens never pass through the company's system. |
| 7c | `GET /sso/users/:externalId` | `{ user, memberships: [{ level: 'company' \| 'mtId2' …, value, role }] }` — this company's only |
| 7d | (the person) `POST /logout` | unchanged: signs out this session |
| 7e | `POST /sso/users/:externalId/roles` | `{ role, mtId2?…mtId4? }` → in the deepest workspace named, else the company |
| 7f | `DELETE /sso/users/:externalId/roles/:role` | `?mtId2=…` the same way; the membership stays, with no role, when it was the only one there; `404 ROLE_NOT_HELD` |
| 7g | `POST /sso/users/:externalId/sign-out` | ends every session the person has |
| 7h | `DELETE /sso/users/:externalId` | takes the person out of the company: every membership here (company and workspaces) and every session ends → `{ removed, deactivated }`. An account this company made, now in no company, is deactivated; registering them again brings the same account back. An account that is also someone else's stays. |
| 7i | `GET /sso/roles` | `{ roles: [{ name, companyOnly }] }` — the roles this company can give: its own and generic ones, never a system role |
| — | `GET\|POST\|PUT\|DELETE /sso/own/<path>` | the company's own calls, added by its code (below). The key says which company, so which code; another company's key gets `404`. |

`POST /sso/sign-in` may also name a workspace to open (`mtId2`–`mtId4`): the ticket carries it, and `POST /sso/redeem` answers `{ …tokens, company, landing: { mtId2: … } }` so the UI opens there.

**One person, one account — never someone else's.** A registration with the email or verified number of an account **already in the company** links that account. An account that is **not** a member is refused (`409 ACCOUNT_ELSEWHERE`): otherwise a company's key could take over anyone on the install by naming their email. Invite them to the company first. The company's word on an email does not prove it here (`emailProvenOn` stays empty), so Google sign-in to that account waits until the person proves it (a reset link).

**Roles**: the company's own and generic ones, by name in any case; never a system role (`403 SYSTEM_SCOPE`), never another company's (`404 ROLE_NOT_FOUND`). Held on `userTenantsMapping`, exactly as a role given by the company's admin.

**Workspaces.** `mtId2`–`mtId4` are the app's ids, and auth cannot tell which company a workspace belongs to. Memberships made here are stamped with the key's company; an app that can tell registers a check, and a workspace it refuses is `403 NOT_A_MEMBER`:

```js
require('@xeplr/auth').sso.checkTenancy(async function (companyId, level, value) { return belongsTo(companyId, value); });
```

Without it the ids are taken as given — the app's data stays apart anyway, keyed by company and workspace together.

**A company's own code.** Written for one company, plugged in by the host app at start-up — **never in this package, which is public**:

```js
require('@xeplr/auth').sso.forCompany('<companyId>', {
  mapRequest: async (operation, body, ctx) => ({ ...body, mtId2: regionToWorkspace(body.region) }),  // their shape → ours
  mapUser: (user, ctx) => ({ ...user, employeeNo: user.externalId }),                                 // ours → theirs
  beforeRegister: async (person, ctx) => { if (isTemp(person)) throw new Error('No accounts for temporary staff') },
  afterSignIn: async (user, ctx) => {}
});
```

**Code by name (providers) — the way to write it.** A company's id is made on each server, so the same client has a different one on dev and on production: code tied to the id matches on one server and silently nothing on the next. Register the code under a name instead, and the Super Admin links each company to its name:

```js
require('@xeplr/auth').sso.provider('acme', {
  mapRequest, mapUser, beforeRegister, afterSignIn,            // as above
  register: async (answer, body, ctx) => answer,               // after the common step of the same name:
  // getUser, giveRole, takeRole, signOut, signIn, remove, roles   (answer, body, ctx) → a new answer, or nothing
  authenticate: async (body, ctx) => login,                    // ask the company's own server who this is;
                                                               // falsy → 401 NOT_CONFIRMED, no ticket
  routes: [{ method: 'post', path: '/subscribe',               // its own calls, at /auth/api/sso/own/subscribe
             run: async (ctx, body, req) => ctx.sso.giveRole(body.userId, { role: 'Viewer', mtId2: body.workspace }) }]
});
```

Each call: key → company → its provider → the common step → the provider's function of the same name. `ctx` is `{ companyId, keyId, provider, sso }`, and `ctx.sso` holds the common steps for **that company alone** (`register`, `getUser`, `giveRole`, `takeRole`, `signOut`, `signIn`, `remove`, `roles`), so its own calls are built on them and can never reach another company. Registering a provider attaches it to nobody; the Super Admin's link does. A company linked to a name not loaded on this server is refused (`503 PROVIDER_NOT_LOADED`) rather than run without its code. `GET /admin/sso/companies` lists every company's switch, its provider, whether that is loaded, its live keys, and the names loaded.

It runs after the key is checked and can never change the company: `mtId1` is set again after `mapRequest`. A throw refuses the call with its message (`400 REFUSED_BY_COMPANY`, or the `status`/`code` it carries). An unknown hook name is refused when registered.

**Signing in** with the ticket is a first step like any other: a second step is asked exactly as after a password. The ticket lives 60 seconds and is used once. Only a member of the company, active and activated, gets one.

**The record.** Every call made with a key is written to `ssoCalls` — key, operation, person, status, code — refusals included; a call with no valid key records nothing. `GET /admin/sso/calls` shows the company's, latest first.

**Who manages keys** (migration `0020`, group `sso:manage`): every role that can already activate a person by hand — auth's Admin and an app's company admin role (BI's CompanyAdmin) — plus Super Admin and Admin by name. A company's admin acts only in their own company (`reachOf`); the Super Admin in the company the request names. The `sso/*` routes are public in the catalog: they take no person's token, and the key is checked in the handler.

**The screens** — the Super Admin's switch, the company admin's keys and calls, and the `/auth/sso` page that redeems the ticket — are `@xeplr/ui-account`'s. Until then a company's system can be set up and tested with the API alone.

## Sign-up approval (a waitlist)

For an app open to the public: anyone may sign up and sign in once, but **nobody uses the app until the Super Admin lets them in**. Set `AUTH_SIGNUP_APPROVAL=on` (`lib/approval.js`).

1. **Sign-up** — `POST /register`, or Google with no account yet — makes the account with `approvalState = 'pending'`. It activates by its emailed link and signs in as any account.
2. **The request is real at activation** (the email is proven): the addresses in `AUTH_SIGNUP_APPROVAL_NOTIFY` are emailed, and the `user` `approval-requested` hook fires.
3. **While it waits**, sign-in answers `approval: { state: 'pending', requestedOn, message }` beside the tokens, and `GET /me` the same, with an empty `access` (`held: true`). **Every other request is refused** — `GET /verify` for any app, auth's own routes, an in-process `accessMiddleware()` — with `403 { code: 'AWAITING_APPROVAL', error: 'Your request to use this app has been received. You can use it once an administrator approves it — we will email you.' }`. The check comes before the catalog, so a route with no catalog row (open to everyone else) is refused too. Still allowed: the person's own account — `/me`, the profile and avatar, their password, sign-in ways, phone and second step.
4. **The Super Admin** lists requests (`GET /admin/access-requests`) and approves or declines each (`POST /admin/access-requests/:userId/approve|decline`, optional `note`). Approved: in from the next request — the cached answer is cleared — and emailed "Your request is approved". Declined: refused with `ACCESS_DECLINED` and `approval.state = 'declined'`; nobody is emailed; approving later still works.

**Never held:** every account that existed before `0022` (NULL), anyone invited (`POST /admin/users/invite`, members), anyone a company's own sign-in system made (company SSO), and every account whenever the setting is off — turning it off lets the waiting in at once; it never strands them.

An app shows `approval.message` (from sign-in or `/me`) instead of itself while `approval` is not null, and offers the Super Admin the list.

## Sessions and tokens

A session is one login on one device: a JWT **access token** (claims `id`, `email`, `name`, `roles`) and a random **refresh token**, both recorded in Redis.

| event | effect |
|---|---|
| login | new session; beyond `AUTH_MAX_SESSIONS_PER_USER` the oldest are ended |
| `POST /refresh` | the old pair is destroyed and a new pair issued, with roles re-read from the database |
| `POST /logout` | that session ends; its access token stops working immediately |
| reset or change password | every session of that user ends |

`authMiddleware` checks, in order: the signature, then that the session is still live in Redis (a logged-out token is never accepted), then expiry.

**Sliding refresh** is on when `AUTH_ACCESS_TOKEN_TOLERANCE_SECONDS` is above `0`. A token that has expired by no more than that many seconds, on a live session, is still served — and the response carries a fresh one:

```
X-New-Token: eyJhbGciOi…
Access-Control-Expose-Headers: X-New-Token
```

Client code must read the header and replace its stored token, or the session ends when the grace runs out. Concurrent requests carrying the same expiring token all get the **same** new token. A slid token copies its roles from the old one; roles are re-read on `/refresh` or the next login. A revoked session is never graced.

## Internal tokens

A token the **server makes for itself**, to call its own API — or another xeplr service — as a user: a scheduled export, a dashboard print, a job step. **A library call, never a route**, so nothing outside the server can make one:

```js
const auth = require('@xeplr/auth').attach();
const token = await auth.internalTokenFor(userId);             // reads the user and their roles
// or, with the claims already at hand:
const token = await require('@xeplr/auth').createInternalToken({ id, email, name, roles });

await fetch(api + '/reports/r1/export', { method: 'POST', headers: {
  authorization: 'Bearer ' + token, 'x-company-id': company, 'x-workspace-id': workspace, … } });
```

- **A long random string** (`xit_` + 32 random bytes), kept in Redis under `REDIS_PREFIX` with the user it acts as, **for 30 seconds** (`ttl`: 1 to 300). Not a short code: it works on the API, so it must not be guessable within its life.
- **`authMiddleware` knows it by its prefix** and serves the request as that user. So `/verify`, every app's gate, the company membership and the API access rules apply exactly as to a sign-in token: it opens nothing that user could not open. **No code in the app** — the app's gate already asks auth.
- **Usable for its whole life, not once**: an export is started, waited on and fetched with one token.
- `internalTokenFor(userId)` refuses a user who is inactive or never activated: a deactivated person's scheduled work does not go on running as them.
- The server making it and the auth service reading it must share the Redis and `REDIS_PREFIX` — as they already do for sessions.

## Routes

### Sign-up and activation

1. **Register** — every check that can refuse runs *before* the account is written, and the activation mail is sent inside the same transaction, so a refusal or a failed send leaves nothing behind.
2. **Activate** — by the emailed link, or by an admin (`POST /admin/users/:id/activate`). Both grant the `AUTH_REGISTER_ROLES` roles in the same transaction, so an activated account always has a role.
3. **Lost the mail?** `POST /resend-activation` sends a new link.
4. **Invited people** set their password on the accept-invite page (`/invite-preview`, `/invite-accept`). They get the roles the inviter grants **and** the `AUTH_REGISTER_ROLES` roles, in the same transaction. The inviter's roles are held in a company or workspace and count only once one is open; before that (signing in, picking a company) the person has only their own roles, and with none every role-mapped route is refused, `/me` included under `AUTH_ROUTES=closed`, so they could never pick the company they were added to. `AUTH_REGISTER_ROLES` unset → `503 REGISTER_ROLES_NOT_SET` and the invite stays unspent.
5. **Nobody is left stuck.** Inviting an address whose account is **not activated** sends the invite **again** — a fresh link, the old one stops working (`invite()` answers `resent: true`); an activated account is left alone. And a completed **password reset activates** an account that never was: the reset link proves the address just as an activation or invite link does. Either way it is activated with the sign-up roles, as accepting the invite or the emailed link would. A password set meanwhile does not block accepting an invite.

### `/auth/api`

| route | token | body / query → response |
|---|---|---|
| `POST /register` | — | `{ email, password, name?, phoneNumber? }` → `201 { message, user }`; `409` if the email is registered. Sends the activation email. `503 { error, code }` when a sign-up setting is missing or the mail cannot be sent — in every such case **no account is created**, so trying again works |
| `POST /resend-activation` | — | `{ email }` → the same message whether or not the address has an account waiting; sends a new link and the old one stops working. Invited accounts are skipped (they use their invite link) |
| `GET /activate` | — | `?token=…&workflowKey=…` → `{ message, user }`; grants the `AUTH_REGISTER_ROLES` roles. An invite token is refused here (it would leave an account with no password) |
| `GET /invite-preview` | — | `?token=…` → `{ email, name }` for an account not yet activated (a password set by a reset meanwhile does not matter) |
| `POST /invite-accept` | — | `{ token, password, name? }` → sets the password, activates and grants the `AUTH_REGISTER_ROLES` roles; `503 REGISTER_ROLES_NOT_SET` (nothing changed) when that is unset |
| `POST /login` | — | `{ email, password, trustToken? }` → `{ accessToken, refreshToken, user, access }`, or `{ secondStep }` when a [second step](#other-ways-in-a-code-and-the-second-step) is asked; `403 METHOD_OFF` when `AUTH_LOGIN_METHODS` leaves out `password`; `401` wrong password or deactivated (an invited account with no password yet is a wrong password); `401 NO_PASSWORD` for an account that signs in with Google and has no password yet; `403 { error, code: 'NOT_ACTIVATED' }` not yet activated — check `code`, not the wording |
| `GET /sign-in-options` | — | `{ methods, twoFactor, twoFactorMethods, trustDays }` — what the sign-in page offers |
| `GET /login/google/start` | — | → `{ url }`, Google's sign-in page with a fresh one-time state ([Signing in with Google](#signing-in-with-google)); `403 METHOD_OFF` unless `AUTH_LOGIN_METHODS` has `google`; `503 GOOGLE_NOT_SET_UP` naming the missing setting |
| `POST /login/google` | — | `{ code, state, trustToken? }` from the `/auth/google` page → tokens, or `{ secondStep }`; `401 SIGN_IN_EXPIRED` (state used, unknown or over 10 minutes), `502 GOOGLE_REFUSED` (Google refused the code, or its token did not check out), `403 EMAIL_NOT_VERIFIED`, `409 EMAIL_NOT_PROVEN` / `OTHER_ACCOUNT_LINKED`, `401 DEACTIVATED` |
| `POST /login/code` | — | `{ email }` or `{ phoneNumber }` → `{ sent: true, message }`, **the same answer whether or not an account matches**; a code is sent only to a real, active, activated account (a phone only when verified). `403 METHOD_OFF` when that way is off; `429 TOO_MANY_CODES` |
| `POST /login/code/verify` | — | `{ email \| phoneNumber, code, trustToken? }` → tokens, or `{ secondStep }`; `401 BAD_CODE` / `CODE_EXPIRED`, `429 TOO_MANY_TRIES` |
| `POST /login/second-step/send` | — | `{ ticket, method: 'email' \| 'sms' }` → `{ sent, method, sentTo }` — "send me a code by email instead" |
| `POST /login/second-step/verify` | — | `{ ticket, method, code, trustDevice? }` → tokens, plus `trustToken` when `trustDevice` and `AUTH_2FA_TRUST_DAYS` > 0; `401 SIGN_IN_EXPIRED` once the ticket is used, 10 minutes old, or after 5 wrong authenticator codes |
| `POST /refresh` | — | `{ refreshToken }` → a new `{ accessToken, refreshToken, user, access }` |
| `POST /logout` | — | `{ refreshToken }` → ends that session |
| `POST /forgot-password` | — | `{ email }` → the same message whether or not the address exists; emails `AUTH_RESET_URL?token=…` (or `<resetBaseUrl>/auth/reset-password` when the router is given `resetBaseUrl`). `503` for every address alike when the reset address or mail is not set up |
| `POST /reset-password` | — | `{ token, newPassword }`; `400` once the link is older than `AUTH_RESET_TOKEN_EXPIRY_MINUTES`. Activates an account that was never activated (the link proves the address) |
| `GET /me` | ✓ | `{ user, access }` — `user` is the token's claims. With `x-verify-tenant` (`{ "l1": "<company>", "l2": "<workspace>" }`), `access` is as the user is there: their own roles plus the ones their membership gives them ([roles held in a company](#roles-held-in-a-company-or-workspace)). Not a member: `403 NOT_A_MEMBER`; unreadable: `400 BAD_TENANT` |
| `GET /verify` | ✓ | the check every app's gate makes on every request — see [Every request is checked](#every-request-is-checked) |
| `POST /catalog/register` | catalog token | an app's routes and menus, at startup — see [An app registers what it serves](#an-app-registers-what-it-serves). `401 NOT_A_CATALOG_TOKEN` for any other token, `400 CATALOG_INVALID` naming what is wrong |
| `GET /profile` · `PUT /profile` | ✓ | `{ id, email, name, phoneNumber, phoneVerified, profilePicUrl, isActivated }`; PUT takes `name`, `phoneNumber`, `email` |
| `POST /profile/avatar` | ✓ | multipart `avatar`, an image up to 2 MB; stores the file name only — serving `UPLOAD_DIR` is the app's job |
| `POST /change-password` | ✓ | `{ oldPassword, newPassword }`; ends every session |
| `GET /sign-in-ways` | ✓ | `{ methods, password, google: { email, linkedOn, lastUsedOn } \| null, phone: { number, verified } \| null }` — my ways in |
| `POST /set-password` | ✓ | `{ newPassword }` — a first password for an account that came by Google; `409 HAS_PASSWORD` when it has one |
| `DELETE /sign-in-ways/:provider` | ✓ | unlink Google (`google`); `404 NOT_LINKED`, `409 LAST_WAY_IN` when it is the only way in |
| `POST /request-phone-otp` | ✓ | `{ phoneNumber? }` — needs an SMS provider registered with `@xeplr/utils`. The number is stored cleaned (`+91 98765-43210` → `+919876543210`); `409 PHONE_TAKEN` when another account has it verified |
| `POST /verify-phone-otp` | ✓ | `{ code }` → `{ phoneVerified: true }`; `409 PHONE_TAKEN` if someone else verified it meanwhile |
| `GET /two-factor` | ✓ | `{ mode, methods, method, authenticator, phoneNumber, phoneVerified, trustDays, signIn }` — my second step |
| `POST /two-factor/authenticator` | ✓ | `{ issuer? }` → `{ secret, otpauthUrl }` for the app (QR or typed); held 15 minutes, not used until confirmed |
| `POST /two-factor/authenticator/confirm` | ✓ | `{ code }` from the app → stores the secret (encrypted) and makes the app my second step |
| `POST /two-factor/method` | ✓ | `{ method: 'authenticator' \| 'email' \| 'sms' \| null }`; `null` turns it off (`409 REQUIRED` when `AUTH_2FA=required`); `409 NOT_SET_UP` for an app not set up or a number not verified |
| `POST /sse-ticket` | ✓ | `{ scopes? }` (default `['user:me:*']`) → `{ ticket, expiresIn: 30 }` |

### `/auth/api/admin`

**Every admin route requires a valid token and is checked against the catalog** (`accessGate`, see [Every request is checked](#every-request-is-checked)): a signed-in user without a role mapped to the route gets `403`. System APIs among them (role create, rename, delete and copy) are Super Admin only on top of that — [system scope](#system-scope). So are the `menu-items` routes.

**A company's admin acts in their company only** (multi-tenant apps, `AUTH_TENANT_HEADER` set; since 1.11.2). The catalog, the role mappings and every account belong to the whole install, so anyone but the Super Admin is limited to the company named in `AUTH_TENANT_HEADER`. Without this, one company's admin could list every user on the install and give themselves an admin role for the whole install, which is admin of every company.

- **They must be a member of that company,** and hold the route **in that company**. Both are checked again in the handler (`reachOf`), not only by the gate: the gate may have decided with another company, because `x-verify-tenant` is the caller's to send. Otherwise: `400 NO_COMPANY`, `403 NOT_A_MEMBER`, or `403 DISABLED`.
- **`GET /users`:** only the company's members. Each role says `heldIn: 'install'` (given by the Super Admin; shown, not changeable here) or `heldIn: 'company'`.
- **`POST /user-role`:** gives or takes a role **in the company**, as a row in `userTenantsMapping` (one per role; a person may hold several there, `0018`), never install-wide. The person must be a member (`404` if not). Taking away their only role keeps them a member. A role given for the whole install is refused, `403 INSTALL_ROLE`.
- **`POST /users/:id/activate` and `/two-factor/reset`:** members only; anyone else is `404`.
- **What a role reaches** (`access-role`, `module-role`, `module-state`): only for the company's own roles (`mtId1` = the company). A generic role (Viewer, Creator…) is every company's: `403 INSTALL_WIDE`.
- **The catalog itself** (`POST /master/apis|pages|elements|menus`, and their deletes): Super Admin only, `403 INSTALL_WIDE`.
- **A single-tenant app** (`AUTH_TENANT_HEADER=none`) keeps the install as its admin's reach: there is one company.

**A workspace's admin acts in their workspace only** (1.17). An app may give an admin role inside ONE workspace (BI's `WorkspaceAdmin`, held on `userTenantsMapping` at `l2`). The people routes — `GET /users` and `/members` — then reach that workspace, and nothing more (`peopleReach` in `lib/adminRouter.js`):

- **Which workspace:** the one the request names (`x-verify-tenant` `l2`, else the app's workspace header). They must hold an active membership there, stamped with this company (`mtId1`). The app's `sso.checkTenancy(fn)` must say the workspace is the company's: without that check registered, none counts. They must also hold the route there. Otherwise `403 DISABLED`.
- **`GET /users`:** that workspace's members, with the roles held there (`heldIn: 'workspace'`).
- **`POST /members`:** to that workspace only — `workspaces: [{ mtId2: <theirs>, roles }]`. No company-wide `roles`, no deeper levels, never the company's admin role (`CompanyAdmin`) or Super Admin: `403 WORKSPACE_ONLY`. The person's company membership is made bare, as being in one of its workspaces needs.
- **`GET /members/:userId`:** that workspace's rows only; not a member there `404`.
- **`DELETE /members/:userId`:** `?mtId2=<theirs>` only: never out of the company or another workspace (`403 WORKSPACE_ONLY`).
- **Everything company-wide stays the company's admin's:** `user-role`, activating an account, the two-step reset, what a role reaches. These keep `reachOf`, where a role held in a workspace does not count.

| route | |
|---|---|
| `GET /users` | users with their roles, `isActivated`, `twoFactorMethod`, `hasAuthenticator`, and `invitePending` (invited, no password set yet — they activate by accepting the invite). A company's admin: its members only, roles marked `heldIn` |
| `POST /users/:id/two-factor/reset` | `users:edit` — clears someone's second step (method and authenticator); every device they trusted asks again. For a person who lost their phone |
| `GET /sso/keys` · `POST /sso/keys` · `DELETE /sso/keys/:id` | `sso:manage` — the company's [SSO](#company-sso) keys: list (no key, no hash), make `{ name }` → `201 { id, name, key, keyPrefix }` (the key shown once; `409 TOO_MANY_KEYS` past two live), revoke (`404 KEY_NOT_FOUND` for another company's) |
| `GET /sso/calls` | `sso:manage` — `{ calls }`, the company's latest calls made with its keys (`?limit`, at most 500) |
| `POST /members` | `users:edit` — **add a person to the company**: `{ email, name?, roles?: ['Editor', …], workspaces?: [{ mtId2: '<plant>', mtId3?, roles? }], appName? }` → `201 { user: { id, email, name, invitePending }, invited, resent, memberships }`. No account → **invited** (an account with no password, and the accept-invite email; `AUTH_INVITE_URL` unset or mail failing → `503`, nobody added). Invited and never accepted → invited again. An activated account is added as it is — except one holding no role of its own (invited before accepting gave the sign-up roles): it gets the `AUTH_REGISTER_ROLES` roles, so it can open the app and pick this company; unset → `503 REGISTER_ROLES_NOT_SET`, nobody added. `roles` are held in the company; each workspace makes them a member there holding its `roles` (the deepest level named; the ones above it, bare). A workspace is checked by the app's `sso.checkTenancy(fn)` — without one, only the Super Admin may name one (`403 WORKSPACE_UNCHECKED`). Refused: a bad email `400`, a deactivated account `409 DEACTIVATED`, a system role `403 SYSTEM_SCOPE`, another company's role `404 ROLE_NOT_FOUND`, a workspace not the company's `403 NOT_A_MEMBER` |
| `GET /members/:userId` | `users:view` — `{ userId, memberships: [{ level: 'company' \| 'mtId2' …, value, role }] }`, this company's only; not a member `404` |
| `DELETE /members/:userId` | `users:edit` — `?mtId2=…` takes them out of that workspace; naming none, out of the company and all its workspaces (`{ removed, from }`). Roles given for the whole install stay |
| `POST /users/:id/activate` | `users:edit` — activates an account without its emailed link and grants the `AUTH_REGISTER_ROLES` roles; `409` if already activated or invited without a password yet |
| `GET /roles` | `[{ id, name, scope, mtId1 }]`: the current company's roles and the generic ones; system roles only for Super Admin |
| `GET /access-items` | `{ apis, pages, elements, menus }`, each with its roles |
| `POST /user-role` | `{ userId, roleId, assign }` — grant or remove a role: for the install (Super Admin, single-tenant apps), else in the company → `{ ok, heldIn: 'company' }` |
| `POST /access-role` | `{ type: apis\|pages\|elements\|menus, itemId, roleId, assign }` |
| `POST /module-role` | `{ module, action, roleId, assign }` — every item of every type whose group is `module:action` |
| `GET /master/<type>` | `<type>` is `roles`, `apis`, `pages`, `elements` or `menus` |
| `POST /master/<type>` | `{ id?, name, … }` — update with `id`, create without |
| `POST /master/<type>/delete` | `{ id }` |
| `POST /master/roles/copy` | Super Admin — `{ roleIds, companyIds }` → `{ copied: [{ roleId, companyId, newRoleId }], skipped: [{ roleId, companyId, reason }] }` |
| `POST /master/apis/scope` | Super Admin — `{ id, scope: 'system' \| 'company' }`: the "Super Admin only" switch; refused for a locked API |
| `GET /menu-items` | Super Admin — [menu keys and labels](#menu-keys-and-labels) |
| `POST /menu-items` | Super Admin — `{ items: [{ name, label, sortOrder, isHidden }] }` |
| `POST /menu-items/add` | Super Admin — `{ name, label, isPublic? }` |
| `POST /menu-items/remove` | Super Admin — `{ name }` |
| `GET /access-requests` | Super Admin — `?state=pending` (default) \| `declined` \| `approved` \| `all` → `{ required, state, requests: [{ id, email, name, state, requestedOn, decidedOn, decidedBy, note, activated }], counts: { pending, declined, approved } }`, newest first, at most 500. [Sign-up approval](#sign-up-approval-a-waitlist) |
| `POST /access-requests/:userId/approve` | Super Admin — `{ note? }` → `{ message, user, emailed }`: in from their next request, and emailed. `404` no such user, `409 NOT_A_REQUEST` (never asked) or `ALREADY_DECIDED` |
| `POST /access-requests/:userId/decline` | Super Admin — `{ note? }` → `{ message, user }`: refused with `ACCESS_DECLINED`; nobody is emailed; approving later still works |

## The access object

`/login`, `/refresh` and `/me` return what the user may use — the union of their roles' mappings and every `isPublic` row:

```json
{
  "roles": ["Admin"],
  "pages": ["Profile", "User Roles"],
  "apis": ["/auth/api/me", "/auth/api/admin/users"],
  "menus": ["Tasks", "Profile"],
  "menuItems": [{ "name": "Tasks", "label": "TSK", "sortOrder": 1 }, { "name": "Profile", "label": "Profile", "sortOrder": null }],
  "elements": ["Assign Role Button"]
}
```

- `menus` are **keys** — what app code matches on.
- `menuItems` are what to show for those keys, **in rail order**: by `sortOrder`, rows without one after, ties by label. `label` falls back to the key. **Hidden items are left out** of both.

**Cached in Redis** (under `REDIS_PREFIX`):

| key | lifetime | cleared by |
|---|---|---|
| `access:user:<id>` — the object above | 5 min | that user's login, `POST /user-role` for that user, any `menu-items` change |
| `access:userRoles:<id>` — role ids for `accessMiddleware` | 5 min | that user's login, `POST /user-role` |
| `access:public` — public apis, pages, menus | 10 min | `access-role`, `module-role`, any delete, any `menu-items` change |
| `access:api:<name>` — one API's rule | 10 min | the same |

Menu-item changes clear every cached access object, so the `/me` the UI asks for next already carries them. Starting the service (`boot()`) clears the rules and every access object too, whenever it ran a migration — Redis outlives a restart, so an app migration that maps a role to an API takes effect at once rather than up to 10 minutes later. Other catalog changes clear only the shared rules; another user's own access object can lag by up to 5 minutes.

## Menu keys and labels

Migration `0009` splits what code refers to from what people read:

| column | |
|---|---|
| `name` | the **key**. What app code matches in `drawerItems` / `settingsOverrides`, and what roles are mapped to. Never shown; never renamed |
| `label` | what people see. Empty shows the key |
| `sortOrder` | position in the rail; empty sorts after the numbered ones |
| `isHidden` | kept and still role-mapped, but not shown — reversible, unlike delete |

Why the split: renaming a menu in the UI must not break the code that looks it up or the role mappings that grant it.

An app's own menu rows come from its `migrations-auth` SQL, with `name` = key. After that, a Super Admin changes how they look from the app:

```
GET  /auth/api/admin/menu-items
→ [{ id, name, label, shown, sortOrder, isHidden, isPublic, menuGroup }]      every row, hidden included

POST /auth/api/admin/menu-items         { "items": [{ "name": "Tasks", "label": "TSK", "sortOrder": 1, "isHidden": false }] }
→ { changed }        only label, sortOrder and isHidden change; label null or "" clears it; sortOrder is a whole number or null

POST /auth/api/admin/menu-items/add     { "name": "form:crop", "label": "Crops", "isPublic": true }
→ { name, created }  e.g. a form added to the menu; public unless isPublic is false; placed last;
                     an existing key is relabelled and un-hidden instead of duplicated

POST /auth/api/admin/menu-items/remove  { "name": "form:crop" }
→ { removed }        deletes the row and its role mappings
```

Bad input answers `400` with the reason.

### System scope

Some things are not a company's business: managing roles, assigning licences, anything that acts on the whole install. They carry **`scope = 'system'`** (on `apis` and `roles`). Everything else is `company`, the default, and works as before.

| | Super Admin | Everyone else |
|---|---|---|
| A **system API** | allowed | refused `403` (`code: 'SYSTEM_SCOPE'`), whatever the role mappings say |
| A **system role** (Super Admin itself) | sees, edits, assigns | never listed, cannot assign or change |
| Granting a system API to a role | refused: system APIs are never granted | refused |

System APIs never appear in the Access Matrix (`/admin/access-items` leaves them out), and `/admin/access-role` and `/admin/module-role` refuse or skip them. The Super Admin role itself cannot be deleted, even by Super Admin.

**A row's name** is a path (every method) or `"METHOD path"` (that method only), so a `GET` can stay open on a path whose `POST` is a system action.

**Two ways to make an API system:**

- **A migration**, which travels with the code to every install (below). Add `"scopeLocked" = true` to pin it: a locked API cannot be switched off from the UI.
- **Super Admin's "Super Admin only" switch** in Master Settings → APIs, for people building an app without code. It calls `POST /auth/api/admin/master/apis/scope { id, scope: 'system' | 'company' }`, itself a locked system API, and takes effect at once. Only Super Admin sees the switch or may call the route. A locked API cannot be switched off (`400`, `code: 'SCOPE_LOCKED'`). Role mappings are kept, so switching an API back restores who had it.

Master Settings refuses to rename or delete a system API's row, since that would leave the route unguarded. `scope` is not an editable field in its ordinary save.

**Registering a product's own system API** is one row in the product's `migrations-auth` directory, with no change here:

```sql
INSERT INTO "apis" (id, name, "apiGroup", "scope", "isPublic", "isActive", "mtId1", "recordCreatedDate", "recordModifiedDate")
SELECT encode(gen_random_bytes(12), 'hex'), 'POST /api/licences/assign', 'licences:edit', 'system', false, true, '*', now(), now()
WHERE NOT EXISTS (SELECT 1 FROM "apis" WHERE name = 'POST /api/licences/assign');
```

To make APIs that are already registered system APIs, update their rows the same way:

```sql
UPDATE "apis" SET "scope" = 'system'
WHERE name IN ('POST /api/licences/assign', '/api/companies/create') AND "scope" <> 'system';
```

and the product mounts the guard in front of its routes, after its auth check:

```js
const { systemScopeGuard } = require('@xeplr/auth');
router.use(systemScopeGuard());
```

The guard reads the catalog (cached with the other access rules, cleared by `clearAccessRules()`) and fails closed: if the catalog cannot be read, it answers `503` rather than letting a request through. The auth service's own admin routes are behind it already.

Super Admin is the user `0008_super_admin.sql` creates from `AUTH_SUPER_ADMIN_EMAIL` / `AUTH_SUPER_ADMIN_PASSWORD`, which `@xeplr/cli` fills in for every new app.

**The role routes:**

```
GET  /auth/api/admin/master/roles           → [{ id, name, scope }]   no system roles unless Super Admin
POST /auth/api/admin/master/roles           { "name": "Workspace Admin" }             → { id }   system: create (scope 'company' unless given)
POST /auth/api/admin/master/roles           { "id": "…", "name": "Workspace Admins" }  → { id }   system: rename
POST /auth/api/admin/master/roles/delete    { "id": "…" }                              → { ok }   system
```

A new role appears as a column in the User Roles and Access Matrix screens of `@xeplr/ui-account` with no further change: both read this list.

## Access checks

**`accessMiddleware(options)`** guards your own API routes from the `apis` catalog:

```js
app.use('/api', auth.accessMiddleware())       // API name = req.baseUrl + req.path, e.g. "/api/orders"
```

| the API is | result |
|---|---|
| not in `apis` | open — refused `NOT_IN_CATALOG` with `AUTH_ROUTES=closed` |
| `isPublic` | open |
| in `apis` with no roles mapped | open — refused `NOT_MAPPED` with `AUTH_ROUTES=closed` |
| mapped to roles | Bearer token required (signature and expiry — not the Redis session), then the user's [access state](#access-states) |

Pass `apiNameResolver(req)` to name APIs differently. Unless `AUTH_ROUTES=closed`, unregistered means open: register every route that must be guarded.

**`requireRole('Admin', 'Super Admin')`** checks the role names in the token, with no database lookup.

### Access states

The gate answers one of four states, not true/false. Only `enabled` goes through:

| state | means | `accessMiddleware` |
|---|---|---|
| `enabled` | shown and usable | passes |
| `disabled` | shown, greyed out, not usable | `403 { code: 'DISABLED' }` |
| `hidden` | not shown | `403 { code: 'HIDDEN' }` |
| `unlicensed` | not shown: the API's module is not in the user's licence | `403 { code: 'UNLICENSED' }` |
| `awaiting` / `declined` | the person signed themselves up and waits for approval, or was declined ([Sign-up approval](#sign-up-approval-a-waitlist)) — for every request but their own account, a route with no catalog row too | `403 { code: 'AWAITING_APPROVAL' }` / `{ code: 'ACCESS_DECLINED' }`, with a sentence to show |

Anything else is refused as well: a state the gate does not know never lets a request through.

`accessService.userApiState(userId, apiName)` gives the state; `userHasApiAccess` is still there and is true only for `enabled`.

Where each state comes from, for a role:

| state | stored as |
|---|---|
| `hidden` | no mapping row |
| `enabled` | a mapping row, `state = 'enabled'` (the default) |
| `disabled` | a mapping row, `state = 'disabled'` (`0013_mapping_state`) |

A user with several roles gets the most open answer: one role with it enabled is enough. Workspace and user overrides are not stored yet.

The access object leaves disabled items out of `apis`, `pages` and `elements` (what callers check) and lists them under `disabled: { apis, pages, elements, menus }`. A disabled menu stays in `menuItems` with `disabled: true`, so a UI can grey it out instead of dropping it.

Set from the Access Matrix, through two admin routes:

| route | |
|---|---|
| `GET /module-states?scope=role` | `[{ module, action, roleId, state: 'disabled' }]` for the roles the caller can see |
| `POST /module-state` | `{ scope: 'role', roleId, module, action, state }`: `disabled` greys out every item of that module/action the role is mapped to; `enabled`, `inherit` or `null` clears it. `hidden` is refused (`BAD_STATE`): hidden is removing the mapping, through `module-role` |

Any other `scope` answers `400 SCOPE_NOT_SUPPORTED`.

### Every request is checked

An app made with `@xeplr/base-apis`' `createApp` never asks auth only "who is this". Its gate calls `GET /auth/api/verify` for every request it serves, naming that request, and auth answers both the token and the access state. The app has no setting that skips the access half.

```
GET /auth/api/verify
Authorization: Bearer <the caller's token>
x-verify-method: GET
x-verify-path: /widget-templates/abc
x-verify-tenant: {"l1":"<company>","l2":"<workspace>"}     ← when the request names one
```

**And whether the user belongs to the company and workspace the request names.** The gate sends them as `x-verify-tenant`, by level (`l1`–`l4`, as memberships are kept — auth needs no app's header names). A user without an active membership for each is refused here, `403 NOT_A_MEMBER`, before the app sees the request; Super Admin belongs to every one. This is the same check as `mtMembershipMiddleware` (`refusedTenant`, one function), so an app on `createApp` never adds it route by route. The answer carries `tenant: 'checked'` whenever it checked, so a gate can refuse an older auth that would have ignored the header.

| answer | when |
|---|---|
| `200 { user, access, state: 'enabled', api, tenant? }` | token good, API allowed (and, with `x-verify-tenant`, a member of each: `tenant: 'checked'`). `api` is the catalog row it matched, or `null` (not registered, so open) |
| `403 { code: 'DISABLED' }` · `403 { code: 'HIDDEN' }` | token good, API not allowed |
| `403 { code: 'UNLICENSED' }` | token good, but the API belongs to a module the user's licence does not include |
| `401` | bad or expired token (the same tolerance and `X-New-Token` sliding as every route) |
| `400 { code: 'NO_REQUEST' }` | no method or path named: nothing to check, so refused |
| `403 { code: 'NOT_A_MEMBER' }` | token good, but no membership for a company or workspace in `x-verify-tenant` |
| `400 { code: 'BAD_TENANT' }` | `x-verify-tenant` is not `{ "l1": "<id>", … }` of known levels: refused, never read past |

### An app registers what it serves

A package can't write its own `apis` rows: a row holds the full path, and only the app knows where it mounts the package (`/jobs` in one app, `/ops/jobs` in another). So **the app sends the package's catalog at startup, with its prefix applied**, and auth writes what is missing. `@xeplr/base-apis`' `app.mount` does this; by hand:

```js
var token = await require('@xeplr/auth').createCatalogToken('my-app');   // shares auth's Redis and REDIS_PREFIX
await fetch(authUrl + '/auth/api/catalog/register', { method: 'POST',
  headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
  body: JSON.stringify({
    source: '@xeplr/jobs',
    groups: ['jobs:view', 'jobs:run'],
    routes: [{ method: 'GET', path: '/jobs/runs/:id', group: 'jobs:view', label: 'Get job occurrence' },
             { method: 'POST', path: '/jobs/trigger', group: 'jobs:run' },
             { method: 'GET', path: '/jobs/health', public: true }],
    menus:  [{ name: 'Jobs', group: 'jobs:view' }]
  }) });
// → { source, added: { routes: [names], menus: [names] }, kept: n }
```

- **Only a catalog token gets in.** It acts as no user, so the ordinary token check refuses it everywhere else, and no sign-in token (not even Super Admin's) is taken here.
- **Checked whole.** Every route names a group from `groups` unless it is `public`; a group is `module:action`, or deeper (`configuration:access:view`); a method is GET, POST, PUT, PATCH or DELETE. One mistake refuses the whole catalog and nothing is written.
- **Insert only.** A route row is named `METHOD /path` (trailing slash dropped). A row or menu whose name exists is left as it is: from then on its group, public flag and role mappings are the admin's. Nothing is deleted.
- **A route may name the label row that guards it today:** `{ method, path, group, label: 'Take task' }`. Its new row gets exactly that row's roles (state and company kept, plus Super Admin, and its system scope). Within one group an app may grant routes unevenly — a Viewer takes inbox tasks but does not start runs — and the label keeps that. A label no row has falls back to the group.
- **Otherwise a new row goes to the roles that already hold its group, plus Super Admin.** A role mapped to any other row of the same group (the app's own `migrations-auth/`, or the Access Matrix) gets the new row too, with the same state and company — so a package registered into an app that already grants its groups (by label rows, say) keeps working for those roles. A group's system scope carries over. A group nobody holds yet is Super Admin's only, until the app grants it. Public rows are mapped to no one.
- **Processes starting together** take turns (`pg_advisory_xact_lock`), so each row is written once. The access cache is cleared when anything was added.

### Is every route in the catalog?

A route with no `apis` row is **open to anyone signed in**, and nothing reports it. So every app keeps a test that proves its catalog is complete, from the **real routers** and the **real migrations** — never a hand-kept list:

```js
var check = require('@xeplr/auth').catalogCheck;
check.recordRoutes(require('express'));            // BEFORE any router is built
var routes = check.listRoutes(buildApp()).routes;  // [{ method, path }] — express 4 and 5
var catalog = await check.buildCatalog({ connectionName: 'auth', dirs: [ /* XEPLR_AUTH_MIGRATIONS dirs */ ] });
var gaps = check.findGaps({ routes, catalog, publicPaths: ['/public/'] });
// { notInCatalog, unmapped, superAdminOnly, noGroup } — all four must be empty
```

`buildCatalog` applies this package's migrations and then `dirs` to a throwaway database on that (already resolved) connection, reads the catalog and drops it. `loadCatalog(knex)` reads an existing auth database instead. `findGaps` skips `publicPaths` (the gate never asks about them) and `isPublic` rows; `superAdminOnly` leaves out system-scope rows, which are Super Admin's alone by design. `listRoutes(app, { mapPath })` takes a `mapPath` for a router that rewrites `req.url`. A router built before `recordRoutes()` is listed under `unknown` rather than skipped.

**Closing the gaps: `AUTH_ROUTES`.** By default (`open`) a route with no row, or a row no role is mapped to, is let through. Switch an app over in two steps:

1. `AUTH_ROUTES=report` — nothing changes for anyone, and each gap is logged once as it is used: `[xeplr-auth] AUTH_ROUTES=report: GET /x has no catalog row — closed would refuse it (NOT_IN_CATALOG)`. With the `catalogCheck` test above passing, the log stays empty.
2. `AUTH_ROUTES=closed` — the gate refuses them: `403 NOT_IN_CATALOG` (no row) or `403 NOT_MAPPED` (a row, not public, no role), at `/verify`, in `accessGate()` and in `accessMiddleware()`, for Super Admin too. @xeplr/base-apis 3.3.4 passes both codes through as refusals (an older one reads them as a bad token).

**Planned for 2.0:** `closed` becomes the default, once every app runs closed.

**Which row a request is.** A catalog name is `METHOD path` or a bare path (every method), and a path may hold `:params`: `GET /widget-templates/:id` covers `GET /widget-templates/abc`. A last segment `*` covers one or more segments of any depth, for a route written as a pattern: `GET /factory/files/*` covers `GET /factory/files/a/b/c.png`. When several rows fit, more literal segments win, then a fixed length over `*`, then a row with a method over one without (`lib/apiMatch.js`). **Paths match the way Express routes them:** letter case is ignored, a trailing slash is optional and `//` counts as `/`, so `POST /Reports/Save/` is the row `POST /reports/save` (`:param` values are passed on untouched). A stricter match would let such a request reach the handler, which Express serves, while matching no row — and no row is `enabled`. The system-scope guard (`isSystemRequest`) compares the same way. In a `catalogCheck` test, give such a route its row's name with `listRoutes(app, { mapPath })`. The catalog names are cached under `access:api:catalog`, cleared with the other rules.

**Auth's own routes are checked the same way**, in-process: every signed-in route in `/auth/api` and every route in `/auth/api/admin` passes `accessGate()` (exported from `lib/accessMiddleware`) after the token check. Login, register, refresh and the other signed-out routes carry neither.

Three kinds of URL, and who gets them by default:

| kind | groups | default roles |
|---|---|---|
| system | `scope = 'system'` | Super Admin only, never mapped to a company role |
| admin | `users:*`, `access:*`, `settings:*` | Admin (0012); an app maps its own admin role, e.g. BI's CompanyAdmin |
| user | `account:*`, and an app's `*:view` / `*:create` / `*:edit` | every role that uses them |

These are migration defaults; the Access Matrix changes them.

**The consequence of switching this on:** an API mapped only to Super Admin is refused to everyone else. Map each registered API to every role that uses it.


### Licensed modules

Every catalog row (`apis`, `menus`, `uiPages`, `uiElements`) carries a `licenseModule` (`0007_license_module`):
- **`core`** is the default: sign-in, company selection, and anything that belongs to no product.
- **Anything else** names the product the row was sold as: `bi`, `warehouse`, `xflow`, and so on.

Roles say what a user's job lets them do; the licence says what was paid for. Access needs both.

What was paid for is the host's to say, not this library's. An on-premises install reads it from its licence, and a SaaS app from its billing. The host registers one function in the auth process, in the same boot file as [hooks](#hooks):

```js
var auth = require('@xeplr/auth')
auth.licence.use({
  modulesFor: async function(userId) { return ['bi', 'warehouse'] }   // this user's modules
})
auth.boot()
```

- **Nothing registered:** no filtering. Every module is allowed, exactly as before.
- **`core` is always allowed,** whatever the function answers: a user who cannot sign in cannot be told they are unlicensed.
- **APIs:** an API of another module is `unlicensed`, which `/verify`, `accessMiddleware` and `accessGate` answer with `403 UNLICENSED`. This is checked before roles, so no role mapping, public flag or missing mapping gets past it.
- **The access object:** it leaves those rows out entirely (`apis`, `pages`, `elements`, `menus`, public ones included). They are not greyed out: the product was not bought.
- **Timing:** the answer is folded into the user's cached access (5 minutes). A change, such as a seat given or taken, reaches the user within that, or at once after `accessService.clearUserAccess(userId)`.

## Multi-tenancy

`userTenantsMapping` records membership: `userId`, `level` (`l1`–`l4`, matching `mtId1`–`mtId4`), `value` (the app's own id at that level — auth owns no tenant tree), an optional `roleId`, `isActive`. One row per user, level and value.

`@xeplr/db`'s `mtMiddleware` trusts whatever tenant header it is given. `mtMembershipMiddleware` is what checks it: for each configured slot whose header is present, the caller needs an active membership row with that value, or gets `403 Not authorized for <slot> "<value>"`. An absent header is left alone. It does nothing when multi-tenancy is not enabled. **Super Admin passes whatever the headers say**: the role runs the whole install, so it goes into every company and workspace without a membership row.

**`'*'` in a header opens that level** — "do not filter by it" (`@xeplr/db`, *An open level*): a client of many studios sends studio `'*'` and their own client id. Allowed only when **both** hold, else `403`:

- the user has a membership row with **value `'*'` at that level** — opening a level is granted on purpose, never implied by belonging somewhere (a member of workspace `w1` must not read every workspace by sending `'*'`);
- **another level is named with a real id** the user is a member of — or **every** level is `'*'` (each with its grant): then `@xeplr/db` reads only the rows shared with everyone (screen designs, workflows). `'*'` with another header left out is refused.

A `'*'` row's `roleId` counts like any other membership role, whenever the request opens that level.

### Roles held in a company or workspace

A membership row's `roleId` is the role the user holds **there**. Whenever a request names that company or workspace, the roles that count are the user's own roles **plus** the roles on their own membership rows for the values it names. Outside it they don't apply. **Whoever creates a company is its CompanyAdmin this way** (Xeplr BI grants it when the company is made), while their own role stays what it was everywhere else: a self-registered Viewer is a Viewer on the platform and the admin of the one company they made.

- **Where it counts:** `/verify` (with `x-verify-tenant`, as an app's gate sends it), `/me` (with the same header), `accessMiddleware` and `accessGate` (`x-verify-tenant`, else the app's own MT headers when the process registered them, `tenantsOfRequest`). `accessGate`, on auth's own routes, falls back to the company in `AUTH_TENANT_HEADER` (BI: `x-company-id`, which every UI request carries; since 1.11.3), so a role held in that company counts there. That is how a company's admin reaches the Admin pages, and the admin routes then act in that same company (see `/auth/api/admin`). One function, `accessService.tenantRoleIdsOf(userId, tenants)`.
- **Naming a company gives nothing by itself.** Only the user's own active rows are read, so a header naming another company finds no role there; `/verify` and `/me` refuse it as `NOT_A_MEMBER` first.
- **A company role counts in all of its workspaces**, a workspace role only in that workspace: a request naming `{ l1, l2 }` reads both rows.
- **Cached per user and tenant** under `access:user:<id>:…`, 5 minutes. After changing a membership's role, `clearUserAccess(userId)` makes it count at once.

### Roles belong to a company

Two separate questions: **where** a row belongs (`mtId1`) and **who** may use it (`scope`, see [system scope](#system-scope)).

| row | `mtId1` |
|---|---|
| APIs, menus, pages, elements | `'*'`, generic: every company |
| System roles (Super Admin) and the seeded roles | `'*'` |
| Any other role | the company it was created in, from `AUTH_TENANT_HEADER`, even when Super Admin creates it |

- Creating a company role with no company selected is refused (`400`, `code: 'NO_COMPANY'`).
- Lists show the current company's roles and the generic ones. Another company's role is not found (`404`) for rename or delete.
- A role name is unique within its company (`409` otherwise), not across companies.
- With `AUTH_TENANT_HEADER=none` every role is generic, as before.
- Roles saved before this (no `mtId1`) are made generic by migration `0010`, so nothing disappears.

**Copy to companies.** Super Admin picks roles in one company and copies them into others: `POST /auth/api/admin/master/roles/copy { roleIds, companyIds }`. Each target gets an **independent** copy, with the same name and the same grants (apis, pages, elements, menus), that it can then change on its own. A company that already has a role of that name keeps its own: the copy is skipped and reported, never overwritten. System roles are not copied.

```js
app.use(authMiddleware)                        // needs req.user.id
app.use(mtMiddleware())                        // @xeplr/db
app.use(auth.mtMembershipMiddleware())         // auth initialised in this process
// auth running as its own service:
app.use(auth.mtMembershipMiddleware({ userTenantsMapping: authAttach.model('UserTenantsMapping') }))
```

## Hooks

```js
auth.hooks.on('user', 'create', async function(id) { /* … */ })
```

One handler per identifier and event — registering again replaces it. A handler that throws is logged and never breaks the operation.

| identifier | events |
|---|---|
| `user` | `create` (register, invite), `update` (activate, invite accepted, password and profile changes, approved or declined), `login`, `approval-requested` (a sign-up waiting for approval is activated) |
| `roles` | `create`, `update`, `delete` |
| `apis`, `pages`, `elements`, `menus` | `create`, `update`, `delete` — the `master` routes |
| `userRolesMapping` | `create`, `delete` |
| `apisRolesMapping`, `pagesRolesMapping`, `elementsRolesMapping`, `menusRolesMapping` | `create`, `delete` |

Hooks run in the process that did the work — register them in the same script that calls `boot()`, not in your API process.

## Tests

`test/signupApproval.test.js` runs the waitlist over HTTP (local PostgreSQL and Redis, real mail; skipped without them): the setting's values; a sign-up waits — signs in, told so, its own account only, `/verify` and auth's own gate refuse, a route with no catalog row too; the owner told once, the name escaped; the Super Admin's list, approve (emailed, in at once on the same token, who decided), decline (no mail, `ACCESS_DECLINED`, the note kept to 500, approve later); only the Super Admin decides; never held — an invite, everyone while off, a sign-up while off; Google with no account; an app running auth in-process.

```sh
npm test          # node --test test/*.test.js
```

`test/signInSteps.test.js` covers signing in with a code and the second step, against local PostgreSQL and Redis, real mail and a real SMS provider call:
- an emailed code: the same answer for anyone, used once, five per 15 minutes;
- a mobile number: verified only, one account per number, typed without `+91`;
- the authenticator: set up, stored encrypted, a code good once;
- an emailed code instead of the app;
- `required` with nothing set up;
- never asked twice for the same proof;
- a trusted device, and an admin reset;
- the settings refused by name, and text messages with no provider.

`test/companySso.test.js` runs company SSO over HTTP with two companies (local PostgreSQL and Redis, real tokens and sessions, real mail for the second step; skipped without them): who manages keys; keys shown once, two live at most, revoked for good, another company's out of reach; no key, a wrong one or a person's token refused; register, again, with no email, linking a member, refusing an account elsewhere, refusing without `AUTH_REGISTER_ROLES`; roles — system, another company's, a workspace's, taken away; one company's key against the other's people, and a body naming another company; tickets by id, email and number, used once, a second step after one; sign out everywhere; a company's own code mapping, refusing and never changing the company; an app's workspace check; the record of calls.

`test/googleSignIn.test.js` runs Google sign-in over HTTP (local PostgreSQL and Redis, real mail; skipped without them). **Google itself is stood in for at one step**: a local server answers Google's token and signing-key endpoints with tokens signed by a key made in the test, because Google blocks automated sign-ins. Before a release, sign in once by hand against real Google. Everything on our side runs as in production. It covers:
- turned off, and the missing setting named;
- a new account, the same Google account after its Gmail address changed, an existing password account, one signed up and never activated (password dropped), one invited;
- an email typed onto an account refused until a reset proves it, an unverified Google email, a deactivated account, a second Google account;
- a state used twice, another sign-in's nonce, another client's audience, another issuer, a key Google does not publish;
- PKCE and the client secret sent to Google;
- a second step after Google; a first password; unlinking, and the last way in;
- the unique email index, and an install with duplicate emails migrating anyway.

`test/signUpFlow.test.js` runs the whole sign-up flow over HTTP against a local PostgreSQL and Redis, with real mail: nodemailer (the workspace dev dependency) talks SMTP to a small listener inside the test. It is skipped when any of the three is missing.

`test/scopedRoles.test.js` checks roles held in a company or workspace (local PostgreSQL and Redis; skipped without either): the company a Viewer created lets them import there and only there (`HIDDEN` naming none, or another company where they are a plain member; `NOT_A_MEMBER` naming a stranger's); a workspace role counts in that workspace and the company role in all of its workspaces; `/me` answers as the user is in the company named; a role taken away is gone after `clearUserAccess`; an app running auth in-process (`accessMiddleware`) reads the company from the request.

`test/verifyTenant.test.js` checks the membership answer on real memberships (local PostgreSQL and Redis; skipped without either): a member of company and workspace passes and is told `tenant: 'checked'`; another company, another workspace and a switched-off membership are `403 NOT_A_MEMBER`; Super Admin passes; a request naming none is not checked and does not claim to be; an unreadable `x-verify-tenant` is `400 BAD_TENANT`.

`test/internalToken.test.js` (local Redis): a token the server made is served as its user, for its whole life; one nobody made is refused; it ends when its time is up; 30 seconds unless asked, never more than 5 minutes; a sign-in token is checked as before.

`test/menuItems.test.js` needs a local PostgreSQL (the usual `PG*` variables): it creates and drops a throwaway database, and is skipped when none is reachable. The token-decision and `REDIS_PREFIX` tests need nothing.

## License

MIT
