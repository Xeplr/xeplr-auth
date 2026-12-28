const approval = require('./approval');
const { cache } = require('@xeplr/utils');
const User = require('../models/User');
const Api = require('../models/Api');
const UiPage = require('../models/UiPage');
const Menu = require('../models/Menu');
const UiElement = require('../models/UiElement');
const Role = require('../models/Role');
const UserTenantsMapping = require('../models/UserTenantsMapping');
const { visibleItems } = require('./menuService');
const { matchApi } = require('./apiMatch');
const licence = require('./licence');

// Cache TTLs (seconds)
const USER_ACCESS_TTL = 300;    // 5 min — user's full access object
const API_RULES_TTL = 600;      // 10 min — api public/role data (changes rarely)

// Cache key helpers
// With a company/workspace named, the answer includes the roles held there,
// so it is cached per tenant too. Both stay under access:user:<id>, which
// clearUserAccess() and clearAllAccess() clear.
const SLOT_KEYS = ['l1', 'l2', 'l3', 'l4'];
function tenantSuffix(tenants) {
  if (!tenants) return '';
  var parts = SLOT_KEYS.filter(function(k) { return tenants[k]; }).map(function(k) { return k + '=' + encodeURIComponent(String(tenants[k])); });
  return parts.length ? ':t:' + parts.join('&') : '';
}
const userAccessKey = (userId, tenants) => `access:user:${userId}${tenantSuffix(tenants)}`;
const tenantRolesKey = (userId, tenants) => `access:user:${userId}:roles${tenantSuffix(tenants)}`;
const apiRulesKey = (apiName) => `access:api:${encodeURIComponent(apiName)}`;
const publicItemsKey = 'access:public';
const catalogKey = 'access:api:catalog';   // under access:api:*, so clearAccessRules() clears it

/**
 * THE ROLES A USER HOLDS IN A COMPANY OR WORKSPACE — the roleId on their own
 * membership rows (userTenantsMapping) for the values a request names.
 * Whoever creates a company is its CompanyAdmin this way: in that company
 * only, while their own role stays what it was everywhere else.
 *
 * Only the user's OWN rows count, so naming a company in a header can never
 * give a role: without a membership row there, there is nothing to read
 * (and /verify refuses the request as NOT_A_MEMBER first).
 *
 * @param tenants  { l1: '<company>', l2: '<workspace>' }; absent → none
 * @returns role ids, cached per user and tenant
 */
async function tenantRoleIdsOf(userId, tenants) {
  if (!userId || !tenantSuffix(tenants)) return [];
  var key = tenantRolesKey(userId, tenants);
  var cached = await cache.get(key);
  if (Array.isArray(cached)) return cached;
  var rows = await UserTenantsMapping.query()
    .where({ userId: userId, isActive: true })
    .whereNotNull('roleId')
    .where(function(q) {
      SLOT_KEYS.forEach(function(k) {
        if (tenants[k]) q.orWhere({ level: k, value: String(tenants[k]) });
      });
    })
    .select('roleId');
  var ids = [...new Set(rows.map(function(r) { return r.roleId; }))];
  await cache.set(key, ids, USER_ACCESS_TTL);
  return ids;
}

/**
 * Fetch the full access object for a user — with `tenants`, as they are in
 * that company/workspace: their own roles plus the ones held there.
 * Cached in Redis. Use clearUserAccess() to invalidate.
 */
async function getUserAccess(userId, tenants) {
  // Check cache first
  const cached = await cache.get(userAccessKey(userId, tenants));
  if (cached) return cached;

  const user = await User.query()
    .findById(userId)
    .withGraphFetched('roles.[apis, uiPages, uiElements, menus]');

  // Waiting for approval, or declined: nothing to show yet. Not cached as
  // such — the approval clears it, and the answer must change at once.
  if (await approval.heldState(userId)) {
    return { roles: [], pages: [], apis: [], menus: [], menuItems: [], elements: [], held: true };
  }

  if (!user || !user.roles) {
    const empty = { roles: [], pages: [], apis: [], menus: [], menuItems: [], elements: [] };
    await cache.set(userAccessKey(userId, tenants), empty, USER_ACCESS_TTL);
    return empty;
  }

  // The roles held in the named company/workspace, beside the user's own.
  const own = new Set(user.roles.map(function(r) { return r.id; }));
  const scopedIds = (await tenantRoleIdsOf(userId, tenants)).filter(function(id) { return !own.has(id); });
  const scoped = scopedIds.length
    ? await Role.query().findByIds(scopedIds).withGraphFetched('[apis, uiPages, uiElements, menus]')
    : [];
  const roles = user.roles.concat(scoped);

  // Rows of a module this user is not licensed for are left out entirely:
  // not greyed, not usable. See lib/licence.js.
  const modules = await licence.modulesFor(userId);
  function licensed(row) { return licence.allows(modules, row.licenseModule); }

  const roleNames = new Set();
  const pages = new Set();
  const apis = new Set();
  const menuRows = [];
  const elements = new Set();

  // A DISABLED mapping (the row's state) is shown but not usable: it stays
  // out of apis / pages / elements, which is what callers check, and is
  // listed under `disabled` instead. A menu stays on the rail, marked
  // disabled, so the UI can grey it out rather than drop it.
  const disabledApis = new Set();
  const disabledPages = new Set();
  const disabledElements = new Set();
  const disabledMenus = new Set();
  const enabledMenus = new Set();
  function sortInto(rows, enabled, disabled) {
    for (const row of rows || []) {
      if (!licensed(row)) continue;
      if (row.state === 'disabled') disabled.add(row.name);
      else enabled.add(row.name);
    }
  }

  for (const role of roles) {
    roleNames.add(role.name);
    sortInto(role.apis, apis, disabledApis);
    sortInto(role.uiPages, pages, disabledPages);
    sortInto(role.uiElements, elements, disabledElements);
    sortInto(role.menus, enabledMenus, disabledMenus);
    if (role.menus) {
      for (const menu of role.menus) if (licensed(menu)) menuRows.push(menu);
    }
  }

  // Add public items — public to every role, still only within the licence.
  const publicItems = await getPublicItems();
  const publicModules = publicItems.licenseModules || {};
  function licensedPublic(kind, name) { return licence.allows(modules, publicModules[kind + ':' + name]); }
  for (const api of publicItems.apis) if (licensedPublic('api', api)) apis.add(api);
  for (const page of publicItems.pages) if (licensedPublic('page', page)) pages.add(page);
  // Rows, not just names: a hidden item is left out, and each keeps its label
  // and position. Caches written before labels existed carry names only.
  for (const menu of publicItems.menuItems || publicItems.menus.map((name) => ({ name }))) {
    if (licensedPublic('menu', menu.name)) menuRows.push(menu);
  }
  for (const name of publicItems.menus || []) if (licensedPublic('menu', name)) enabledMenus.add(name);
  // Enabled through any role (or public) beats disabled through another.
  const menuItems = visibleItems(menuRows).map(function(m) {
    return (disabledMenus.has(m.name) && !enabledMenus.has(m.name)) ? Object.assign({}, m, { disabled: true }) : m;
  });
  function notIn(set, enabled) { return [...set].filter(function(n) { return !enabled.has(n); }); }

  const access = {
    roles: [...roleNames],
    pages: [...pages],
    apis: [...apis],
    // KEYS — what the app's drawerItems / settingsOverrides match on.
    menus: menuItems.map((m) => m.name),
    // What to SHOW for each key, in rail order: [{ name, label, sortOrder }].
    menuItems,
    elements: [...elements],
    // Shown greyed out, not usable: { apis, pages, elements, menus } names.
    disabled: {
      apis: notIn(disabledApis, apis),
      pages: notIn(disabledPages, pages),
      elements: notIn(disabledElements, elements),
      menus: notIn(disabledMenus, enabledMenus)
    }
  };

  await cache.set(userAccessKey(userId, tenants), access, USER_ACCESS_TTL);
  return access;
}

/**
 * Get all public items (cached separately, shared across users).
 */
async function getPublicItems() {
  const cached = await cache.get(publicItemsKey);
  if (cached) return cached;

  const [publicApis, publicPages, publicMenus] = await Promise.all([
    Api.query().where({ isPublic: 1 }),
    UiPage.query().where({ isPublic: 1 }),
    Menu.query().where({ isPublic: 1 })
  ]);

  const result = {
    apis: publicApis.map(a => a.name),
    pages: publicPages.map(p => p.name),
    menus: publicMenus.filter(m => !m.isHidden).map(m => m.name),
    menuItems: publicMenus.map(m => ({ name: m.name, label: m.label || null, sortOrder: m.sortOrder === undefined ? null : m.sortOrder, isHidden: !!m.isHidden })),
    // 'api:<name>' / 'page:<name>' / 'menu:<name>' → licenseModule, for rows of a product.
    licenseModules: {}
  };
  publicApis.forEach(function(a) { if (a.licenseModule && a.licenseModule !== licence.CORE) result.licenseModules['api:' + a.name] = a.licenseModule; });
  publicPages.forEach(function(p) { if (p.licenseModule && p.licenseModule !== licence.CORE) result.licenseModules['page:' + p.name] = p.licenseModule; });
  publicMenus.forEach(function(m) { if (m.licenseModule && m.licenseModule !== licence.CORE) result.licenseModules['menu:' + m.name] = m.licenseModule; });

  await cache.set(publicItemsKey, result, API_RULES_TTL);
  return result;
}

/**
 * Get cached API rule (public flag + role IDs).
 * Avoids repeated DB lookups in middleware.
 */
async function getApiRule(apiName) {
  const cacheKey = apiRulesKey(apiName);
  const cached = await cache.get(cacheKey);
  if (cached) return cached;

  const api = await Api.query()
    .findOne({ name: apiName })
    .withGraphFetched('roles');

  if (!api) {
    // Not registered = open
    const rule = { exists: false, isPublic: true, roleIds: [], licenseModule: licence.CORE };
    await cache.set(cacheKey, rule, API_RULES_TTL);
    return rule;
  }

  // roleIds: roles that may use it. disabledRoleIds: roles that see it
  // greyed out (the mapping row's state). Unmapped only when neither has any.
  var mapped = api.roles || [];
  var roleIds = mapped.filter(function(r) { return r.state !== 'disabled'; }).map(function(r) { return r.id; });
  var disabledRoleIds = mapped.filter(function(r) { return r.state === 'disabled'; }).map(function(r) { return r.id; });
  const rule = {
    exists: true,
    isPublic: !!api.isPublic,
    unmapped: mapped.length === 0,
    roleIds,
    disabledRoleIds,
    licenseModule: api.licenseModule || licence.CORE
  };

  await cache.set(cacheKey, rule, API_RULES_TTL);
  return rule;
}

/**
 * AUTH_ROUTES: what the gate makes of a route that has no catalog row, or a
 * row with no role mapped to it.
 *
 *   open    (default) let it through, as always
 *   report  let it through, and log it once: what `closed` would refuse
 *   closed  refuse it: not_in_catalog (403 NOT_IN_CATALOG) or not_mapped
 *           (403 NOT_MAPPED), for everyone, Super Admin too
 *
 * Read at call time; a value it does not know throws, naming the setting
 * (checked at boot, so a typo never quietly leaves routes open).
 */
var ROUTE_MODES = ['open', 'report', 'closed'];
var ROUTE_GAPS = ['not_in_catalog', 'not_mapped'];

function routesMode() {
  var raw = process.env.AUTH_ROUTES;
  var mode = raw === undefined || raw === null || String(raw).trim() === '' ? 'open' : String(raw).trim().toLowerCase();
  if (ROUTE_MODES.indexOf(mode) === -1) {
    var err = new Error('AUTH_ROUTES has "' + raw + '"; allowed: ' + ROUTE_MODES.join(', '));
    err.code = 'AUTH_SETTING_INVALID';
    throw err;
  }
  return mode;
}

var reported = new Set();

/** The state for a gap (not_in_catalog | not_mapped) under AUTH_ROUTES. */
function gapState(gap, what) {
  var mode = routesMode();
  if (mode === 'closed') return gap;
  if (mode === 'report') {
    var key = gap + ' ' + what;
    if (!reported.has(key)) {
      reported.add(key);
      console.warn('[xeplr-auth] AUTH_ROUTES=report: ' + what + (gap === 'not_in_catalog'
        ? ' has no catalog row' : ' has no role mapped') + ' — closed would refuse it (' + gap.toUpperCase() + ')');
    }
  }
  return 'enabled';
}

/** A rule's gap, or null: no row → not_in_catalog; a row, not public, no role → not_mapped. */
function gapOf(rule) {
  if (!rule.exists) return 'not_in_catalog';
  if (!rule.isPublic && rule.unmapped) return 'not_mapped';
  return null;
}

/**
 * Access states. A gate answers one of these, not true/false:
 *
 *   enabled     shown and usable
 *   disabled    shown, greyed out, not usable: the API refuses it
 *   hidden      not shown: the API refuses it
 *   unlicensed  not shown: the API belongs to a module the user's licence
 *               does not include (lib/licence.js). Checked before roles, so
 *               no role, public flag or missing mapping gets past it.
 *
 * A role mapping row decides: no row → hidden; a row → its state (enabled,
 * or disabled from the Access Matrix). Several roles: the most open wins.
 */
var ACCESS_STATES = ['enabled', 'disabled', 'hidden', 'unlicensed'];

/**
 * The state for an API rule and a user's role ids. Pure, so it can be tested
 * without a database.
 */
function apiStateFor(rule, userRoleIds) {
  // Not registered in DB, or marked public, or no role mappings = open
  if (!rule.exists || rule.isPublic || rule.unmapped) return 'enabled';
  var userRoleSet = new Set(userRoleIds || []);
  function holds(ids) { return (ids || []).some(function(id) { return userRoleSet.has(id); }); }
  // One role that may use it is enough; disabled only when every role the
  // user holds for it has it disabled.
  if (holds(rule.roleIds)) return 'enabled';
  if (holds(rule.disabledRoleIds)) return 'disabled';
  return 'hidden';
}

/** The user's role ids, cached for the gate. */
async function userRoleIdsOf(userId) {
  var userRoleCacheKey = `access:userRoles:${userId}`;
  var userRoleIds = await cache.get(userRoleCacheKey);
  if (userRoleIds) return userRoleIds;

  var user = await User.query()
    .findById(userId)
    .withGraphFetched('roles');

  userRoleIds = (user && user.roles) ? user.roles.map(function(r) { return r.id; }) : [];
  await cache.set(userRoleCacheKey, userRoleIds, USER_ACCESS_TTL);
  return userRoleIds;
}

/**
 * A user's state for a specific API: 'enabled' | 'disabled' | 'hidden'.
 * Uses cached API rules and cached user roles — with `tenants`, the roles
 * held in that company/workspace as well (tenantRoleIdsOf).
 */
async function userApiState(userId, apiName, tenants) {
  var rule = await getApiRule(apiName);
  if (rule.exists && !licence.allows(await licence.modulesFor(userId), rule.licenseModule)) return 'unlicensed';
  var gap = gapOf(rule);
  if (gap) return gapState(gap, apiName);
  if (rule.isPublic) return 'enabled';
  var ids = (await userRoleIdsOf(userId)).concat(await tenantRoleIdsOf(userId, tenants));
  return apiStateFor(rule, ids);
}

/** Every API name in the catalog, cached like the other access rules. */
async function catalogApiNames() {
  var cached = await cache.get(catalogKey);
  if (Array.isArray(cached)) return cached;
  var rows = await Api.query().select('name');
  var names = rows.map(function(r) { return r.name; });
  await cache.set(catalogKey, names, API_RULES_TTL);
  return names;
}

/**
 * A user's state for a REQUEST: the catalog row it matches (method, path,
 * :params), then that row's state. Not registered → enabled (open), unless
 * AUTH_ROUTES=closed (not_in_catalog).
 *
 * @returns { api, state }   api is the matched name, or null
 */
async function requestApiState(userId, method, path, tenants) {
  // A sign-up waiting for approval (lib/approval.js) is refused BEFORE the
  // catalog: a request matching no row is otherwise let through, and a
  // waiting account must reach nothing but its own account.
  var held = await approval.heldState(userId);
  if (held && !approval.isSelfRequest(method, path)) {
    return { api: matchApi(await catalogApiNames(), method, path), state: held };
  }
  var api = matchApi(await catalogApiNames(), method, path);
  if (!api) return { api: null, state: gapState('not_in_catalog', String(method || '').toUpperCase() + ' ' + path) };
  return { api: api, state: await userApiState(userId, api, tenants) };
}

/** True only when the state is enabled. Kept for callers that want a yes/no. */
async function userHasApiAccess(userId, apiName, tenants) {
  return (await userApiState(userId, apiName, tenants)) === 'enabled';
}

/**
 * Clear all cached access data for a user.
 * Call this on login so the user gets fresh permissions.
 */
async function clearUserAccess(userId) {
  await Promise.all([
    cache.del(userAccessKey(userId)),
    // Per company/workspace, and the roles held there.
    cache.delPattern(`access:user:${userId}:*`),
    cache.del(`access:userRoles:${userId}`)
  ]);
}

/**
 * Clear all cached API rules and public items.
 * Call this when you modify role mappings, isPublic flags, etc.
 */
async function clearAccessRules() {
  await Promise.all([
    cache.del(publicItemsKey),
    cache.delPattern('access:api:*')
  ]);
}

/** Every cached access answer — after the catalog itself changes (a menu renamed, added, hidden). */
async function clearAllAccess() {
  await Promise.all([
    clearAccessRules(),
    cache.delPattern('access:user:*')
  ]);
}

module.exports = {
  ACCESS_STATES,
  ROUTE_MODES,
  ROUTE_GAPS,
  routesMode,
  gapState,
  gapOf,
  apiStateFor,
  clearAllAccess,
  getUserAccess,
  requestApiState,
  tenantRoleIdsOf,
  userApiState,
  userHasApiAccess,
  clearUserAccess,
  clearAccessRules,
  getApiRule,
  getPublicItems
};
