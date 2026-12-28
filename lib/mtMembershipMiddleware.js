const { getMtConfig } = require('@xeplr/db');
const UserTenantsMapping = require('../models/UserTenantsMapping');
const { isSuperAdmin } = require('./systemScope');

var SLOT_KEYS = ['l1', 'l2', 'l3', 'l4'];
var OPEN = '*';   // @xeplr/db MT_ALL: a request's '*' opens a level

/**
 * Rejects a request whose MT header values don't match a real membership
 * grant for the caller — mtMiddleware (in @xeplr/db) trusts any header value
 * to filter/stamp rows, this is what actually checks the caller is allowed to
 * use it. Mount AFTER authMiddleware (needs req.user.id) and AFTER
 * @xeplr/db's mtMiddleware() (reads the same headers).
 *
 * Super Admin passes whatever the headers say: the role runs the whole
 * install, so it is a member of every company by definition.
 *
 * A header that's simply absent is left alone — the existing fail-closed
 * query modifier in BaseModel already handles "missing" (empty result set).
 * This only rejects a PRESENT but unauthorized value (403).
 *
 * @param {object} [options]
 * @param {typeof UserTenantsMapping} [options.userTenantsMapping] - a bound
 *   model class, e.g. `auth.attach().model('UserTenantsMapping')` when auth
 *   runs as its own standalone service. Omit if you called auth.init() in
 *   this same process (Model.knex is already globally bound there).
 *
 *   var { mtMembershipMiddleware } = require('@xeplr/auth');
 *   app.use(mtMiddleware());               // @xeplr/db — sets mtId context
 *   app.use(mtMembershipMiddleware());     // this — rejects forged values
 */
/**
 * THE ONE MEMBERSHIP CHECK — this middleware's, and GET /verify's (which
 * every app's gate asks on every request, @xeplr/base-apis remoteAuth).
 *
 * @param user     the signed-in user ({ id, roles })
 * @param tenants  { l1: 'c1', l2: 'w1' } — a level absent or empty is not asked
 * @param Model    a bound UserTenantsMapping (default: this package's)
 * @returns null when the user may use every value; else { level, value }, the
 *          first one refused. Super Admin may use any: running the whole
 *          install is the role. Everyone else needs a membership row per value.
 *
 * '*' at a level OPENS it — "do not filter by this level" (@xeplr/db
 * tenantWhere). Allowed only when both hold:
 *   - the user holds a membership row with value '*' at that level: opening
 *     a level is given on purpose, never implied by belonging somewhere (a
 *     member of workspace w1 must not read every workspace by sending '*');
 *   - another level is named with a real id the user belongs to — or EVERY
 *     level named is '*': then @xeplr/db reads only the rows shared with
 *     everyone (a screen's design, a workflow), which any tenant may read.
 *     '*' beside a level left out is refused: that is not every level.
 */
/** Every registered level named, each '*' (the levels this process knows). */
function everyLevelOpen(tenants) {
  var cfg;
  try { cfg = getMtConfig(); } catch (e) { return false; }
  var slots = (cfg && cfg.slots) || {};
  var keys = SLOT_KEYS.filter(function(k) { return slots[k]; });
  if (!keys.length) keys = SLOT_KEYS.filter(function(k) { return tenants && tenants[k] !== undefined && tenants[k] !== null && tenants[k] !== ''; });
  return keys.length > 0 && keys.every(function(k) { return tenants && String(tenants[k]) === OPEN; });
}

async function refusedTenant(user, tenants, Model) {
  Model = Model || UserTenantsMapping;
  if (isSuperAdmin(user)) return null;
  var firstOpen = null;
  var pinned = false;
  for (var i = 0; i < SLOT_KEYS.length; i++) {
    var key = SLOT_KEYS[i];
    var value = tenants && tenants[key];
    if (value === undefined || value === null || value === '') continue;
    value = String(value);
    if (value === OPEN) { if (!firstOpen) firstOpen = key; }
    else pinned = true;
    var grant = await Model.query()
      .where({ userId: user.id, level: key, value: value, isActive: true })
      .first();
    if (!grant) return { level: key, value: value };
  }
  if (firstOpen && !pinned && !everyLevelOpen(tenants)) return { level: firstOpen, value: OPEN };
  return null;
}

/**
 * x-verify-tenant → { l1: '…', … }, or null when it is not one: an object of
 * known levels (l1–l4), each a non-empty id. Anything else is refused rather
 * than read past — a check that cannot read what it was asked must not pass.
 */
function readTenants(header) {
  var parsed;
  try { parsed = JSON.parse(header); } catch (e) { return null; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  var keys = Object.keys(parsed);
  if (!keys.length) return null;
  for (var i = 0; i < keys.length; i++) {
    var v = parsed[keys[i]];
    if (SLOT_KEYS.indexOf(keys[i]) === -1 || typeof v !== 'string' || !v || v.length > 255) return null;
  }
  return parsed;
}

/**
 * The company/workspace a request is about, as levels: x-verify-tenant when
 * it says (an app's gate asking /verify, a UI asking /me), else the app's own
 * MT headers when this process registered them. null when neither names one;
 * false when x-verify-tenant is there but unreadable.
 */
function tenantsOfRequest(req) {
  var header = req.headers && req.headers['x-verify-tenant'];
  if (header) return readTenants(header) || false;
  var mtConfig;
  try { mtConfig = getMtConfig(); } catch (e) { return null; }
  if (!mtConfig || !mtConfig.enabled) return null;
  var tenants = {};
  SLOT_KEYS.forEach(function(key) {
    var slot = mtConfig.slots[key];
    var value = slot && req.headers[slot.header];
    if (typeof value === 'string' && value) tenants[key] = value;
  });
  return Object.keys(tenants).length ? tenants : null;
}

function mtMembershipMiddleware(options) {
  options = options || {};
  var Model = options.userTenantsMapping || UserTenantsMapping;

  return async function(req, res, next) {
    try {
      var mtConfig = getMtConfig();
      if (!mtConfig.enabled || !req.user || !req.user.id) return next();
      var tenants = {};
      SLOT_KEYS.forEach(function(key) {
        var slot = mtConfig.slots[key];
        if (slot) tenants[key] = req.headers[slot.header];
      });
      var refused = await refusedTenant(req.user, tenants, Model);
      if (refused) {
        var slot = mtConfig.slots[refused.level];
        return res.status(403).json({ error: 'Not authorized for ' + ((slot && slot.name) || refused.level) + ' "' + refused.value + '"' });
      }
      next();
    } catch (err) {
      if (req.log) req.log.error(err.message, { stack: err.stack });
      res.status(500).json({ error: 'Something went wrong' });
    }
  };
}

module.exports = mtMembershipMiddleware;
module.exports.refusedTenant = refusedTenant;
module.exports.SLOT_KEYS = SLOT_KEYS;
module.exports.readTenants = readTenants;
module.exports.tenantsOfRequest = tenantsOfRequest;
