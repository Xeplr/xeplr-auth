/**
 * COMPANY SSO — a company's own system manages its people over an API, with
 * a key that belongs to that company. The routes are lib/ssoRouter.js (the
 * company's system) and lib/adminRouter.js /sso/* (the company's admin: keys).
 *
 * THE KEY IS THE COMPANY. Every call is held to the key's company (mtId1);
 * nothing in a request can name another. A company's system can therefore:
 *   - register a person into its company, or link a person who is ALREADY a
 *     member of it (one person, one account) — never take over an account
 *     that belongs elsewhere: that is refused (ACCOUNT_ELSEWHERE);
 *   - give and take its own roles and generic ones — never a system role;
 *   - sign its people in with a one-time ticket, and out everywhere.
 *
 * ITS OWN CODE. A company can have code written for it alone, plugged in by
 * the host app at start-up — never in this package, which is public:
 *
 *   require('@xeplr/auth').sso.forCompany('<companyId>', {
 *     mapRequest: async function(operation, body, ctx) { return body; },  // their shape → ours
 *     mapUser: function(user, ctx) { return user; },                       // ours → theirs
 *     beforeRegister: async function(person, ctx) {},                      // throw to refuse
 *     afterSignIn: async function(user, ctx) {}
 *   });
 *
 * It runs after the key is checked, so it can never change which company it
 * acts for: the company id is set again after mapRequest.
 *
 * WORKSPACES. mtId2–mtId4 are the app's ids; auth cannot tell which company a
 * workspace belongs to. Memberships are stamped with the key's company, and
 * an app that can tell registers sso.checkTenancy(fn) to refuse a workspace
 * that is not the company's. Without it the ids are taken as given — the
 * app's data stays apart anyway, keyed by company and workspace together.
 */
var crypto = require('crypto');
var utils = require('@xeplr/utils');
var { normalizeEmail } = require('@xeplr/utils/isomorphic');
var { formatDbDateTime } = utils;
var { generateId } = require('./authHelper');
var { refusal, grantRoles, registerRoleIds } = require('./userRoles');
var { clearUserAccess } = require('./accessService');
var { destroyAllUserSessions } = require('./sessionService');
var hooks = require('./hooks');
var signInSteps = require('./signInSteps');
var User = require('../models/User');
var Role = require('../models/Role');
var UserLogin = require('../models/UserLogin');
var UserTenantsMapping = require('../models/UserTenantsMapping');

var KEY_HEADER = 'x-xeplr-sso-key';
var LIVE_KEYS = 2;
var TICKET_SECONDS = 60;
var LEVELS = ['l2', 'l3', 'l4'];
var GENERIC = '*';

// ── The company's own code ───────────────────────────────────────────────

var _companies = {};
var _providers = {};
var _tenancyCheck = null;
var HOOKS = ['mapRequest', 'mapUser', 'beforeRegister', 'afterSignIn'];
// The common steps. A provider's function of the same name runs after the
// step, with its answer: (answer, body, ctx) → a new answer, or nothing to keep it.
var STEPS = ['register', 'getUser', 'giveRole', 'takeRole', 'signOut', 'signIn', 'remove', 'roles'];
var OPERATION_STEP = { 'register': 'register', 'get-user': 'getUser', 'give-role': 'giveRole', 'take-role': 'takeRole',
  'sign-out': 'signOut', 'sign-in': 'signIn', 'remove': 'remove', 'roles': 'roles' };
var PROVIDER_NAME = /^[a-z0-9][a-z0-9_-]{0,39}$/;
var ROUTE_METHODS = ['get', 'post', 'put', 'delete'];

function checkCode(where, code, allowed) {
  Object.keys(code).forEach(function(k) {
    if (allowed.indexOf(k) === -1) throw new Error(where + ': unknown hook "' + k + '" (known: ' + allowed.join(', ') + ')');
    if (k !== 'routes' && typeof code[k] !== 'function') throw new Error(where + ': ' + k + ' must be a function');
  });
}

function forCompany(companyId, code) {
  if (!companyId) throw new Error('sso.forCompany: a company id is required');
  code = code || {};
  checkCode('sso.forCompany', code, HOOKS);
  _companies[String(companyId)] = code;
}

/**
 * A company's own code, by name: registered once at start-up by the host app
 * (never in this package), and used by the company the Super Admin links to
 * the name. Every hook is optional:
 *   mapRequest, mapUser, beforeRegister, afterSignIn   as forCompany()
 *   register, getUser, … (STEPS)   after the common step: (answer, body, ctx) → answer
 *   authenticate(body, ctx) → login   ask the company's own server who this is,
 *                                      before a sign-in ticket is made; falsy refuses
 *   routes: [{ method, path, run(ctx, body, req) }]   its own calls, at /sso/own/<path>
 */
function provider(name, code) {
  if (!PROVIDER_NAME.test(String(name || ''))) throw new Error('sso.provider: a name of lower-case letters, digits, - and _ (got "' + name + '")');
  code = code || {};
  checkCode('sso.provider("' + name + '")', code, HOOKS.concat(STEPS, ['authenticate', 'routes']));
  var routes = code.routes || [];
  if (!Array.isArray(routes)) throw new Error('sso.provider("' + name + '"): routes must be a list');
  routes.forEach(function(r) {
    if (!r || ROUTE_METHODS.indexOf(String(r.method || '').toLowerCase()) === -1) throw new Error('sso.provider("' + name + '"): a route needs a method (' + ROUTE_METHODS.join(', ') + ')');
    if (typeof r.path !== 'string' || r.path.charAt(0) !== '/') throw new Error('sso.provider("' + name + '"): a route path starts with /');
    if (typeof r.run !== 'function') throw new Error('sso.provider("' + name + '"): route ' + r.path + ' needs run()');
  });
  _providers[name] = code;
}

/** The names of the providers registered in this process. */
function providerNames() { return Object.keys(_providers).sort(); }

/** Remove a company's code, or a provider (tests, or a host that reloads it); nothing = all. */
function forget(companyId) {
  if (companyId === undefined) { _companies = {}; _providers = {}; return; }
  delete _companies[String(companyId)];
  delete _providers[String(companyId)];
}

/** An app that knows its workspaces: fn(companyId, level, value) → true when it is the company's. */
function checkTenancy(fn) {
  if (fn !== null && typeof fn !== 'function') throw new Error('sso.checkTenancy: a function, or null');
  _tenancyCheck = fn;
}

/** The code for a call: the company's provider when it has one, else forCompany()'s. */
function codeOf(ctx) {
  if (ctx && ctx.provider) return _providers[ctx.provider] || {};
  return _companies[String(ctx && ctx.companyId)] || {};
}

// ── The Super Admin's switch, per company ────────────────────────────────

async function settingsOf(companyId) {
  var row = await User.knex()('ssoCompanies').where({ companyId: String(companyId) }).first();
  return { companyId: String(companyId), enabled: Boolean(row && row.enabled), provider: (row && row.provider) || null };
}

async function listCompanies() {
  var rows = await User.knex()('ssoCompanies').select('companyId', 'enabled', 'provider', 'recordModifiedDate').orderBy('companyId');
  var keys = await User.knex()('ssoKeys').where({ isActive: true }).whereNull('revokedOn').select('companyId').count('* as n').groupBy('companyId');
  var live = {};
  keys.forEach(function(k) { live[k.companyId] = Number(k.n); });
  return rows.map(function(r) {
    return { companyId: r.companyId, enabled: Boolean(r.enabled), provider: r.provider || null,
      providerLoaded: !r.provider || Boolean(_providers[r.provider]), liveKeys: live[r.companyId] || 0, changedOn: r.recordModifiedDate };
  });
}

/** The Super Admin switches SSO on or off for a company, and links its provider (a loaded name, or null). */
async function setCompany(companyId, body, by) {
  if (!companyId) throw refusal('BAD_REQUEST', 'companyId is required');
  body = body || {};
  var current = await settingsOf(companyId);
  var enabled = body.enabled === undefined ? current.enabled : body.enabled === true;
  var name = body.provider === undefined ? current.provider : (body.provider ? String(body.provider) : null);
  if (name && !_providers[name]) {
    throw refusal('PROVIDER_UNKNOWN', 'No company code named "' + name + '" is loaded on this server' +
      (providerNames().length ? ' (loaded: ' + providerNames().join(', ') + ')' : ' (none is loaded)'));
  }
  var now = formatDbDateTime();
  await User.knex()('ssoCompanies')
    .insert({ companyId: String(companyId), enabled: enabled, provider: name, recordCreatedDate: now, recordModifiedDate: now, recordCreatedBy: by || null, recordModifiedBy: by || null })
    .onConflict('companyId').merge({ enabled: enabled, provider: name, recordModifiedDate: now, recordModifiedBy: by || null });
  return settingsOf(companyId);
}

/** Refuses a call for a company that is switched off, or whose code is not loaded here. */
function readyOrRefuse(ctx) {
  if (!ctx.enabled) throw Object.assign(refusal('SSO_OFF', 'Single sign-on is switched off for this company'), { status: 403 });
  if (ctx.provider && !_providers[ctx.provider]) {
    // Its own code would be skipped without a word: refuse instead.
    throw Object.assign(refusal('PROVIDER_NOT_LOADED', 'This company\'s own sign-in code ("' + ctx.provider + '") is not loaded on this server'), { status: 503 });
  }
}

/** A provider's function of the same name as the step, after it: a new answer, or the same. */
async function afterStep(ctx, operation, answer, body) {
  var name = OPERATION_STEP[operation];
  var fn = name && codeOf(ctx)[name];
  if (!fn) return answer;
  var out;
  try { out = await fn(answer, body, contextFor(ctx)); } catch (err) { throw companyRefusal(err); }
  return out === undefined ? answer : out;
}

/** A provider's own route for this call, or null. */
function ownRoute(ctx, method, path) {
  var routes = codeOf(ctx).routes || [];
  var clean = '/' + String(path || '').replace(/^\/+|\/+$/g, '').toLowerCase();
  return routes.filter(function(r) {
    return String(r.method).toLowerCase() === String(method).toLowerCase() && ('/' + r.path.replace(/^\/+|\/+$/g, '').toLowerCase()) === clean;
  })[0] || null;
}

async function runOwnRoute(ctx, route, body, req) {
  try { return await route.run(contextFor(ctx), body, req); } catch (err) { throw companyRefusal(err); }
}

/** What a company's code is handed: its company, and the common steps for that company alone. */
function contextFor(ctx) {
  return {
    companyId: ctx.companyId, keyId: ctx.keyId, provider: ctx.provider || null,
    sso: {
      register: function(body) { return register(ctx, body || {}); },
      getUser: function(externalId) { return getUser(ctx, externalId); },
      giveRole: function(externalId, body) { return giveRole(ctx, externalId, body || {}); },
      takeRole: function(externalId, role, where) { return takeRole(ctx, externalId, role, where || {}); },
      signOut: function(externalId) { return signOutEverywhere(ctx, externalId); },
      signIn: function(body) { return signIn(ctx, body || {}); },
      remove: function(externalId) { return remove(ctx, externalId); },
      roles: function() { return roles(ctx); }
    }
  };
}

/** A refusal from a company's own code: its message, 400 unless it says otherwise. */
function companyRefusal(err) {
  if (err && err.code && err.status) return err;
  var e = refusal((err && err.code) || 'REFUSED_BY_COMPANY', (err && err.message) || 'Refused by the company\'s own rules');
  e.status = (err && err.status) || 400;
  return e;
}

async function runHook(ctx, name, args) {
  var fn = codeOf(ctx)[name];
  if (!fn) return undefined;
  try { return await fn.apply(null, args); } catch (err) { throw companyRefusal(err); }
}

/** The request as the common API reads it, through the company's mapRequest; the company is the key's. */
async function mapRequest(ctx, operation, body) {
  var mapped = await runHook(ctx, 'mapRequest', [operation, Object.assign({}, body || {}), contextFor(ctx)]);
  var out = Object.assign({}, mapped === undefined ? (body || {}) : mapped);
  delete out.mtId1;
  delete out.companyId;
  return out;
}

async function mapUser(ctx, user) {
  var mapped = await runHook(ctx, 'mapUser', [user, contextFor(ctx)]);
  return mapped === undefined ? user : mapped;
}

// ── Keys ─────────────────────────────────────────────────────────────────

function hashKey(key) { return crypto.createHash('sha256').update(String(key)).digest('hex'); }

async function listKeys(companyId) {
  var rows = await User.knex()('ssoKeys').where({ companyId: companyId }).orderBy('recordCreatedDate', 'desc');
  return rows.map(function(k) {
    return { id: k.id, name: k.name, keyPrefix: k.keyPrefix, createdOn: k.recordCreatedDate, lastUsedOn: k.lastUsedOn, revokedOn: k.revokedOn, live: k.isActive && !k.revokedOn };
  });
}

/** → { id, name, key, keyPrefix } — the key itself is shown this once. */
async function makeKey(companyId, name, by) {
  if (!name || !String(name).trim()) throw refusal('BAD_REQUEST', 'A name for the key is required (which system uses it)');
  if (!(await settingsOf(companyId)).enabled) {
    throw refusal('SSO_OFF', 'Single sign-on is switched off for this company. The Super Admin switches it on.');
  }
  var live = await User.knex()('ssoKeys').where({ companyId: companyId, isActive: true }).whereNull('revokedOn').count('* as n');
  if (Number(live[0].n) >= LIVE_KEYS) {
    throw refusal('TOO_MANY_KEYS', 'This company already has ' + LIVE_KEYS + ' live keys. Revoke one first.');
  }
  var key = 'xsso_' + crypto.randomBytes(32).toString('base64url');
  var now = formatDbDateTime();
  var row = {
    id: generateId(), companyId: companyId, name: String(name).trim().slice(0, 255),
    keyHash: hashKey(key), keyPrefix: key.slice(0, 12), isActive: true,
    recordCreatedDate: now, recordModifiedDate: now, recordCreatedBy: by || null, recordModifiedBy: by || null
  };
  await User.knex()('ssoKeys').insert(row);
  return { id: row.id, name: row.name, key: key, keyPrefix: row.keyPrefix };
}

async function revokeKey(companyId, id, by) {
  var now = formatDbDateTime();
  var n = await User.knex()('ssoKeys').where({ id: id, companyId: companyId }).whereNull('revokedOn')
    .update({ revokedOn: now, revokedBy: by || null, isActive: false, recordModifiedDate: now, recordModifiedBy: by || null });
  if (!n) throw refusal('KEY_NOT_FOUND', 'No live key with that id in this company');
  return { revoked: id };
}

/** The key in the request → { keyId, companyId, enabled, provider }, or a refusal. */
async function readKey(req) {
  var key = req.headers[KEY_HEADER];
  if (!key) throw Object.assign(refusal('SSO_KEY_REQUIRED', 'A company key is required (' + KEY_HEADER + ')'), { status: 401 });
  var row = await User.knex()('ssoKeys').where({ keyHash: hashKey(key), isActive: true }).whereNull('revokedOn').first();
  if (!row) throw Object.assign(refusal('SSO_KEY_INVALID', 'This company key is not valid, or was revoked'), { status: 401 });
  await User.knex()('ssoKeys').where({ id: row.id }).update({ lastUsedOn: formatDbDateTime() });
  var settings = await settingsOf(row.companyId);
  return { keyId: row.id, companyId: row.companyId, enabled: settings.enabled, provider: settings.provider };
}

async function recordCall(call) {
  try {
    await User.knex()('ssoCalls').insert(Object.assign({ id: generateId(), at: formatDbDateTime(), isActive: true }, call));
  } catch (e) { /* an audit row lost is not a reason to fail the call */ }
}

async function listCalls(companyId, limit) {
  return User.knex()('ssoCalls').where({ companyId: companyId })
    .select('id', 'keyId', 'operation', 'externalId', 'userId', 'status', 'code', 'at')
    .orderBy('at', 'desc').limit(Math.min(Number(limit) || 100, 500));
}

// ── People ───────────────────────────────────────────────────────────────

function providerOf(companyId) { return 'sso:' + companyId; }

/** Every account, deactivated ones too (User.query() leaves those out). */
function anyUser(where) { return User.knex()('users').where(where).first(); }

async function isMember(userId, companyId) {
  if (companyId === GENERIC) return true;
  return Boolean(await UserTenantsMapping.query().select('id')
    .where({ userId: userId, level: 'l1', value: String(companyId), isActive: true }).first());
}

/** The person this company's system knows by externalId — linked here, still a member. */
async function linkedUser(ctx, externalId) {
  if (!externalId) throw refusal('BAD_REQUEST', 'externalId is required');
  var link = await UserLogin.query().findOne({ provider: providerOf(ctx.companyId), subject: String(externalId) });
  if (!link) throw Object.assign(refusal('USER_NOT_FOUND', 'Nobody with that id in this company'), { status: 404 });
  var user = await anyUser({ id: link.userId });
  if (!user) throw Object.assign(refusal('USER_NOT_FOUND', 'Nobody with that id in this company'), { status: 404 });
  return { user: user, link: link };
}

/** Workspaces named in a body: { l2: '…', … } from mtId2–mtId4. */
function levelsOf(body) {
  var out = {};
  LEVELS.forEach(function(l, i) {
    var v = body['mtId' + (i + 2)];
    if (v !== undefined && v !== null && v !== '') out[l] = String(v);
  });
  return out;
}

async function checkLevels(ctx, levels) {
  var keys = Object.keys(levels);
  for (var i = 0; i < keys.length; i++) {
    if (_tenancyCheck && !(await _tenancyCheck(ctx.companyId, keys[i], levels[keys[i]]))) {
      throw Object.assign(refusal('NOT_A_MEMBER', keys[i].replace('l', 'mtId') + ' "' + levels[keys[i]] + '" is not this company\'s'), { status: 403 });
    }
  }
}

/** A role this company may give: its own or a generic one, never a system role. */
async function roleNamed(ctx, name) {
  if (!name) throw refusal('BAD_REQUEST', 'role is required');
  var role = await Role.query().select('id', 'name', 'scope', 'mtId1')
    .whereIn('mtId1', ctx.companyId === GENERIC ? [GENERIC] : [ctx.companyId, GENERIC])
    .whereRaw('lower(name) = lower(?)', [String(name).trim()]).first();
  if (!role) throw Object.assign(refusal('ROLE_NOT_FOUND', 'No role "' + name + '" in this company'), { status: 404 });
  if (role.scope === 'system') throw Object.assign(refusal('SYSTEM_SCOPE', '"' + role.name + '" is a system role: a company key cannot give it'), { status: 403 });
  return role;
}

/** A membership at `level` (l1 = the company), with `roleId` or bare — kept once. */
async function ensureMembership(ctx, userId, level, value, roleId, trx) {
  var M = trx ? UserTenantsMapping.bindKnex(trx) : UserTenantsMapping;
  var rows = await M.query().select('id', 'roleId').where({ userId: userId, level: level, value: value, isActive: true });
  if (rows.some(function(r) { return (r.roleId || null) === (roleId || null); })) return;
  if (roleId) {
    var bare = rows.filter(function(r) { return !r.roleId; })[0];
    if (bare) return M.query().findById(bare.id).patch({ roleId: roleId });
  } else if (rows.length) {
    return;
  }
  await M.query().insert({ id: generateId(), userId: userId, level: level, value: value, roleId: roleId || null,
    mtId1: ctx.companyId === GENERIC ? null : ctx.companyId, isActive: true });
}

function shape(user, externalId) {
  return { id: user.id, externalId: externalId, email: user.email, name: user.name, phoneNumber: user.phoneNumber || null, isActive: Boolean(user.isActive) };
}

/**
 * 7a. Register — or link — a person. Body (after mapRequest):
 * { externalId, email?, phone?, name?, mtId2?, mtId3?, mtId4?, roles?: ['Viewer', …] }.
 * → { user, created }
 */
async function register(ctx, body) {
  var externalId = body.externalId !== undefined && body.externalId !== null ? String(body.externalId).trim() : '';
  if (!externalId) throw refusal('BAD_REQUEST', 'externalId is required');
  var email = body.email ? String(body.email).trim().toLowerCase() : null;
  var phone = body.phone ? signInSteps.cleanPhone(body.phone) : null;
  var levels = levelsOf(body);
  await checkLevels(ctx, levels);
  var roles = [];
  var names = Array.isArray(body.roles) ? body.roles : (body.roles ? [body.roles] : []);
  for (var i = 0; i < names.length; i++) roles.push(await roleNamed(ctx, names[i]));

  await runHook(ctx, 'beforeRegister', [{ externalId: externalId, email: email, phone: phone, name: body.name || null, levels: levels, roles: names }, contextFor(ctx)]);

  var provider = providerOf(ctx.companyId);
  var created = false;
  var link = await UserLogin.query().findOne({ provider: provider, subject: externalId });
  var userId = link ? link.userId : null;
  if (userId) {
    // Taken out of the company earlier (remove), and deactivated because
    // this company had made it and it was in no other: back in.
    var was = await anyUser({ id: userId });
    if (was && !was.isActive && (await madeByCompany(ctx, was))) {
      await User.knex()('users').where({ id: userId }).update({ isActive: true, recordModifiedDate: formatDbDateTime(), recordModifiedBy: ctx.keyId });
    }
  }

  if (!userId) {
    // One person, one account — but only a person ALREADY in this company
    // may be linked. A company's key must never reach an account that
    // belongs elsewhere just by naming its email or number.
    var existing = null;
    if (email) existing = await anyUser({ normalizedEmail: normalizeEmail(email) });
    if (!existing && phone) existing = await signInSteps.findByVerifiedPhone(phone);
    if (existing) {
      if (!(await isMember(existing.id, ctx.companyId))) {
        throw Object.assign(refusal('ACCOUNT_ELSEWHERE', 'An account with this ' + (email ? 'email' : 'number') +
          ' exists and is not a member of this company. Invite them to the company first; then they can be linked.'), { status: 409 });
      }
      if (!existing.isActive) throw Object.assign(refusal('DEACTIVATED', 'Account is deactivated'), { status: 409 });
      userId = existing.id;
    }
  }

  // A new account gets what every account of this app gets — the sign-up
  // roles (AUTH_REGISTER_ROLES, BI: Viewer), as sign-up and Google do — and
  // then the company's. Without them it could open nothing until a company
  // is chosen, its own /me included. Unset → refused, as sign-up is.
  var baseRoleIds = userId ? null : await registerRoleIds();
  var now = formatDbDateTime();
  await User.knex().transaction(async function(trx) {
    if (!userId) {
      userId = generateId();
      created = true;
      // An account needs an address. A company's system that has none for
      // this person gets one that can never receive mail (.invalid, RFC 2606).
      var address = email || (externalId.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) + '@' + ctx.companyId.replace(/[^a-zA-Z0-9-]/g, '-') + '.sso.invalid');
      await User.bindKnex(trx).query().insert({
        id: userId, email: address, normalizedEmail: normalizeEmail(address),
        phoneNumber: phone, phoneVerified: false, name: body.name ? String(body.name) : null,
        pwd: null, pwdSalt: null, isActive: true, isActivated: true, activatedOn: now, activatedBy: ctx.keyId,
        // The company says this is the address; it has not been proven here.
        emailProvenOn: null,
        recordCreatedDate: now, recordModifiedDate: now, recordCreatedBy: ctx.keyId, recordModifiedBy: ctx.keyId
      });
      await grantRoles(userId, baseRoleIds, { by: ctx.keyId, knex: trx });
    }
    if (!link) {
      await UserLogin.bindKnex(trx).query().insert({ id: generateId(), userId: userId, provider: provider, subject: externalId,
        email: email, linkedOn: now, lastUsedOn: null, isActive: true, recordCreatedDate: now, recordModifiedDate: now });
    }
    if (ctx.companyId !== GENERIC) {
      if (!roles.length) await ensureMembership(ctx, userId, 'l1', ctx.companyId, null, trx);
      for (var r = 0; r < roles.length; r++) await ensureMembership(ctx, userId, 'l1', ctx.companyId, roles[r].id, trx);
    } else if (roles.length) {
      // A single-tenant install: no company to hold roles in — the account's own.
      await grantRoles(userId, roles.map(function(x) { return x.id; }), { by: ctx.keyId, knex: trx });
    }
    var lv = Object.keys(levels);
    for (var j = 0; j < lv.length; j++) await ensureMembership(ctx, userId, lv[j], levels[lv[j]], null, trx);
  });
  await clearUserAccess(userId);
  await hooks.fire('user', created ? 'create' : 'update', userId);
  var user = await anyUser({ id: userId });
  return { user: await mapUser(ctx, shape(user, externalId)), created: created };
}

/** 7c. The person, their memberships here and the roles held in them. */
async function getUser(ctx, externalId) {
  var found = await linkedUser(ctx, externalId);
  var rows = await UserTenantsMapping.query().select('level', 'value', 'roleId')
    .where({ userId: found.user.id, isActive: true })
    .where(function(q) {
      if (ctx.companyId === GENERIC) return q.whereNotNull('level');
      q.where({ level: 'l1', value: ctx.companyId }).orWhere(function(w) { w.whereIn('level', LEVELS).andWhere('mtId1', ctx.companyId); });
    });
  var roleIds = rows.map(function(r) { return r.roleId; }).filter(Boolean);
  var names = {};
  if (roleIds.length) (await Role.query().select('id', 'name').whereIn('id', roleIds)).forEach(function(r) { names[r.id] = r.name; });
  var memberships = rows.map(function(r) {
    return { level: r.level === 'l1' ? 'company' : r.level.replace('l', 'mtId'), value: r.value, role: r.roleId ? names[r.roleId] || null : null };
  });
  return { user: await mapUser(ctx, shape(found.user, String(externalId))), memberships: memberships };
}

/** Where a role goes: the deepest of mtId2–mtId4 named, else the company. */
function placeOf(ctx, body) {
  var levels = levelsOf(body);
  var deepest = LEVELS.filter(function(l) { return levels[l]; }).pop();
  return deepest ? { level: deepest, value: levels[deepest], levels: levels } : { level: 'l1', value: ctx.companyId, levels: {} };
}

/** 7e. Give a role, in the company or a workspace. */
async function giveRole(ctx, externalId, body) {
  var found = await linkedUser(ctx, externalId);
  var role = await roleNamed(ctx, body.role);
  var place = placeOf(ctx, body);
  await checkLevels(ctx, place.levels);
  if (ctx.companyId === GENERIC && place.level === 'l1') {
    await grantRoles(found.user.id, [role.id], { by: ctx.keyId });
  } else {
    await ensureMembership(ctx, found.user.id, place.level, place.value, role.id);
  }
  await clearUserAccess(found.user.id);
  await hooks.fire('userTenantsMapping', 'create', found.user.id);
  return { given: role.name, at: place.level === 'l1' ? 'company' : place.level.replace('l', 'mtId'), value: place.value };
}

/** 7f. Take a role away. The membership stays (bare) when it was the only role there. */
async function takeRole(ctx, externalId, roleName, query) {
  var found = await linkedUser(ctx, externalId);
  var role = await roleNamed(ctx, roleName);
  var place = placeOf(ctx, query || {});
  if (ctx.companyId === GENERIC && place.level === 'l1') {
    await User.knex()('userRolesMapping').where({ userId: found.user.id, roleId: role.id }).del();
  } else {
    var rows = await UserTenantsMapping.query().select('id', 'roleId')
      .where({ userId: found.user.id, level: place.level, value: place.value, isActive: true });
    var holding = rows.filter(function(r) { return r.roleId === role.id; });
    if (!holding.length) throw Object.assign(refusal('ROLE_NOT_HELD', 'They do not hold "' + role.name + '" there'), { status: 404 });
    for (var i = 0; i < holding.length; i++) {
      if (rows.length - i > 1) await UserTenantsMapping.query().deleteById(holding[i].id);
      else await UserTenantsMapping.query().findById(holding[i].id).patch({ roleId: null });
    }
  }
  await clearUserAccess(found.user.id);
  await hooks.fire('userTenantsMapping', 'delete', found.user.id);
  return { taken: role.name, at: place.level === 'l1' ? 'company' : place.level.replace('l', 'mtId'), value: place.value };
}

/** 7g. End every session the person has; their next request is refused. */
async function signOutEverywhere(ctx, externalId) {
  var found = await linkedUser(ctx, externalId);
  await destroyAllUserSessions(found.user.id);
  await clearUserAccess(found.user.id);
  return { signedOut: true };
}

/** Was this account made by one of this company's keys? */
async function madeByCompany(ctx, user) {
  if (!user.recordCreatedBy) return false;
  return Boolean(await User.knex()('ssoKeys').where({ id: user.recordCreatedBy, companyId: ctx.companyId }).first());
}

/**
 * 7h. Take the person out of this company: every membership here (the
 * company and its workspaces) ends, and every session. An account this
 * company made, now in no company at all, is deactivated; registering the
 * person again brings it back. An account that is also someone else's stays.
 */
async function remove(ctx, externalId) {
  var found = await linkedUser(ctx, externalId);
  var userId = found.user.id;
  // A single-tenant install has no company to leave: the account itself
  // goes (when this install's key made it), its roles kept for a return.
  if (ctx.companyId !== GENERIC) {
    await User.knex()('userTenantsMapping').where({ userId: userId })
      .where(function(q) {
        q.where({ level: 'l1', value: ctx.companyId }).orWhere(function(w) { w.whereIn('level', LEVELS).andWhere('mtId1', ctx.companyId); });
      }).del();
  }
  var stillIn = ctx.companyId === GENERIC ? null : await User.knex()('userTenantsMapping').where({ userId: userId, level: 'l1', isActive: true }).first();
  var deactivated = false;
  if (!stillIn && found.user.isActive && (await madeByCompany(ctx, found.user))) {
    await User.knex()('users').where({ id: userId }).update({ isActive: false, recordModifiedDate: formatDbDateTime(), recordModifiedBy: ctx.keyId });
    deactivated = true;
  }
  await destroyAllUserSessions(userId);
  await clearUserAccess(userId);
  await hooks.fire('userTenantsMapping', 'delete', userId);
  return { removed: true, deactivated: deactivated, userId: userId };
}

/** 7i. The roles this company's system can give: its own and generic ones, never a system role. */
async function roles(ctx) {
  var rows = await Role.query().select('name', 'mtId1', 'scope')
    .whereIn('mtId1', ctx.companyId === GENERIC ? [GENERIC] : [ctx.companyId, GENERIC])
    .where(function(q) { q.whereNull('scope').orWhere('scope', '<>', 'system'); })
    .orderBy('name');
  return { roles: rows.map(function(r) { return { name: r.name, companyOnly: r.mtId1 !== GENERIC }; }) };
}

// ── Signing in: a one-time ticket ────────────────────────────────────────

function ticketKey(ticket) { return 'sso-ticket:' + ticket; }

/**
 * 7b. { login } — their id for the person, an email or a phone number — →
 * { ticket, url, expiresIn }. Only a member of this company, active and activated.
 */
async function signIn(ctx, body) {
  var code = codeOf(ctx);
  if (code.authenticate) {
    // The company's own server says who this is (its token, its answer):
    // nobody is signed in on the word of the call alone.
    var confirmed;
    try { confirmed = await code.authenticate(Object.assign({}, body), contextFor(ctx)); } catch (err) { throw companyRefusal(err); }
    if (!confirmed) throw Object.assign(refusal('NOT_CONFIRMED', 'The company\'s system did not confirm this person'), { status: 401 });
    body = Object.assign({}, body, { login: confirmed });
  }
  var landing = levelsOf(body);
  await checkLevels(ctx, landing);
  var login = body.login !== undefined && body.login !== null ? String(body.login).trim() : '';
  if (!login) throw refusal('BAD_REQUEST', 'login is required (their id, an email or a phone number)');
  var user = null, externalId = null;
  var link = await UserLogin.query().findOne({ provider: providerOf(ctx.companyId), subject: login });
  if (link) { user = await anyUser({ id: link.userId }); externalId = login; }
  if (!user && login.indexOf('@') !== -1) user = await anyUser({ normalizedEmail: normalizeEmail(login) });
  if (!user && /^[+0-9 ()-]{6,}$/.test(login)) {
    // A number may sit unverified on several accounts: the one in this company.
    var holders = await User.knex()('users').where({ phoneNumber: signInSteps.cleanPhone(login) });
    var mine = [];
    for (var h = 0; h < holders.length; h++) if (await isMember(holders[h].id, ctx.companyId)) mine.push(holders[h]);
    if (mine.length === 1) user = mine[0];
  }
  if (!user || !(await isMember(user.id, ctx.companyId))) {
    throw Object.assign(refusal('USER_NOT_FOUND', 'Nobody with that login in this company'), { status: 404 });
  }
  if (!user.isActive) throw Object.assign(refusal('DEACTIVATED', 'Account is deactivated'), { status: 409 });
  if (!user.isActivated) throw Object.assign(refusal('NOT_ACTIVATED', 'This account is not activated yet'), { status: 409 });
  var ticket = crypto.randomBytes(32).toString('base64url');
  var open = {};
  Object.keys(landing).forEach(function(l) { open[l.replace('l', 'mtId')] = landing[l]; });
  await utils.cache.getClient().set(ticketKey(ticket), JSON.stringify({ userId: user.id, companyId: ctx.companyId, keyId: ctx.keyId, landing: open }), 'EX', TICKET_SECONDS);
  // Where to send the browser: the UI's /auth/sso, on the activation page's
  // site (as Google's return is). null when that link is not set.
  var url = null;
  try {
    var site = require('./authService').linkFor('activation');
    if (site) url = new URL(site).origin + '/auth/sso?ticket=' + encodeURIComponent(ticket);
  } catch (e) { url = null; }
  return { ticket: ticket, url: url, expiresIn: TICKET_SECONDS, userId: user.id, externalId: externalId };
}

/**
 * The browser's half: { ticket } → tokens, or { secondStep } — a second step
 * is asked exactly as after any other first step. Used once (GETDEL).
 */
async function redeem(body) {
  var ticket = body && body.ticket;
  if (!ticket) throw refusal('BAD_REQUEST', 'ticket is required');
  var raw = await utils.cache.getClient().getdel(ticketKey(String(ticket)));
  var t = null;
  try { t = raw ? JSON.parse(raw) : null; } catch (e) { t = null; }
  if (!t) throw Object.assign(refusal('SIGN_IN_EXPIRED', 'This sign-in link has expired or was already used. Sign in again.'), { status: 401 });
  var user = await User.query().findById(t.userId).withGraphFetched('roles');
  if (!user || !user.isActivated) throw Object.assign(refusal('DEACTIVATED', 'Account is deactivated'), { status: 401 });
  if (!(await isMember(user.id, t.companyId))) throw Object.assign(refusal('NOT_A_MEMBER', 'No longer a member of this company'), { status: 403 });
  var settings = await settingsOf(t.companyId);
  var ctx = { companyId: t.companyId, keyId: t.keyId, enabled: settings.enabled, provider: settings.provider };
  readyOrRefuse(ctx);
  await runHook(ctx, 'afterSignIn', [{ id: user.id, email: user.email, name: user.name }, contextFor(ctx)]);
  var out = await signInSteps.afterFirstStep(user, 'sso', body.trustToken);
  // Where the company's system asked the person to land (mtId2–mtId4), and
  // in which company: the UI opens it, through the second step too.
  return Object.assign({}, out, { company: t.companyId === GENERIC ? null : t.companyId, landing: t.landing || {} });
}

module.exports = {
  KEY_HEADER: KEY_HEADER,
  LIVE_KEYS: LIVE_KEYS,
  TICKET_SECONDS: TICKET_SECONDS,
  forCompany: forCompany,
  provider: provider,
  providerNames: providerNames,
  forget: forget,
  settingsOf: settingsOf,
  listCompanies: listCompanies,
  setCompany: setCompany,
  readyOrRefuse: readyOrRefuse,
  afterStep: afterStep,
  ownRoute: ownRoute,
  runOwnRoute: runOwnRoute,
  checkTenancy: checkTenancy,
  mapRequest: mapRequest,
  listKeys: listKeys,
  makeKey: makeKey,
  revokeKey: revokeKey,
  readKey: readKey,
  recordCall: recordCall,
  listCalls: listCalls,
  register: register,
  getUser: getUser,
  giveRole: giveRole,
  takeRole: takeRole,
  signOutEverywhere: signOutEverywhere,
  remove: remove,
  roles: roles,
  signIn: signIn,
  redeem: redeem,
  // Shared with lib/members.js (an admin adding people to the company).
  levelsOf: levelsOf,
  checkLevels: checkLevels,
  roleNamed: roleNamed,
  ensureMembership: ensureMembership,
  tenancyChecked: function() { return Boolean(_tenancyCheck); }
};
