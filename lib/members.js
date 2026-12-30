/**
 * PEOPLE IN A COMPANY — an admin adds someone to their company and its
 * workspaces (a plant, a branch…), with the roles they hold there, and takes
 * them out again. The routes are lib/adminRouter.js /members.
 *
 *   add(ctx, { email, name?, roles?, workspaces? })   → { user, invited, resent, memberships }
 *   list(ctx, userId)                                 → { userId, memberships }
 *   remove(ctx, userId, { mtId2?, mtId3?, mtId4? })   → { removed }
 *
 * BY EMAIL. Someone with no account is INVITED (authService.invite): an
 * account with no password, and an email with the link where they set one.
 * Invited before and never accepted: invited again, a fresh link. An
 * activated account is added as it is — nothing about it changes but its
 * membership here; it signs in with its own password, as before.
 *
 * WHERE. `roles` are held in the company (userTenantsMapping, l1). Each of
 * `workspaces` — { mtId2: '<plant>', roles?: [...] }, deeper levels with the
 * ones above them — makes them a member there, holding its roles there. A
 * workspace is the app's id: auth cannot tell whose it is, so it is checked
 * by the app's sso.checkTenancy(fn). Without one, only the Super Admin may
 * name a workspace (WORKSPACE_UNCHECKED): a company's admin must never make
 * someone a member of another company's plant just by typing its id.
 *
 * Roles are named as sso names them: the company's own or a generic one,
 * never a system role.
 *
 * A WORKSPACE'S ADMIN (ctx.workspaceId, adminRouter peopleReach) acts in that
 * workspace only: adds someone to it alone, with roles held there (never the
 * company's admin role, and no company-wide roles); sees and takes away only
 * what they hold there. Their membership of the company is made bare, as
 * being in one of its workspaces needs.
 */
var COMPANY_ONLY_ROLES = ['companyadmin', 'super admin'];

function workspaceOnly(message) { return status(refusal('WORKSPACE_ONLY', message), 403); }

/** For a workspace's admin: the body may name their workspace only, and no company roles. */
function holdToWorkspace(ctx, body) {
  if (!ctx.workspaceId) return;
  if (namesOf(body.roles).length) throw workspaceOnly('As this workspace\'s admin you give roles in this workspace only, not in the whole company');
  var ws = Array.isArray(body.workspaces) ? body.workspaces : [];
  if (ws.length !== 1 || String(ws[0].mtId2) !== ctx.workspaceId || ws[0].mtId3 || ws[0].mtId4) {
    throw workspaceOnly('As this workspace\'s admin you add people to this workspace only');
  }
  if (namesOf(ws[0].roles).some(function(n) { return COMPANY_ONLY_ROLES.indexOf(n.toLowerCase()) !== -1; })) {
    throw workspaceOnly('Only the company\'s admin gives that role');
  }
}

/** For a workspace's admin: only the rows of their workspace. */
function withinWorkspace(ctx, rows) {
  if (!ctx.workspaceId) return rows;
  return rows.filter(function(r) { return r.level === 'l2' && r.value === ctx.workspaceId; });
}
var { normalizeEmail } = require('@xeplr/utils/isomorphic');
var { refusal, grantRoles, registerRoleIds } = require('./userRoles');
var { clearUserAccess } = require('./accessService');
var hooks = require('./hooks');
var sso = require('./sso');
var UserTenantsMapping = require('../models/UserTenantsMapping');
var Role = require('../models/Role');
var User = require('../models/User');

var LEVELS = ['l2', 'l3', 'l4'];
var GENERIC = '*';
var EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function status(err, code) { err.status = code; return err; }

function namesOf(v) {
  var list = Array.isArray(v) ? v : (v ? [v] : []);
  return list.map(function(x) { return String(x).trim(); }).filter(Boolean);
}

/** A workspace entry → { levels: { l2: … }, deepest, roles: [names] }. */
function placeOf(entry) {
  if (!entry || typeof entry !== 'object') throw status(refusal('BAD_REQUEST', 'Each workspace is { mtId2, roles? }'), 400);
  var levels = sso.levelsOf(entry);
  var deepest = LEVELS.filter(function(l) { return levels[l]; }).pop();
  if (!deepest) throw status(refusal('BAD_REQUEST', 'A workspace names mtId2 (and mtId3, mtId4 below it)'), 400);
  return { levels: levels, deepest: deepest, roles: namesOf(entry.roles) };
}

/** Rows this company gave: its own membership, and its workspaces'. */
function companyRows(ctx, userId) {
  return UserTenantsMapping.query().select('id', 'level', 'value', 'roleId')
    .where({ userId: userId, isActive: true })
    .where(function(q) {
      q.where({ level: 'l1', value: ctx.companyId })
        .orWhere(function(w) { w.whereIn('level', LEVELS).andWhere('mtId1', ctx.companyId); });
    });
}

async function shapeMemberships(rows) {
  var ids = rows.map(function(r) { return r.roleId; }).filter(Boolean);
  var names = {};
  if (ids.length) (await Role.query().select('id', 'name').whereIn('id', ids)).forEach(function(r) { names[r.id] = r.name; });
  return rows.map(function(r) {
    return { level: r.level === 'l1' ? 'company' : r.level.replace('l', 'mtId'), value: r.value, role: r.roleId ? names[r.roleId] || null : null };
  });
}

/**
 * Add a person. ctx: { companyId ('*' single-tenant), by, byName, superAdmin, appName }.
 */
async function add(ctx, body) {
  body = body || {};
  var email = body.email ? String(body.email).trim().toLowerCase() : '';
  if (!EMAIL.test(email)) throw status(refusal('BAD_REQUEST', 'A valid email is required'), 400);
  holdToWorkspace(ctx, body);
  var single = ctx.companyId === GENERIC;

  var roles = [];
  var names = namesOf(body.roles);
  for (var i = 0; i < names.length; i++) roles.push(await sso.roleNamed(ctx, names[i]));

  var places = (Array.isArray(body.workspaces) ? body.workspaces : []).map(placeOf);
  if (places.length && single) throw status(refusal('BAD_REQUEST', 'This app has no workspaces: give roles only'), 400);
  if (places.length && !sso.tenancyChecked() && !ctx.superAdmin) {
    throw status(refusal('WORKSPACE_UNCHECKED', 'This app does not tell which company a workspace belongs to, so only the Super Admin can add people to one'), 403);
  }
  for (var p = 0; p < places.length; p++) {
    await sso.checkLevels(ctx, places[p].levels);
    places[p].roleRows = [];
    for (var n = 0; n < places[p].roles.length; n++) places[p].roleRows.push(await sso.roleNamed(ctx, places[p].roles[n]));
  }

  // Their account: invited when there is none (or it was never accepted).
  var existing = await User.knex()('users').where({ normalizedEmail: normalizeEmail(email) }).first();
  if (existing && !existing.isActive) throw status(refusal('DEACTIVATED', 'This account is deactivated'), 409);
  var invited = await require('./authService').invite({
    email: email, name: body.name ? String(body.name) : null, invitedBy: ctx.by,
    inviterName: ctx.byName || null, appName: ctx.appName || null
  });
  var userId = invited.id;
  // Their account already in use and holding no role of its own — invited
  // before accepting an invite gave the sign-up roles: added again, they get
  // them now. Without one they cannot open the app to pick this company.
  var doorRoles = null;
  if (!single && invited.isActivated && !(await User.knex()('userRolesMapping').where({ userId: userId }).first('id'))) {
    doorRoles = await registerRoleIds();
  }

  await User.knex().transaction(async function(trx) {
    if (single) {
      if (roles.length) await grantRoles(userId, roles.map(function(r) { return r.id; }), { by: ctx.by, knex: trx });
      return;
    }
    if (doorRoles) await grantRoles(userId, doorRoles, { by: ctx.by, knex: trx });
    if (!roles.length) await sso.ensureMembership(ctx, userId, 'l1', ctx.companyId, null, trx);
    for (var r = 0; r < roles.length; r++) await sso.ensureMembership(ctx, userId, 'l1', ctx.companyId, roles[r].id, trx);
    for (var w = 0; w < places.length; w++) {
      var place = places[w];
      // The levels above the deepest: a member there too, with no role.
      var lv = LEVELS.filter(function(l) { return place.levels[l] && l !== place.deepest; });
      for (var a = 0; a < lv.length; a++) await sso.ensureMembership(ctx, userId, lv[a], place.levels[lv[a]], null, trx);
      if (!place.roleRows.length) await sso.ensureMembership(ctx, userId, place.deepest, place.levels[place.deepest], null, trx);
      for (var k = 0; k < place.roleRows.length; k++) {
        await sso.ensureMembership(ctx, userId, place.deepest, place.levels[place.deepest], place.roleRows[k].id, trx);
      }
    }
  });
  await clearUserAccess(userId);
  await hooks.fire('userTenantsMapping', 'create', userId);

  var user = await User.knex()('users').where({ id: userId }).first('id', 'email', 'name', 'isActivated');
  return {
    user: { id: user.id, email: user.email, name: user.name, invitePending: !user.isActivated },
    invited: Boolean(invited.isNew),
    resent: Boolean(invited.resent),
    memberships: single ? [] : await shapeMemberships(withinWorkspace(ctx, await companyRows(ctx, userId)))
  };
}

/** Where they belong in this company, and the roles held there. */
async function list(ctx, userId) {
  if (ctx.companyId === GENERIC) return { userId: userId, memberships: [] };
  var rows = await companyRows(ctx, userId);
  if (!rows.some(function(r) { return r.level === 'l1'; })) throw status(refusal('USER_NOT_FOUND', 'No such person in this company'), 404);
  var mine = withinWorkspace(ctx, rows);
  if (ctx.workspaceId && !mine.length) throw status(refusal('USER_NOT_FOUND', 'No such person in this workspace'), 404);
  return { userId: userId, memberships: await shapeMemberships(mine) };
}

/**
 * Take them out: of one workspace (the deepest of mtId2… named), or — naming none — of the company and all its workspaces.
 * Roles given for the whole install stay: those are the Super Admin's.
 */
async function remove(ctx, userId, query) {
  if (ctx.companyId === GENERIC) throw status(refusal('BAD_REQUEST', 'This app has no companies: take roles away instead'), 400);
  var rows = await companyRows(ctx, userId);
  if (!rows.some(function(r) { return r.level === 'l1'; })) throw status(refusal('USER_NOT_FOUND', 'No such person in this company'), 404);
  var levels = sso.levelsOf(query || {});
  var deepest = LEVELS.filter(function(l) { return levels[l]; }).pop();
  if (ctx.workspaceId && (deepest !== 'l2' || levels.l2 !== ctx.workspaceId)) {
    throw workspaceOnly('As this workspace\'s admin you take people out of this workspace only (mtId2=' + ctx.workspaceId + ')');
  }
  var gone = rows;
  if (deepest) {
    // That workspace only: the app's ids say nothing of which rows below it
    // are its children, so those stay unless named themselves.
    gone = rows.filter(function(r) { return r.level === deepest && r.value === levels[deepest]; });
    if (!gone.length) throw status(refusal('NOT_A_MEMBER', 'They are not a member of ' + deepest.replace('l', 'mtId') + ' "' + levels[deepest] + '"'), 404);
  }
  if (gone.length) await UserTenantsMapping.query().delete().whereIn('id', gone.map(function(r) { return r.id; }));
  await clearUserAccess(userId);
  await hooks.fire('userTenantsMapping', 'delete', userId);
  return { removed: gone.length, from: deepest ? deepest.replace('l', 'mtId') : 'company' };
}

module.exports = { add: add, list: list, remove: remove };
