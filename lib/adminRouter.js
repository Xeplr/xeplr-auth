var approval = require('./approval');
var express = require('express');
var { generateId } = require('./authHelper');
var accessService = require('./accessService');
var { clearUserAccess, clearAccessRules, clearAllAccess } = accessService;
var { accessGate } = require('./accessMiddleware');
var { createMenuService } = require('./menuService');
var authMiddleware = require('./authMiddleware');
var hooks = require('./hooks');
var { grantRoles } = require('./userRoles');
var { adminActivate } = require('./authService');
var { resetTwoFactor } = require('./signInSteps');
var sso = require('./sso');
var { isSuperAdmin, systemScopeGuard, SUPER_ADMIN_ROLE } = require('./systemScope');
var { tenantOf, visibleTenants, GENERIC } = require('./tenant');
var User = require('../models/User');
var Role = require('../models/Role');
var Api = require('../models/Api');
var UiPage = require('../models/UiPage');
var UiElement = require('../models/UiElement');
var Menu = require('../models/Menu');
var UserRolesMapping = require('../models/UserRolesMapping');
var UserTenantsMapping = require('../models/UserTenantsMapping');
var ApisRolesMapping = require('../models/ApisRolesMapping');
var UiPagesRolesMapping = require('../models/UiPagesRolesMapping');
var UiElementsRolesMapping = require('../models/UiElementsRolesMapping');
var MenuRolesMapping = require('../models/MenuRolesMapping');

// Group field names per type
var GROUP_FIELDS = {
  apis: 'apiGroup',
  pages: 'uiPagesGroup',
  elements: 'uiElementsGroup',
  menus: 'menuGroup'
};

// Checks if a group value follows the module:action convention
function isModuleGroup(group) {
  if (!group) return false;
  var parts = group.split(':');
  return parts.length === 2 && parts[0] && parts[1];
}

function createAdminRouter() {
  var router = express.Router();

  // Every admin route requires a valid JWT — populates req.user (with roles).
  router.use(authMiddleware);

  // SUPER ADMIN ONLY, checked here on the server. Hiding a screen does not
  // stop anyone calling its route, so every route that changes roles carries
  // this guard. (The menu routes below use it too.)
  function requireSuperAdmin(action) {
    return function(req, res, next) {
      if (!isSuperAdmin(req.user)) {
        return res.status(403).json({ error: 'Only Super Admin can ' + action });
      }
      next();
    };
  }

  // SYSTEM APIs (apis.scope = 'system') are Super Admin only, read from the
  // catalog — so a route becomes a system action by adding its row, with no
  // change here. The explicit requireSuperAdmin on the role routes below
  // stays as a second line: those must hold even before migrations run.
  router.use(systemScopeGuard());

  // And every admin route is checked against the catalog like any other app's
  // routes: a Viewer cannot call user-role or access-role just by being signed
  // in. Which roles reach which admin route is data (role mappings), set by
  // migrations and changed from the Access Matrix.
  router.use(accessGate());

  // A system role is seen, edited and assigned by Super Admin only.
  async function refuseSystemRole(req, res, roleId) {
    if (isSuperAdmin(req.user)) return false;
    var role = await Role.query().select('scope').findById(roleId);
    if (role && role.scope === 'system') {
      res.status(403).json({ error: 'This is a system role: only Super Admin can assign or change it', code: 'SYSTEM_SCOPE' });
      return true;
    }
    return false;
  }

  // Roles visible to this request: the current company's and the generic
  // ('*') ones — and system roles only to Super Admin.
  function visibleRoles(req) {
    var q = Role.query().select('id', 'name', 'scope', 'mtId1');
    if (!isSuperAdmin(req.user)) q = q.where('scope', '<>', 'system');
    var tenants = visibleTenants(tenantOf(req));
    if (tenants) q = q.whereIn('mtId1', tenants);
    return q;
  }

  async function findVisibleRole(req, id) {
    return visibleRoles(req).findById(id);
  }

  // ─── WHERE A COMPANY'S ADMIN MAY ACT ───────────────────────────────────────
  //
  // The catalog, the role mappings and every account are the WHOLE INSTALL's:
  // one row each, read by every company. So a change made here by anyone but
  // the Super Admin must stay inside the company they work in, or one
  // company's admin changes another's (2026-12-09: a CompanyAdmin could list
  // every user on the install, and give themselves CompanyAdmin for the whole
  // install, which is admin of every company).
  //
  // reachOf(req) answers, and has answered the request itself when it refuses:
  //   { install: true }    Super Admin; or a single-tenant app
  //                        (AUTH_TENANT_HEADER none), where the install is the
  //                        one company and its admin's reach is all of it
  //   { companyId }        anyone else: the company named in AUTH_TENANT_HEADER,
  //                        of which they must be a member, and IN WHICH they
  //                        must hold this route. The gate above may have
  //                        decided with another company (x-verify-tenant is
  //                        the caller's to send), so it is asked again here,
  //                        for the company this handler acts in.
  //   null                 refused: 400 NO_COMPANY, 403 NOT_A_MEMBER / DISABLED
  async function reachOf(req, res) {
    if (isSuperAdmin(req.user)) return { install: true };
    var t = tenantOf(req);
    if (!t.multiTenant) return { install: true };
    if (!t.companyId) {
      res.status(400).json({ error: 'Choose a company first', code: 'NO_COMPANY' });
      return null;
    }
    var userId = req.user && req.user.id;
    if (!userId || !(await isMember(userId, t.companyId))) {
      res.status(403).json({ error: 'You are not a member of this company', code: 'NOT_A_MEMBER' });
      return null;
    }
    var answer = await accessService.requestApiState(userId, req.method, (req.baseUrl || '') + (req.path || ''), { l1: t.companyId });
    if (answer.state !== 'enabled') {
      res.status(403).json({ error: 'You cannot do this in this company', code: 'DISABLED' });
      return null;
    }
    return { companyId: t.companyId };
  }

  /**
   * PEOPLE IN ONE WORKSPACE — the reach of an admin who holds the route only
   * in a workspace (an app's workspace admin role, given there; the sign-in
   * service counts it only there). The people routes (/users, /members) use
   * this instead of reachOf: a company's admin and the Super Admin reach as
   * before; anyone else reaches the ONE workspace the request names
   * (x-verify-tenant l2, else the app's workspace header), when they are a
   * member there, its row stamped with this company, the app says the
   * workspace is the company's (sso.checkTenancy), and they hold the route
   * there. → { companyId, workspaceId } — the routes hold them to it.
   */
  async function peopleReach(req, res) {
    if (isSuperAdmin(req.user)) return reachOf(req, res);
    var t = tenantOf(req);
    if (!t.multiTenant || !t.companyId) return reachOf(req, res);
    var userId = req.user && req.user.id;
    if (!userId || !(await isMember(userId, t.companyId))) return reachOf(req, res);
    var path = (req.baseUrl || '') + (req.path || '');
    if ((await accessService.requestApiState(userId, req.method, path, { l1: t.companyId })).state === 'enabled') {
      return { companyId: t.companyId };
    }
    var tenants = require('./mtMembershipMiddleware').tenantsOfRequest(req) || {};
    var workspaceId = tenants.l2 ? String(tenants.l2) : null;
    if (workspaceId) {
      var held = await UserTenantsMapping.query().select('id')
        .where({ userId: userId, level: 'l2', value: workspaceId, mtId1: t.companyId, isActive: true }).first();
      var ours = held && sso.tenancyChecked();
      if (ours) {
        try { await sso.checkLevels({ companyId: t.companyId }, { l2: workspaceId }); } catch (e) { ours = false; }
      }
      if (ours && (await accessService.requestApiState(userId, req.method, path, { l1: t.companyId, l2: workspaceId })).state === 'enabled') {
        return { companyId: t.companyId, workspaceId: workspaceId };
      }
    }
    res.status(403).json({ error: 'You cannot do this in this company', code: 'DISABLED' });
    return null;
  }

  /** Whether the user belongs to the company (an active l1 membership). */
  async function isMember(userId, companyId) {
    return !!(await UserTenantsMapping.query().select('id')
      .where({ userId: userId, level: 'l1', value: String(companyId), isActive: true }).first());
  }

  /**
   * A change to something every company shares (the catalog, a generic
   * role's grants): the Super Admin's, or a single-tenant app's admin. A
   * company's admin is refused, saying why.
   */
  async function installWideOnly(req, res, what) {
    var reach = await reachOf(req, res);
    if (!reach) return true;
    if (reach.install) return false;
    res.status(403).json({ error: 'Only Super Admin can ' + what + ': it changes every company', code: 'INSTALL_WIDE' });
    return true;
  }

  /**
   * A change to a role's grants: install-wide unless the role is the
   * company's own (mtId1 = the company), which only its members can hold
   * there. A generic role (Viewer, Creator, ...) is every company's.
   */
  async function refuseOtherRolesGrants(req, res, roleId) {
    var reach = await reachOf(req, res);
    if (!reach) return true;
    if (reach.install) return false;
    var role = await Role.query().select('mtId1').findById(roleId);
    if (role && role.mtId1 === reach.companyId) return false;
    res.status(403).json({ error: 'Only Super Admin can change what this role reaches: it is shared by every company. Change your company\'s own roles instead.', code: 'INSTALL_WIDE' });
    return true;
  }

  /** For a company's admin: the person must belong to their company. Answers 404 when not. */
  async function refuseOutsider(req, res, reach, userId) {
    if (reach.install) return false;
    if (await isMember(userId, reach.companyId)) return false;
    res.status(404).json({ error: 'No such person in this company', code: 'USER_NOT_FOUND' });
    return true;
  }

  // A role name is unique within the company it belongs to.
  async function nameTaken(mtId1, name, exceptId) {
    var q = Role.query().select('id').where('mtId1', mtId1).whereRaw('lower(name) = lower(?)', [name]);
    if (exceptId) q = q.where('id', '<>', exceptId);
    return !!(await q.first());
  }

  // ─── Company SSO: the company's keys, and the calls made with them ───
  // (lib/sso.js). A company's admin acts in their own company (reachOf). The
  // Super Admin, in the company the request names; a single-tenant install
  // has one set of keys ('*').
  async function ssoCompany(req, res) {
    var reach = await reachOf(req, res);
    if (!reach) return null;
    if (!reach.install) return reach.companyId;
    var t = tenantOf(req);
    if (!t.multiTenant) return GENERIC;
    if (!t.companyId) { res.status(400).json({ error: 'Choose a company first', code: 'NO_COMPANY' }); return null; }
    return t.companyId;
  }

  function ssoError(req, res, err) {
    var status = { BAD_REQUEST: 400, TOO_MANY_KEYS: 409, KEY_NOT_FOUND: 404, SSO_OFF: 409, PROVIDER_UNKNOWN: 400 }[err.code];
    if (status) return res.status(status).json({ error: err.message, code: err.code });
    if (req.log) req.log.error('sso admin: ' + err.message, { stack: err.stack });
    res.status(500).json({ error: 'Something went wrong' });
  }

  router.get('/sso/keys', async function(req, res) {
    try {
      var companyId = await ssoCompany(req, res);
      if (companyId === null) return;
      var settings = await sso.settingsOf(companyId);
      res.json({ companyId: companyId, enabled: settings.enabled, keys: await sso.listKeys(companyId), liveKeysAllowed: sso.LIVE_KEYS });
    } catch (err) { ssoError(req, res, err); }
  });

  // { name } → { id, name, key, keyPrefix } — the key is shown this once.
  router.post('/sso/keys', async function(req, res) {
    try {
      var companyId = await ssoCompany(req, res);
      if (companyId === null) return;
      res.status(201).json(await sso.makeKey(companyId, req.body && req.body.name, req.user && req.user.id));
    } catch (err) { ssoError(req, res, err); }
  });

  router.delete('/sso/keys/:id', async function(req, res) {
    try {
      var companyId = await ssoCompany(req, res);
      if (companyId === null) return;
      res.json(await sso.revokeKey(companyId, req.params.id, req.user && req.user.id));
    } catch (err) { ssoError(req, res, err); }
  });

  router.get('/sso/calls', async function(req, res) {
    try {
      var companyId = await ssoCompany(req, res);
      if (companyId === null) return;
      res.json({ calls: await sso.listCalls(companyId, req.query.limit) });
    } catch (err) { ssoError(req, res, err); }
  });

  // The Super Admin's switch, per company: SSO on or off, and which company
  // code (a provider the host registered by name) the company uses.
  router.get('/sso/companies', requireSuperAdmin('switch single sign-on for companies'), async function(req, res) {
    try {
      res.json({ companies: await sso.listCompanies(), providers: sso.providerNames() });
    } catch (err) { ssoError(req, res, err); }
  });

  router.put('/sso/companies/:companyId', requireSuperAdmin('switch single sign-on for companies'), async function(req, res) {
    try {
      res.json(await sso.setCompany(req.params.companyId, req.body || {}, req.user && req.user.id));
    } catch (err) { ssoError(req, res, err); }
  });

  // ─── Users with their roles ───
  // The Super Admin: every account. A company's admin: its members only,
  // each with the roles they hold — `heldIn: 'install'` (given by the Super
  // Admin for the whole install: shown, not changeable here) or 'company'
  // (given in this company).
  router.get('/users', async function(req, res) {
    try {
      var reach = await peopleReach(req, res);
      if (!reach) return;
      // invitePending: invited and has not set a password yet — activated by
      // accepting the invite, never by an admin. Only the fact leaves here.
      var q = User.query()
        .select('id', 'email', 'name', 'isActive', 'isActivated', 'twoFactorMethod',
          User.raw('("pwd" IS NULL) as "invitePending"'), User.raw('("totpSecret" IS NOT NULL) as "hasAuthenticator"'))
        .withGraphFetched('roles');
      if (reach.install) return res.json(await q);
      // A workspace's admin: that workspace's people, with the roles held there.
      var where = reach.workspaceId ? { level: 'l2', value: reach.workspaceId, mtId1: reach.companyId, isActive: true }
        : { level: 'l1', value: reach.companyId, isActive: true };
      q = q.whereIn('id', UserTenantsMapping.query().select('userId').where(where));
      var users = await q;
      var held = await UserTenantsMapping.query().select('userId', 'roleId')
        .where(where).whereNotNull('roleId');
      var roleRows = held.length ? await Role.query().select('id', 'name', 'scope', 'mtId1')
        .whereIn('id', held.map(function(h) { return h.roleId; })) : [];
      var roleById = {};
      roleRows.forEach(function(r) { roleById[r.id] = r; });
      res.json(users.map(function(u) {
        var roles = (u.roles || []).map(function(r) { return Object.assign({}, r, { heldIn: 'install' }); });
        held.forEach(function(h) {
          var r = roleById[h.roleId];
          if (h.userId === u.id && r && !roles.some(function(x) { return x.id === r.id; })) roles.push(Object.assign({}, r, { heldIn: reach.workspaceId ? 'workspace' : 'company' }));
        });
        return Object.assign({}, u, { roles: roles });
      }));
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── People in the company (lib/members.js) ───
  // Add someone by email — invited when they have no account — to the
  // company and its workspaces, with the roles they hold in each; see where
  // they belong; take them out. A company's admin in their own company; the
  // Super Admin in the one the request names (as for SSO keys).
  function membersCtx(req, companyId, workspaceId) {
    return { companyId: companyId, workspaceId: workspaceId || null, by: req.user ? req.user.id : null, byName: req.user ? req.user.name || req.user.email || null : null,
      superAdmin: isSuperAdmin(req.user), appName: (req.body && req.body.appName) || null };
  }

  var MEMBER_STATUS = { BAD_REQUEST: 400, USER_NOT_FOUND: 404, ROLE_NOT_FOUND: 404, NOT_A_MEMBER: 403,
    SYSTEM_SCOPE: 403, WORKSPACE_UNCHECKED: 403, DEACTIVATED: 409, WORKSPACE_ONLY: 403 };

  // The people routes' company — or, for a workspace's admin, that workspace (peopleReach).
  async function peopleCompany(req, res) {
    var reach = await peopleReach(req, res);
    if (!reach) return null;
    if (!reach.install) return reach;
    var t = tenantOf(req);
    if (!t.multiTenant) return { companyId: GENERIC };
    if (!t.companyId) { res.status(400).json({ error: 'Choose a company first', code: 'NO_COMPANY' }); return null; }
    return { companyId: t.companyId };
  }
  var EMAIL_NOT_READY = ['EMAIL_NOT_SET_UP', 'EMAIL_SEND_FAILED'];

  function membersError(req, res, err) {
    var code = err.status || MEMBER_STATUS[err.code];
    if (code) return res.status(code).json({ error: err.message, code: err.code });
    if (err.code && err.code.indexOf('REGISTER_ROLES_') === 0) return res.status(503).json({ error: err.message, code: err.code });
    if (EMAIL_NOT_READY.indexOf(err.code) !== -1 || /AUTH_INVITE_URL/.test(err.message || '')) {
      return res.status(503).json({ error: 'The invitation could not be sent: email is not set up', code: err.code || 'EMAIL_NOT_SET_UP' });
    }
    if (req.log) req.log.error('members: ' + err.message, { stack: err.stack });
    res.status(500).json({ error: 'Something went wrong' });
  }

  router.post('/members', async function(req, res) {
    try {
      var at = await peopleCompany(req, res);
      if (!at) return;
      res.status(201).json(await require('./members').add(membersCtx(req, at.companyId, at.workspaceId), req.body));
    } catch (err) { membersError(req, res, err); }
  });

  router.get('/members/:userId', async function(req, res) {
    try {
      var at = await peopleCompany(req, res);
      if (!at) return;
      res.json(await require('./members').list(membersCtx(req, at.companyId, at.workspaceId), req.params.userId));
    } catch (err) { membersError(req, res, err); }
  });

  router.delete('/members/:userId', async function(req, res) {
    try {
      var at = await peopleCompany(req, res);
      if (!at) return;
      res.json(await require('./members').remove(membersCtx(req, at.companyId, at.workspaceId), req.params.userId, req.query));
    } catch (err) { membersError(req, res, err); }
  });

  // ─── Activate an account by hand ───
  // For someone whose activation mail never arrived, or an app that approves
  // sign-ups itself. Gives the account the same sign-up roles the emailed
  // link would (AUTH_REGISTER_ROLES).
  // ── Sign-up approval (lib/approval.js) ──────────────────────────────────
  // Who is waiting to be let in, and the Super Admin's yes or no. System
  // scope (0022) and requireSuperAdmin: letting someone in opens the whole
  // install to them, so no company's admin decides it.
  function approvalError(res, err, req) {
    if (err.status && err.status < 500) return res.status(err.status).json({ error: err.message, code: err.code });
    if (req.log) req.log.error('access requests: ' + err.message, { stack: err.stack });
    res.status(500).json({ error: 'Something went wrong' });
  }

  router.get('/access-requests', requireSuperAdmin('see who is waiting to be let in'), async function(req, res) {
    try { res.json(await approval.list(req.query.state)); } catch (err) { approvalError(res, err, req); }
  });

  router.post('/access-requests/:userId/approve', requireSuperAdmin('let people in'), async function(req, res) {
    try {
      var done = await approval.approve(req.params.userId, req.user && req.user.id, req.body && req.body.note, req.log);
      res.json(Object.assign({ message: done.emailed ? 'Approved; they were emailed' : 'Approved; the email could not be sent' }, done));
    } catch (err) { approvalError(res, err, req); }
  });

  router.post('/access-requests/:userId/decline', requireSuperAdmin('decline requests'), async function(req, res) {
    try {
      var done = await approval.decline(req.params.userId, req.user && req.user.id, req.body && req.body.note);
      res.json(Object.assign({ message: 'Declined' }, done));
    } catch (err) { approvalError(res, err, req); }
  });

  router.post('/users/:id/activate', async function(req, res) {
    try {
      var reach = await reachOf(req, res);
      if (!reach || await refuseOutsider(req, res, reach, req.params.id)) return;
      var user = await adminActivate(req.params.id, req.user ? req.user.id : null);
      res.json({ message: 'Account activated', user: user });
    } catch (err) {
      if (err.code === 'USER_NOT_FOUND') return res.status(404).json({ error: err.message, code: err.code });
      if (err.code === 'ALREADY_ACTIVATED' || err.code === 'INVITE_PENDING') {
        return res.status(409).json({ error: err.message, code: err.code });
      }
      if (err.code && err.code.indexOf('REGISTER_ROLES_') === 0) {
        return res.status(503).json({ error: err.message, code: err.code });
      }
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Reset someone's second step ───
  // For a person who lost the phone with their authenticator app and cannot
  // get a code by email either. Clears their method and authenticator; every
  // device they trusted asks again. If the server requires a second step,
  // their next sign-in uses an emailed code until they set one up again.
  router.post('/users/:id/two-factor/reset', async function(req, res) {
    try {
      var reach = await reachOf(req, res);
      if (!reach || await refuseOutsider(req, res, reach, req.params.id)) return;
      var result = await resetTwoFactor(req.params.id, req.user ? req.user.id : null);
      res.json({ message: 'Two-step sign-in reset', result: result });
    } catch (err) {
      if (err.code === 'USER_NOT_FOUND') return res.status(404).json({ error: err.message, code: err.code });
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Roles ───
  router.get('/roles', async function(req, res) {
    try {
      var roles = await visibleRoles(req);
      res.json(roles);
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Access items (apis, pages, elements, menus) with role mappings ───
  router.get('/access-items', async function(req, res) {
    try {
      var [apis, pages, elements, menus] = await Promise.all([
        // System APIs are not granted to roles, so they are not offered here.
        Api.query().select('id', 'name', 'apiGroup', 'isPublic').where('scope', '<>', 'system').withGraphFetched('roles'),
        UiPage.query().select('id', 'name', 'uiPagesGroup', 'isPublic').withGraphFetched('roles'),
        UiElement.query().select('id', 'name', 'uiElementsGroup').withGraphFetched('roles'),
        Menu.query().select('id', 'name', 'menuGroup', 'isPublic').withGraphFetched('roles')
      ]);
      res.json({ apis, pages, elements, menus });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Toggle user-role mapping ───
  router.post('/user-role', async function(req, res) {
    try {
      var { userId, roleId, assign } = req.body;

      if (!userId || !roleId) {
        return res.status(400).json({ error: 'userId and roleId are required' });
      }
      if (await refuseSystemRole(req, res, roleId)) return;
      var reach = await reachOf(req, res);
      if (!reach) return;
      if (!reach.install) return companyUserRole(req, res, reach.companyId, userId, roleId, assign);

      if (assign) {
        await grantRoles(userId, [roleId], { by: req.user ? req.user.id : null });
      } else {
        await UserRolesMapping.query()
          .delete()
          .where({ userId: userId, roleId: roleId });
        await clearUserAccess(userId);
      }

      await hooks.fire('userRolesMapping', assign ? 'create' : 'delete', userId);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // A company's admin gives or takes a role IN THEIR COMPANY: on the person's
  // membership row (userTenantsMapping, l1 = the company), never their
  // install-wide roles. The role must be one this company sees (its own or a
  // generic one); the person must be a member. Taking away the only role
  // keeps the membership (roleId null). A role given for the whole install is
  // the Super Admin's to take away: 403 INSTALL_ROLE.
  async function companyUserRole(req, res, companyId, userId, roleId, assign) {
    if (!(await findVisibleRole(req, roleId))) return res.status(404).json({ error: 'Role not found in this company', code: 'ROLE_NOT_FOUND' });
    var rows = await UserTenantsMapping.query().select('id', 'roleId')
      .where({ userId: userId, level: 'l1', value: companyId, isActive: true });
    if (!rows.length) return res.status(404).json({ error: 'No such person in this company', code: 'USER_NOT_FOUND' });
    var by = req.user ? req.user.id : null;
    var holding = rows.filter(function(r) { return r.roleId === roleId; });
    if (assign) {
      if (!holding.length) {
        var bare = rows.filter(function(r) { return !r.roleId; })[0];
        if (bare) await UserTenantsMapping.query().findById(bare.id).patch({ roleId: roleId, recordModifiedBy: by });
        else await UserTenantsMapping.query().insert({ id: generateId(), userId: userId, level: 'l1', value: companyId, roleId: roleId, isActive: true, recordCreatedBy: by });
      }
    } else if (holding.length) {
      for (var i = 0; i < holding.length; i++) {
        if (rows.length - i > 1) await UserTenantsMapping.query().deleteById(holding[i].id);
        else await UserTenantsMapping.query().findById(holding[i].id).patch({ roleId: null, recordModifiedBy: by });
      }
    } else if (await UserRolesMapping.query().findOne({ userId: userId, roleId: roleId })) {
      return res.status(403).json({ error: 'This role was given for the whole install: only Super Admin can take it away', code: 'INSTALL_ROLE' });
    }
    await clearUserAccess(userId);
    await hooks.fire('userTenantsMapping', assign ? 'create' : 'delete', userId);
    res.json({ ok: true, heldIn: 'company' });
  }

  // ─── Toggle access-role mapping (single item) ───
  router.post('/access-role', async function(req, res) {
    try {
      var { type, itemId, roleId, assign } = req.body;

      if (!type || !itemId || !roleId) {
        return res.status(400).json({ error: 'type, itemId, and roleId are required' });
      }

      var config = {
        apis: { Model: ApisRolesMapping, fk: 'apiId' },
        pages: { Model: UiPagesRolesMapping, fk: 'uiPageId' },
        elements: { Model: UiElementsRolesMapping, fk: 'uiElementId' },
        menus: { Model: MenuRolesMapping, fk: 'menuId' }
      };

      var mapping = config[type];
      if (!mapping) {
        return res.status(400).json({ error: 'Invalid type. Use: apis, pages, elements, menus' });
      }
      if (await refuseSystemRole(req, res, roleId)) return;
      if (await refuseOtherRolesGrants(req, res, roleId)) return;
      if (type === 'apis') {
        var api = await Api.query().select('scope').findById(itemId);
        if (api && api.scope === 'system') {
          return res.status(400).json({ error: 'A system API is not granted to roles: only Super Admin can use it', code: 'SYSTEM_SCOPE' });
        }
      }

      var where = { roleId: roleId };
      where[mapping.fk] = itemId;

      if (assign) {
        var existing = await mapping.Model.query().findOne(where);
        if (!existing) {
          var row = {
            id: generateId(),
            roleId: roleId,
            recordCreatedBy: req.user ? req.user.id : null
          };
          row[mapping.fk] = itemId;
          await mapping.Model.query().insert(row);
        }
      } else {
        await mapping.Model.query().delete().where(where);
      }

      await clearAccessRules();
      await hooks.fire(type + 'RolesMapping', assign ? 'create' : 'delete', itemId);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Toggle module:action for a role (bulk — toggles all items with that group across all types) ───
  router.post('/module-role', async function(req, res) {
    try {
      var { module: moduleName, action, roleId, assign } = req.body;

      if (!moduleName || !action || !roleId) {
        return res.status(400).json({ error: 'module, action, and roleId are required' });
      }
      if (await refuseSystemRole(req, res, roleId)) return;
      if (await refuseOtherRolesGrants(req, res, roleId)) return;

      var groupValue = moduleName + ':' + action;
      var createdBy = req.user ? req.user.id : null;

      var types = [
        { type: 'apis', Model: Api, MappingModel: ApisRolesMapping, fk: 'apiId', groupField: 'apiGroup' },
        { type: 'pages', Model: UiPage, MappingModel: UiPagesRolesMapping, fk: 'uiPageId', groupField: 'uiPagesGroup' },
        { type: 'elements', Model: UiElement, MappingModel: UiElementsRolesMapping, fk: 'uiElementId', groupField: 'uiElementsGroup' },
        { type: 'menus', Model: Menu, MappingModel: MenuRolesMapping, fk: 'menuId', groupField: 'menuGroup' }
      ];

      var promises = types.map(async function(cfg) {
        var where = {};
        where[cfg.groupField] = groupValue;
        var q = cfg.Model.query().select('id').where(where);
        // A system API in the same group is still never granted.
        if (cfg.type === 'apis') q = q.where('scope', '<>', 'system');
        var items = await q;

        for (var i = 0; i < items.length; i++) {
          var itemWhere = { roleId: roleId };
          itemWhere[cfg.fk] = items[i].id;

          if (assign) {
            var existing = await cfg.MappingModel.query().findOne(itemWhere);
            if (!existing) {
              var row = { id: generateId(), roleId: roleId, recordCreatedBy: createdBy };
              row[cfg.fk] = items[i].id;
              await cfg.MappingModel.query().insert(row);
            }
          } else {
            await cfg.MappingModel.query().delete().where(itemWhere);
          }

          await hooks.fire(cfg.type + 'RolesMapping', assign ? 'create' : 'delete', items[i].id);
        }
      });

      await Promise.all(promises);
      await clearAccessRules();
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Module states: DISABLED, per role ───
  // Enabled and Hidden are the role mapping (module-role above). Disabled is
  // the mapping row's `state`: the role still sees the item, greyed out, and
  // the API refuses it. Only roles for now; a workspace or user override is
  // not stored, and says so.
  var STATE_TYPES = [
    { Model: Api, MappingModel: ApisRolesMapping, fk: 'apiId', groupField: 'apiGroup', table: 'apis', mapping: 'apisRolesMapping' },
    { Model: UiPage, MappingModel: UiPagesRolesMapping, fk: 'uiPageId', groupField: 'uiPagesGroup', table: 'uiPages', mapping: 'uiPagesRolesMapping' },
    { Model: UiElement, MappingModel: UiElementsRolesMapping, fk: 'uiElementId', groupField: 'uiElementsGroup', table: 'uiElements', mapping: 'uiElementsRolesMapping' },
    { Model: Menu, MappingModel: MenuRolesMapping, fk: 'menuId', groupField: 'menuGroup', table: 'menus', mapping: 'menuRolesMapping' }
  ];

  function onlyRoleScope(req, res, scope) {
    if (scope === 'role') return false;
    res.status(400).json({ error: 'Only role states are stored so far', code: 'SCOPE_NOT_SUPPORTED' });
    return true;
  }

  // "configuration:access:view" → module "configuration:access", action "view".
  function splitGroup(group) {
    var i = String(group || '').lastIndexOf(':');
    return i <= 0 ? null : { module: group.slice(0, i), action: group.slice(i + 1) };
  }

  router.get('/module-states', async function(req, res) {
    try {
      if (onlyRoleScope(req, res, req.query.scope)) return;
      var roleIds = (await visibleRoles(req)).map(function(r) { return r.id; });
      var seen = {};
      var out = [];
      for (var i = 0; i < STATE_TYPES.length; i++) {
        var cfg = STATE_TYPES[i];
        var rows = await cfg.MappingModel.query()
          .select(cfg.mapping + '.roleId', cfg.table + '.' + cfg.groupField + ' as grp')
          .join(cfg.table, cfg.table + '.id', cfg.mapping + '.' + cfg.fk)
          .where(cfg.mapping + '.state', 'disabled')
          .whereIn(cfg.mapping + '.roleId', roleIds);
        rows.forEach(function(r) {
          var g = splitGroup(r.grp);
          var key = r.grp + '|' + r.roleId;
          if (!g || seen[key]) return;
          seen[key] = true;
          out.push({ module: g.module, action: g.action, roleId: r.roleId, state: 'disabled' });
        });
      }
      res.json(out);
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // { scope: 'role', roleId, module, action, state }. state 'disabled' greys
  // out every item of that module/action the role is mapped to; 'enabled',
  // 'inherit' or null clears it. Hidden is not a state to store: it is no
  // mapping, set through module-role.
  router.post('/module-state', async function(req, res) {
    try {
      var { scope, module: moduleName, action, roleId, state } = req.body || {};
      if (onlyRoleScope(req, res, scope)) return;
      if (!moduleName || !action || !roleId) {
        return res.status(400).json({ error: 'module, action, and roleId are required' });
      }
      var next = (state === 'disabled') ? 'disabled' : (state == null || state === 'enabled' || state === 'inherit') ? 'enabled' : null;
      if (!next) {
        return res.status(400).json({ error: 'state must be disabled, enabled or inherit; hidden is removing the mapping', code: 'BAD_STATE' });
      }
      if (await refuseSystemRole(req, res, roleId)) return;
      if (await refuseOtherRolesGrants(req, res, roleId)) return;

      var groupValue = moduleName + ':' + action;
      var changed = 0;
      for (var i = 0; i < STATE_TYPES.length; i++) {
        var cfg = STATE_TYPES[i];
        var items = cfg.Model.query().select('id').where(cfg.groupField, groupValue);
        if (cfg.table === 'apis') items = items.where('scope', '<>', 'system');
        changed += await cfg.MappingModel.query()
          .patch({ state: next, recordModifiedBy: req.user ? req.user.id : null })
          .where('roleId', roleId)
          .whereIn(cfg.fk, items);
      }
      // Every cached answer: the API rules and each user's access object.
      await clearAllAccess();
      res.json({ ok: true, changed: changed });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Master CRUD: Roles ───
  router.get('/master/roles', async function(req, res) {
    try {
      var items = await visibleRoles(req);
      res.json(items);
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  router.post('/master/roles', requireSuperAdmin('create or rename roles'), async function(req, res) {
    try {
      var { id, name, scope } = req.body;
      if (!name) return res.status(400).json({ error: 'name is required' });
      if (scope != null && scope !== 'system' && scope !== 'company') {
        return res.status(400).json({ error: "scope must be 'system' or 'company'" });
      }

      if (id) {
        var current = await findVisibleRole(req, id);
        if (!current) return res.status(404).json({ error: 'Role not found in this company' });
        if (await nameTaken(current.mtId1, name, id)) {
          return res.status(409).json({ error: 'A role called "' + name + '" already exists here' });
        }
        var patch = { name: name };
        if (scope) patch.scope = scope;
        await Role.query().findById(id).patch(patch);
        await hooks.fire('roles', 'update', id);
        res.json({ id: id });
      } else {
        // A system role belongs to the whole install. Any other role belongs
        // to the company it is created in — even when Super Admin creates it —
        // so creating one with no company selected is refused.
        var rowScope = scope || 'company';
        var t = tenantOf(req);
        var mtId1 = GENERIC;
        if (rowScope !== 'system' && t.multiTenant) {
          if (!t.companyId) {
            return res.status(400).json({ error: 'Choose a company first: a role belongs to the company it is created in', code: 'NO_COMPANY' });
          }
          mtId1 = t.companyId;
        }
        if (await nameTaken(mtId1, name)) {
          return res.status(409).json({ error: 'A role called "' + name + '" already exists here' });
        }
        var newId = generateId();
        await Role.query().insert({ id: newId, name: name, scope: rowScope, mtId1: mtId1 });
        await hooks.fire('roles', 'create', newId);
        res.json({ id: newId });
      }
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Copy roles to other companies (Super Admin) ───
  //
  // Five companies wanting the same roles get five independent copies: same
  // name, same grants (apis, pages, elements, menus), each then theirs to
  // change. A company that already has a role of that name keeps its own —
  // the copy is skipped and reported, never overwritten.
  var MAPPINGS = [
    { Model: ApisRolesMapping, fk: 'apiId' },
    { Model: UiPagesRolesMapping, fk: 'uiPageId' },
    { Model: UiElementsRolesMapping, fk: 'uiElementId' },
    { Model: MenuRolesMapping, fk: 'menuId' }
  ];

  router.post('/master/roles/copy', requireSuperAdmin('copy roles between companies'), async function(req, res) {
    try {
      var roleIds = Array.isArray(req.body.roleIds) ? req.body.roleIds : [];
      var companyIds = Array.isArray(req.body.companyIds) ? req.body.companyIds : [];
      if (!roleIds.length || !companyIds.length) {
        return res.status(400).json({ error: 'roleIds and companyIds are required' });
      }
      var sources = await Role.query().select('id', 'name', 'scope').whereIn('id', roleIds);
      var copied = [], skipped = [];
      roleIds.forEach(function(rid) {
        if (!sources.some(function(r) { return r.id === rid; })) skipped.push({ roleId: rid, reason: 'not found' });
      });
      var by = req.user ? req.user.id : null;

      for (var i = 0; i < sources.length; i++) {
        var src = sources[i];
        if (src.scope === 'system') {
          skipped.push({ roleId: src.id, reason: 'a system role belongs to the whole install and is not copied' });
          continue;
        }
        var grants = [];
        for (var m = 0; m < MAPPINGS.length; m++) {
          var rows = await MAPPINGS[m].Model.query().select(MAPPINGS[m].fk).where('roleId', src.id);
          grants.push(rows.map(function(r) { return r[MAPPINGS[m].fk]; }));
        }
        for (var c = 0; c < companyIds.length; c++) {
          var companyId = String(companyIds[c] || '').trim();
          if (!companyId || companyId === GENERIC) {
            skipped.push({ roleId: src.id, companyId: companyId, reason: 'not a company id' });
            continue;
          }
          if (await nameTaken(companyId, src.name)) {
            skipped.push({ roleId: src.id, companyId: companyId, reason: 'a role called "' + src.name + '" already exists there' });
            continue;
          }
          var copyId = generateId();
          await Role.transaction(async function(trx) {
            await Role.query(trx).insert({ id: copyId, name: src.name, scope: 'company', mtId1: companyId, recordCreatedBy: by });
            for (var k = 0; k < MAPPINGS.length; k++) {
              for (var g = 0; g < grants[k].length; g++) {
                var row = { id: generateId(), roleId: copyId, isActive: true, recordCreatedBy: by };
                row[MAPPINGS[k].fk] = grants[k][g];
                await MAPPINGS[k].Model.query(trx).insert(row);
              }
            }
          });
          await hooks.fire('roles', 'create', copyId);
          copied.push({ roleId: src.id, companyId: companyId, newRoleId: copyId });
        }
      }
      if (copied.length) await clearAccessRules();
      res.json({ copied: copied, skipped: skipped });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  router.post('/master/roles/delete', requireSuperAdmin('delete roles'), async function(req, res) {
    try {
      var { id } = req.body;
      if (!id) return res.status(400).json({ error: 'id is required' });
      // Deleting the role that holds system scope would leave nobody able to
      // manage the install. Refused, whoever asks.
      var target = await findVisibleRole(req, id);
      if (!target) return res.status(404).json({ error: 'Role not found in this company' });
      if (target.name === SUPER_ADMIN_ROLE) {
        return res.status(400).json({ error: 'The Super Admin role cannot be deleted' });
      }
      await Role.query().deleteById(id);
      await clearAccessRules();
      await hooks.fire('roles', 'delete', id);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // ─── Menu items: key, label, order, visibility — Super Admin only ───
  //
  // The key (name) is what code matches on and never changes here; label,
  // sortOrder and isHidden are what the app's "Configure UI" screen edits.
  var menuItems = createMenuService({ Menu: Menu, MenuRolesMapping: MenuRolesMapping, clearAll: clearAllAccess });

  var superAdminOnly = requireSuperAdmin('change the menu');

  function menuRoute(fn) {
    return [superAdminOnly, async function(req, res) {
      try {
        res.json(await fn(req));
      } catch (err) {
        res.status(err.status || 500).json({ error: err.status ? err.message : 'Something went wrong' });
      }
    }];
  }

  router.get('/menu-items', menuRoute(function() { return menuItems.list(); }));
  router.post('/menu-items', menuRoute(function(req) { return menuItems.update(req.body && req.body.items); }));
  router.post('/menu-items/add', menuRoute(function(req) { return menuItems.add(req.body); }));
  router.post('/menu-items/remove', menuRoute(function(req) { return menuItems.remove(req.body && req.body.name); }));

  // ─── Master CRUD factory for APIs, Pages, Elements, Menus ───
  var masterTypes = {
    apis:     { Model: Api, fields: ['name', 'apiGroup', 'isPublic'] },
    pages:    { Model: UiPage, fields: ['name', 'uiPagesGroup', 'isPublic'] },
    elements: { Model: UiElement, fields: ['name', 'uiElementsGroup'] },
    menus:    { Model: Menu, fields: ['name', 'menuGroup', 'isPublic'] }
  };

  // A system API row is managed by migrations only. Renaming or deleting it
  // here would leave the route it names unguarded, so both are refused.
  async function refuseSystemApiRow(typeKey, id, res) {
    if (typeKey !== 'apis' || !id) return false;
    var row = await Api.query().select('scope').findById(id);
    if (row && row.scope === 'system') {
      res.status(400).json({ error: 'A system API is managed by migrations and cannot be changed here', code: 'SYSTEM_SCOPE' });
      return true;
    }
    return false;
  }

  // ─── "Super Admin only": move an API in or out of system scope ───
  //
  // Super Admin's switch in Master Settings, so an API can become system
  // without code or SQL. Effective at once: the guard's cached list is
  // cleared. A locked row (pinned by a migration) cannot be switched off.
  // Role mappings are kept, so switching an API back restores who had it.
  router.post('/master/apis/scope', requireSuperAdmin('change which APIs are Super Admin only'), async function(req, res) {
    try {
      var { id, scope } = req.body;
      if (!id) return res.status(400).json({ error: 'id is required' });
      if (scope !== 'system' && scope !== 'company') {
        return res.status(400).json({ error: "scope must be 'system' or 'company'" });
      }
      var row = await Api.query().select('id', 'scope', 'scopeLocked').findById(id);
      if (!row) return res.status(404).json({ error: 'API not found' });
      if (row.scopeLocked) {
        return res.status(400).json({ error: 'This API is pinned as Super Admin only by a migration and cannot be changed here', code: 'SCOPE_LOCKED' });
      }
      if (row.scope !== scope) {
        await Api.query().findById(id).patch({ scope: scope });
        await clearAccessRules();
        await hooks.fire('apis', 'update', id);
      }
      res.json({ id: id, scope: scope });
    } catch (err) {
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  Object.keys(masterTypes).forEach(function(typeKey) {
    var cfg = masterTypes[typeKey];

    router.get('/master/' + typeKey, async function(req, res) {
      try {
        var selectFields = ['id'].concat(cfg.fields, typeKey === 'apis' ? ['scope', 'scopeLocked'] : []);
        var items = await cfg.Model.query().select(selectFields);
        res.json(items);
      } catch (err) {
        res.status(500).json({ error: 'Something went wrong' });
      }
    });

    router.post('/master/' + typeKey, async function(req, res) {
      try {
        var id = req.body.id;
        var data = {};
        cfg.fields.forEach(function(f) {
          if (req.body[f] !== undefined) data[f] = req.body[f];
        });

        if (!data.name) return res.status(400).json({ error: 'name is required' });
        if (await installWideOnly(req, res, 'change the ' + typeKey + ' list')) return;
        if (await refuseSystemApiRow(typeKey, id, res)) return;

        if (id) {
          await cfg.Model.query().findById(id).patch(data);
          await hooks.fire(typeKey, 'update', id);
          res.json({ id: id });
        } else {
          var newId = generateId();
          data.id = newId;
          await cfg.Model.query().insert(data);
          await hooks.fire(typeKey, 'create', newId);
          res.json({ id: newId });
        }
      } catch (err) {
        res.status(500).json({ error: 'Something went wrong' });
      }
    });

    router.post('/master/' + typeKey + '/delete', async function(req, res) {
      try {
        var id = req.body.id;
        if (!id) return res.status(400).json({ error: 'id is required' });
        if (await installWideOnly(req, res, 'change the ' + typeKey + ' list')) return;
        if (await refuseSystemApiRow(typeKey, id, res)) return;
        await cfg.Model.query().deleteById(id);
        await clearAccessRules();
        await hooks.fire(typeKey, 'delete', id);
        res.json({ ok: true });
      } catch (err) {
        res.status(500).json({ error: 'Something went wrong' });
      }
    });
  });

  return router;
}

module.exports = createAdminRouter;
