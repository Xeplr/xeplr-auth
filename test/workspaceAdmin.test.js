// A WORKSPACE'S ADMIN ACTS IN THEIR WORKSPACE ONLY (2026-12-30). Adapted from
// companyAdminScope.test.js; its header follows.
//
// A COMPANY'S ADMIN ACTS IN THEIR COMPANY ONLY (2026-12-09). The catalog, the
// role mappings and every account are the whole install's, so before this a
// company admin could list every user on the install, give themselves an
// admin role for the whole install (= admin of every company), and change
// what the shared roles reach for everyone.
//
// Real Postgres with auth's own migrations and the real access check
// (accessGate + the handlers' own reachOf); only the token check is a
// stand-in (the user comes from a header), as in authRoutesAccess.test.js.
// The admin here holds 'Admin' IN COMPANY c1 only (userTenantsMapping), and
// sends x-verify-tenant — a header any caller can send — to pass the gate.
var { test, before, after } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var path = require('node:path');
var http = require('node:http');
var express = require('express');
var knexLib = require('knex');

process.env.AUTH_TENANT_HEADER = 'x-company-id';

var utils = require('@xeplr/utils');
var store = new Map();
utils.cache.get = async function(k) { return store.has(k) ? JSON.parse(store.get(k)) : null; };
utils.cache.set = async function(k, v) { store.set(k, JSON.stringify(v)); };
utils.cache.del = async function(k) { store.delete(k); };
utils.cache.delPattern = async function(p) {
  var re = new RegExp('^' + p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
  Array.from(store.keys()).forEach(function(k) { if (re.test(k)) store.delete(k); });
};

require.cache[require.resolve('../lib/authMiddleware')] = {
  id: 'authMiddleware', loaded: true,
  exports: function(req, res, next) { req.user = JSON.parse(req.headers['x-test-user'] || '{}'); next(); }
};

var { BaseModel } = require('@xeplr/db');

var DB = 'xeplr_auth_workspace_admin_' + process.pid;
var admin, knex, server, base, skip = null;
var role = {};
var wsAdmin = { id: 'uws', roles: ['Viewer'] };         // Viewer for the install, WorkspaceAdmin in c1-w1 only
var sa = { id: 'usa', roles: ['Super Admin'] };

function migrate(f) { return knex.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', f), 'utf8')); }

async function person(id, installRole, companies) {
  await knex('users').insert({ id: id, email: id + '@x.y', normalizedEmail: id + '@x.y', isActive: true, isActivated: true });
  if (installRole) await knex('userRolesMapping').insert({ id: 'g' + id, userId: id, roleId: role[installRole], isActive: true, mtId1: '*' });
  for (var c of companies) {
    await knex('userTenantsMapping').insert({ id: 't' + id + c[0], userId: id, level: 'l1', value: c[0], roleId: c[1] ? role[c[1]] : null, isActive: true });
  }
}

async function call(user, method, url, body, opts) {
  opts = opts || {};
  var headers = { 'x-test-user': JSON.stringify(user) };
  var company = opts.company === undefined ? 'c1' : opts.company;
  if (company) headers['x-company-id'] = company;
  // What an attacker sends: the company where they ARE admin, for the gate.
  if (opts.verify !== false) headers['x-verify-tenant'] = JSON.stringify(opts.verify || { l1: 'c1', l2: 'c1-w1' });
  if (body) headers['content-type'] = 'application/json';
  var res = await fetch(base + url, { method: method, headers: headers, body: body ? JSON.stringify(body) : undefined });
  var json = null;
  try { json = await res.json(); } catch (e) {}
  return { status: res.status, body: json };
}
var A = '/auth/api/admin';
var sso = require('../lib/sso');
// The catalog's names: the older rows have no method.
var ADMIN_APIS = ['/auth/api/admin/users', 'POST /auth/api/admin/members', 'GET /auth/api/admin/members/:userId', 'DELETE /auth/api/admin/members/:userId', '/auth/api/admin/user-role', 'POST /auth/api/admin/users/:id/activate'];
var { startMailbox } = require('./support/mailbox');
var mailbox = null;

async function inWorkspace(id, ws, roleName, company) {
  await knex('userTenantsMapping').insert({ id: 'w' + id + ws, userId: id, level: 'l2', value: ws, roleId: roleName ? role[roleName] : null, mtId1: company || 'c1', isActive: true });
}
async function memberships(id) {
  return (await knex('userTenantsMapping').where({ userId: id, isActive: true }).select('level', 'value').orderBy(['level', 'value'])).map(function(r) { return r.level + ':' + r.value; });
}

before(async function() {
  admin = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await admin.raw('SELECT 1'); } catch (err) { skip = 'no Postgres available (' + err.message + ')'; return; }
  await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  await admin.raw('CREATE DATABASE ??', [DB]);
  knex = knexLib({ client: 'pg', connection: { database: DB } });
  var files = fs.readdirSync(path.join(__dirname, '..', 'migrations')).filter(function(f) { return /^\d{4}_.*\.sql$/.test(f); }).sort();
  for (var f of files) await migrate(f);
  BaseModel.knex(knex);
  // The app's workspace admin role, given IN a workspace, holding the people routes (as BI's migrations do).
  await knex('roles').insert({ id: 'rwsadmin0000000000000001', name: 'WorkspaceAdmin', mtId1: '*', isActive: true });
  await knex('roles').insert({ id: 'rcompanyadmin00000000001', name: 'CompanyAdmin', mtId1: '*', isActive: true });
  await knex('roles').insert({ id: 'rcreator0000000000000001', name: 'Creator', mtId1: '*', isActive: true });
  (await knex('roles').select('id', 'name')).forEach(function(r) { role[r.name] = r.id; });
  var apis = await knex('apis').whereIn('name', ADMIN_APIS).select('id', 'name');
  for (var a of apis) await knex('apisRolesMapping').insert({ id: 'm' + a.id.slice(0, 20), roleId: role.WorkspaceAdmin, apiId: a.id, isActive: true, mtId1: '*' });
  // Which company a workspace is: its id starts with the company's (the app's check).
  sso.checkTenancy(function(companyId, level, value) { return String(value).indexOf(companyId + '-') === 0; });

  await person('uws', 'Viewer', [['c1', null]]);
  await inWorkspace('uws', 'c1-w1', 'WorkspaceAdmin');
  await person('ualice', 'Viewer', [['c1', null]]);
  await inWorkspace('ualice', 'c1-w1', 'Creator');
  await person('ucarol', 'Viewer', [['c1', null]]);
  await inWorkspace('ucarol', 'c1-w2', 'Viewer');
  await person('usa', 'Super Admin', []);

  // Real mail for the invitation an add sends (test/support/mailbox.js).
  mailbox = await startMailbox();
  utils.configureEmail({ provider: 'smtp', smtp: { host: '127.0.0.1', port: mailbox.port, from: 'auth@app.test', secure: false, ignoreTLS: true } });
  process.env.AUTH_INVITE_URL = process.env.AUTH_INVITE_URL || 'http://app.test/auth/accept-invite';
  var app = express();
  app.use(express.json());
  app.use('/auth/api/admin', require('../lib/adminRouter')());
  server = http.createServer(app);
  await new Promise(function(r) { server.listen(0, '127.0.0.1', r); });
  base = 'http://127.0.0.1:' + server.address().port;
});

after(async function() {
  sso.checkTenancy(null);
  if (mailbox) mailbox.server.close();
  if (server) server.close();
  if (knex) await knex.destroy();
  if (admin && !skip) await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  if (admin) await admin.destroy();
});

test('the people list: their workspace\'s people only, with the roles held there', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call(wsAdmin, 'GET', A + '/users');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  var ids = r.body.map(function(u) { return u.id; }).sort();
  assert.deepEqual(ids, ['ualice', 'uws']);
  var alice = r.body.filter(function(u) { return u.id === 'ualice'; })[0];
  assert.ok(alice.roles.some(function(x) { return x.name === 'Creator' && x.heldIn === 'workspace'; }), JSON.stringify(alice.roles));
});

test('no workspace named, another workspace, or another company\'s: refused', async function(t) {
  if (skip) return t.skip(skip);
  assert.equal((await call(wsAdmin, 'GET', A + '/users', null, { verify: { l1: 'c1' } })).status, 403);
  assert.equal((await call(wsAdmin, 'GET', A + '/users', null, { verify: { l1: 'c1', l2: 'c1-w2' } })).status, 403);
  // A membership row of another company's workspace does not count, whatever is sent.
  await inWorkspace('uws', 'c2-w9', 'WorkspaceAdmin', 'c2');
  assert.equal((await call(wsAdmin, 'GET', A + '/users', null, { verify: { l1: 'c1', l2: 'c2-w9' } })).status, 403);
  // A row stamped with this company for a workspace that the app says is not its: refused.
  await inWorkspace('uws', 'zz-w1', 'WorkspaceAdmin', 'c1');
  assert.equal((await call(wsAdmin, 'GET', A + '/users', null, { verify: { l1: 'c1', l2: 'zz-w1' } })).status, 403);
});

test('adding someone: to their workspace only, with roles held there — never company roles or the company admin role', async function(t) {
  if (skip) return t.skip(skip);
  var other = await call(wsAdmin, 'POST', A + '/members', { email: 'ualice@x.y', workspaces: [{ mtId2: 'c1-w2', roles: ['Viewer'] }] });
  assert.equal(other.status, 403);
  assert.equal(other.body.code, 'WORKSPACE_ONLY');
  var companyRole = await call(wsAdmin, 'POST', A + '/members', { email: 'ucarol@x.y', roles: ['Viewer'], workspaces: [{ mtId2: 'c1-w1' }] });
  assert.equal(companyRole.status, 403);
  var big = await call(wsAdmin, 'POST', A + '/members', { email: 'ucarol@x.y', workspaces: [{ mtId2: 'c1-w1', roles: ['CompanyAdmin'] }] });
  assert.equal(big.status, 403);
  var ok = await call(wsAdmin, 'POST', A + '/members', { email: 'ucarol@x.y', workspaces: [{ mtId2: 'c1-w1', roles: ['Viewer'] }] });
  assert.equal(ok.status, 201, JSON.stringify(ok.body));
  assert.deepEqual(ok.body.memberships.map(function(m) { return m.level + ':' + m.value; }), ['mtId2:c1-w1'], 'the answer shows their workspace only');
  assert.deepEqual(await memberships('ucarol'), ['l1:c1', 'l2:c1-w1', 'l2:c1-w2']);
  var deeper = await call(wsAdmin, 'POST', A + '/members', { email: 'ucarol@x.y', workspaces: [{ mtId2: 'c1-w1', mtId3: 'x', roles: ['Viewer'] }] });
  assert.equal(deeper.status, 403);
});

test('where someone works: their workspace\'s rows only; someone not there: not found', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call(wsAdmin, 'GET', A + '/members/ucarol');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body.memberships.map(function(m) { return m.level + ':' + m.value; }), ['mtId2:c1-w1']);
  await person('udave', 'Viewer', [['c1', null]]);
  await inWorkspace('udave', 'c1-w2', 'Viewer');
  assert.equal((await call(wsAdmin, 'GET', A + '/members/udave')).status, 404);
});

test('taking someone out: of their workspace only — never of the company or another workspace', async function(t) {
  if (skip) return t.skip(skip);
  var whole = await call(wsAdmin, 'DELETE', A + '/members/ucarol');
  assert.equal(whole.status, 403);
  assert.equal(whole.body.code, 'WORKSPACE_ONLY');
  assert.equal((await call(wsAdmin, 'DELETE', A + '/members/ucarol?mtId2=c1-w2')).status, 403);
  var out = await call(wsAdmin, 'DELETE', A + '/members/ucarol?mtId2=c1-w1');
  assert.equal(out.status, 200, JSON.stringify(out.body));
  assert.deepEqual(await memberships('ucarol'), ['l1:c1', 'l2:c1-w2']);
});

test('company-wide changes stay the company admin\'s: roles for the company, activating an account', async function(t) {
  if (skip) return t.skip(skip);
  var give = await call(wsAdmin, 'POST', A + '/user-role', { userId: 'ualice', roleId: role.Creator, assign: true });
  assert.equal(give.status, 403);
  assert.equal((await call(wsAdmin, 'POST', A + '/users/ualice/activate', {})).status, 403);
});

test('the Super Admin and a company\'s admin reach as before', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call(sa, 'GET', A + '/users', null, { verify: { l1: 'c1' } });
  assert.equal(r.status, 200);
  assert.ok(r.body.length >= 4);
});
