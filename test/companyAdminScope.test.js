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

var DB = 'xeplr_auth_company_admin_' + process.pid;
var admin, knex, server, base, skip = null;
var role = {};
var boss = { id: 'uboss', roles: ['Viewer'] };          // Viewer for the install, Admin in c1
var sa = { id: 'usa', roles: ['Super Admin'] };

function migrate(f) { return knex.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', f), 'utf8')); }

async function person(id, installRole, companies) {
  await knex('users').insert({ id: id, email: id + '@x.y', isActive: true, isActivated: true });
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
  if (opts.verify !== false) headers['x-verify-tenant'] = JSON.stringify({ l1: opts.verify || 'c1' });
  if (body) headers['content-type'] = 'application/json';
  var res = await fetch(base + url, { method: method, headers: headers, body: body ? JSON.stringify(body) : undefined });
  var json = null;
  try { json = await res.json(); } catch (e) {}
  return { status: res.status, body: json };
}
var A = '/auth/api/admin';

before(async function() {
  admin = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await admin.raw('SELECT 1'); } catch (err) { skip = 'no Postgres available (' + err.message + ')'; return; }
  await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  await admin.raw('CREATE DATABASE ??', [DB]);
  knex = knexLib({ client: 'pg', connection: { database: DB } });
  var files = fs.readdirSync(path.join(__dirname, '..', 'migrations')).filter(function(f) { return /^\d{4}_.*\.sql$/.test(f); }).sort();
  for (var f of files) await migrate(f);
  BaseModel.knex(knex);
  (await knex('roles').select('id', 'name')).forEach(function(r) { role[r.name] = r.id; });
  await knex('roles').insert({ id: 'rc1own000000000000000001', name: 'C1 Analyst', scope: 'company', mtId1: 'c1', isActive: true });
  role['C1 Analyst'] = 'rc1own000000000000000001';
  await person('uboss', 'Viewer', [['c1', 'Admin']]);
  await person('ualice', 'Viewer', [['c1', null]]);
  await person('ubob', 'Viewer', [['c2', 'Admin']]);
  await person('usa', 'Super Admin', []);

  var app = express();
  app.use(express.json());
  app.use('/auth/api/admin', require('../lib/adminRouter')());
  server = http.createServer(app);
  await new Promise(function(r) { server.listen(0, '127.0.0.1', r); });
  base = 'http://127.0.0.1:' + server.address().port;
});

after(async function() {
  if (server) server.close();
  if (knex) await knex.destroy();
  if (admin && !skip) await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  if (admin) await admin.destroy();
});

test('the users list: a company admin sees their company\'s members only; the Super Admin sees everyone', async function(t) {
  if (skip) return t.skip(skip);
  var mine = await call(boss, 'GET', A + '/users');
  assert.equal(mine.status, 200, JSON.stringify(mine.body));
  assert.deepEqual(mine.body.map(function(u) { return u.id; }).sort(), ['ualice', 'uboss'], 'no one from c2, no Super Admin');
  var me = mine.body.filter(function(u) { return u.id === 'uboss'; })[0];
  assert.deepEqual(me.roles.map(function(r) { return r.name + '/' + r.heldIn; }).sort(), ['Admin/company', 'Viewer/install']);
  var all = await call(sa, 'GET', A + '/users', null, { verify: false });
  assert.ok(all.body.some(function(u) { return u.id === 'ubob'; }), 'the Super Admin: every account');
});

test('another company named: refused, whatever x-verify-tenant says', async function(t) {
  if (skip) return t.skip(skip);
  var other = await call(boss, 'GET', A + '/users', null, { company: 'c2', verify: 'c1' });
  assert.equal(other.status, 403);
  assert.equal(other.body.code, 'NOT_A_MEMBER');
  var none = await call(boss, 'GET', A + '/users', null, { company: '' });
  assert.equal(none.status, 400);
});

test('giving a role: inside the company, never for the whole install', async function(t) {
  if (skip) return t.skip(skip);
  var self = await call(boss, 'POST', A + '/user-role', { userId: 'uboss', roleId: role.Admin, assign: true });
  assert.equal(self.status, 200);
  assert.equal(await knex('userRolesMapping').where({ userId: 'uboss', roleId: role.Admin }).first(), undefined,
    'no install-wide Admin: that would make them admin of every company');
  var given = await call(boss, 'POST', A + '/user-role', { userId: 'ualice', roleId: role.Editor, assign: true });
  assert.equal(given.status, 200);
  assert.equal(given.body.heldIn, 'company');
  var row = await knex('userTenantsMapping').where({ userId: 'ualice', value: 'c1', isActive: true });
  assert.deepEqual(row.map(function(r) { return r.roleId; }), [role.Editor], 'on her c1 membership, which had no role');
  assert.equal(await knex('userRolesMapping').where({ userId: 'ualice', roleId: role.Editor }).first(), undefined);
});

test('taking a role away: the company\'s role goes, the membership stays; an install-wide one is the Super Admin\'s', async function(t) {
  if (skip) return t.skip(skip);
  var taken = await call(boss, 'POST', A + '/user-role', { userId: 'ualice', roleId: role.Editor, assign: false });
  assert.equal(taken.status, 200);
  var rows = await knex('userTenantsMapping').where({ userId: 'ualice', value: 'c1', isActive: true });
  assert.deepEqual(rows.map(function(r) { return r.roleId; }), [null], 'still a member, with no role there');
  var install = await call(boss, 'POST', A + '/user-role', { userId: 'ualice', roleId: role.Viewer, assign: false });
  assert.equal(install.status, 403);
  assert.equal(install.body.code, 'INSTALL_ROLE');
  assert.ok(await knex('userRolesMapping').where({ userId: 'ualice', roleId: role.Viewer }).first(), 'her Viewer stays');
});

test('someone in another company: not found, for roles, activation and two-step reset', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call(boss, 'POST', A + '/user-role', { userId: 'ubob', roleId: role.Editor, assign: true });
  assert.equal(r.status, 404);
  assert.equal(await knex('userTenantsMapping').where({ userId: 'ubob', value: 'c1' }).first(), undefined, 'not added to c1 either');
  assert.equal((await call(boss, 'POST', A + '/users/ubob/two-factor/reset', {})).status, 404);
  assert.equal((await call(boss, 'POST', A + '/users/ubob/activate', {})).status, 404);
});

test('what a shared role reaches is the Super Admin\'s; the company\'s own role is its admin\'s', async function(t) {
  if (skip) return t.skip(skip);
  var api = await knex('apis').where({ name: '/auth/api/admin/users' }).first();
  var shared = await call(boss, 'POST', A + '/access-role', { type: 'apis', itemId: api.id, roleId: role.Viewer, assign: true });
  assert.equal(shared.status, 403);
  assert.equal(shared.body.code, 'INSTALL_WIDE');
  assert.equal(await knex('apisRolesMapping').where({ apiId: api.id, roleId: role.Viewer }).first(), undefined, 'Viewers everywhere still cannot list users');
  assert.equal((await call(boss, 'POST', A + '/module-role', { module: 'users', action: 'view', roleId: role.Viewer, assign: true })).status, 403);
  assert.equal((await call(boss, 'POST', A + '/module-state', { scope: 'role', module: 'users', action: 'view', roleId: role.Viewer, state: 'disabled' })).status, 403);
  var own = await call(boss, 'POST', A + '/access-role', { type: 'apis', itemId: api.id, roleId: role['C1 Analyst'], assign: true });
  assert.equal(own.status, 200, 'c1\'s own role: its admin decides');
  var sas = await call(sa, 'POST', A + '/access-role', { type: 'apis', itemId: api.id, roleId: role.Editor, assign: true }, { verify: false });
  assert.equal(sas.status, 200, 'the Super Admin still changes the shared roles');
});

test('the catalog itself (apis, pages, elements, menus): the Super Admin\'s only', async function(t) {
  if (skip) return t.skip(skip);
  var api = await knex('apis').where({ name: '/auth/api/admin/users' }).first();
  var open = await call(boss, 'POST', A + '/master/apis', { id: api.id, name: api.name, apiGroup: api.apiGroup, isPublic: true });
  assert.equal(open.status, 403);
  assert.equal(open.body.code, 'INSTALL_WIDE');
  assert.equal((await knex('apis').where({ id: api.id }).first()).isPublic, false, 'not made public for everyone');
  assert.equal((await call(boss, 'POST', A + '/master/apis/delete', { id: api.id })).status, 403);
  assert.ok(await knex('apis').where({ id: api.id }).first(), 'not deleted');
  assert.equal((await call(boss, 'POST', A + '/master/menus', { name: 'Anything' })).status, 403);
});

test('a single-tenant app (AUTH_TENANT_HEADER none): its admin still has the whole install, which is its one company', async function(t) {
  if (skip) return t.skip(skip);
  await knex('users').insert({ id: 'ucarol', email: 'ucarol@x.y', isActive: true, isActivated: true }).catch(function() {});
  await knex('userRolesMapping').insert({ id: 'gcarol', userId: 'ucarol', roleId: role.Admin, isActive: true, mtId1: '*' }).onConflict('id').ignore();
  process.env.AUTH_TENANT_HEADER = 'none';
  try {
    var carol = { id: 'ucarol', roles: ['Admin'] };
    var list = await call(carol, 'GET', A + '/users', null, { verify: false });
    assert.equal(list.status, 200, JSON.stringify(list.body));
    assert.ok(list.body.some(function(u) { return u.id === 'ubob'; }), 'every account: there is one company');
    var given = await call(carol, 'POST', A + '/user-role', { userId: 'ualice', roleId: role.Editor, assign: true }, { verify: false });
    assert.equal(given.status, 200);
    assert.ok(await knex('userRolesMapping').where({ userId: 'ualice', roleId: role.Editor }).first(), 'given for the install, as before');
  } finally {
    process.env.AUTH_TENANT_HEADER = 'x-company-id';
  }
});

test('the app\'s own request (x-company-id only, no x-verify-tenant): a company\'s admin reaches the Admin pages there, and only there', async function(t) {
  if (skip) return t.skip(skip);
  var mine = await call(boss, 'GET', A + '/users', null, { verify: false });
  assert.equal(mine.status, 200, 'the role held in c1 counts in c1: ' + JSON.stringify(mine.body));
  assert.deepEqual(mine.body.map(function(u) { return u.id; }).sort(), ['ualice', 'uboss']);
  assert.equal((await call(boss, 'GET', A + '/roles', null, { verify: false })).status, 200);
  var elsewhere = await call(boss, 'GET', A + '/users', null, { company: 'c2', verify: false });
  assert.equal(elsewhere.status, 403, 'in c2 they hold nothing but Viewer');
  await person('udave', 'Viewer', [['c1', null]]);
  var dave = await call({ id: 'udave', roles: ['Viewer'] }, 'GET', A + '/users', null, { verify: false });
  assert.equal(dave.status, 403, 'a member with no admin role there: refused');
});

test('several roles in one company (0018): each its own row; taking the last one keeps the membership', async function(t) {
  if (skip) return t.skip(skip);
  await person('uerin', null, [['c1', null]]);
  assert.equal((await call(boss, 'POST', A + '/user-role', { userId: 'uerin', roleId: role.Editor, assign: true })).status, 200);
  var second = await call(boss, 'POST', A + '/user-role', { userId: 'uerin', roleId: role['C1 Analyst'], assign: true });
  assert.equal(second.status, 200, 'a second role in the same company: ' + JSON.stringify(second.body));
  var rows = await knex('userTenantsMapping').where({ userId: 'uerin', value: 'c1', isActive: true }).pluck('roleId');
  assert.deepEqual(rows.sort(), [role.Editor, role['C1 Analyst']].sort());
  var listed = (await call(boss, 'GET', A + '/users')).body.filter(function(u) { return u.id === 'uerin'; })[0];
  assert.deepEqual(listed.roles.map(function(r) { return r.name; }).sort(), ['C1 Analyst', 'Editor'], 'both, once each');
  assert.equal((await call(boss, 'POST', A + '/user-role', { userId: 'uerin', roleId: role.Editor, assign: true })).status, 200, 'giving it again changes nothing');
  assert.equal((await knex('userTenantsMapping').where({ userId: 'uerin', value: 'c1' })).length, 2);

  await call(boss, 'POST', A + '/user-role', { userId: 'uerin', roleId: role.Editor, assign: false });
  assert.deepEqual(await knex('userTenantsMapping').where({ userId: 'uerin', value: 'c1' }).pluck('roleId'), [role['C1 Analyst']]);
  await call(boss, 'POST', A + '/user-role', { userId: 'uerin', roleId: role['C1 Analyst'], assign: false });
  assert.deepEqual(await knex('userTenantsMapping').where({ userId: 'uerin', value: 'c1', isActive: true }).pluck('roleId'), [null], 'still a member');

  await assert.rejects(knex('userTenantsMapping').insert({ id: 'tdupbare', userId: 'uerin', level: 'l1', value: 'c1', roleId: null, isActive: true }),
    /one_bare_row/, 'one bare row per company');
  await migrate('0018_several_company_roles.sql');   // re-run: nothing changes, nothing fails
});
