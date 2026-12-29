// PEOPLE IN A COMPANY (lib/members.js, /admin/members). An admin adds someone
// by email — invited when they have no account — to the company and its
// workspaces, with the roles held in each; lists where they belong; takes
// them out. A company's admin, in their own company only; a workspace only
// when the app can say whose it is (sso.checkTenancy).
//
// Real Postgres with auth's migrations, the real access gate, a real SMTP
// listener; only the token check is a stand-in, as in companyAdminScope.
var { test, before, after } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var path = require('node:path');
var http = require('node:http');
var express = require('express');
var knexLib = require('knex');

process.env.AUTH_TENANT_HEADER = 'x-company-id';
process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';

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
var sso = require('../lib/sso');
var { startMailbox, decodeQP } = require('./support/mailbox');

var DB = 'xeplr_auth_members_' + process.pid;
var admin, knex, server, base, mailbox, skip = null;
var role = {};
var boss = { id: 'uboss', name: 'Boss', roles: ['Viewer'] };   // Admin in c1
var sa = { id: 'usa', roles: ['Super Admin'] };
var A = '/auth/api/admin';

async function person(id, companies, extra) {
  await knex('users').insert(Object.assign({ id: id, email: id + '@x.y', normalizedEmail: id + '@x.y', isActive: true, isActivated: true }, extra || {}));
  await knex('userRolesMapping').insert({ id: 'g' + id, userId: id, roleId: role.Viewer, isActive: true, mtId1: '*' });
  for (var c of companies) {
    await knex('userTenantsMapping').insert({ id: 't' + id + c[0], userId: id, level: 'l1', value: c[0], roleId: c[1] ? role[c[1]] : null, isActive: true });
  }
}

async function call(user, method, url, body, opts) {
  opts = opts || {};
  var headers = { 'x-test-user': JSON.stringify(user) };
  var company = opts.company === undefined ? 'c1' : opts.company;
  if (company) headers['x-company-id'] = company;
  if (opts.verify !== false) headers['x-verify-tenant'] = JSON.stringify({ l1: opts.verify || 'c1' });
  if (body) headers['content-type'] = 'application/json';
  var res = await fetch(base + url, { method: method, headers: headers, body: body ? JSON.stringify(body) : undefined });
  var json = null;
  try { json = await res.json(); } catch (e) {}
  return { status: res.status, body: json };
}

function rowsOf(userId) {
  return knex('userTenantsMapping').where({ userId: userId, isActive: true }).orderBy(['level', 'value']).select('level', 'value', 'roleId', 'mtId1');
}

before(async function() {
  admin = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await admin.raw('SELECT 1'); } catch (err) { skip = 'no Postgres available (' + err.message + ')'; return; }
  await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  await admin.raw('CREATE DATABASE ??', [DB]);
  knex = knexLib({ client: 'pg', connection: { database: DB } });
  var files = fs.readdirSync(path.join(__dirname, '..', 'migrations')).filter(function(f) { return /^\d{4}_.*\.sql$/.test(f) && f !== '0008_super_admin.sql'; }).sort();
  for (var f of files) await knex.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', f), 'utf8'));
  BaseModel.knex(knex);
  (await knex('roles').select('id', 'name')).forEach(function(r) { role[r.name] = r.id; });
  await knex('roles').insert({ id: 'rc2own000000000000000001', name: 'C2 Only', scope: 'company', mtId1: 'c2', isActive: true });
  await person('uboss', [['c1', 'Admin']]);
  await person('ubob', [['c2', 'Admin']]);
  await person('uout', [['c2', null]], { isActive: false });
  await person('usa', []);
  await knex('userRolesMapping').insert({ id: 'gsa', userId: 'usa', roleId: role['Super Admin'], isActive: true, mtId1: '*' });

  mailbox = await startMailbox();
  utils.configureEmail({ provider: 'smtp', smtp: { host: '127.0.0.1', port: mailbox.port, from: 'auth@app.test', secure: false, ignoreTLS: true } });

  var app = express();
  app.use(express.json());
  app.use('/auth/api/admin', require('../lib/adminRouter')());
  server = http.createServer(app);
  await new Promise(function(r) { server.listen(0, '127.0.0.1', r); });
  base = 'http://127.0.0.1:' + server.address().port;
});

after(async function() {
  sso.checkTenancy(null);
  if (server) server.close();
  if (mailbox) mailbox.server.close();
  if (knex) await knex.destroy();
  if (admin && !skip) await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  if (admin) await admin.destroy();
});

test('someone new: invited by email, a member of the company holding its roles', async function(t) {
  if (skip) return t.skip(skip);
  var before = mailbox.messages.length;
  var r = await call(boss, 'POST', A + '/members', { email: ' Asha@Plant.Test ', name: 'Asha', roles: ['Editor'], appName: 'QBox' });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.invited, true);
  assert.equal(r.body.user.email, 'asha@plant.test');
  assert.equal(r.body.user.invitePending, true, 'no password until the invite is accepted');
  assert.deepEqual(r.body.memberships, [{ level: 'company', value: 'c1', role: 'Editor' }]);
  assert.equal(mailbox.messages.length, before + 1, 'the invitation went out');
  var mail = decodeQP(mailbox.messages[mailbox.messages.length - 1]);
  assert.match(mail, /invited to QBox/);
  assert.match(mail, /Boss has invited you/);
  assert.match(mail, /accept-invite\?token=/);
  var user = await knex('users').where({ id: r.body.user.id }).first();
  assert.equal(user.pwd, null);
  assert.equal(await knex('userRolesMapping').where({ userId: user.id }).first(), undefined, 'no role for the whole install');
});

test('asked again before accepting: the invite goes again, nothing doubled', async function(t) {
  if (skip) return t.skip(skip);
  var before = mailbox.messages.length;
  var r = await call(boss, 'POST', A + '/members', { email: 'asha@plant.test', roles: ['Editor'] });
  assert.equal(r.status, 201);
  assert.equal(r.body.invited, false);
  assert.equal(r.body.resent, true);
  assert.equal(mailbox.messages.length, before + 1);
  assert.equal((await rowsOf(r.body.user.id)).length, 1, 'still one membership');
});

test('an activated account from elsewhere: added as it is, no mail, its password untouched', async function(t) {
  if (skip) return t.skip(skip);
  var before = mailbox.messages.length;
  var r = await call(boss, 'POST', A + '/members', { email: 'ubob@x.y' });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.invited, false);
  assert.equal(r.body.resent, false);
  assert.equal(mailbox.messages.length, before);
  assert.deepEqual(r.body.memberships, [{ level: 'company', value: 'c1', role: null }], 'only c1 is told: c2 is not this company\'s business');
  var rows = await rowsOf('ubob');
  assert.deepEqual(rows.map(function(x) { return x.value; }).sort(), ['c1', 'c2']);
});

// Invited before accepting an invite gave the sign-up roles: an account in
// use with no role of its own. Added again, it gets them — without one the
// person cannot open the app to pick the company.
test('an account in use with no role of its own: added, it gets the sign-up roles; unset, 503 and nothing added', async function(t) {
  if (skip) return t.skip(skip);
  await knex('users').insert({ id: 'unorole', email: 'unorole@x.y', normalizedEmail: 'unorole@x.y', isActive: true, isActivated: true, pwd: 'x' });
  delete process.env.AUTH_REGISTER_ROLES;
  var refused = await call(boss, 'POST', A + '/members', { email: 'unorole@x.y', roles: ['Editor'] });
  assert.equal(refused.status, 503, JSON.stringify(refused.body));
  assert.equal(refused.body.code, 'REGISTER_ROLES_NOT_SET');
  assert.equal((await rowsOf('unorole')).length, 0, 'nobody added');
  process.env.AUTH_REGISTER_ROLES = 'Viewer';
  t.after(function() { delete process.env.AUTH_REGISTER_ROLES; });
  var r = await call(boss, 'POST', A + '/members', { email: 'unorole@x.y', roles: ['Editor'] });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.deepEqual(await knex('userRolesMapping').where({ userId: 'unorole' }).pluck('roleId'), [role.Viewer]);
  var bob = await knex('userRolesMapping').where({ userId: 'ubob' }).pluck('roleId');
  assert.deepEqual(bob, [role.Viewer], 'one who has a role of their own is left as they are');
});

test('refused: a bad email, a deactivated account, a system role, another company\'s role', async function(t) {
  if (skip) return t.skip(skip);
  var bad = await call(boss, 'POST', A + '/members', { email: 'nope' });
  assert.equal(bad.status, 400);
  var off = await call(boss, 'POST', A + '/members', { email: 'uout@x.y' });
  assert.equal(off.status, 409);
  assert.equal(off.body.code, 'DEACTIVATED');
  var sys = await call(boss, 'POST', A + '/members', { email: 'new1@x.y', roles: ['Super Admin'] });
  assert.equal(sys.status, 403);
  assert.equal(sys.body.code, 'SYSTEM_SCOPE');
  var theirs = await call(boss, 'POST', A + '/members', { email: 'new1@x.y', roles: ['C2 Only'] });
  assert.equal(theirs.status, 404);
  assert.equal(theirs.body.code, 'ROLE_NOT_FOUND');
  assert.equal(await knex('users').where({ normalizedEmail: 'new1@x.y' }).first(), undefined, 'refused before any account is made');
  var bogus = await call(boss, 'POST', A + '/members', { email: 'new1@x.y', workspaces: [{ roles: ['Editor'] }] });
  assert.equal(bogus.status, 400);
});

test('another company named: refused, whatever x-verify-tenant says', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call(boss, 'POST', A + '/members', { email: 'new2@x.y' }, { company: 'c2', verify: 'c1' });
  assert.equal(r.status, 403);
  assert.equal(r.body.code, 'NOT_A_MEMBER');
});

test('a workspace with no tenancy check: the Super Admin only', async function(t) {
  if (skip) return t.skip(skip);
  sso.checkTenancy(null);
  var r = await call(boss, 'POST', A + '/members', { email: 'ravi@plant.test', workspaces: [{ mtId2: 'p1', roles: ['Editor'] }] });
  assert.equal(r.status, 403);
  assert.equal(r.body.code, 'WORKSPACE_UNCHECKED');
  var s = await call(sa, 'POST', A + '/members', { email: 'ravi@plant.test', workspaces: [{ mtId2: 'p1', roles: ['Editor', 'Viewer'] }] }, { verify: false });
  assert.equal(s.status, 201, JSON.stringify(s.body));
  assert.deepEqual(s.body.memberships.map(function(m) { return m.level + ':' + m.value + ':' + m.role; }).sort(),
    ['company:c1:null', 'mtId2:p1:Editor', 'mtId2:p1:Viewer']);
  var rows = await rowsOf(s.body.user.id);
  assert.ok(rows.filter(function(x) { return x.level === 'l2'; }).every(function(x) { return x.mtId1 === 'c1'; }), 'stamped with the company that gave it');
});

test('with the app\'s tenancy check: a company admin adds to their own plants, never another\'s', async function(t) {
  if (skip) return t.skip(skip);
  sso.checkTenancy(async function(companyId, level, value) { return companyId === 'c1' && ['p1', 'p2'].indexOf(value) !== -1; });
  var mine = await call(boss, 'POST', A + '/members', { email: 'ravi@plant.test', workspaces: [{ mtId2: 'p2', roles: ['Editor'] }, { mtId2: 'p1' }] });
  assert.equal(mine.status, 201, JSON.stringify(mine.body));
  assert.ok(mine.body.memberships.some(function(m) { return m.value === 'p2' && m.role === 'Editor'; }));
  var deep = await call(boss, 'POST', A + '/members', { email: 'ravi@plant.test', workspaces: [{ mtId2: 'p1', mtId3: 'p1', roles: ['Viewer'] }] });
  assert.equal(deep.status, 201, JSON.stringify(deep.body));
  assert.ok(deep.body.memberships.some(function(m) { return m.level === 'mtId3' && m.role === 'Viewer'; }), 'the deepest named holds the role');
  var other = await call(boss, 'POST', A + '/members', { email: 'ravi@plant.test', workspaces: [{ mtId2: 'p9' }] });
  assert.equal(other.status, 403);
  assert.equal(other.body.code, 'NOT_A_MEMBER');
});

test('where they belong; taken out of one plant, then of the company', async function(t) {
  if (skip) return t.skip(skip);
  var ravi = (await knex('users').where({ normalizedEmail: 'ravi@plant.test' }).first()).id;
  var list = await call(boss, 'GET', A + '/members/' + ravi);
  assert.equal(list.status, 200);
  assert.ok(list.body.memberships.some(function(m) { return m.value === 'p2'; }));
  var stranger = await call(boss, 'GET', A + '/members/usa');
  assert.equal(stranger.status, 404);

  var notThere = await call(boss, 'DELETE', A + '/members/' + ravi + '?mtId2=p7');
  assert.equal(notThere.status, 404);
  var plant = await call(boss, 'DELETE', A + '/members/' + ravi + '?mtId2=p2');
  assert.equal(plant.status, 200);
  assert.equal(plant.body.from, 'mtId2');
  var left = await rowsOf(ravi);
  assert.ok(!left.some(function(x) { return x.value === 'p2'; }));
  assert.ok(left.some(function(x) { return x.value === 'p1'; }), 'the other plant stays');

  var all = await call(boss, 'DELETE', A + '/members/' + ravi);
  assert.equal(all.status, 200);
  assert.equal(all.body.from, 'company');
  assert.deepEqual(await rowsOf(ravi), []);
  var gone = await call(boss, 'GET', A + '/members/' + ravi);
  assert.equal(gone.status, 404);
  var again = await call(boss, 'DELETE', A + '/members/' + ravi);
  assert.equal(again.status, 404);
});

test('no invite page set: 503, and nobody is added', async function(t) {
  if (skip) return t.skip(skip);
  delete process.env.AUTH_INVITE_URL;
  try {
    var r = await call(boss, 'POST', A + '/members', { email: 'late@x.y', roles: ['Editor'] });
    assert.equal(r.status, 503, JSON.stringify(r.body));
    var u = await knex('users').where({ normalizedEmail: 'late@x.y' }).first();
    assert.ok(!u || !(await rowsOf(u.id)).length, 'no membership without the invitation');
  } finally {
    process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
  }
});
