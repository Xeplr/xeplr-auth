// Company SSO, over HTTP: a company's own system manages its people with a
// key that belongs to that company. Real Postgres (auth's own migrations),
// real Redis, real tokens and sessions, the real routers.
//
// Two companies, c1 and c2. The key is the company: nothing a request says can
// reach another company's people, roles or members — or an account that is
// not already in the company.
var { test, before, after } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var path = require('node:path');
var http = require('node:http');
var express = require('express');
var knexLib = require('knex');

process.env.AUTH_TENANT_HEADER = 'x-company-id';
process.env.REDIS_PREFIX = 'xeplr_test_sso_' + process.pid + ':';
process.env.AUTH_ACTIVATION_URL = 'http://app.test/auth/activate';
process.env.AUTH_LOGIN_METHODS = 'password';
process.env.AUTH_2FA = 'off';
process.env.AUTH_REGISTER_ROLES = 'Viewer';

var utils = require('@xeplr/utils');
var { BaseModel } = require('@xeplr/db');
var sso = require('../lib/sso');

var DB = 'xeplr_auth_sso_' + process.pid;
var { startMailbox } = require('./support/mailbox');
var mailbox = null;
var admin, knex, server, base, skip = null;
var role = {};
var token = {};          // person id → access token
var key = {};            // company → key

function migrate(f) { return knex.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', f), 'utf8')); }

async function call(method, url, body, headers) {
  var res = await fetch(base + url, {
    method: method,
    headers: Object.assign(body ? { 'content-type': 'application/json' } : {}, headers || {}),
    body: body ? JSON.stringify(body) : undefined
  });
  var json = null;
  try { json = await res.json(); } catch (e) {}
  return { status: res.status, body: json };
}
function asKey(company) { return { 'x-xeplr-sso-key': key[company] }; }
function asAdmin(who, company) {
  return { authorization: 'Bearer ' + token[who], 'x-company-id': company, 'x-verify-tenant': JSON.stringify({ l1: company }) };
}
async function person(id, installRole, memberships) {
  await knex('users').insert({ id: id, email: id + '@x.test', normalizedEmail: id + '@x.test', isActive: true, isActivated: true });
  if (installRole) await knex('userRolesMapping').insert({ id: 'g' + id, userId: id, roleId: role[installRole], isActive: true, mtId1: '*' });
  for (var m of memberships) {
    await knex('userTenantsMapping').insert({ id: 't' + id + m[0], userId: id, level: 'l1', value: m[0], roleId: m[1] ? role[m[1]] : null, isActive: true });
  }
}
async function signedIn(id) {
  var signInSteps = require('../lib/signInSteps');
  var user = await require('../models/User').query().findById(id).withGraphFetched('roles');
  return (await signInSteps.issueSession(user)).accessToken;
}
async function membershipsOf(userId) {
  return knex('userTenantsMapping').where({ userId: userId, isActive: true }).select('level', 'value', 'roleId', 'mtId1').orderBy(['level', 'value']);
}

before(async function() {
  admin = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await admin.raw('SELECT 1'); } catch (err) { skip = 'no Postgres available (' + err.message + ')'; return; }
  try { await utils.cache.getClient().ping(); } catch (err) { skip = 'no Redis available (' + err.message + ')'; return; }
  await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  await admin.raw('CREATE DATABASE ??', [DB]);
  knex = knexLib({ client: 'pg', connection: { database: DB } });
  var files = fs.readdirSync(path.join(__dirname, '..', 'migrations')).filter(function(f) { return /^\d{4}_.*\.sql$/.test(f) && f !== '0008_super_admin.sql'; }).sort();
  // An app's company admin role (BI's CompanyAdmin) that can already activate
  // people by hand — made before 0020, as an app's own migrations would.
  for (var f of files.filter(function(x) { return x < '0020'; })) await migrate(f);
  await knex('roles').insert({ id: 'rcompanyadmin0000000001', name: 'CompanyAdmin', mtId1: '*', isActive: true });
  var activate = await knex('apis').where({ name: 'POST /auth/api/admin/users/:id/activate' }).first();
  await knex('apisRolesMapping').insert({ id: 'mcaactivate000000000001', roleId: 'rcompanyadmin0000000001', apiId: activate.id, isActive: true, mtId1: '*' });
  for (var g of files.filter(function(x) { return x >= '0020'; })) await migrate(g);
  BaseModel.knex(knex);

  (await knex('roles').select('id', 'name')).forEach(function(r) { role[r.name] = r.id; });
  await knex('roles').insert([
    { id: 'rc1analyst0000000000001', name: 'C1 Analyst', scope: 'company', mtId1: 'c1', isActive: true },
    { id: 'rc2only000000000000001', name: 'C2 Only', scope: 'company', mtId1: 'c2', isActive: true }
  ]);
  role['C1 Analyst'] = 'rc1analyst0000000000001';
  role['C2 Only'] = 'rc2only000000000000001';

  await person('ucadmin', 'Viewer', [['c1', 'CompanyAdmin']]);
  await person('uc2admin', 'Viewer', [['c2', 'CompanyAdmin']]);
  await person('umember', 'Viewer', [['c1', null]]);
  await person('uelsewhere', 'Viewer', [['c2', null]]);
  await person('usa', 'Super Admin', []);
  await knex('users').where({ id: 'umember' }).update({ phoneNumber: '+919876543210' });
  // Real mail, for the second step's emailed code (test/support/mailbox.js).
  mailbox = await startMailbox();
  utils.configureEmail({ provider: 'smtp', smtp: { host: '127.0.0.1', port: mailbox.port, from: 'auth@app.test', secure: false, ignoreTLS: true } });
  token.ucadmin = await signedIn('ucadmin');
  token.uc2admin = await signedIn('uc2admin');
  token.usa = await signedIn('usa');

  var app = express();
  app.use(express.json());
  app.use(function(req, res, next) { req.log = { error: function(m, o) { console.error('[auth] ' + m + (o && o.stack ? '\n' + o.stack : '')); } }; next(); });
  app.use('/auth/api/admin', require('../lib/adminRouter')());
  app.use('/auth/api', require('../lib/authRouter')());
  server = http.createServer(app);
  await new Promise(function(r) { server.listen(0, '127.0.0.1', r); });
  base = 'http://127.0.0.1:' + server.address().port;
});

after(async function() {
  sso.forget();
  sso.checkTenancy(null);
  if (server) server.close();
  if (mailbox) mailbox.server.close();
  if (!skip) await utils.cache.delPattern('*');
  try { utils.cache.getClient().disconnect(); } catch (e) {}
  if (knex) await knex.destroy();
  if (admin && !skip) await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  if (admin) await admin.destroy();
});

// ── Keys ─────────────────────────────────────────────────────────────────

test('who manages keys: Super Admin, Admin, and a company admin role that can activate people — not a Viewer', async function(t) {
  if (skip) return t.skip(skip);
  var mapped = await knex('apisRolesMapping').join('apis', 'apis.id', 'apisRolesMapping.apiId').join('roles', 'roles.id', 'apisRolesMapping.roleId')
    .where('apis.apiGroup', 'sso:manage').distinct('roles.name').pluck('roles.name');
  assert.deepEqual(mapped.sort(), ['Admin', 'CompanyAdmin', 'Super Admin']);
});

function asSuperAdmin() { return { authorization: 'Bearer ' + token.usa }; }

test('SSO is the Super Admin\'s to switch on, per company: off, no key can be made; a company admin cannot switch it', async function(t) {
  if (skip) return t.skip(skip);
  var off = await call('POST', '/auth/api/admin/sso/keys', { name: 'Too early' }, asAdmin('ucadmin', 'c1'));
  assert.equal(off.status, 409);
  assert.equal(off.body.code, 'SSO_OFF');
  var self = await call('PUT', '/auth/api/admin/sso/companies/c1', { enabled: true }, asAdmin('ucadmin', 'c1'));
  assert.equal(self.status, 403, 'a company admin cannot switch their own company on');
  var unknown = await call('PUT', '/auth/api/admin/sso/companies/c1', { enabled: true, provider: 'nobody' }, asSuperAdmin());
  assert.equal(unknown.status, 400);
  assert.equal(unknown.body.code, 'PROVIDER_UNKNOWN');
  for (var c of ['c1', 'c2']) {
    var on = await call('PUT', '/auth/api/admin/sso/companies/' + c, { enabled: true }, asSuperAdmin());
    assert.equal(on.status, 200, JSON.stringify(on.body));
    assert.deepEqual(on.body, { companyId: c, enabled: true, provider: null });
  }
  var list = await call('GET', '/auth/api/admin/sso/companies', null, asSuperAdmin());
  assert.equal(list.status, 200);
  assert.deepEqual(list.body.companies.map(function(x) { return x.companyId + ':' + x.enabled; }), ['c1:true', 'c2:true']);
  assert.equal((await call('GET', '/auth/api/admin/sso/companies', null, asAdmin('ucadmin', 'c1'))).status, 403);
});

test('a company admin makes keys for their company: shown once, two live at most, revoked for good', async function(t) {
  if (skip) return t.skip(skip);
  var made = await call('POST', '/auth/api/admin/sso/keys', { name: 'HR system' }, asAdmin('ucadmin', 'c1'));
  assert.equal(made.status, 201, JSON.stringify(made.body));
  assert.match(made.body.key, /^xsso_[A-Za-z0-9_-]{40,}$/);
  key.c1 = made.body.key;
  var row = await knex('ssoKeys').where({ id: made.body.id }).first();
  assert.equal(row.companyId, 'c1');
  assert.notEqual(row.keyHash, made.body.key, 'only a hash is kept');
  assert.equal(JSON.stringify(row).indexOf(made.body.key), -1);

  var second = await call('POST', '/auth/api/admin/sso/keys', { name: 'Spare' }, asAdmin('ucadmin', 'c1'));
  assert.equal(second.status, 201);
  var third = await call('POST', '/auth/api/admin/sso/keys', { name: 'One too many' }, asAdmin('ucadmin', 'c1'));
  assert.equal(third.status, 409);
  assert.equal(third.body.code, 'TOO_MANY_KEYS');

  var list = await call('GET', '/auth/api/admin/sso/keys', null, asAdmin('ucadmin', 'c1'));
  assert.equal(list.status, 200);
  assert.equal(list.body.keys.length, 2);
  assert.equal(JSON.stringify(list.body).indexOf('keyHash'), -1, 'the list carries no hash');
  assert.equal(JSON.stringify(list.body).indexOf(made.body.key), -1, 'nor the key');

  var gone = await call('DELETE', '/auth/api/admin/sso/keys/' + second.body.id, null, asAdmin('ucadmin', 'c1'));
  assert.equal(gone.status, 200);
  var spare = await call('POST', '/auth/api/sso/sign-in', { login: 'x' }, { 'x-xeplr-sso-key': second.body.key });
  assert.equal(spare.status, 401);
  assert.equal(spare.body.code, 'SSO_KEY_INVALID');
});

test('a company admin cannot make or see another company\'s keys', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('POST', '/auth/api/admin/sso/keys', { name: 'sneaky' }, asAdmin('ucadmin', 'c2'));
  assert.equal(r.status, 403);
  var mine = await call('POST', '/auth/api/admin/sso/keys', { name: 'C2 HR' }, asAdmin('uc2admin', 'c2'));
  assert.equal(mine.status, 201);
  key.c2 = mine.body.key;
  var revokeOther = await call('DELETE', '/auth/api/admin/sso/keys/' + mine.body.id, null, asAdmin('ucadmin', 'c1'));
  assert.equal(revokeOther.status, 404, 'a key of c2 is not found from c1');
  var sa = await call('GET', '/auth/api/admin/sso/keys', null, { authorization: 'Bearer ' + token.usa, 'x-company-id': 'c2' });
  assert.equal(sa.status, 200);
  assert.equal(sa.body.companyId, 'c2');
  assert.equal(sa.body.keys.length, 1);
});

test('no key, a wrong key, or a person\'s token instead: refused', async function(t) {
  if (skip) return t.skip(skip);
  var none = await call('POST', '/auth/api/sso/users', { externalId: 'e1' });
  assert.equal(none.status, 401);
  assert.equal(none.body.code, 'SSO_KEY_REQUIRED');
  var wrong = await call('POST', '/auth/api/sso/users', { externalId: 'e1' }, { 'x-xeplr-sso-key': 'xsso_nope' });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.body.code, 'SSO_KEY_INVALID');
  var person = await call('POST', '/auth/api/sso/users', { externalId: 'e1' }, { authorization: 'Bearer ' + token.ucadmin });
  assert.equal(person.status, 401);
});

// ── People ───────────────────────────────────────────────────────────────

test('register: a new person, activated, in the company with its role, linked by their id; again → the same', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('POST', '/auth/api/sso/users', { externalId: 'HR-001', email: 'Ann@Acme.test', name: 'Ann', roles: ['C1 Analyst'] }, asKey('c1'));
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.created, true);
  var u = await knex('users').where({ id: r.body.user.id }).first();
  assert.equal(u.email, 'ann@acme.test');
  assert.equal(u.isActivated, true);
  assert.equal(u.pwd, null);
  assert.equal(u.emailProvenOn, null, 'the company says it is their address; it is not proven here');
  assert.deepEqual((await membershipsOf(u.id)).map(function(m) { return m.level + ':' + m.value + ':' + m.roleId; }), ['l1:c1:rc1analyst0000000000001']);
  var own = await knex('userRolesMapping').join('roles', 'roles.id', 'userRolesMapping.roleId').where('userRolesMapping.userId', u.id).pluck('roles.name');
  assert.deepEqual(own, ['Viewer'], 'the sign-up roles every account of this app has (AUTH_REGISTER_ROLES), as sign-up and Google give');
  var link = await knex('userLogins').where({ userId: u.id }).first();
  assert.deepEqual([link.provider, link.subject], ['sso:c1', 'HR-001']);

  var again = await call('POST', '/auth/api/sso/users', { externalId: 'HR-001', email: 'ann@acme.test' }, asKey('c1'));
  assert.equal(again.status, 200);
  assert.equal(again.body.created, false);
  assert.equal(again.body.user.id, u.id);
});

test('register with no email: an address that can never receive mail', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('POST', '/auth/api/sso/users', { externalId: 'EMP 77/x', name: 'No Mail' }, asKey('c1'));
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.match(r.body.user.email, /^EMP_77_x@c1\.sso\.invalid$/i);
});

test('register refuses, by name, while AUTH_REGISTER_ROLES is unset — and makes nobody', async function(t) {
  if (skip) return t.skip(skip);
  delete process.env.AUTH_REGISTER_ROLES;
  try {
    var r = await call('POST', '/auth/api/sso/users', { externalId: 'HR-NOROLE' }, asKey('c1'));
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'REGISTER_ROLES_NOT_SET');
    assert.equal(await knex('userLogins').where({ subject: 'HR-NOROLE' }).first(), undefined);
  } finally {
    process.env.AUTH_REGISTER_ROLES = 'Viewer';
  }
});

test('register links a person already in the company (one person, one account)', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('POST', '/auth/api/sso/users', { externalId: 'HR-002', email: 'umember@x.test' }, asKey('c1'));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.created, false);
  assert.equal(r.body.user.id, 'umember');
});

test('register never reaches an account outside the company — by email or by number', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('POST', '/auth/api/sso/users', { externalId: 'HR-666', email: 'uelsewhere@x.test' }, asKey('c1'));
  assert.equal(r.status, 409);
  assert.equal(r.body.code, 'ACCOUNT_ELSEWHERE');
  assert.equal(await knex('userLogins').where({ subject: 'HR-666' }).first(), undefined);
  assert.equal((await membershipsOf('uelsewhere')).length, 1, 'not made a member of c1');
});

test('roles: a system role or another company\'s role cannot be given; a workspace role can, and comes off again', async function(t) {
  if (skip) return t.skip(skip);
  var sys = await call('POST', '/auth/api/sso/users/HR-001/roles', { role: 'Super Admin' }, asKey('c1'));
  assert.equal(sys.status, 403);
  assert.equal(sys.body.code, 'SYSTEM_SCOPE');
  var other = await call('POST', '/auth/api/sso/users/HR-001/roles', { role: 'C2 Only' }, asKey('c1'));
  assert.equal(other.status, 404);
  assert.equal(other.body.code, 'ROLE_NOT_FOUND');

  var ws = await call('POST', '/auth/api/sso/users/HR-001/roles', { role: 'viewer', mtId2: 'w1' }, asKey('c1'));
  assert.equal(ws.status, 200, JSON.stringify(ws.body));
  assert.deepEqual(ws.body, { given: 'Viewer', at: 'mtId2', value: 'w1' });
  var got = await call('GET', '/auth/api/sso/users/HR-001', null, asKey('c1'));
  assert.equal(got.status, 200);
  assert.deepEqual(got.body.memberships.map(function(m) { return m.level + ':' + m.value + ':' + m.role; }).sort(),
    ['company:c1:C1 Analyst', 'mtId2:w1:Viewer']);

  var off = await call('DELETE', '/auth/api/sso/users/HR-001/roles/Viewer?mtId2=w1', null, asKey('c1'));
  assert.equal(off.status, 200, JSON.stringify(off.body));
  var after = (await call('GET', '/auth/api/sso/users/HR-001', null, asKey('c1'))).body.memberships;
  assert.ok(after.some(function(m) { return m.level === 'mtId2' && m.value === 'w1' && m.role === null; }), 'still a member of w1, with no role');
  var notHeld = await call('DELETE', '/auth/api/sso/users/HR-001/roles/Viewer?mtId2=w1', null, asKey('c1'));
  assert.equal(notHeld.status, 404);
});

test('another company\'s key cannot see, change or sign in this company\'s people', async function(t) {
  if (skip) return t.skip(skip);
  assert.equal((await call('GET', '/auth/api/sso/users/HR-001', null, asKey('c2'))).status, 404);
  assert.equal((await call('POST', '/auth/api/sso/users/HR-001/roles', { role: 'Viewer' }, asKey('c2'))).status, 404);
  assert.equal((await call('POST', '/auth/api/sso/users/HR-001/sign-out', null, asKey('c2'))).status, 404);
  assert.equal((await call('POST', '/auth/api/sso/sign-in', { login: 'ann@acme.test' }, asKey('c2'))).status, 404);
  // The body cannot name another company either.
  var r = await call('POST', '/auth/api/sso/users', { externalId: 'HR-009', mtId1: 'c2', companyId: 'c2' }, asKey('c1'));
  assert.equal(r.status, 201);
  assert.deepEqual((await membershipsOf(r.body.user.id)).map(function(m) { return m.value; }), ['c1']);
});

// ── Signing in and out ───────────────────────────────────────────────────

test('sign-in: a one-time ticket by their id, email or number → tokens in the browser; used once', async function(t) {
  if (skip) return t.skip(skip);
  for (var login of ['HR-001', 'ANN@acme.test', 'HR-002', 'umember@x.test', '+91 98765 43210']) {
    var s = await call('POST', '/auth/api/sso/sign-in', { login: login }, asKey('c1'));
    assert.equal(s.status, 200, login + ': ' + JSON.stringify(s.body));
    assert.equal(s.body.expiresIn, 60);
    assert.equal(s.body.url, 'http://app.test/auth/sso?ticket=' + encodeURIComponent(s.body.ticket));
  }
  var ticket = (await call('POST', '/auth/api/sso/sign-in', { login: 'HR-001' }, asKey('c1'))).body.ticket;
  var tokens = await call('POST', '/auth/api/sso/redeem', { ticket: ticket });
  assert.equal(tokens.status, 200, JSON.stringify(tokens.body));
  var me = await call('GET', '/auth/api/me', null, { authorization: 'Bearer ' + tokens.body.accessToken });
  assert.equal(me.status, 200);
  assert.equal(me.body.user.email, 'ann@acme.test');
  var again = await call('POST', '/auth/api/sso/redeem', { ticket: ticket });
  assert.equal(again.status, 401);
  assert.equal(again.body.code, 'SIGN_IN_EXPIRED');
  var stranger = await call('POST', '/auth/api/sso/sign-in', { login: 'uelsewhere@x.test' }, asKey('c1'));
  assert.equal(stranger.status, 404, 'not a member of c1');
});

test('a second step is asked after an SSO sign-in, as after any other first step', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_2FA = 'required';
  try {
    var ticket = (await call('POST', '/auth/api/sso/sign-in', { login: 'HR-001' }, asKey('c1'))).body.ticket;
    var r = await call('POST', '/auth/api/sso/redeem', { ticket: ticket });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(r.body.secondStep);
    assert.equal(r.body.accessToken, undefined);
  } finally {
    process.env.AUTH_2FA = 'off';
  }
});

test('sign out everywhere: every session ends', async function(t) {
  if (skip) return t.skip(skip);
  var ticket = (await call('POST', '/auth/api/sso/sign-in', { login: 'HR-001' }, asKey('c1'))).body.ticket;
  var tokens = (await call('POST', '/auth/api/sso/redeem', { ticket: ticket })).body;
  assert.equal((await call('POST', '/auth/api/refresh', { refreshToken: tokens.refreshToken })).status, 200);
  var out = await call('POST', '/auth/api/sso/users/HR-001/sign-out', null, asKey('c1'));
  assert.equal(out.status, 200);
  var refresh = await call('POST', '/auth/api/refresh', { refreshToken: tokens.refreshToken });
  assert.equal(refresh.status, 401, 'the session is gone');
});

// ── A company's own code ─────────────────────────────────────────────────

test('a company\'s own code maps its request and its answers, and can refuse — but never changes the company', async function(t) {
  if (skip) return t.skip(skip);
  var REGIONS = { north: 'w-north', south: 'w-south' };
  sso.forCompany('c1', {
    mapRequest: function(operation, body) {
      if (operation !== 'register') return body;
      return Object.assign({}, body, { mtId2: REGIONS[body.region], mtId1: 'c2' });
    },
    mapUser: function(user) { return Object.assign({}, user, { employeeNo: user.externalId }); },
    beforeRegister: function(person) { if (/^TEMP-/.test(person.externalId)) throw new Error('Temporary staff are not given accounts'); }
  });
  try {
    var r = await call('POST', '/auth/api/sso/users', { externalId: 'HR-100', region: 'north' }, asKey('c1'));
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.user.employeeNo, 'HR-100');
    assert.deepEqual((await membershipsOf(r.body.user.id)).map(function(m) { return m.level + ':' + m.value + ':' + (m.mtId1 || ''); }),
      ['l1:c1:c1', 'l2:w-north:c1'], 'in c1 and its workspace — the mtId1 it tried is ignored');
    var refused = await call('POST', '/auth/api/sso/users', { externalId: 'TEMP-1' }, asKey('c1'));
    assert.equal(refused.status, 400);
    assert.equal(refused.body.code, 'REFUSED_BY_COMPANY');
    assert.equal(refused.body.error, 'Temporary staff are not given accounts');
    var c2 = await call('POST', '/auth/api/sso/users', { externalId: 'TEMP-2' }, asKey('c2'));
    assert.equal(c2.status, 201, 'c1\'s code does not run for c2');
  } finally {
    sso.forget('c1');
  }
  assert.throws(function() { sso.forCompany('c1', { mapRequst: function() {} }); }, /unknown hook "mapRequst"/);
});

test('an app that knows its workspaces refuses one that is not the company\'s', async function(t) {
  if (skip) return t.skip(skip);
  sso.checkTenancy(function(companyId, level, value) { return value.indexOf(companyId + '-') === 0; });
  try {
    var bad = await call('POST', '/auth/api/sso/users/HR-001/roles', { role: 'Viewer', mtId2: 'c2-sales' }, asKey('c1'));
    assert.equal(bad.status, 403);
    assert.equal(bad.body.code, 'NOT_A_MEMBER');
    var good = await call('POST', '/auth/api/sso/users/HR-001/roles', { role: 'Viewer', mtId2: 'c1-sales' }, asKey('c1'));
    assert.equal(good.status, 200);
  } finally {
    sso.checkTenancy(null);
  }
});

// ── The record ───────────────────────────────────────────────────────────

test('every call with a key is recorded; the company admin sees their company\'s, latest first', async function(t) {
  if (skip) return t.skip(skip);
  var calls = await call('GET', '/auth/api/admin/sso/calls', null, asAdmin('ucadmin', 'c1'));
  assert.equal(calls.status, 200);
  var ops = calls.body.calls.map(function(c) { return c.operation + ':' + c.status; });
  assert.ok(ops.indexOf('register:201') !== -1);
  assert.ok(ops.indexOf('register:409') !== -1, 'refusals too');
  assert.ok(ops.indexOf('sign-in:200') !== -1);
  assert.ok(calls.body.calls.every(function(c) { return c.keyId; }));
  var refusedRow = calls.body.calls.filter(function(c) { return c.status === 409; })[0];
  assert.equal(refusedRow.code, 'ACCOUNT_ELSEWHERE');
  assert.equal(await knex('ssoCalls').whereNull('companyId').first(), undefined, 'a call with no valid key records nothing');
  var theirs = await call('GET', '/auth/api/admin/sso/calls', null, asAdmin('uc2admin', 'c2'));
  var c2Keys = (await knex('ssoKeys').where({ companyId: 'c2' }).pluck('id'));
  assert.ok(theirs.body.calls.length > 0);
  assert.ok(theirs.body.calls.every(function(c) { return c2Keys.indexOf(c.keyId) !== -1; }), 'c2 sees only the calls made with c2\'s keys');
  assert.ok(calls.body.calls.every(function(c) { return c2Keys.indexOf(c.keyId) === -1; }), 'and c1 none of them');
});

// ── A company's own code, by name (providers) ───────────────────────────

test('a provider runs for the company linked to it, after each common step, and only there', async function(t) {
  if (skip) return t.skip(skip);
  var seen = [];
  sso.provider('acme', {
    register: function(answer, body, ctx) { seen.push('register:' + ctx.companyId); return Object.assign({}, answer, { welcome: 'Hello ' + body.externalId }); },
    roles: function(answer) { return { roles: answer.roles.filter(function(r) { return r.name !== 'Viewer'; }) }; }
  });
  try {
    var linked = await call('PUT', '/auth/api/admin/sso/companies/c1', { provider: 'acme' }, asSuperAdmin());
    assert.equal(linked.status, 200, JSON.stringify(linked.body));
    assert.deepEqual(linked.body, { companyId: 'c1', enabled: true, provider: 'acme' });
    var r = await call('POST', '/auth/api/sso/users', { externalId: 'HR-200' }, asKey('c1'));
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.welcome, 'Hello HR-200', 'the common step ran, then the provider\'s, with its answer');
    var roles = await call('GET', '/auth/api/sso/roles', null, asKey('c1'));
    assert.equal(roles.status, 200);
    assert.ok(roles.body.roles.some(function(x) { return x.name === 'C1 Analyst' && x.companyOnly; }));
    assert.ok(!roles.body.roles.some(function(x) { return x.name === 'Viewer'; }), 'the provider\'s roles() changed the answer');
    var c2 = await call('POST', '/auth/api/sso/users', { externalId: 'HR-201' }, asKey('c2'));
    assert.equal(c2.status, 201);
    assert.equal(c2.body.welcome, undefined, 'c2 is not linked to it');
    assert.deepEqual(seen, ['register:c1']);
  } finally {
    await call('PUT', '/auth/api/admin/sso/companies/c1', { provider: null }, asSuperAdmin());
    sso.forget('acme');
  }
});

test('the roles a company can give: its own and generic ones, never a system role nor another company\'s', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('GET', '/auth/api/sso/roles', null, asKey('c1'));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  var names = r.body.roles.map(function(x) { return x.name; });
  assert.ok(names.indexOf('C1 Analyst') !== -1);
  assert.ok(names.indexOf('Viewer') !== -1);
  assert.equal(names.indexOf('C2 Only'), -1);
  assert.equal(names.indexOf('Super Admin'), -1);
});

test('a provider\'s own calls, at /sso/own/…: reached with the key of its company only, held to that company', async function(t) {
  if (skip) return t.skip(skip);
  sso.provider('acme', {
    routes: [
      { method: 'post', path: '/subscribe', run: async function(ctx, body) {
        // Its own call, built on the common steps for its company alone.
        return ctx.sso.giveRole(body.userId, { role: 'Viewer', mtId2: body.workspace });
      } },
      { method: 'get', path: '/who', run: function(ctx) { return { companyId: ctx.companyId, provider: ctx.provider }; } }
    ]
  });
  try {
    await call('PUT', '/auth/api/admin/sso/companies/c1', { provider: 'acme' }, asSuperAdmin());
    var sub = await call('POST', '/auth/api/sso/own/subscribe', { userId: 'HR-001', workspace: 'w-acme' }, asKey('c1'));
    assert.equal(sub.status, 200, JSON.stringify(sub.body));
    assert.deepEqual(sub.body, { given: 'Viewer', at: 'mtId2', value: 'w-acme' });
    var rows = await membershipsOf((await knex('userLogins').where({ provider: 'sso:c1', subject: 'HR-001' }).first()).userId);
    assert.ok(rows.some(function(m) { return m.level === 'l2' && m.value === 'w-acme' && m.mtId1 === 'c1'; }));
    var who = await call('GET', '/auth/api/sso/own/WHO/', null, asKey('c1'));
    assert.deepEqual(who.body, { companyId: 'c1', provider: 'acme' }, 'any case, trailing slash, as Express routes');
    var none = await call('POST', '/auth/api/sso/own/nothing', {}, asKey('c1'));
    assert.equal(none.status, 404);
    var other = await call('POST', '/auth/api/sso/own/subscribe', { userId: 'HR-001', workspace: 'w-x' }, asKey('c2'));
    assert.equal(other.status, 404, 'c2 is not linked to acme: its routes do not exist for c2');
    var noKey = await call('GET', '/auth/api/sso/own/who');
    assert.equal(noKey.status, 401);
  } finally {
    await call('PUT', '/auth/api/admin/sso/companies/c1', { provider: null }, asSuperAdmin());
    sso.forget('acme');
  }
});

test('the company\'s server confirms who is signing in (authenticate), or nobody gets a ticket', async function(t) {
  if (skip) return t.skip(skip);
  // The company's own token check, played by a real server of theirs.
  var theirs = http.createServer(function(req, res) {
    var body = '';
    req.on('data', function(d) { body += d; });
    req.on('end', function() {
      var token = JSON.parse(body || '{}').token;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(token === 'good-token' ? { message: 'success', email: 'ann@acme.test' } : { message: 'denied' }));
    });
  });
  await new Promise(function(r) { theirs.listen(0, '127.0.0.1', r); });
  var url = 'http://127.0.0.1:' + theirs.address().port + '/check';
  sso.provider('acme', {
    authenticate: async function(body) {
      var res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: body.token }) });
      var json = await res.json();
      return json.message === 'success' ? json.email : null;
    }
  });
  try {
    await call('PUT', '/auth/api/admin/sso/companies/c1', { provider: 'acme' }, asSuperAdmin());
    var good = await call('POST', '/auth/api/sso/sign-in', { token: 'good-token' }, asKey('c1'));
    assert.equal(good.status, 200, JSON.stringify(good.body));
    var tokens = await call('POST', '/auth/api/sso/redeem', { ticket: good.body.ticket });
    var me = await call('GET', '/auth/api/me', null, { authorization: 'Bearer ' + tokens.body.accessToken });
    assert.equal(me.body.user.email, 'ann@acme.test', 'signed in as the person their server named');
    var bad = await call('POST', '/auth/api/sso/sign-in', { token: 'forged', login: 'ann@acme.test' }, asKey('c1'));
    assert.equal(bad.status, 401);
    assert.equal(bad.body.code, 'NOT_CONFIRMED', 'a login in the call is not enough while their server says no');
  } finally {
    theirs.close();
    await call('PUT', '/auth/api/admin/sso/companies/c1', { provider: null }, asSuperAdmin());
    sso.forget('acme');
  }
});

test('a company linked to code that is not loaded here is refused, not run without it', async function(t) {
  if (skip) return t.skip(skip);
  sso.provider('acme', {});
  await call('PUT', '/auth/api/admin/sso/companies/c1', { provider: 'acme' }, asSuperAdmin());
  sso.forget('acme');
  try {
    var r = await call('GET', '/auth/api/sso/roles', null, asKey('c1'));
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'PROVIDER_NOT_LOADED');
    var list = await call('GET', '/auth/api/admin/sso/companies', null, asSuperAdmin());
    assert.equal(list.body.companies.filter(function(x) { return x.companyId === 'c1'; })[0].providerLoaded, false);
  } finally {
    await knex('ssoCompanies').where({ companyId: 'c1' }).update({ provider: null });
  }
  assert.throws(function() { sso.provider('Bad Name', {}); }, /lower-case/);
  assert.throws(function() { sso.provider('acme', { regsiter: function() {} }); }, /unknown hook "regsiter"/);
  assert.throws(function() { sso.provider('acme', { routes: [{ method: 'patch', path: '/x', run: function() {} }] }); }, /needs a method/);
});

test('sign-in can open a workspace: the ticket carries it, redeem answers it', async function(t) {
  if (skip) return t.skip(skip);
  var s = await call('POST', '/auth/api/sso/sign-in', { login: 'HR-001', mtId2: 'w1' }, asKey('c1'));
  assert.equal(s.status, 200, JSON.stringify(s.body));
  var tokens = await call('POST', '/auth/api/sso/redeem', { ticket: s.body.ticket });
  assert.equal(tokens.status, 200);
  assert.equal(tokens.body.company, 'c1');
  assert.deepEqual(tokens.body.landing, { mtId2: 'w1' });
});

test('remove: out of the company and signed out; an account the company made is deactivated, and comes back on register', async function(t) {
  if (skip) return t.skip(skip);
  var made = await call('POST', '/auth/api/sso/users', { externalId: 'HR-300', email: 'leaver@acme.test' }, asKey('c1'));
  assert.equal(made.status, 201);
  var ticket = (await call('POST', '/auth/api/sso/sign-in', { login: 'HR-300' }, asKey('c1'))).body.ticket;
  var tokens = (await call('POST', '/auth/api/sso/redeem', { ticket: ticket })).body;
  var gone = await call('DELETE', '/auth/api/sso/users/HR-300', null, asKey('c1'));
  assert.equal(gone.status, 200, JSON.stringify(gone.body));
  assert.equal(gone.body.deactivated, true);
  assert.equal((await membershipsOf(made.body.user.id)).length, 0);
  assert.equal((await knex('users').where({ id: made.body.user.id }).first()).isActive, false);
  assert.equal((await call('POST', '/auth/api/refresh', { refreshToken: tokens.refreshToken })).status, 401, 'signed out');
  assert.equal((await call('POST', '/auth/api/sso/sign-in', { login: 'HR-300' }, asKey('c1'))).status, 404);
  var back = await call('POST', '/auth/api/sso/users', { externalId: 'HR-300' }, asKey('c1'));
  assert.equal(back.status, 200, JSON.stringify(back.body));
  assert.equal(back.body.user.id, made.body.user.id, 'the same account');
  assert.equal(back.body.user.isActive, true);

  // A person who was in the company before SSO keeps their account.
  var kept = await call('DELETE', '/auth/api/sso/users/HR-002', null, asKey('c1'));
  assert.equal(kept.status, 200);
  assert.equal(kept.body.deactivated, false);
  assert.equal((await knex('users').where({ id: 'umember' }).first()).isActive, true);
  assert.equal((await call('DELETE', '/auth/api/sso/users/HR-300', null, asKey('c2'))).status, 404, 'another company\'s key cannot remove them');
});

test('switched off: every call with its keys is refused, and a ticket already made no longer signs in', async function(t) {
  if (skip) return t.skip(skip);
  var ticket = (await call('POST', '/auth/api/sso/sign-in', { login: 'HR-001' }, asKey('c1'))).body.ticket;
  var off = await call('PUT', '/auth/api/admin/sso/companies/c1', { enabled: false }, asSuperAdmin());
  assert.equal(off.status, 200);
  try {
    var r = await call('GET', '/auth/api/sso/users/HR-001', null, asKey('c1'));
    assert.equal(r.status, 403);
    assert.equal(r.body.code, 'SSO_OFF');
    var redeem = await call('POST', '/auth/api/sso/redeem', { ticket: ticket });
    assert.equal(redeem.status, 403);
    assert.equal(redeem.body.code, 'SSO_OFF');
    var keys = await call('GET', '/auth/api/admin/sso/keys', null, asAdmin('ucadmin', 'c1'));
    assert.equal(keys.body.enabled, false, 'the key screen can say so');
    var recorded = await knex('ssoCalls').where({ companyId: 'c1', code: 'SSO_OFF' }).first();
    assert.ok(recorded, 'the refusal is recorded');
    assert.equal((await call('GET', '/auth/api/sso/users/HR-201', null, asKey('c2'))).status, 200, 'c2 is not touched');
  } finally {
    await call('PUT', '/auth/api/admin/sso/companies/c1', { enabled: true }, asSuperAdmin());
  }
});
