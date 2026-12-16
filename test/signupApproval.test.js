// SIGN-UP APPROVAL — the waitlist (lib/approval.js), over HTTP: with
// AUTH_SIGNUP_APPROVAL on, a self sign-up activates and signs in, is told it
// waits, and reaches nothing but its own account — /verify refuses every app
// request with AWAITING_APPROVAL, a route with no catalog row too — until the
// Super Admin approves it (emailed) or declines it (ACCESS_DECLINED). Invites,
// accounts from before, and everyone while the setting is off are never held.
// Real Postgres (every migration), real Redis, real mail.
var { test, before, after } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var path = require('node:path');
var http = require('node:http');
var express = require('express');
var knexLib = require('knex');

process.env.AUTH_TENANT_HEADER = 'none';
process.env.REDIS_PREFIX = 'xeplr_test_approval_' + process.pid + ':';
process.env.AUTH_ACTIVATION_URL = 'http://app.test/auth/activate';
process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
process.env.AUTH_REGISTER_ROLES = 'Viewer';
process.env.AUTH_SIGNUP_APPROVAL = 'on';
process.env.AUTH_SIGNUP_APPROVAL_NOTIFY = 'owner@app.test, not-an-address';

var utils = require('@xeplr/utils');
var { BaseModel } = require('@xeplr/db');
var authService = require('../lib/authService');
var approval = require('../lib/approval');

var DB = 'xeplr_auth_approval_' + process.pid;
var admin, knex, server, base, smtp, skip = null, superToken;
var { startMailbox, decodeQP } = require('./support/mailbox');
var mailbox = null, inbox = [];

function lastLink() {
  var m = /href="([^"]+)"/.exec(decodeQP(inbox[inbox.length - 1] || ''));
  return m ? m[1] : null;
}
function tokenOf(link) { return new URL(link).searchParams.get('token'); }
function bearer(token) { return { authorization: 'Bearer ' + token }; }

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
function verify(token, method, p) {
  return call('GET', '/auth/api/verify', null, Object.assign(bearer(token), { 'x-verify-method': method, 'x-verify-path': p }));
}

/** Register + activate by the emailed link; returns the account's id. */
async function signUp(email) {
  var r = await call('POST', '/auth/api/register', { email: email, password: 'pw-' + email, name: 'Asha <b>' });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  var a = await call('GET', '/auth/api/activate?token=' + tokenOf(lastLink()));
  assert.equal(a.status, 200, JSON.stringify(a.body));
  return r.body.user.id;
}
async function login(email) {
  var r = await call('POST', '/auth/api/login', { email: email, password: 'pw-' + email });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r.body;
}
function mailTo(addr) {
  return inbox.filter(function(m) { return m.indexOf(addr) !== -1; });
}

before(async function() {
  admin = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await admin.raw('SELECT 1'); } catch (err) { skip = 'no Postgres available (' + err.message + ')'; return; }
  try { await utils.cache.getClient().ping(); } catch (err) { skip = 'no Redis available (' + err.message + ')'; return; }
  try { require.resolve('nodemailer'); } catch (err) { skip = 'nodemailer is not installed'; return; }

  await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  await admin.raw('CREATE DATABASE ??', [DB]);
  knex = knexLib({ client: 'pg', connection: { database: DB } });
  var dir = path.join(__dirname, '..', 'migrations');
  var files = fs.readdirSync(dir).filter(function(f) { return /\.sql$/.test(f) && f !== '0008_super_admin.sql'; }).sort();
  for (var f of files) await knex.raw(fs.readFileSync(path.join(dir, f), 'utf8'));
  BaseModel.knex(knex);

  mailbox = await startMailbox();
  smtp = mailbox.server;
  inbox = mailbox.messages;
  utils.configureEmail({ provider: 'smtp', smtp: { host: '127.0.0.1', port: mailbox.port, from: 'auth@app.test', secure: false, ignoreTLS: true } });

  var app = express();
  app.use(express.json());
  app.use('/auth/api/admin', require('../lib/adminRouter')());
  app.use('/auth/api', require('../lib/authRouter')());
  server = http.createServer(app);
  await new Promise(function(r) { server.listen(0, '127.0.0.1', r); });
  base = 'http://127.0.0.1:' + server.address().port;

  // A Super Admin who signed up before approval existed: an account from
  // before 0022 is NULL, and so are its powers — never held.
  process.env.AUTH_SIGNUP_APPROVAL = 'off';
  var sid = await signUp('root@app.test');
  process.env.AUTH_SIGNUP_APPROVAL = 'on';
  var role = await knex('roles').where({ name: 'Super Admin' }).first();
  await knex('userRolesMapping').insert({ id: 'mSuper', userId: sid, roleId: role.id, isActive: true, mtId1: '*' });
  await utils.cache.delPattern('*');
  superToken = (await login('root@app.test')).accessToken;
});

after(async function() {
  if (server) server.close();
  if (smtp) smtp.close();
  if (!skip) await utils.cache.delPattern('*');
  try { utils.cache.getClient().disconnect(); } catch (e) {}
  if (knex) await knex.destroy();
  if (admin && !skip) await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  if (admin) await admin.destroy();
});

test('the setting: on/true/yes/1 is on; anything else, or unset, is off', function() {
  var was = process.env.AUTH_SIGNUP_APPROVAL;
  try {
    ['on', 'TRUE', ' yes ', '1'].forEach(function(v) { process.env.AUTH_SIGNUP_APPROVAL = v; assert.equal(approval.required(), true, v); });
    ['off', 'no', '0', '', 'maybe'].forEach(function(v) { process.env.AUTH_SIGNUP_APPROVAL = v; assert.equal(approval.required(), false, v); });
    delete process.env.AUTH_SIGNUP_APPROVAL; assert.equal(approval.required(), false);
    assert.equal(approval.stateForSignUp(), null);
  } finally { process.env.AUTH_SIGNUP_APPROVAL = was; }
});

test('a self sign-up waits: it signs in, is told so, and reaches nothing but its own account', async function(t) {
  if (skip) return t.skip(skip);
  var id = await signUp('asha@app.test');
  var row = await knex('users').where({ id: id }).first();
  assert.equal(row.approvalState, 'pending');
  assert.ok(row.approvalRequestedOn);

  var owner = mailTo('owner@app.test');
  assert.equal(owner.length, 1, 'the owner is told of the request once, at activation');
  var ownerMail = decodeQP(owner[0]);
  assert.match(ownerMail, /asha@app\.test/);
  assert.match(ownerMail, /Asha &lt;b&gt;/, 'the name is escaped in the mail');
  assert.match(ownerMail, /http:\/\/app\.test/);

  var signed = await login('asha@app.test');
  assert.ok(signed.accessToken, 'signing in works: that is how the request is seen');
  assert.equal(signed.approval.state, 'pending');
  assert.match(signed.approval.message, /has been received/);
  assert.deepEqual(signed.access.menus, [], 'nothing to show while waiting');

  var me = await call('GET', '/auth/api/me', null, bearer(signed.accessToken));
  assert.equal(me.status, 200, 'its own account: /me');
  assert.equal(me.body.approval.state, 'pending');
  assert.ok(me.body.access.held);
  assert.equal((await call('GET', '/auth/api/profile', null, bearer(signed.accessToken))).status, 200, 'its own profile');

  var app = await verify(signed.accessToken, 'GET', '/reports');
  assert.equal(app.status, 403, 'an app route with no catalog row — open to everyone else — is refused');
  assert.equal(app.body.code, 'AWAITING_APPROVAL');
  assert.match(app.body.error, /approves it/);
  var listed = await verify(signed.accessToken, 'GET', '/auth/api/admin/users');
  assert.equal(listed.body.code, 'AWAITING_APPROVAL', 'a catalogued route too');
  assert.equal((await verify(signed.accessToken, 'GET', '/auth/api/me')).status, 200, 'its own account passes the gate');

  var admin = await call('GET', '/auth/api/admin/users', null, bearer(signed.accessToken));
  assert.equal(admin.status, 403);
  assert.equal(admin.body.code, 'AWAITING_APPROVAL', 'auth\'s own gate refuses it the same way');
});

test('the Super Admin sees who waits, approves them — emailed — and they are in at once', async function(t) {
  if (skip) return t.skip(skip);
  var id = await signUp('ravi@app.test');
  var token = (await login('ravi@app.test')).accessToken;
  assert.equal((await verify(token, 'GET', '/reports')).body.code, 'AWAITING_APPROVAL');

  var list = await call('GET', '/auth/api/admin/access-requests', null, bearer(superToken));
  assert.equal(list.status, 200, JSON.stringify(list.body));
  assert.equal(list.body.required, true);
  assert.equal(list.body.state, 'pending');
  var mine = list.body.requests.find(function(r) { return r.id === id; });
  assert.ok(mine, 'listed');
  assert.equal(mine.email, 'ravi@app.test');
  assert.equal(mine.activated, true);
  assert.ok(list.body.counts.pending >= 2);
  assert.ok(!list.body.requests.some(function(r) { return r.email === 'root@app.test'; }), 'an account that never asked is not a request');

  var before = mailTo('ravi@app.test').length;
  var ok = await call('POST', '/auth/api/admin/access-requests/' + id + '/approve', { note: 'Known customer' }, bearer(superToken));
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(ok.body.emailed, true);
  assert.equal(ok.body.user.state, 'approved');
  var mail = mailTo('ravi@app.test');
  assert.equal(mail.length, before + 1, 'they are emailed');
  assert.match(decodeQP(mail[mail.length - 1]), /approved/);

  var now = await verify(token, 'GET', '/reports');
  assert.equal(now.status, 200, 'in from the next request, the same token: ' + JSON.stringify(now.body));
  var me = await call('GET', '/auth/api/me', null, bearer(token));
  assert.equal(me.body.approval, null);
  assert.ok(!me.body.access.held);

  var row = await knex('users').where({ id: id }).first();
  assert.equal(row.approvalNote, 'Known customer');
  assert.ok(row.approvalDecidedOn);
  var approved = await call('GET', '/auth/api/admin/access-requests?state=approved', null, bearer(superToken));
  var shown = approved.body.requests.find(function(r) { return r.id === id; });
  assert.equal(shown.decidedBy, 'root@app.test', 'who decided, by email');

  var again = await call('POST', '/auth/api/admin/access-requests/' + id + '/approve', {}, bearer(superToken));
  assert.equal(again.status, 409);
  assert.equal(again.body.code, 'ALREADY_DECIDED');
});

test('declined: refused with ACCESS_DECLINED, nobody emailed; approving later still works', async function(t) {
  if (skip) return t.skip(skip);
  var id = await signUp('spam@app.test');
  var token = (await login('spam@app.test')).accessToken;
  var mails = mailTo('spam@app.test').length;
  var no = await call('POST', '/auth/api/admin/access-requests/' + id + '/decline', { note: 'x'.repeat(600) }, bearer(superToken));
  assert.equal(no.status, 200, JSON.stringify(no.body));
  assert.equal(mailTo('spam@app.test').length, mails, 'a decline sends nothing');
  assert.equal((await knex('users').where({ id: id }).first()).approvalNote.length, 500, 'a note is kept to 500 characters');

  var r = await verify(token, 'GET', '/reports');
  assert.equal(r.status, 403);
  assert.equal(r.body.code, 'ACCESS_DECLINED');
  var me = await call('GET', '/auth/api/me', null, bearer(token));
  assert.equal(me.body.approval.state, 'declined');
  assert.match(me.body.approval.message, /not approved/);
  var declined = await call('GET', '/auth/api/admin/access-requests?state=declined', null, bearer(superToken));
  assert.ok(declined.body.requests.some(function(x) { return x.id === id; }));
  assert.equal((await call('POST', '/auth/api/admin/access-requests/' + id + '/decline', {}, bearer(superToken))).body.code, 'ALREADY_DECIDED');

  assert.equal((await call('POST', '/auth/api/admin/access-requests/' + id + '/approve', {}, bearer(superToken))).status, 200);
  assert.equal((await verify(token, 'GET', '/reports')).status, 200);
});

test('only the Super Admin decides; refusals name what is wrong', async function(t) {
  if (skip) return t.skip(skip);
  await signUp('lena@app.test');
  await call('POST', '/auth/api/admin/access-requests/' + (await knex('users').where({ email: 'lena@app.test' }).first()).id + '/approve', {}, bearer(superToken));
  var viewer = (await login('lena@app.test')).accessToken;
  var r = await call('GET', '/auth/api/admin/access-requests', null, bearer(viewer));
  assert.equal(r.status, 403, 'an approved Viewer cannot see the list');
  var other = await knex('users').where({ email: 'asha@app.test' }).first();
  assert.equal((await call('POST', '/auth/api/admin/access-requests/' + other.id + '/approve', {}, bearer(viewer))).status, 403);
  assert.equal((await knex('users').where({ id: other.id }).first()).approvalState, 'pending', 'nothing changed');

  assert.equal((await call('POST', '/auth/api/admin/access-requests/nobody/approve', {}, bearer(superToken))).status, 404);
  var root = await knex('users').where({ email: 'root@app.test' }).first();
  var never = await call('POST', '/auth/api/admin/access-requests/' + root.id + '/approve', {}, bearer(superToken));
  assert.equal(never.status, 409);
  assert.equal(never.body.code, 'NOT_A_REQUEST');
  var bad = await call('GET', '/auth/api/admin/access-requests?state=maybe', null, bearer(superToken));
  assert.equal(bad.status, 400);
  assert.equal(bad.body.code, 'BAD_STATE');
  var all = await call('GET', '/auth/api/admin/access-requests?state=all', null, bearer(superToken));
  assert.ok(all.body.requests.length >= 4);
});

test('never held: an invited person, and everyone while the setting is off', async function(t) {
  if (skip) return t.skip(skip);
  var inv = await authService.invite({ email: 'guest@app.test', name: 'Guest', invitedBy: null, inviterName: 'Root', appName: 'App' });
  var row = await knex('users').where({ email: 'guest@app.test' }).first();
  assert.equal(row.approvalState, null, 'an admin asked them in: no request');
  assert.ok(inv);

  var waiting = await knex('users').where({ email: 'asha@app.test' }).first();
  var token = (await login('asha@app.test')).accessToken;
  process.env.AUTH_SIGNUP_APPROVAL = 'off';
  try {
    await require('../lib/accessService').clearUserAccess(waiting.id);   // its cached answer, not its session
    var r = await verify(token, 'GET', '/reports');
    assert.equal(r.status, 200, 'turning it off lets the waiting in: ' + JSON.stringify(r.body));
    assert.equal((await call('GET', '/auth/api/me', null, bearer(token))).body.approval, null);
    var off = await call('GET', '/auth/api/admin/access-requests', null, bearer(superToken));
    assert.equal(off.body.required, false, 'the list says sign-ups are not held now');
    assert.ok(off.body.requests.some(function(x) { return x.id === waiting.id; }), 'and still shows who asked');

    var later = await call('POST', '/auth/api/register', { email: 'free@app.test', password: 'pw-free@app.test' });
    assert.equal(later.status, 201);
    assert.equal((await knex('users').where({ email: 'free@app.test' }).first()).approvalState, null, 'a sign-up while off never asks');
  } finally {
    process.env.AUTH_SIGNUP_APPROVAL = 'on';
    await require('../lib/accessService').clearUserAccess(waiting.id);
  }
  assert.equal((await verify(token, 'GET', '/reports')).body.code, 'AWAITING_APPROVAL', 'on again: held again');
});

test('Google with no account yet: a self sign-up too — it waits, and the owner is told', async function(t) {
  if (skip) return t.skip(skip);
  var told = mailTo('owner@app.test').length;
  var signed = await authService.signInWithLogin({ provider: 'google', subject: 'g-1', email: 'gita@app.test', emailVerified: true, name: 'Gita' });
  assert.ok(signed.accessToken);
  assert.equal(signed.approval.state, 'pending');
  assert.equal((await verify(signed.accessToken, 'GET', '/reports')).body.code, 'AWAITING_APPROVAL');
  assert.equal(mailTo('owner@app.test').length, told + 1);
});

test('an app running auth in-process is held the same way, open routes too', async function(t) {
  if (skip) return t.skip(skip);
  var { accessMiddleware } = require('../lib/accessMiddleware');
  var app = express();
  app.use('/api', accessMiddleware(), function(req, res) { res.json({ ok: true }); });
  var s = http.createServer(app);
  await new Promise(function(r) { s.listen(0, '127.0.0.1', r); });
  var at = 'http://127.0.0.1:' + s.address().port;
  try {
    var waiting = (await login('asha@app.test')).accessToken;
    var r = await fetch(at + '/api/reports', { headers: bearer(waiting) });
    assert.equal(r.status, 403);
    assert.equal((await r.json()).code, 'AWAITING_APPROVAL');
    assert.equal((await fetch(at + '/api/reports')).status, 200, 'an open route with no token is still open');
    assert.equal((await fetch(at + '/api/reports', { headers: bearer('not-a-token') })).status, 200, 'an unreadable token is no one');
    var inToken = (await login('ravi@app.test')).accessToken;
    assert.equal((await fetch(at + '/api/reports', { headers: bearer(inToken) })).status, 200, 'an approved account goes through');
  } finally { s.close(); }
});
