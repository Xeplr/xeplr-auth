// The whole sign-up flow over HTTP: register → activation mail → activate →
// login → /me, plus resend, admin activate, forgot/reset and the refusals.
// Real Postgres (auth's own migrations), real Redis, the real token check,
// and real mail: nodemailer talks SMTP to a small listener in this file.
var { test, before, after } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var path = require('node:path');
var http = require('node:http');
var express = require('express');
var knexLib = require('knex');

process.env.AUTH_TENANT_HEADER = 'none';
process.env.REDIS_PREFIX = 'xeplr_test_signup_' + process.pid + ':';
process.env.AUTH_ACTIVATION_URL = 'http://app.test/auth/activate';
process.env.AUTH_RESET_URL = 'http://app.test/auth/reset-password';
process.env.AUTH_REGISTER_ROLES = 'Viewer';

var utils = require('@xeplr/utils');
var { BaseModel } = require('@xeplr/db');
var authService = require('../lib/authService');
var { formatDbDateTime } = utils;

var DB = 'xeplr_auth_signup_' + process.pid;
var admin, knex, server, base, smtp, skip = null;

// Real mail: a small SMTP listener (test/support/mailbox.js).
var { startMailbox, decodeQP } = require('./support/mailbox');
var mailbox = null;
var inbox = [];

function lastLink() {
  var body = decodeQP(inbox[inbox.length - 1] || '');
  var m = /href="([^"]+)"/.exec(body);
  return m ? m[1] : null;
}

function tokenOf(link) { return new URL(link).searchParams.get('token'); }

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

function bearer(token) { return { authorization: 'Bearer ' + token }; }

async function userCount(email) {
  return Number((await knex('users').where({ email: email }).count('* as n'))[0].n);
}

async function signInAs(roleName) {
  var email = roleName.toLowerCase().replace(/\s/g, '') + '@signup.test';
  var res = await call('POST', '/auth/api/register', { email: email, password: 'pw-' + roleName });
  assert.equal(res.status, 201);
  await call('GET', '/auth/api/activate?token=' + tokenOf(lastLink()));
  if (roleName !== 'Viewer') {
    var role = await knex('roles').where({ name: roleName }).first();
    await knex('userRolesMapping').insert({ id: 'm' + roleName.replace(/\s/g, ''), userId: res.body.user.id, roleId: role.id, isActive: true, mtId1: '*' });
    await utils.cache.delPattern('*');
  }
  var login = await call('POST', '/auth/api/login', { email: email, password: 'pw-' + roleName });
  assert.equal(login.status, 200);
  return login.body.accessToken;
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
  utils.configureEmail({
    provider: 'smtp',
    smtp: { host: '127.0.0.1', port: mailbox.port, from: 'auth@app.test', secure: false, ignoreTLS: true }
  });

  var app = express();
  app.use(express.json());
  app.use('/auth/api/admin', require('../lib/adminRouter')());
  app.use('/auth/api', require('../lib/authRouter')());
  server = http.createServer(app);
  await new Promise(function(r) { server.listen(0, '127.0.0.1', r); });
  base = 'http://127.0.0.1:' + server.address().port;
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

// ── Registration refuses before an account exists ──────────────────────────

test('register refuses while AUTH_REGISTER_ROLES is unset, and leaves no account', async function(t) {
  if (skip) return t.skip(skip);
  delete process.env.AUTH_REGISTER_ROLES;
  try {
    var r = await call('POST', '/auth/api/register', { email: 'noroles@signup.test', password: 'pw' });
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'REGISTER_ROLES_NOT_SET');
    assert.match(r.body.error, /AUTH_REGISTER_ROLES/);
    assert.equal(await userCount('noroles@signup.test'), 0);
  } finally {
    process.env.AUTH_REGISTER_ROLES = 'Viewer';
  }
});

test('register refuses a sign-up role that does not exist, or is a system role', async function(t) {
  if (skip) return t.skip(skip);
  try {
    process.env.AUTH_REGISTER_ROLES = 'Viewer, Nobody';
    var r = await call('POST', '/auth/api/register', { email: 'badrole@signup.test', password: 'pw' });
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'REGISTER_ROLES_UNKNOWN');
    assert.match(r.body.error, /Nobody/);

    process.env.AUTH_REGISTER_ROLES = 'Super Admin';
    r = await call('POST', '/auth/api/register', { email: 'badrole@signup.test', password: 'pw' });
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'REGISTER_ROLES_SYSTEM');
    assert.equal(await userCount('badrole@signup.test'), 0);
  } finally {
    process.env.AUTH_REGISTER_ROLES = 'Viewer';
  }
});

test('the sign-up role is found in any case: "viewer" is Viewer, and a system role in any case is still refused', async function(t) {
  if (skip) return t.skip(skip);
  try {
    process.env.AUTH_REGISTER_ROLES = ' viewer ';
    var r = await call('POST', '/auth/api/register', { email: 'anycase@signup.test', password: 'pw-anycase' });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    await call('GET', '/auth/api/activate?token=' + tokenOf(lastLink()));
    var roles = await knex('userRolesMapping').join('roles', 'roles.id', 'userRolesMapping.roleId').where('userRolesMapping.userId', r.body.user.id).pluck('roles.name');
    assert.deepEqual(roles, ['Viewer']);

    process.env.AUTH_REGISTER_ROLES = 'super admin';
    r = await call('POST', '/auth/api/register', { email: 'anycase2@signup.test', password: 'pw' });
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'REGISTER_ROLES_SYSTEM');
  } finally {
    process.env.AUTH_REGISTER_ROLES = 'Viewer';
  }
});

test('register refuses up front when email is known not to work', async function(t) {
  if (skip) return t.skip(skip);
  authService.configureEmailStatus(false);
  try {
    var r = await call('POST', '/auth/api/register', { email: 'nomail@signup.test', password: 'pw' });
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'EMAIL_NOT_SET_UP');
    assert.equal(await userCount('nomail@signup.test'), 0);
  } finally {
    authService.configureEmailStatus(null);
  }
});

test('a failed send rolls the account back, so trying again works', async function(t) {
  if (skip) return t.skip(skip);
  mailbox.refuse = true;
  try {
    var r = await call('POST', '/auth/api/register', { email: 'retry@signup.test', password: 'pw' });
    assert.equal(r.status, 503);
    assert.equal(r.body.code, 'EMAIL_SEND_FAILED');
    assert.equal(await userCount('retry@signup.test'), 0);
  } finally {
    mailbox.refuse = false;
  }
  var again = await call('POST', '/auth/api/register', { email: 'retry@signup.test', password: 'pw' });
  assert.equal(again.status, 201);
});

// ── The happy path ─────────────────────────────────────────────────────────

test('register → mail → login refused → activate → Viewer role → login → /me', async function(t) {
  if (skip) return t.skip(skip);
  var sent = inbox.length;
  var r = await call('POST', '/auth/api/register', { email: 'happy@signup.test', password: 'secret1', name: 'Hap' });
  assert.equal(r.status, 201);
  assert.equal(inbox.length, sent + 1, 'one activation mail');
  var link = lastLink();
  assert.ok(link.indexOf('http://app.test/auth/activate?token=') === 0, link);

  var early = await call('POST', '/auth/api/login', { email: 'happy@signup.test', password: 'secret1' });
  assert.equal(early.status, 403);
  assert.equal(early.body.code, 'NOT_ACTIVATED');

  var act = await call('GET', '/auth/api/activate?token=' + tokenOf(link));
  assert.equal(act.status, 200);
  var roles = await knex('userRolesMapping as m').join('roles as r', 'r.id', 'm.roleId')
    .where('m.userId', r.body.user.id).pluck('r.name');
  assert.deepEqual(roles, ['Viewer']);

  var login = await call('POST', '/auth/api/login', { email: 'happy@signup.test', password: 'secret1' });
  assert.equal(login.status, 200);
  var me = await call('GET', '/auth/api/me', null, bearer(login.body.accessToken));
  assert.equal(me.status, 200, 'a new sign-up can open its own account');
  assert.equal(me.body.user.email, 'happy@signup.test');

  var reused = await call('GET', '/auth/api/activate?token=' + tokenOf(link));
  assert.equal(reused.status, 400, 'the link works once');
});

// ── Resend ─────────────────────────────────────────────────────────────────

test('resend-activation answers alike for any address and replaces the old link', async function(t) {
  if (skip) return t.skip(skip);
  await call('POST', '/auth/api/register', { email: 'resend@signup.test', password: 'pw' });
  var oldToken = tokenOf(lastLink());
  var sent = inbox.length;

  var unknown = await call('POST', '/auth/api/resend-activation', { email: 'nobody@signup.test' });
  var known = await call('POST', '/auth/api/resend-activation', { email: 'resend@signup.test' });
  assert.equal(unknown.status, 200);
  assert.deepEqual(known.body, unknown.body);
  assert.equal(inbox.length, sent + 1, 'only the real account gets a mail');

  var newToken = tokenOf(lastLink());
  assert.notEqual(newToken, oldToken);
  var stale = await call('GET', '/auth/api/activate?token=' + oldToken);
  assert.equal(stale.status, 400);
  assert.equal(stale.body.error, 'Invalid activation token');
  assert.equal((await call('GET', '/auth/api/activate?token=' + newToken)).status, 200);
});

// ── Admin activate ─────────────────────────────────────────────────────────

test('an Admin activates an account by hand; a Viewer cannot', async function(t) {
  if (skip) return t.skip(skip);
  var reg = await call('POST', '/auth/api/register', { email: 'manual@signup.test', password: 'pw' });
  var id = reg.body.user.id;
  var adminToken = await signInAs('Admin');
  var viewerToken = await signInAs('Viewer');

  var refused = await call('POST', '/auth/api/admin/users/' + id + '/activate', null, bearer(viewerToken));
  assert.equal(refused.status, 403);

  var ok = await call('POST', '/auth/api/admin/users/' + id + '/activate', null, bearer(adminToken));
  assert.equal(ok.status, 200);
  var row = await knex('users').where({ id: id }).first();
  assert.equal(row.isActivated, true);
  assert.equal(row.activationToken, null);
  var roles = await knex('userRolesMapping as m').join('roles as r', 'r.id', 'm.roleId').where('m.userId', id).pluck('r.name');
  assert.deepEqual(roles, ['Viewer']);

  var twice = await call('POST', '/auth/api/admin/users/' + id + '/activate', null, bearer(adminToken));
  assert.equal(twice.status, 409);
});

// ── Invites ────────────────────────────────────────────────────────────────

test('an invite token is refused on /activate, and an invited account cannot log in yet', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
  await authService.invite({ email: 'invited@signup.test', name: 'Inv' });
  var token = tokenOf(lastLink());

  var r = await call('GET', '/auth/api/activate?token=' + token);
  assert.equal(r.status, 400);
  assert.match(r.body.error, /invitation/);
  assert.equal((await call('GET', '/auth/api/invite-preview?token=' + token)).status, 200, 'the invite still works');

  var login = await call('POST', '/auth/api/login', { email: 'invited@signup.test', password: 'anything' });
  assert.equal(login.status, 401);
});

// ── Forgot / reset ─────────────────────────────────────────────────────────

test('the reset link uses AUTH_RESET_URL, never the request Host header', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('POST', '/auth/api/forgot-password', { email: 'happy@signup.test' }, { 'x-forwarded-host': 'evil.test' });
  assert.equal(r.status, 200);
  assert.ok(lastLink().indexOf('http://app.test/auth/reset-password?token=') === 0, lastLink());
});

test('forgot-password refuses without AUTH_RESET_URL, for every address alike', async function(t) {
  if (skip) return t.skip(skip);
  var saved = process.env.AUTH_RESET_URL;
  delete process.env.AUTH_RESET_URL;
  try {
    var known = await call('POST', '/auth/api/forgot-password', { email: 'happy@signup.test' });
    var unknown = await call('POST', '/auth/api/forgot-password', { email: 'nobody@signup.test' });
    assert.equal(known.status, 503);
    assert.equal(known.body.code, 'RESET_URL_NOT_SET');
    assert.deepEqual(known.body, unknown.body);
  } finally {
    process.env.AUTH_RESET_URL = saved;
  }
});

test('a fresh reset link works as sent, whatever the server time zone', async function(t) {
  if (skip) return t.skip(skip);
  await call('POST', '/auth/api/forgot-password', { email: 'happy@signup.test' });
  var r = await call('POST', '/auth/api/reset-password', { token: tokenOf(lastLink()), newPassword: 'secret1b' });
  assert.equal(r.status, 200, 'a link straight from the mail is not expired');
});

test('an expired reset link is refused; a fresh one resets the password', async function(t) {
  if (skip) return t.skip(skip);
  await call('POST', '/auth/api/forgot-password', { email: 'happy@signup.test' });
  var token = tokenOf(lastLink());

  // Written the way forgotPassword writes it (UTC, formatDbDateTime), and the
  // fresh link is checked untouched first: a Date written by the driver is
  // local time and once hid a time-zone bug that refused every fresh link.
  await knex('users').where({ resetToken: token }).update({ resetTokenExpiry: formatDbDateTime(new Date(Date.now() - 60 * 1000)) });
  var expired = await call('POST', '/auth/api/reset-password', { token: token, newPassword: 'secret2' });
  assert.equal(expired.status, 400);

  await knex('users').where({ resetToken: token }).update({ resetTokenExpiry: formatDbDateTime(new Date(Date.now() + 10 * 60 * 1000)) });
  var fresh = await call('POST', '/auth/api/reset-password', { token: token, newPassword: 'secret2' });
  assert.equal(fresh.status, 200);
  assert.equal((await call('POST', '/auth/api/login', { email: 'happy@signup.test', password: 'secret2' })).status, 200);
});

// ── Nobody stuck: invited again, and a reset activates ─────────────────────

test('an invite not accepted can be sent again: a fresh link, the old one gone', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
  var first = await authService.invite({ email: 'again@signup.test', name: 'Again' });
  assert.equal(first.isNew, true);
  var oldToken = tokenOf(lastLink());
  var sent = inbox.length;
  var second = await authService.invite({ email: 'again@signup.test', name: 'Again' });
  assert.equal(second.isNew, false);
  assert.equal(second.resent, true);
  assert.equal(inbox.length, sent + 1, 'the email went out again');
  var newToken = tokenOf(lastLink());
  assert.notEqual(newToken, oldToken);
  assert.equal((await call('GET', '/auth/api/invite-preview?token=' + oldToken)).status, 400, 'the old link is replaced');
  var ok = await call('POST', '/auth/api/invite-accept', { token: newToken, password: 'secret-again' });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal((await call('POST', '/auth/api/login', { email: 'again@signup.test', password: 'secret-again' })).status, 200);
  var third = await authService.invite({ email: 'again@signup.test' });
  assert.equal(third.isActivated, true);
  assert.equal(third.resent, undefined, 'an activated account is left alone: nothing sent');
});

test('invited, the link never used, then a password reset: the account is activated and signs in', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
  await authService.invite({ email: 'stuck@signup.test', name: 'Stuck' });
  await call('POST', '/auth/api/forgot-password', { email: 'stuck@signup.test' });
  var r = await call('POST', '/auth/api/reset-password', { token: tokenOf(lastLink()), newPassword: 'secret-stuck' });
  assert.equal(r.status, 200);
  var login = await call('POST', '/auth/api/login', { email: 'stuck@signup.test', password: 'secret-stuck' });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  var u = await knex('users').where({ email: 'stuck@signup.test' }).first('id', 'isActivated', 'activationToken');
  assert.equal(u.isActivated, true);
  assert.equal(u.activationToken, null, 'the invite link is spent');
  var roles = await knex('userRolesMapping').join('roles', 'roles.id', 'userRolesMapping.roleId').where('userRolesMapping.userId', u.id).pluck('roles.name');
  assert.deepEqual(roles, ['Viewer'], 'the sign-up roles, as accepting the invite gives them');
});

// An invite's own roles are held in a company or workspace. Before one is
// open — signing in, picking a company — the person has only their own roles,
// and with AUTH_ROUTES=closed none means even /me is refused: they could
// never get as far as picking the company they were added to.
test('an invite accepted: the sign-up roles, so /me opens even with AUTH_ROUTES=closed', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
  var saved = process.env.AUTH_ROUTES;
  t.after(function() { if (saved === undefined) delete process.env.AUTH_ROUTES; else process.env.AUTH_ROUTES = saved; });
  var invited = await authService.invite({ email: 'added@signup.test', name: 'Added' });
  assert.equal(await knex('userRolesMapping').where({ userId: invited.id }).first(), undefined, 'none until accepted');
  var ok = await call('POST', '/auth/api/invite-accept', { token: tokenOf(lastLink()), password: 'secret-added' });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  var roles = await knex('userRolesMapping').join('roles', 'roles.id', 'userRolesMapping.roleId').where('userRolesMapping.userId', invited.id).pluck('roles.name');
  assert.deepEqual(roles, ['Viewer']);
  process.env.AUTH_ROUTES = 'closed';
  var login = await call('POST', '/auth/api/login', { email: 'added@signup.test', password: 'secret-added' });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  var me = await call('GET', '/auth/api/me', null, bearer(login.body.accessToken));
  assert.equal(me.status, 200, JSON.stringify(me.body));
  assert.equal(me.body.user.email, 'added@signup.test');
});

test('an invite accepted while AUTH_REGISTER_ROLES is unset: 503 naming it, and the invite stays unspent', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
  var invited = await authService.invite({ email: 'early@signup.test' });
  var token = tokenOf(lastLink());
  delete process.env.AUTH_REGISTER_ROLES;
  t.after(function() { process.env.AUTH_REGISTER_ROLES = 'Viewer'; });
  var r = await call('POST', '/auth/api/invite-accept', { token: token, password: 'secret-early' });
  assert.equal(r.status, 503, JSON.stringify(r.body));
  assert.equal(r.body.code, 'REGISTER_ROLES_NOT_SET');
  var u = await knex('users').where({ id: invited.id }).first('isActivated', 'pwd');
  assert.equal(u.isActivated, false);
  assert.equal(u.pwd, null, 'no password set: nothing half done');
  process.env.AUTH_REGISTER_ROLES = 'Viewer';
  assert.equal((await call('POST', '/auth/api/invite-accept', { token: token, password: 'secret-early' })).status, 200, 'the same link works once it is set');
});

test('already stuck — a reset gave a password, still not activated: an invite again still works', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_INVITE_URL = 'http://app.test/auth/accept-invite';
  await authService.invite({ email: 'halfway@signup.test', name: 'Halfway' });
  // How an account was left before this change: a password, never activated.
  await knex('users').where({ email: 'halfway@signup.test' }).update({ pwd: 'x', pwdSalt: 'y' });
  var again = await authService.invite({ email: 'halfway@signup.test' });
  assert.equal(again.resent, true);
  var token = tokenOf(lastLink());
  assert.equal((await call('GET', '/auth/api/invite-preview?token=' + token)).status, 200, 'a password set meanwhile does not block the invite');
  assert.equal((await call('POST', '/auth/api/invite-accept', { token: token, password: 'secret-half' })).status, 200);
  assert.equal((await call('POST', '/auth/api/login', { email: 'halfway@signup.test', password: 'secret-half' })).status, 200);
});

test('signed up, the activation mail lost, then a reset: activated with the sign-up roles', async function(t) {
  if (skip) return t.skip(skip);
  var reg = await call('POST', '/auth/api/register', { email: 'lostmail@signup.test', password: 'first-pw' });
  assert.equal(reg.status, 201);
  await call('POST', '/auth/api/forgot-password', { email: 'lostmail@signup.test' });
  assert.equal((await call('POST', '/auth/api/reset-password', { token: tokenOf(lastLink()), newPassword: 'second-pw' })).status, 200);
  var login = await call('POST', '/auth/api/login', { email: 'lostmail@signup.test', password: 'second-pw' });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  var roles = await knex('userRolesMapping').join('roles', 'roles.id', 'userRolesMapping.roleId').where('userRolesMapping.userId', reg.body.user.id).pluck('roles.name');
  assert.deepEqual(roles, ['Viewer']);
});

// ── Catalog ────────────────────────────────────────────────────────────────

test('0014 registers the new routes once; sse-ticket is no longer open to anyone', async function(t) {
  if (skip) return t.skip(skip);
  var count = async function() { return Number((await knex('apis').count('* as n'))[0].n); };
  var beforeCount = await count();
  await knex.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', '0014_activation_routes.sql'), 'utf8'));
  assert.equal(await count(), beforeCount, 're-running adds nothing');

  var noUser = await call('POST', '/auth/api/sse-ticket');
  assert.equal(noUser.status, 401);
});
