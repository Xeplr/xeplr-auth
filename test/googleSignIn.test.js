// Signing in with Google, over HTTP, and the rule behind it: one person, one
// account. Real Postgres (auth's own migrations), real Redis, real mail (an
// SMTP listener), the real routes and token check.
//
// GOOGLE ITSELF IS STOOD IN FOR at one step only: a local server answers
// Google's token and signing-key endpoints, signing ID tokens with a key made
// here. Google blocks automated sign-ins, so the part a person does at
// accounts.google.com cannot run in a test; before a release it is done by
// hand against real Google. Everything on our side — the state, PKCE, the
// signature, issuer, audience, nonce and email_verified checks — runs as it
// does in production.
var { test, before, after } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var path = require('node:path');
var http = require('node:http');
var crypto = require('node:crypto');
var express = require('express');
var knexLib = require('knex');
var jwt = require('jsonwebtoken');

process.env.AUTH_TENANT_HEADER = 'none';
process.env.REDIS_PREFIX = 'xeplr_test_google_' + process.pid + ':';
process.env.AUTH_ACTIVATION_URL = 'http://app.test/auth/activate';
process.env.AUTH_RESET_URL = 'http://app.test/auth/reset-password';
process.env.AUTH_REGISTER_ROLES = 'Viewer';
process.env.AUTH_LOGIN_METHODS = 'password,google';
process.env.AUTH_2FA = 'off';
process.env.GOOGLE_CLIENT_ID = 'test-client.apps.googleusercontent.com';
process.env.GOOGLE_CLIENT_SECRET = 'test-secret';

var utils = require('@xeplr/utils');
var { BaseModel } = require('@xeplr/db');
var google = require('../lib/google');

var DB = 'xeplr_auth_google_' + process.pid;
var DB_DUP = 'xeplr_auth_google_dup_' + process.pid;
var admin, knex, server, base, smtp, stand, skip = null;
var { startMailbox, decodeQP } = require('./support/mailbox');
var mailbox = null;
var inbox = [];

// ── The stand-in for Google's endpoints ──────────────────────────────────
var keys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
var strangerKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
var KID = 'test-key-1';
var codes = {};          // code → { claims, challenge }
var tokenCalls = [];

function issueIdToken(claims, opts) {
  opts = opts || {};
  return jwt.sign(Object.assign({
    iss: 'https://accounts.google.com',
    aud: process.env.GOOGLE_CLIENT_ID,
    iat: Math.floor(Date.now() / 1000)
  }, claims), (opts.key || keys).privateKey, { algorithm: 'RS256', keyid: opts.kid || KID, expiresIn: 300 });
}

function startStandIn() {
  var app = express();
  app.use(express.urlencoded({ extended: false }));
  app.get('/certs', function(req, res) {
    var jwk = keys.publicKey.export({ format: 'jwk' });
    res.set('cache-control', 'public, max-age=60').json({ keys: [Object.assign({ kid: KID, alg: 'RS256', use: 'sig' }, jwk)] });
  });
  app.post('/token', function(req, res) {
    tokenCalls.push(req.body);
    var held = codes[req.body.code];
    delete codes[req.body.code];
    if (!held) return res.status(400).json({ error: 'invalid_grant' });
    if (req.body.client_id !== process.env.GOOGLE_CLIENT_ID || req.body.client_secret !== process.env.GOOGLE_CLIENT_SECRET) {
      return res.status(401).json({ error: 'invalid_client' });
    }
    if (req.body.redirect_uri !== 'http://app.test/auth/google') return res.status(400).json({ error: 'redirect_uri_mismatch' });
    var challenge = crypto.createHash('sha256').update(req.body.code_verifier || '').digest('base64url');
    if (challenge !== held.challenge) return res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE' });
    res.json({ id_token: held.idToken || issueIdToken(Object.assign({ nonce: held.nonce }, held.claims), held.opts) });
  });
  var s = http.createServer(app);
  return new Promise(function(r) { s.listen(0, '127.0.0.1', function() { r(s); }); });
}

// What a person does: press the button, sign in at "Google", come back.
// `claims` = who Google says they are; `opts` bends Google's answer.
async function googleSignIn(claims, opts) {
  opts = opts || {};
  var start = await call('GET', '/auth/api/login/google/start');
  assert.equal(start.status, 200, JSON.stringify(start.body));
  var url = new URL(start.body.url);
  var code = 'code-' + crypto.randomBytes(6).toString('hex');
  codes[code] = {
    claims: Object.assign({ email_verified: true }, claims),
    challenge: url.searchParams.get('code_challenge'),
    nonce: opts.nonce || url.searchParams.get('nonce'),
    opts: opts.sign,
    idToken: opts.idToken ? opts.idToken(url.searchParams.get('nonce')) : null
  };
  var state = opts.state || url.searchParams.get('state');
  var res = await call('POST', '/auth/api/login/google', { code: code, state: state });
  res.state = state;
  return res;
}

// ── plumbing ─────────────────────────────────────────────────────────────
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
async function userByEmail(email) { return knex('users').where({ normalizedEmail: email }).first(); }
async function rolesOf(userId) {
  return knex('userRolesMapping').join('roles', 'roles.id', 'userRolesMapping.roleId').where('userRolesMapping.userId', userId).pluck('roles.name');
}
async function registerAndActivate(email, password) {
  var r = await call('POST', '/auth/api/register', { email: email, password: password });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  var a = await call('GET', '/auth/api/activate?token=' + tokenOf(lastLink()));
  assert.equal(a.status, 200, JSON.stringify(a.body));
  return r.body.user.id;
}
async function runMigrations(kx, upTo) {
  var dir = path.join(__dirname, '..', 'migrations');
  var files = fs.readdirSync(dir).filter(function(f) { return /\.sql$/.test(f) && f !== '0008_super_admin.sql'; }).sort();
  for (var f of files) {
    if (upTo && f > upTo) break;
    await kx.raw(fs.readFileSync(path.join(dir, f), 'utf8'));
  }
}

before(async function() {
  admin = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await admin.raw('SELECT 1'); } catch (err) { skip = 'no Postgres available (' + err.message + ')'; return; }
  try { await utils.cache.getClient().ping(); } catch (err) { skip = 'no Redis available (' + err.message + ')'; return; }
  try { require.resolve('nodemailer'); } catch (err) { skip = 'nodemailer is not installed'; return; }

  await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  await admin.raw('CREATE DATABASE ??', [DB]);
  knex = knexLib({ client: 'pg', connection: { database: DB } });
  await runMigrations(knex);
  BaseModel.knex(knex);

  mailbox = await startMailbox();
  smtp = mailbox.server;
  inbox = mailbox.messages;
  utils.configureEmail({ provider: 'smtp', smtp: { host: '127.0.0.1', port: mailbox.port, from: 'auth@app.test', secure: false, ignoreTLS: true } });

  stand = await startStandIn();
  var g = 'http://127.0.0.1:' + stand.address().port;
  google.useEndpoints({ authUrl: 'https://accounts.google.com/o/oauth2/v2/auth', tokenUrl: g + '/token', jwksUrl: g + '/certs' });

  var app = express();
  app.use(express.json());
  // A 500's reason, printed — otherwise the route only answers "Something went wrong".
  app.use(function(req, res, next) { req.log = { error: function(m, o) { console.error('[auth] ' + m + (o && o.stack ? '\n' + o.stack : '')); } }; next(); });
  app.use('/auth/api/admin', require('../lib/adminRouter')());
  app.use('/auth/api', require('../lib/authRouter')());
  server = http.createServer(app);
  await new Promise(function(r) { server.listen(0, '127.0.0.1', r); });
  base = 'http://127.0.0.1:' + server.address().port;
});

after(async function() {
  google.useEndpoints(null);
  if (server) server.close();
  if (stand) stand.close();
  if (smtp) smtp.close();
  if (!skip) await utils.cache.delPattern('*');
  try { utils.cache.getClient().disconnect(); } catch (e) {}
  if (knex) await knex.destroy();
  if (admin && !skip) {
    await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
    await admin.raw('DROP DATABASE IF EXISTS ??', [DB_DUP]);
  }
  if (admin) await admin.destroy();
});

// ── Turning it on ────────────────────────────────────────────────────────

test('off unless AUTH_LOGIN_METHODS has google; the start names what is missing', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_LOGIN_METHODS = 'password';
  try {
    var r = await call('GET', '/auth/api/login/google/start');
    assert.equal(r.status, 403);
    assert.equal(r.body.code, 'METHOD_OFF');
  } finally {
    process.env.AUTH_LOGIN_METHODS = 'password,google';
  }
  assert.deepEqual(google.missing('http://app.test/auth/activate'), []);
  var secret = process.env.GOOGLE_CLIENT_SECRET;
  delete process.env.GOOGLE_CLIENT_SECRET;
  try {
    assert.deepEqual(google.missing(null), ['GOOGLE_CLIENT_SECRET', 'AUTH_ACTIVATION_URL']);
    var r2 = await call('GET', '/auth/api/login/google/start');
    assert.equal(r2.status, 503);
    assert.equal(r2.body.code, 'GOOGLE_NOT_SET_UP');
    assert.match(r2.body.error, /GOOGLE_CLIENT_SECRET/);
  } finally {
    process.env.GOOGLE_CLIENT_SECRET = secret;
  }
  var options = await call('GET', '/auth/api/sign-in-options');
  assert.deepEqual(options.body.methods, ['password', 'google']);
});

test('start: Google\'s page, our client, back to the UI\'s /auth/google, PKCE S256', async function(t) {
  if (skip) return t.skip(skip);
  var r = await call('GET', '/auth/api/login/google/start');
  var url = new URL(r.body.url);
  assert.equal(url.origin + url.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(url.searchParams.get('client_id'), process.env.GOOGLE_CLIENT_ID);
  assert.equal(url.searchParams.get('redirect_uri'), 'http://app.test/auth/google');
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('scope'), 'openid email profile');
  assert.ok(url.searchParams.get('state').length >= 32);
});

// ── One person, one account ──────────────────────────────────────────────

test('nobody here yet: an activated account with the sign-up role, linked, signed in', async function(t) {
  if (skip) return t.skip(skip);
  var r = await googleSignIn({ sub: 'g-new-1', email: 'New.Person@gmail.com', name: 'New Person' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(r.body.accessToken && r.body.refreshToken);
  var u = await userByEmail('newperson@gmail.com');
  assert.equal(u.id, r.body.user.id);
  assert.equal(u.isActivated, true);
  assert.equal(u.pwd, null);
  assert.ok(u.emailProvenOn);
  assert.equal(u.name, 'New Person');
  assert.deepEqual(await rolesOf(u.id), ['Viewer']);
  var link = await knex('userLogins').where({ userId: u.id }).first();
  assert.equal(link.provider, 'google');
  assert.equal(link.subject, 'g-new-1');
  var me = await call('GET', '/auth/api/me', null, bearer(r.body.accessToken));
  assert.equal(me.status, 200);
  assert.equal(me.body.user.id, u.id);
});

test('the same Google account again finds the same account — even after its Gmail address changed', async function(t) {
  if (skip) return t.skip(skip);
  var first = await googleSignIn({ sub: 'g-same-1', email: 'same@gmail.com' });
  assert.equal(first.status, 200);
  var again = await googleSignIn({ sub: 'g-same-1', email: 'renamed@gmail.com' });
  assert.equal(again.status, 200);
  assert.equal(again.body.user.id, first.body.user.id);
  assert.equal(await knex('users').where({ normalizedEmail: 'renamed@gmail.com' }).first(), undefined, 'no second account');
  assert.equal((await knex('userLogins').where({ subject: 'g-same-1' }).first()).email, 'renamed@gmail.com');
});

test('signed up with a password: Google opens THAT account, and the password still works', async function(t) {
  if (skip) return t.skip(skip);
  var id = await registerAndActivate('both@ways.test', 'pw-both');
  var r = await googleSignIn({ sub: 'g-both', email: 'both@ways.test' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.user.id, id);
  var pw = await call('POST', '/auth/api/login', { email: 'both@ways.test', password: 'pw-both' });
  assert.equal(pw.status, 200);
  assert.equal(pw.body.user.id, id);
});

test('signed up and never activated: Google proves the email, activates it, and drops the unproven password', async function(t) {
  if (skip) return t.skip(skip);
  // Someone else signed up with this address and chose the password.
  var reg = await call('POST', '/auth/api/register', { email: 'owner@ways.test', password: 'squatter-pw' });
  assert.equal(reg.status, 201);
  var r = await googleSignIn({ sub: 'g-owner', email: 'owner@ways.test', name: 'Real Owner' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.user.id, reg.body.user.id);
  var u = await userByEmail('owner@ways.test');
  assert.equal(u.isActivated, true);
  assert.equal(u.pwd, null, 'the password chosen before the email was proven is gone');
  assert.equal(u.activationToken, null, 'the old activation link no longer works');
  assert.deepEqual(await rolesOf(u.id), ['Viewer']);
  var squatter = await call('POST', '/auth/api/login', { email: 'owner@ways.test', password: 'squatter-pw' });
  assert.equal(squatter.status, 401);
});

test('invited and never accepted: Google activates it with the sign-up role, as accepting the invite would', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_INVITE_URL = process.env.AUTH_INVITE_URL || 'http://app.test/auth/accept-invite';
  var inv = await require('../lib/authService').invite({ email: 'invited@ways.test', name: 'Invited' });
  var r = await googleSignIn({ sub: 'g-invited', email: 'invited@ways.test', name: 'Invited' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.user.id, inv.id);
  assert.equal((await userByEmail('invited@ways.test')).isActivated, true);
  assert.deepEqual(await rolesOf(inv.id), ['Viewer'], 'without it they could not open the app to pick a company');
});

test('an email typed onto an account (never proven since) is not opened by Google', async function(t) {
  if (skip) return t.skip(skip);
  await registerAndActivate('typist@ways.test', 'pw-typist');
  var login = await call('POST', '/auth/api/login', { email: 'typist@ways.test', password: 'pw-typist' });
  var put = await call('PUT', '/auth/api/profile', { email: 'victim@gmail.com' }, bearer(login.body.accessToken));
  assert.equal(put.status, 200, JSON.stringify(put.body));
  assert.equal((await userByEmail('victim@gmail.com')).emailProvenOn, null);

  var r = await googleSignIn({ sub: 'g-victim', email: 'victim@gmail.com' });
  assert.equal(r.status, 409);
  assert.equal(r.body.code, 'EMAIL_NOT_PROVEN');
  assert.equal(await knex('userLogins').where({ subject: 'g-victim' }).first(), undefined);
});

test('a reset link proves the email again, and then Google links', async function(t) {
  if (skip) return t.skip(skip);
  await registerAndActivate('mover@ways.test', 'pw-mover');
  var login = await call('POST', '/auth/api/login', { email: 'mover@ways.test', password: 'pw-mover' });
  await call('PUT', '/auth/api/profile', { email: 'moved@gmail.com' }, bearer(login.body.accessToken));
  assert.equal((await googleSignIn({ sub: 'g-moved', email: 'moved@gmail.com' })).status, 409);
  await call('POST', '/auth/api/forgot-password', { email: 'moved@gmail.com' });
  var reset = await call('POST', '/auth/api/reset-password', { token: tokenOf(lastLink()), newPassword: 'pw-moved' });
  assert.equal(reset.status, 200);
  var r = await googleSignIn({ sub: 'g-moved', email: 'moved@gmail.com' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
});

test('an email Google has not verified signs nobody in, and makes nothing', async function(t) {
  if (skip) return t.skip(skip);
  var r = await googleSignIn({ sub: 'g-unverified', email: 'unverified@gmail.com', email_verified: false });
  assert.equal(r.status, 403);
  assert.equal(r.body.code, 'EMAIL_NOT_VERIFIED');
  assert.equal(await userByEmail('unverified@gmail.com'), undefined);
});

test('a deactivated account stays shut to Google', async function(t) {
  if (skip) return t.skip(skip);
  var first = await googleSignIn({ sub: 'g-off', email: 'off@gmail.com' });
  await knex('users').where({ id: first.body.user.id }).update({ isActive: false });
  var r = await googleSignIn({ sub: 'g-off', email: 'off@gmail.com' });
  assert.equal(r.status, 401);
  assert.equal(r.body.code, 'DEACTIVATED');
});

test('an account linked to one Google account refuses another with the same email', async function(t) {
  if (skip) return t.skip(skip);
  var first = await googleSignIn({ sub: 'g-one', email: 'one@ways.test' });
  assert.equal(first.status, 200);
  var r = await googleSignIn({ sub: 'g-two', email: 'one@ways.test' });
  assert.equal(r.status, 409);
  assert.equal(r.body.code, 'OTHER_ACCOUNT_LINKED');
});

// ── Google's answer is checked ───────────────────────────────────────────

test('a state is used once', async function(t) {
  if (skip) return t.skip(skip);
  var first = await googleSignIn({ sub: 'g-state', email: 'state@gmail.com' });
  assert.equal(first.status, 200);
  var replay = await googleSignIn({ sub: 'g-state', email: 'state@gmail.com' }, { state: first.state });
  assert.equal(replay.status, 401);
  assert.equal(replay.body.code, 'SIGN_IN_EXPIRED');
  var made = await googleSignIn({ sub: 'g-state', email: 'state@gmail.com' }, { state: 'never-issued' });
  assert.equal(made.status, 401);
});

test('a token for another sign-in, another client, or signed with a key Google does not publish is refused', async function(t) {
  if (skip) return t.skip(skip);
  var nonce = await googleSignIn({ sub: 'g-check', email: 'check@gmail.com' }, { nonce: 'someone-elses' });
  assert.equal(nonce.status, 502);
  assert.equal(nonce.body.code, 'GOOGLE_REFUSED');
  var aud = await googleSignIn({ sub: 'g-check', email: 'check@gmail.com' }, {
    idToken: function(n) { return issueIdToken({ sub: 'g-check', email: 'check@gmail.com', email_verified: true, nonce: n, aud: 'another-client' }); }
  });
  assert.equal(aud.status, 502);
  assert.match(aud.body.error, /audience/);
  var forged = await googleSignIn({ sub: 'g-check', email: 'check@gmail.com' }, { sign: { key: strangerKeys } });
  assert.equal(forged.status, 502);
  var iss = await googleSignIn({ sub: 'g-check', email: 'check@gmail.com' }, {
    idToken: function(n) { return issueIdToken({ sub: 'g-check', email: 'check@gmail.com', email_verified: true, nonce: n, iss: 'https://evil.test' }); }
  });
  assert.equal(iss.status, 502);
  assert.equal(await userByEmail('check@gmail.com'), undefined, 'no refused answer made an account');
});

test('the code goes to Google with our secret, our return address and the PKCE verifier', async function(t) {
  if (skip) return t.skip(skip);
  tokenCalls.length = 0;
  var r = await googleSignIn({ sub: 'g-pkce', email: 'pkce@gmail.com' });
  assert.equal(r.status, 200);
  assert.equal(tokenCalls.length, 1);
  assert.equal(tokenCalls[0].grant_type, 'authorization_code');
  assert.equal(tokenCalls[0].redirect_uri, 'http://app.test/auth/google');
  assert.ok(tokenCalls[0].code_verifier.length >= 43);
});

// ── After: a second step, a password, unlinking ──────────────────────────

test('a second step is asked after Google, as after a password', async function(t) {
  if (skip) return t.skip(skip);
  process.env.AUTH_2FA = 'required';
  try {
    var r = await googleSignIn({ sub: 'g-2fa', email: 'twofa@gmail.com' });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.ok(r.body.secondStep, 'no tokens yet');
    assert.equal(r.body.accessToken, undefined);
    assert.ok(r.body.secondStep.methods.indexOf('email') !== -1);
  } finally {
    process.env.AUTH_2FA = 'off';
  }
});

test('a Google account has no password until its owner sets one; then both ways work', async function(t) {
  if (skip) return t.skip(skip);
  var g = await googleSignIn({ sub: 'g-pw', email: 'setpw@gmail.com' });
  var token = g.body.accessToken;
  var noPw = await call('POST', '/auth/api/login', { email: 'setpw@gmail.com', password: 'anything' });
  assert.equal(noPw.status, 401);
  assert.equal(noPw.body.code, 'NO_PASSWORD');

  var ways = await call('GET', '/auth/api/sign-in-ways', null, bearer(token));
  assert.equal(ways.status, 200, JSON.stringify(ways.body));
  assert.equal(ways.body.password, false);
  assert.equal(ways.body.google.email, 'setpw@gmail.com');

  var unlink = await call('DELETE', '/auth/api/sign-in-ways/google', null, bearer(token));
  assert.equal(unlink.status, 409);
  assert.equal(unlink.body.code, 'LAST_WAY_IN');

  var set = await call('POST', '/auth/api/set-password', { newPassword: 'first-pw' }, bearer(token));
  assert.equal(set.status, 200, JSON.stringify(set.body));
  var again = await call('POST', '/auth/api/set-password', { newPassword: 'other' }, bearer(token));
  assert.equal(again.status, 409);
  assert.equal(again.body.code, 'HAS_PASSWORD');
  var pw = await call('POST', '/auth/api/login', { email: 'setpw@gmail.com', password: 'first-pw' });
  assert.equal(pw.status, 200);

  var ok = await call('DELETE', '/auth/api/sign-in-ways/google', null, bearer(token));
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(await knex('userLogins').where({ subject: 'g-pw' }).first(), undefined);
  assert.equal((await call('GET', '/auth/api/sign-in-ways', null, bearer(token))).body.google, null);
  var none = await call('DELETE', '/auth/api/sign-in-ways/google', null, bearer(token));
  assert.equal(none.status, 404);
});

test('the ways-in routes need a signed-in caller', async function(t) {
  if (skip) return t.skip(skip);
  assert.equal((await call('GET', '/auth/api/sign-in-ways')).status, 401);
  assert.equal((await call('POST', '/auth/api/set-password', { newPassword: 'x' })).status, 401);
  assert.equal((await call('DELETE', '/auth/api/sign-in-ways/google')).status, 401);
});

// ── The migration ────────────────────────────────────────────────────────

test('one account per email is held by the database', async function(t) {
  if (skip) return t.skip(skip);
  var idx = await knex.raw("SELECT 1 FROM pg_indexes WHERE indexname = 'users_normalized_email_unique'");
  assert.equal(idx.rows.length, 1);
  await knex('users').insert({ id: 'dupe1', email: 'dupe@x.test', normalizedEmail: 'dupe@x.test' });
  await assert.rejects(knex('users').insert({ id: 'dupe2', email: 'Dupe@x.test', normalizedEmail: 'dupe@x.test' }), /unique/);
});

test('an install with duplicate emails still migrates: told, index left out; proven dates filled from activation', async function(t) {
  if (skip) return t.skip(skip);
  await admin.raw('DROP DATABASE IF EXISTS ??', [DB_DUP]);
  await admin.raw('CREATE DATABASE ??', [DB_DUP]);
  var kx = knexLib({ client: 'pg', connection: { database: DB_DUP } });
  try {
    await runMigrations(kx, '0018_several_company_roles.sql');
    await kx('users').insert([
      { id: 'd1', email: 'dup@x.test', normalizedEmail: 'dup@x.test', isActivated: true, activatedOn: '2026-01-02 03:04:05' },
      { id: 'd2', email: 'dup@x.test', normalizedEmail: 'dup@x.test', isActivated: true, activatedOn: '2026-01-02', activatedBy: 'an-admin' },
      { id: 'd3', email: 'self@x.test', normalizedEmail: 'self@x.test', isActivated: true, activatedOn: '2026-02-03', activatedBy: 'd3' },
      { id: 'd4', email: 'new@x.test', normalizedEmail: 'new@x.test', isActivated: false }
    ]);
    await kx.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', '0019_google_sign_in.sql'), 'utf8'));
    var idx = await kx.raw("SELECT 1 FROM pg_indexes WHERE indexname = 'users_normalized_email_unique'");
    assert.equal(idx.rows.length, 0);
    var proven = {};
    (await kx('users').select('id', 'emailProvenOn')).forEach(function(u) { proven[u.id] = Boolean(u.emailProvenOn); });
    assert.deepEqual(proven, { d1: true, d2: false, d3: true, d4: false });
    // and running it again changes nothing (idempotent)
    await kx.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', '0019_google_sign_in.sql'), 'utf8'));
  } finally {
    await kx.destroy();
  }
});
