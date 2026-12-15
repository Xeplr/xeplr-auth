// SIGN-UP APPROVAL — a waitlist in front of a public sign-up.
//
// With AUTH_SIGNUP_APPROVAL on, someone who signs themselves up (register, or
// Google with no account yet) gets an account that activates and signs in as
// any other — and is held there: `users.approvalState = 'pending'`. Every
// request that account makes is refused with AWAITING_APPROVAL
// (accessService.requestApiState, before the catalog is even looked at, so a
// route with no catalog row is refused too), except the few that are its own
// account (SELF below: /me, the profile, its password and sign-in ways). The
// app reads /me's `approval` and shows "your request is received" instead of
// itself. The Super Admin approves or declines (adminRouter
// /access-requests); approval opens the account at its next request — the
// cached answer is cleared — and emails the person.
//
// Who is never held: every account that existed before 0022 (NULL), anyone
// an admin invited, anyone a company's own sign-in system made (lib/sso.js),
// and everyone whenever the setting is off — turning it off lets the waiting
// in, it never strands them.
//
// Settings:
//   AUTH_SIGNUP_APPROVAL         on | off (default off). true/yes/1 = on.
//   AUTH_SIGNUP_APPROVAL_NOTIFY  optional, comma-separated emails told of each new request.
const { sendEmail, formatDbDateTime, cache } = require('@xeplr/utils');
const { matchApi } = require('./apiMatch');
const hooks = require('./hooks');
const User = require('../models/User');

const STATES = ['pending', 'approved', 'declined'];
const CACHE_SECONDS = 300;   // as the rest of a user's access (accessService USER_ACCESS_TTL)
const LIST_LIMIT = 500;

// What a waiting account may still do: its own account, nothing of anyone's.
const SELF = [
  'GET /auth/api/me',
  'GET /auth/api/profile', 'PUT /auth/api/profile', 'POST /auth/api/profile/avatar',
  'POST /auth/api/change-password', 'POST /auth/api/set-password',
  'GET /auth/api/sign-in-ways', 'DELETE /auth/api/sign-in-ways/:provider',
  'POST /auth/api/request-phone-otp', 'POST /auth/api/verify-phone-otp',
  'GET /auth/api/two-factor', 'POST /auth/api/two-factor/authenticator',
  'POST /auth/api/two-factor/authenticator/confirm', 'POST /auth/api/two-factor/method'
];

const MESSAGES = {
  awaiting: 'Your request to use this app has been received. You can use it once an administrator approves it — we will email you.',
  declined: 'Your request to use this app was not approved.'
};
const CODES = { awaiting: 'AWAITING_APPROVAL', declined: 'ACCESS_DECLINED' };

function on(value) {
  return /^(on|true|yes|1)$/i.test(String(value == null ? '' : value).trim());
}

/** Whether new sign-ups wait for approval now. */
function required() {
  return on(process.env.AUTH_SIGNUP_APPROVAL);
}

/** The approvalState a self sign-up is created with: 'pending' while approval is required, else NULL. */
function stateForSignUp() {
  return required() ? 'pending' : null;
}

function cacheKey(userId) { return 'access:user:' + userId + ':approval'; }

/** The stored row, read past BaseModel's isActive filter. */
async function rowOf(userId) {
  return User.knex()('users').where({ id: userId })
    .first('id', 'email', 'name', 'approvalState', 'approvalRequestedOn', 'approvalDecidedOn', 'approvalDecidedBy', 'approvalNote', 'isActivated');
}

/**
 * Whether this user is held now: 'awaiting', 'declined', or null (in).
 * Cached with the rest of their access; clearUserAccess() clears it too (same key prefix).
 */
async function heldState(userId) {
  if (!userId || !required()) return null;
  var stored = await cache.get(cacheKey(userId));
  if (!stored) {
    var row = await rowOf(userId);
    stored = { state: (row && row.approvalState) || null };
    await cache.set(cacheKey(userId), stored, CACHE_SECONDS);
  }
  if (stored.state === 'pending') return 'awaiting';
  if (stored.state === 'declined') return 'declined';
  return null;
}

/** True for the requests a held account may still make: its own account. */
function isSelfRequest(method, path) {
  return !!matchApi(SELF, method, path);
}

/** The refusal for a held state: { status, body }. */
function refusalFor(state) {
  return { status: 403, body: { error: MESSAGES[state] || MESSAGES.awaiting, code: CODES[state] || CODES.awaiting } };
}

/** What /me and a sign-in answer say: null when the account is in. */
async function summaryOf(userId) {
  var held = await heldState(userId);
  if (!held) return null;
  var row = await rowOf(userId);
  return {
    state: row.approvalState,
    requestedOn: row.approvalRequestedOn ? new Date(row.approvalRequestedOn).toISOString() : null,
    message: MESSAGES[held]
  };
}

function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function(c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

/** The app's address, from the activation link (the same origin the person signed up on). */
function appUrl() {
  var link = process.env.AUTH_ACTIVATION_URL || process.env.AUTH_ACTIVATION_BASE_URL;
  try { return link ? new URL(link).origin : null; } catch (e) { return null; }
}

function notifyList() {
  return String(process.env.AUTH_SIGNUP_APPROVAL_NOTIFY || '').split(',')
    .map(function(s) { return s.trim(); }).filter(function(s) { return /@/.test(s); });
}

/**
 * A request has become real (the account is activated — its email proven —
 * and waiting): tell the people in AUTH_SIGNUP_APPROVAL_NOTIFY, and the app
 * (hook user/approval-requested). Never throws: a mail that cannot go out
 * must not undo an activation.
 */
async function requested(userId, log) {
  try {
    var row = await rowOf(userId);
    if (!row || row.approvalState !== 'pending') return;
    await hooks.fire('user', 'approval-requested', userId);
    var to = notifyList();
    if (!to.length) return;
    var url = appUrl();
    var html = '<h2>Someone is waiting to use the app</h2>'
      + '<p>' + escapeHtml(row.name || row.email) + ' (' + escapeHtml(row.email) + ') signed up and is waiting for approval.</p>'
      + (url ? '<p>Approve or decline them in the app: <a href="' + url + '">' + url + '</a></p>' : '');
    for (var i = 0; i < to.length; i += 1) await sendEmail(to[i], 'Waiting for approval: ' + row.email, html);
  } catch (err) {
    if (log) log.important('approval: could not tell anyone about ' + userId + ': ' + err.message);
  }
}

function refusal(code, message, status) {
  return Object.assign(new Error(message), { code: code, status: status || 400 });
}

function shape(row) {
  return {
    id: row.id, email: row.email, name: row.name || null,
    state: row.approvalState,
    requestedOn: row.approvalRequestedOn ? new Date(row.approvalRequestedOn).toISOString() : null,
    decidedOn: row.approvalDecidedOn ? new Date(row.approvalDecidedOn).toISOString() : null,
    decidedBy: row.decidedByEmail || row.approvalDecidedBy || null,
    note: row.approvalNote || null,
    activated: !!row.isActivated
  };
}

/**
 * The Super Admin's list: requests in `state` (pending — the default —,
 * declined, approved, or all), newest first, and how many there are of each.
 */
async function list(state) {
  var want = state || 'pending';
  if (want !== 'all' && STATES.indexOf(want) === -1) throw refusal('BAD_STATE', 'state is pending, declined, approved or all');
  var knex = User.knex();
  var q = knex('users as u').leftJoin('users as d', 'd.id', 'u.approvalDecidedBy')
    .whereNotNull('u.approvalState').andWhere('u.isActive', true)
    .select('u.id', 'u.email', 'u.name', 'u.approvalState', 'u.approvalRequestedOn', 'u.approvalDecidedOn',
      'u.approvalDecidedBy', 'u.approvalNote', 'u.isActivated', 'd.email as decidedByEmail')
    .orderBy('u.approvalRequestedOn', 'desc').limit(LIST_LIMIT);
  if (want !== 'all') q.where('u.approvalState', want);
  var counts = { pending: 0, declined: 0, approved: 0 };
  (await knex('users').whereNotNull('approvalState').andWhere('isActive', true)
    .select('approvalState').count('* as n').groupBy('approvalState'))
    .forEach(function(r) { counts[r.approvalState] = Number(r.n); });
  return { required: required(), state: want, requests: (await q).map(shape), counts: counts };
}

async function decide(userId, adminId, next, note) {
  var row = await rowOf(userId);
  if (!row) throw refusal('USER_NOT_FOUND', 'User not found', 404);
  if (!row.approvalState) throw refusal('NOT_A_REQUEST', 'This account never asked to be approved: it is already in.', 409);
  if (row.approvalState === next) {
    throw refusal('ALREADY_DECIDED', next === 'approved' ? 'This person is already approved.' : 'This request is already declined.', 409);
  }
  var now = formatDbDateTime();
  await User.knex()('users').where({ id: userId }).update({
    approvalState: next, approvalDecidedOn: now, approvalDecidedBy: adminId || null,
    approvalNote: note ? String(note).slice(0, 500) : null, recordModifiedDate: now, recordModifiedBy: adminId || null
  });
  // Their next request is answered afresh: let in, or refused as declined.
  await require('./accessService').clearUserAccess(userId);
  await hooks.fire('user', 'update', userId);
  return row;
}

/** Approve: the account is in from its next request, and the person is emailed. */
async function approve(userId, adminId, note, log) {
  var row = await decide(userId, adminId, 'approved', note);
  var emailed = false;
  try {
    var url = appUrl();
    await sendEmail(row.email, 'You can now use the app',
      '<h2>Your request is approved</h2>'
      + '<p>Hi ' + escapeHtml(row.name || 'there') + ',</p>'
      + '<p>An administrator approved your request. Sign in to start.</p>'
      + (url ? '<p><a href="' + url + '">' + url + '</a></p>' : ''));
    emailed = true;
  } catch (err) {
    if (log) log.important('approval: approved ' + row.email + ' but could not email them: ' + err.message);
  }
  return { user: shape(Object.assign({}, row, { approvalState: 'approved' })), emailed: emailed };
}

/** Decline: the account stays, refused with ACCESS_DECLINED; nobody is emailed. Approving later still works. */
async function decline(userId, adminId, note) {
  var row = await decide(userId, adminId, 'declined', note);
  return { user: shape(Object.assign({}, row, { approvalState: 'declined' })) };
}

module.exports = {
  STATES, SELF, CODES, MESSAGES,
  required, stateForSignUp, heldState, isSelfRequest, refusalFor, summaryOf,
  requested, list, approve, decline
};
