const crypto = require('crypto');
const { sendEmail, configureEmail, formatDbDateTime, otp } = require('@xeplr/utils');
const { normalizeEmail } = require('@xeplr/utils/isomorphic');
const { generateId, hashPassword, comparePassword } = require('./authHelper');
const User = require('../models/User');
const UserLogin = require('../models/UserLogin');
const { clearUserAccess } = require('./accessService');
const { destroyAllUserSessions } = require('./sessionService');
const hooks = require('./hooks');
const { grantRoles, registerRoleIds, refusal } = require('./userRoles');
const signInSteps = require('./signInSteps');
const approval = require('./approval');

// WHERE THE LINKS IN OUR EMAILS POINT.
//
// FULLY QUALIFIED, one per link, because these strings do not only end up in a
// string concatenation here — they are handed to the email/template layer,
// where the token can travel as a variable but the URL cannot. A template that
// has to know to append '/auth/activate' to something called a "base" is a
// template that knows about this package's routing.
//
// The old AUTH_ACTIVATION_BASE_URL still works: given an origin, the default
// path for each link is appended, exactly as before. It served both the
// activation and the invite page, which is precisely why one fully-qualified
// value could not replace it.
var _links = { activationUrl: null, inviteUrl: null, resetUrl: null, baseUrl: null };

var DEFAULT_PATHS = { activation: '/auth/activate', invite: '/auth/accept-invite', reset: '/auth/reset-password' };

var LINK_VARS = { activation: 'AUTH_ACTIVATION_URL', invite: 'AUTH_INVITE_URL', reset: 'AUTH_RESET_URL' };

// CAN MAIL GO OUT? Set by boot() from its startup check: true, false, or null
// when nobody checked (an app that calls init()/start() itself). Known-false
// refuses registration before an account exists; null lets it try, and a
// failed send rolls the account back — either way no account is left behind
// that was never sent its link.
var _emailReady = null;

function configureEmailStatus(ready) {
  _emailReady = ready === true || ready === false ? ready : null;
}

function requireEmail(what) {
  if (_emailReady === false) {
    throw refusal('EMAIL_NOT_SET_UP', 'Email is not set up on this server, so ' + what +
      ' cannot be sent. Set EMAIL_PROVIDER and its settings.');
  }
}

async function sendOrRefuse(to, subject, html, what) {
  try {
    await sendEmail(to, subject, html);
  } catch (err) {
    var wrapped = refusal('EMAIL_SEND_FAILED', 'Could not send ' + what + ': ' + err.message);
    wrapped.cause = err;
    throw wrapped;
  }
}

// RESUMING A WORKFLOW ON ACTIVATION.
//
// A registration can be one step of a longer process — "invite them, wait for
// them to activate, then grant the roles" — and a workflow step that waits is
// released by its resumeKey (@xeplr-workflow/api's resumeByKey).
//
// INJECTED, not required. This package sits underneath every product here and
// must not depend on one of them; a host that runs workflows hands the
// function in at boot, and an install without workflow simply never sets it
// and never sees the feature. Same shape as configureEmail above.
var _resumeWorkflowByKey = null;

function configureWorkflowResume(fn) {
  _resumeWorkflowByKey = typeof fn === 'function' ? fn : null;
}

/**
 * Best-effort, and deliberately so.
 *
 * The account IS activated by the time this runs. If the workflow cannot be
 * resumed — no such key, the run already moved on, workflow is down — that is
 * a problem with the workflow, not with the person who just clicked the link
 * in their email. Failing the activation over it would lock them out of an
 * account that is already open.
 */
async function resumeWorkflow(workflowKey, output) {
  if (!workflowKey || !_resumeWorkflowByKey) return null;
  try {
    return await _resumeWorkflowByKey(workflowKey, output);
  } catch (err) {
    // Through @xeplr/logs, which is what routes an error onto the host's
    // problem list (see xeplr-bi's errorEvents) — a workflow that silently
    // never resumed is exactly the kind of thing nobody goes looking for.
    require('@xeplr/logs').createLogger('auth')
      .error('could not resume workflow "' + workflowKey + '": ' + err.message);
    return null;
  }
}

/**
 * @param {string|object} config - a legacy origin string, or
 *   { activationUrl, inviteUrl, baseUrl }.
 */
function configureActivation(config) {
  if (typeof config === 'string') { _links.baseUrl = config; return; }
  if (!config) return;
  if (config.activationUrl !== undefined) _links.activationUrl = config.activationUrl;
  if (config.inviteUrl !== undefined) _links.inviteUrl = config.inviteUrl;
  if (config.resetUrl !== undefined) _links.resetUrl = config.resetUrl;
  if (config.baseUrl !== undefined) _links.baseUrl = config.baseUrl;
}

function linkFor(kind) {
  var explicit = _links[kind + 'Url'] || process.env[LINK_VARS[kind]];
  if (explicit) return explicit;

  var base = _links.baseUrl || process.env.AUTH_ACTIVATION_BASE_URL;
  if (!base) return null;
  // Trailing slashes are the most common way a hand-edited .env produces a
  // double slash in a link somebody then reports as broken.
  return String(base).replace(/\/+$/, '') + DEFAULT_PATHS[kind];
}

/** Append the token, respecting a URL that already carries a query string. */
function withToken(url, token) {
  return url + (url.indexOf('?') === -1 ? '?' : '&') + 'token=' + token;
}

function activationEmail(name, link) {
  return '<h2>Activate your account</h2>'
    + '<p>Hi ' + (name || 'there') + ',</p>'
    + '<p>Click below to activate your account:</p>'
    + '<p><a href="' + link + '">' + link + '</a></p>';
}

// The key rides along in the link so it comes back to us when the user
// clicks — there is nowhere else to keep it: activation happens in a
// different browser, days later, with no session.
function activationLinkFor(activationUrl, token, workflowKey) {
  var link = withToken(activationUrl, token);
  if (workflowKey) link += '&workflowKey=' + encodeURIComponent(workflowKey);
  return link;
}

function requireActivationUrl() {
  var activationUrl = linkFor('activation');
  if (!activationUrl) {
    throw refusal('ACTIVATION_URL_NOT_SET', 'AUTH_ACTIVATION_URL is required (the full address of your activation page, ' +
      'e.g. http://localhost:19100/auth/activate). Cannot register without email activation.');
  }
  return activationUrl;
}

async function register({ email, phoneNumber, name, password, workflowKey, knex }) {
  // EVERYTHING THAT CAN REFUSE, BEFORE THE ACCOUNT EXISTS. An account created
  // and then refused is stuck: its address is taken (a retry says "already
  // registered") and it can never be activated, because the link never went.
  var activationUrl = requireActivationUrl();
  requireEmail('the activation link');
  await registerRoleIds(knex);   // the roles it gets on activation must exist now

  const UserM = knex ? User.bindKnex(knex) : User;
  const normalized = normalizeEmail(email);

  const existing = await UserM.query().findOne({ normalizedEmail: normalized });
  if (existing) {
    throw new Error('Email already registered');
  }

  const id = generateId();
  const { hash, salt } = await hashPassword(password);
  const now = formatDbDateTime();
  const activationToken = crypto.randomBytes(32).toString('hex');

  // The send is inside the transaction: if the mail cannot go out, the
  // account is rolled back and the person can simply try again.
  var user = await (knex || User.knex()).transaction(async function(trx) {
    var created = await User.bindKnex(trx).query().insert({
      id,
      email: email.trim().toLowerCase(),
      normalizedEmail: normalized,
      phoneNumber: phoneNumber || null,
      name: name || null,
      pwd: hash,
      pwdSalt: salt,
      isActive: true,
      isActivated: false,
      activationToken,
      activatedOn: null,
      activatedBy: null,
      // A self sign-up waits for the Super Admin while AUTH_SIGNUP_APPROVAL is on (lib/approval.js).
      approvalState: approval.stateForSignUp(),
      approvalRequestedOn: approval.stateForSignUp() ? now : null,
      recordCreatedDate: now,
      recordModifiedDate: now,
      recordCreatedBy: id,
      recordModifiedBy: id
    });
    var link = activationLinkFor(activationUrl, activationToken, workflowKey);
    await sendOrRefuse(email, 'Activate your account', activationEmail(name, link), 'the activation link');
    return created;
  });

  await hooks.fire('user', 'create', user.id);

  return {
    id: user.id,
    email: user.email,
    name: user.name,
    phoneNumber: user.phoneNumber,
    isActive: user.isActive,
    isActivated: user.isActivated,
    approvalState: user.approvalState || null
  };
}

/**
 * Send a fresh activation link to an account that has not been activated.
 * Answers the same way whether or not the address has an account, so it
 * cannot be used to find out who is registered.
 */
async function resendActivation({ email }) {
  var activationUrl = requireActivationUrl();
  requireEmail('the activation link');

  var user = await User.query().findOne({ normalizedEmail: normalizeEmail(email) });
  // Invited accounts (no password yet) activate through their invite link.
  if (!user || user.isActivated || !user.pwd) return;

  var activationToken = crypto.randomBytes(32).toString('hex');
  await User.query().findById(user.id).patch({
    activationToken: activationToken,
    recordModifiedDate: formatDbDateTime()
  });
  await sendOrRefuse(user.email, 'Activate your account',
    activationEmail(user.name, activationLinkFor(activationUrl, activationToken)), 'the activation link');
}

/**
 * Mark the account activated and give it the app's sign-up roles, together.
 * Both activation paths — the emailed link and an admin — come through here,
 * so an activated account always has the roles it needs to use the app.
 */
async function markActivated(user, activatedBy, emailProven) {
  var roleIds = await registerRoleIds();
  var now = formatDbDateTime();
  await User.knex().transaction(async function(trx) {
    var patch = {
      isActivated: true,
      activatedOn: now,
      activatedBy: activatedBy || null,
      activationToken: null,
      recordModifiedDate: now
    };
    // Opened from the inbox (the activation link, a reset): the email is
    // theirs. An admin activating by hand proves nothing about it.
    if (emailProven) patch.emailProvenOn = now;
    await User.bindKnex(trx).query().findById(user.id).patch(patch);
    await grantRoles(user.id, roleIds, { by: activatedBy || user.id, knex: trx });
  });
}

async function activate(token, options) {
  var workflowKey = options && options.workflowKey;
  var log = require('@xeplr/logs').createLogger('auth');

  // THE TOKEN IS NEVER LOGGED. It is a bearer credential — anyone holding the
  // string can activate that account — and a log line is the one place it
  // would sit in plain text long after the token itself was nulled. That a
  // token arrived, and how it ended, is what is worth recording.
  log.info('activation: token received' + (workflowKey ? ', workflowKey "' + workflowKey + '"' : ', no workflowKey'));

  const user = await User.query().findOne({ activationToken: token });
  if (!user) {
    log.important('activation: no user holds that token — expired, already used, or wrong link');
    throw new Error('Invalid activation token');
  }

  if (user.isActivated) {
    log.info('activation: ' + user.email + ' is already activated — nothing to do');
    throw new Error('Account already activated');
  }

  // An INVITE token opened as an activation link. Activating here would leave
  // an account with no password that nobody can sign in to, and use up the
  // token the invite page needs.
  if (!user.pwd) {
    log.important('activation: ' + user.email + ' was invited and has no password — refused');
    throw new Error('This link is an invitation. Open it from the invite email to set your password.');
  }

  log.info('activation: activating ' + user.email);

  await markActivated(user, null, true);

  log.important('activation: ' + user.email + ' activated');
  await hooks.fire('user', 'update', user.id);
  // Waiting for approval: its email is proven now, so the request is real.
  await approval.requested(user.id, log);

  // AFTER the patch, never before: a workflow released by this step may go on
  // to grant roles or send a welcome mail, and it must not act on an account
  // that has not actually been activated yet.
  if (workflowKey) {
    log.info('activation: resuming workflow "' + workflowKey + '"');
    var resumed = await resumeWorkflow(workflowKey,
      { userId: user.id, email: user.email, name: user.name });
    if (resumed) {
      log.important('activation: workflow "' + workflowKey + '" resumed (run ' +
        (resumed.runId || '?') + ', step ' + (resumed.stepKey || '?') + ')');
    }
    // The failure path already logged its own reason inside resumeWorkflow.
  }

  return { id: user.id, email: user.email, name: user.name };
}

/**
 * An admin activates an account without its emailed link — for someone whose
 * mail never arrived, or an app that approves sign-ups by hand.
 */
async function adminActivate(userId, adminId) {
  var user = await User.query().findById(userId);
  if (!user) throw refusal('USER_NOT_FOUND', 'User not found');
  if (user.isActivated) throw refusal('ALREADY_ACTIVATED', 'This account is already activated');
  if (!user.pwd) {
    throw refusal('INVITE_PENDING', 'This person was invited and has not set a password yet. ' +
      'They activate by accepting the invite.');
  }
  await markActivated(user, adminId);
  await hooks.fire('user', 'update', user.id);
  await approval.requested(user.id);
  return { id: user.id, email: user.email, name: user.name, isActivated: true };
}

/**
 * Email and password. When a second step is asked (AUTH_2FA) and this device
 * is not trusted, the answer is { secondStep: { ticket, method, methods,
 * sentTo, trustDays } } instead of tokens — see lib/signInSteps.js.
 */
async function login({ email, password, trustToken }) {
  signInSteps.requireLoginMethod(signInSteps.settings(), 'password', 'Signing in with a password');

  const normalized = normalizeEmail(email);
  const user = await User.query()
    .findOne({ normalizedEmail: normalized })
    .withGraphFetched('roles');
  if (!user) {
    throw new Error('Invalid email or password');
  }

  if (!user.isActive) {
    throw new Error('Account is deactivated');
  }

  // An invited account has no password until the invite is accepted. One that
  // came in by Google has none until its owner sets one — say so, so they
  // know which way in is theirs.
  if (!user.pwd) {
    if (user.isActivated && await UserLogin.query().findOne({ userId: user.id })) {
      throw refusal('NO_PASSWORD', 'This account has no password yet: it signs in with Google. ' +
        'Sign in with Google, or use "Forgot password" to set one.');
    }
    throw new Error('Invalid email or password');
  }

  const isMatch = await comparePassword(password, user.pwd);
  if (!isMatch) {
    throw new Error('Invalid email or password');
  }

  if (!user.isActivated) {
    throw new Error('NOT_ACTIVATED');
  }

  // Role names ride in the JWT so middleware (e.g. requireSuperAdmin) can gate
  // without a per-request DB lookup — signInSteps.issueSession packs them.
  return signInSteps.afterFirstStep(user, 'password', trustToken);
}

/**
 * Invite a user. Creates a User row with no password, isActivated=false, and an
 * activation token. Sends an "accept invite" email pointing the user to a page
 * where they set their own password and activate.
 *
 * On an email that already has an account:
 *   - activated: returned as it is — nothing sent, nothing changed;
 *   - NOT activated (never accepted, the link lost or broken): INVITED AGAIN —
 *     a fresh link replaces the old one and the email goes out again
 *     (`resent: true`). Nobody is left with an account they cannot get into.
 * The caller can then layer additional roles/mappings on top (isNew only).
 */
async function invite({ email, name, phoneNumber, invitedBy, inviterName, appName, knex }) {
  const UserM = knex ? User.bindKnex(knex) : User;
  const normalized = normalizeEmail(email);

  const existing = await UserM.query().findOne({ normalizedEmail: normalized });
  if (existing && existing.isActivated) {
    return {
      id: existing.id,
      email: existing.email,
      name: existing.name,
      isNew: false,
      isActivated: true
    };
  }
  if (existing) {
    const freshToken = crypto.randomBytes(32).toString('hex');
    await UserM.query().findById(existing.id).patch({
      activationToken: freshToken,
      recordModifiedDate: formatDbDateTime(),
      recordModifiedBy: invitedBy || existing.id
    });
    await sendInviteEmail(email, name || existing.name, inviterName, appName, freshToken);
    await hooks.fire('user', 'update', existing.id);
    return {
      id: existing.id,
      email: existing.email,
      name: existing.name,
      isNew: false,
      isActivated: false,
      resent: true
    };
  }

  const id = generateId();
  const now = formatDbDateTime();
  const activationToken = crypto.randomBytes(32).toString('hex');
  const inviter = invitedBy || id;

  const user = await UserM.query().insert({
    id,
    email: email.trim().toLowerCase(),
    normalizedEmail: normalized,
    phoneNumber: phoneNumber || null,
    name: name || null,
    pwd: null,
    pwdSalt: null,
    isActive: true,
    isActivated: false,
    activationToken,
    activatedOn: null,
    activatedBy: null,
    recordCreatedDate: now,
    recordModifiedDate: now,
    recordCreatedBy: inviter,
    recordModifiedBy: inviter
  });

  await sendInviteEmail(email, name, inviterName, appName, activationToken);

  await hooks.fire('user', 'create', user.id);

  return {
    id: user.id,
    email: user.email,
    name: user.name,
    isNew: true,
    isActivated: false
  };
}

/** The invite email: the link where they set their password and accept. */
async function sendInviteEmail(email, name, inviterName, appName, activationToken) {
  const inviteUrl = linkFor('invite');
  if (!inviteUrl) {
    throw new Error('AUTH_INVITE_URL is required to send invite emails (the full address of your ' +
      'accept-invite page, e.g. http://localhost:19100/auth/accept-invite).');
  }
  const acceptLink = withToken(inviteUrl, activationToken);
  const app = appName || 'the app';
  const subject = 'You have been invited to ' + app;
  const html = '<h2>You have been invited</h2>'
    + '<p>Hi ' + (name || 'there') + ',</p>'
    + (inviterName ? '<p>' + inviterName + ' has invited you to join ' + app + '.</p>' : '<p>You have been invited to join ' + app + '.</p>')
    + '<p>Click below to set your password and accept the invite:</p>'
    + '<p><a href="' + acceptLink + '">' + acceptLink + '</a></p>';
  await sendEmail(email, subject, html);
}

/**
 * Preview an invite — returns invitee info if the token matches a pending
 * invite (user exists and is not activated). A password set meanwhile — by a
 * reset, say — does not stop it: accepting sets the password again.
 */
async function previewInvite(token, options = {}) {
  const UserM = options.knex ? User.bindKnex(options.knex) : User;
  const user = await UserM.query().findOne({ activationToken: token });
  if (!user) throw new Error('Invalid or expired invite');
  if (user.isActivated) throw new Error('Invite already accepted');

  return { email: user.email, name: user.name };
}

/**
 * Accept an invite — sets the user's password and name, then activates.
 */
async function acceptInvite({ token, name, password, knex }) {
  if (!password) throw new Error('Password is required');

  const UserM = knex ? User.bindKnex(knex) : User;
  const user = await UserM.query().findOne({ activationToken: token });
  if (!user) throw new Error('Invalid or expired invite');
  if (user.isActivated) throw new Error('Invite already accepted');

  // The sign-up roles, as the activation link gives them. The roles an invite
  // carries are held IN a company or workspace, and they count only once one
  // is open; before that — signing in, picking a company — the person has
  // only their own roles, and with none every role-mapped route is refused,
  // /me included (AUTH_ROUTES=closed), so they could never pick one. Asked
  // first: refused (AUTH_REGISTER_ROLES unset), the invite stays unspent.
  const roleIds = await registerRoleIds(knex);
  const { hash, salt } = await hashPassword(password);
  const now = formatDbDateTime();

  await UserM.knex().transaction(async function(trx) {
    await User.bindKnex(trx).query().findById(user.id).patch({
      name: name || user.name,
      pwd: hash,
      pwdSalt: salt,
      isActivated: true,
      activatedOn: now,
      activationToken: null,
      emailProvenOn: now,
      recordModifiedDate: now
    });
    await grantRoles(user.id, roleIds, { by: user.id, knex: trx });
  });

  await hooks.fire('user', 'update', user.id);

  return { id: user.id, email: user.email, name: name || user.name };
}

// WHERE THE RESET LINK POINTS — the app's own setting, never the request's
// Host header: anyone can send a forgot-password request with Host set to
// their own site and have us mail the real user a link to it, token included.
// resetBaseUrl (an origin) is the older way for a host app to say the same.
function resetUrlFor(resetBaseUrl) {
  if (resetBaseUrl) return String(resetBaseUrl).replace(/\/+$/, '') + DEFAULT_PATHS.reset;
  var url = linkFor('reset');
  if (!url) {
    throw refusal('RESET_URL_NOT_SET', 'AUTH_RESET_URL is required (the full address of your reset-password ' +
      'page, e.g. http://localhost:19100/auth/reset-password). Password reset links cannot be sent without it.');
  }
  return url;
}

async function forgotPassword({ email }, resetBaseUrl) {
  // Refused for every address alike, before the lookup, so the answer says
  // nothing about whether this one has an account.
  var resetUrl = resetUrlFor(resetBaseUrl);
  requireEmail('the password reset link');

  const normalized = normalizeEmail(email);
  const user = await User.query().findOne({ normalizedEmail: normalized });
  if (!user) {
    return;
  }

  const resetToken = crypto.randomBytes(32).toString('hex');
  const expiryMinutes = parseInt(process.env.AUTH_RESET_TOKEN_EXPIRY_MINUTES) || 30;
  const resetTokenExpiry = formatDbDateTime(new Date(Date.now() + expiryMinutes * 60 * 1000));

  await User.query().findById(user.id).patch({
    resetToken,
    resetTokenExpiry,
    recordModifiedDate: formatDbDateTime()
  });

  const resetLink = withToken(resetUrl, resetToken);

  const html = `
    <h2>Password Reset</h2>
    <p>Hi ${user.name || 'there'},</p>
    <p>You requested a password reset. Click the link below to reset your password:</p>
    <p><a href="${resetLink}">${resetLink}</a></p>
    <p>This link expires in ${expiryMinutes} minutes.</p>
    <p>If you didn't request this, ignore this email.</p>
  `;

  await sendOrRefuse(user.email, 'Password Reset', html, 'the password reset link');

  await hooks.fire('user', 'update', user.id);
}

async function resetPassword({ token, newPassword }) {
  // EXPIRY IS CHECKED IN THE QUERY, against a value written the same way.
  // forgotPassword stores formatDbDateTime() — UTC — in a column with no time
  // zone. Read back, the driver takes that as LOCAL time, so a comparison in
  // JavaScript is off by the server's UTC offset: east of UTC every fresh link
  // looked expired, and the older `Date < string` check let expired ones
  // through. Postgres compares the two UTC values as written.
  const user = await User.query()
    .findOne({ resetToken: token })
    .where('resetTokenExpiry', '>', formatDbDateTime());

  if (!user) {
    throw new Error('Invalid or expired reset token');
  }

  const { hash, salt } = await hashPassword(newPassword);

  await User.query().findById(user.id).patch({
    pwd: hash,
    pwdSalt: salt,
    resetToken: null,
    resetTokenExpiry: null,
    // The link was opened from that inbox: the email is theirs (the one rule
    // Google sign-in relies on to link an existing account — signInWithLogin).
    emailProvenOn: formatDbDateTime(),
    recordModifiedDate: formatDbDateTime()
  });

  // A RESET PROVES THE ADDRESS, as an activation or invite link does — the
  // link was opened from that inbox. So an account never activated is
  // activated now, instead of being left with a password it cannot sign in
  // with — with the sign-up roles, as the activation link and accepting an
  // invite give them (an invite's own roles are held in a company or
  // workspace and do not open the app before one is picked).
  if (!user.isActivated) await markActivated(user, user.id, true);

  await destroyAllUserSessions(user.id);
  await clearUserAccess(user.id);

  await hooks.fire('user', 'update', user.id);
}

/**
 * Send an OTP to verify a phone number on an already-authenticated user's
 * account (additive — like email activation, not a replacement for password
 * login). Delivery + code storage are @xeplr/utils's otp module — register an
 * sms provider (see @xeplr/utils sms.register()) from your own boot script
 * before calling boot(), otherwise this throws "provider not registered".
 *
 * @param {string} userId
 * @param {string} [phoneNumber] - set/replace the number on file; omit to
 *   re-send a code to the number already on the account.
 */
async function requestPhoneOtp(userId, phoneNumber) {
  const user = await User.query().findById(userId);
  if (!user) throw new Error('User not found');

  const targetPhone = signInSteps.cleanPhone(phoneNumber || user.phoneNumber);
  if (!targetPhone) throw new Error('phoneNumber is required');
  if (await signInSteps.phoneTakenByOther(userId, targetPhone)) {
    throw refusal('PHONE_TAKEN', 'This number is already verified on another account');
  }

  if (targetPhone !== signInSteps.cleanPhone(user.phoneNumber)) {
    // Changing the number on file invalidates any prior verification.
    await User.query().findById(userId).patch({
      phoneNumber: targetPhone,
      phoneVerified: false,
      recordModifiedDate: formatDbDateTime()
    });
    await hooks.fire('user', 'update', userId);
  }

  await otp.requestOtp(targetPhone);
  return { sent: true };
}

/**
 * Verify a code against the phone number currently on file for this user.
 */
async function verifyPhoneOtp(userId, code) {
  const user = await User.query().findById(userId);
  if (!user) throw new Error('User not found');
  if (!user.phoneNumber) throw new Error('No phone number on file — request a code first');

  // One person per verified number — signing in by mobile finds the account
  // by it. Checked again here: someone else may have verified it meanwhile.
  if (await signInSteps.phoneTakenByOther(userId, user.phoneNumber)) {
    throw refusal('PHONE_TAKEN', 'This number is already verified on another account');
  }

  const result = await otp.verifyOtp(user.phoneNumber, code);
  if (!result.success) {
    const messages = {
      expired: 'Code expired — request a new one',
      too_many_attempts: 'Too many attempts — request a new code',
      invalid: 'Invalid code'
    };
    throw new Error(messages[result.reason] || 'Invalid code');
  }

  const now = formatDbDateTime();
  await User.query().findById(userId).patch({
    phoneVerified: true,
    phoneVerifiedOn: now,
    recordModifiedDate: now
  });

  await hooks.fire('user', 'update', userId);

  return { phoneVerified: true };
}

function shapeProfile(user) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    phoneNumber: user.phoneNumber,
    phoneVerified: user.phoneVerified,
    profilePicUrl: user.profilePicUrl,
    isActivated: user.isActivated
  };
}

async function getProfile(userId) {
  const user = await User.query().findById(userId);
  if (!user) throw new Error('User not found');
  return shapeProfile(user);
}

/**
 * Update the current user's own name/phoneNumber/email. Changing phoneNumber
 * clears phoneVerified (same rule as requestPhoneOtp — a new number needs its
 * own verification). Changing email re-checks uniqueness (same as register())
 * but does NOT require re-activation — that's a bigger flow this doesn't touch.
 */
async function updateProfile(userId, fields) {
  const user = await User.query().findById(userId);
  if (!user) throw new Error('User not found');

  const data = {};

  if (fields.name !== undefined) {
    data.name = fields.name;
  }

  if (fields.phoneNumber !== undefined) {
    const cleaned = signInSteps.cleanPhone(fields.phoneNumber) || null;
    if (cleaned !== (signInSteps.cleanPhone(user.phoneNumber) || null)) {
      data.phoneNumber = cleaned;
      data.phoneVerified = false;
    }
  }

  if (fields.email !== undefined) {
    const email = fields.email.trim().toLowerCase();
    if (email !== user.email) {
      const normalized = normalizeEmail(email);
      const existing = await User.query().findOne({ normalizedEmail: normalized });
      if (existing && existing.id !== userId) {
        throw new Error('Email already in use');
      }
      data.email = email;
      data.normalizedEmail = normalized;
      // A typed address proves nothing until a link from it is opened.
      data.emailProvenOn = null;
    }
  }

  data.recordModifiedDate = formatDbDateTime();

  await User.query().findById(userId).patch(data);
  await hooks.fire('user', 'update', userId);

  const updated = await User.query().findById(userId);
  return shapeProfile(updated);
}

/**
 * Store an already-uploaded avatar's path/URL on the user's profile. The
 * upload itself happens in the router via @xeplr/utils's FileUploader — this
 * just persists the result, same as any other profile field.
 */
async function setProfilePic(userId, profilePicUrl) {
  await User.query().findById(userId).patch({
    profilePicUrl: profilePicUrl,
    recordModifiedDate: formatDbDateTime()
  });
  await hooks.fire('user', 'update', userId);
  const updated = await User.query().findById(userId);
  return shapeProfile(updated);
}

/**
 * Self-service password change for an already-authenticated user (distinct
 * from resetPassword, which is for a user who's locked out and uses an
 * emailed token instead of their current session). Requires the current
 * password. Destroys all other sessions afterward — same as resetPassword —
 * so the caller should expect to need to log back in.
 */
async function changePassword(userId, { oldPassword, newPassword }) {
  if (!oldPassword || !newPassword) throw new Error('oldPassword and newPassword are required');

  const user = await User.query().findById(userId);
  if (!user) throw new Error('User not found');

  const isMatch = await comparePassword(oldPassword, user.pwd);
  if (!isMatch) throw new Error('Current password is incorrect');

  const { hash, salt } = await hashPassword(newPassword);

  await User.query().findById(userId).patch({
    pwd: hash,
    pwdSalt: salt,
    recordModifiedDate: formatDbDateTime()
  });

  await destroyAllUserSessions(userId);
  await clearUserAccess(userId);

  await hooks.fire('user', 'update', userId);
}

// ── Ways in held outside this database (Google, later a company's system) ──
//
// ONE PERSON, ONE ACCOUNT. A sign-in from outside finds its account by the
// outside id first (userLogins: provider + subject), then by email — and by
// email only when the outside party vouches for it (Google: email_verified)
// AND the account here has proved it holds that email (emailProvenOn). So an
// address someone typed onto their own account, or signed up with and never
// confirmed, never opens to the address's real owner — and never lets the
// person who typed it into the real owner's account.

// Every account with this address or id, deactivated ones too: User.query()
// leaves out isActive = false rows (BaseModel), and a deactivated account must
// be refused as one, not mistaken for nobody and made again.
function anyUser(where) {
  return User.knex()('users').where(where).first();
}

function isUniqueViolation(err) {
  return Boolean(err && (err.code === '23505' || (err.nativeError && err.nativeError.code === '23505')));
}

function loginRow(userId, who, now) {
  return {
    id: generateId(),
    userId: userId,
    provider: who.provider,
    subject: who.subject,
    email: who.email || null,
    linkedOn: now,
    lastUsedOn: now,
    recordCreatedDate: now,
    recordModifiedDate: now
  };
}

async function linkByEmail(who, retried) {
  if (!who.email || !who.emailVerified) {
    throw refusal('EMAIL_NOT_VERIFIED', 'Google has not verified this email address, so it cannot sign you in here. ' +
      'Verify it with Google, or sign in another way.');
  }
  var now = formatDbDateTime();
  var normalized = normalizeEmail(who.email);
  var existing = await anyUser({ normalizedEmail: normalized });

  try {
    if (existing) {
      if (!existing.isActive) throw refusal('DEACTIVATED', 'Account is deactivated');
      if (existing.isActivated && !existing.emailProvenOn) {
        throw refusal('EMAIL_NOT_PROVEN', 'An account with this email exists, but its email has not been confirmed since ' +
          'it was last changed. Use "Forgot password" once — opening that link confirms the email — then sign in with Google.');
      }
      var other = await UserLogin.query().findOne({ userId: existing.id, provider: who.provider });
      if (other) {
        throw refusal('OTHER_ACCOUNT_LINKED', 'This account is linked to a different Google account. Sign in with that one, ' +
          'or unlink it from your profile first.');
      }
      // Signed up and never activated: whoever chose that password never
      // proved the email; Google just did. Activate it with the sign-up roles,
      // as the activation link would — and drop that password. Invited (no
      // password): as accepting the invite does, with the sign-up roles too.
      var signedUp = !existing.isActivated && Boolean(existing.pwd);
      var roleIds = !existing.isActivated ? await registerRoleIds() : null;
      await User.knex().transaction(async function(trx) {
        var patch = { recordModifiedDate: now };
        if (!existing.emailProvenOn) patch.emailProvenOn = now;
        if (!existing.isActivated) {
          Object.assign(patch, { isActivated: true, activatedOn: now, activatedBy: existing.id, activationToken: null, pwd: null, pwdSalt: null });
          if (!existing.name && who.name) patch.name = who.name;
        }
        await User.bindKnex(trx).query().findById(existing.id).patch(patch);
        if (roleIds) await grantRoles(existing.id, roleIds, { by: existing.id, knex: trx });
        await UserLogin.bindKnex(trx).query().insert(loginRow(existing.id, who, now));
      });
      await clearUserAccess(existing.id);
      await hooks.fire('user', 'update', existing.id);
      if (signedUp) await approval.requested(existing.id);
      return existing.id;
    }

    // Nobody here yet: a new account, already activated — Google proved the
    // email — with the sign-up roles, as an activated sign-up has.
    var newRoleIds = await registerRoleIds();
    var id = generateId();
    await User.knex().transaction(async function(trx) {
      await User.bindKnex(trx).query().insert({
        id: id,
        email: who.email.trim().toLowerCase(),
        normalizedEmail: normalized,
        name: who.name || null,
        pwd: null,
        pwdSalt: null,
        isActive: true,
        isActivated: true,
        activatedOn: now,
        activatedBy: id,
        emailProvenOn: now,
        // A self sign-up, as register: it waits while AUTH_SIGNUP_APPROVAL is on.
        approvalState: approval.stateForSignUp(),
        approvalRequestedOn: approval.stateForSignUp() ? now : null,
        recordCreatedDate: now,
        recordModifiedDate: now,
        recordCreatedBy: id,
        recordModifiedBy: id
      });
      await grantRoles(id, newRoleIds, { by: id, knex: trx });
      await UserLogin.bindKnex(trx).query().insert(loginRow(id, who, now));
    });
    await hooks.fire('user', 'create', id);
    await approval.requested(id);
    return id;
  } catch (err) {
    // Two first sign-ins at once: the other one made the account (or the
    // link) a moment ago. Once more finds it.
    if (isUniqueViolation(err) && !retried) return signInTarget(who, true);
    throw err;
  }
}

async function signInTarget(who, retried) {
  var link = await UserLogin.query().findOne({ provider: who.provider, subject: who.subject });
  if (!link) return linkByEmail(who, retried);
  var now = formatDbDateTime();
  await UserLogin.query().findById(link.id).patch({ email: who.email || link.email, lastUsedOn: now, recordModifiedDate: now });
  return link.userId;
}

/**
 * A sign-in vouched for by someone else: { provider, subject, email,
 * emailVerified, name } (lib/google.js finish()). Finds the account — or
 * links one, or makes one — then goes on as any first step does: tokens, or
 * { secondStep } when a second step is asked (signInSteps.afterFirstStep).
 */
async function signInWithLogin(who, options) {
  if (!who || !who.provider || !who.subject) throw refusal('BAD_REQUEST', 'provider and subject are required');
  var userId = await signInTarget(who, false);
  var user = await User.query().findById(userId).withGraphFetched('roles');
  if (!user) {
    var row = await anyUser({ id: userId });
    if (row && !row.isActive) throw refusal('DEACTIVATED', 'Account is deactivated');
    throw refusal('USER_NOT_FOUND', 'User not found');
  }
  return signInSteps.afterFirstStep(user, who.provider, options && options.trustToken);
}

/** The profile's "Ways you sign in". */
async function signInWays(userId) {
  var user = await User.query().findById(userId);
  if (!user) throw refusal('USER_NOT_FOUND', 'User not found');
  var links = await UserLogin.query().where({ userId: userId });
  var google = links.find(function(l) { return l.provider === 'google'; });
  return {
    methods: signInSteps.settings().login,
    password: Boolean(user.pwd),
    google: google ? { email: google.email, linkedOn: google.linkedOn, lastUsedOn: google.lastUsedOn } : null,
    phone: user.phoneNumber ? { number: user.phoneNumber, verified: Boolean(user.phoneVerified) } : null
  };
}

/**
 * A first password, for an account that came in another way (Google). One
 * that has a password changes it with changePassword, which asks for the old.
 */
async function setPassword(userId, newPassword) {
  if (!newPassword) throw refusal('BAD_REQUEST', 'newPassword is required');
  var user = await User.query().findById(userId);
  if (!user) throw refusal('USER_NOT_FOUND', 'User not found');
  if (user.pwd) throw refusal('HAS_PASSWORD', 'You already have a password. Change it instead.');
  var hashed = await hashPassword(newPassword);
  await User.query().findById(userId).patch({ pwd: hashed.hash, pwdSalt: hashed.salt, recordModifiedDate: formatDbDateTime() });
  await hooks.fire('user', 'update', userId);
  return { password: true };
}

/**
 * Unlink a way in held outside (Google). Refused when it would leave no way
 * in at all: no password, and no sign-in code on (AUTH_LOGIN_METHODS).
 */
async function unlinkLogin(userId, provider) {
  var user = await User.query().findById(userId);
  if (!user) throw refusal('USER_NOT_FOUND', 'User not found');
  var link = await UserLogin.query().findOne({ userId: userId, provider: provider });
  if (!link) throw refusal('NOT_LINKED', 'No ' + provider + ' sign-in is linked to this account');
  var on = signInSteps.settings().login;
  var otherWay = (Boolean(user.pwd) && on.indexOf('password') !== -1) ||
    on.indexOf('email_otp') !== -1 ||
    (on.indexOf('phone_otp') !== -1 && Boolean(user.phoneVerified));
  if (!otherWay) {
    throw refusal('LAST_WAY_IN', 'This is your only way to sign in. Set a password first, then unlink it.');
  }
  await UserLogin.query().deleteById(link.id);
  await hooks.fire('user', 'update', userId);
  return { unlinked: provider };
}

module.exports = {
  configureActivation,
  configureWorkflowResume,
  configureEmail,
  configureEmailStatus,
  linkFor,
  register,
  resendActivation,
  activate,
  adminActivate,
  invite,
  previewInvite,
  acceptInvite,
  login,
  forgotPassword,
  resetPassword,
  requestPhoneOtp,
  verifyPhoneOtp,
  getProfile,
  updateProfile,
  setProfilePic,
  changePassword,
  signInWithLogin,
  signInWays,
  setPassword,
  unlinkLogin
};
