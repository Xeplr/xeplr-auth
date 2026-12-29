const approval = require('./approval');
const express = require('express');
const FileUploader = require('@xeplr/utils/lib/fileUploader');
const { register, resendActivation, activate, previewInvite, acceptInvite, login, forgotPassword, resetPassword, requestPhoneOtp, verifyPhoneOtp, getProfile, updateProfile, setProfilePic, changePassword, signInWithLogin, signInWays, setPassword, unlinkLogin, linkFor } = require('./authService');
const google = require('./google');
const sso = require('./sso');
const { getUserAccess, requestApiState, clearAllAccess } = require('./accessService');
const { getSession, rotateSession, destroySession } = require('./sessionService');
const { issueTicket } = require('./ticketService');
const signInSteps = require('./signInSteps');
const authMiddleware = require('./authMiddleware');
const { refusedTenant, readTenants } = require('./mtMembershipMiddleware');
const { accessGate } = require('./accessMiddleware');
const { readInternalToken, isInternalToken, CATALOG_SCOPE } = require('./internalToken');
const { checkCatalog, registerCatalog } = require('./catalogRegister');

// Signed in AND allowed this route by the catalog: the same two checks every
// other app's gate asks /verify for. Login, register, refresh and the rest of
// the signed-out routes carry neither.
const signedInAndAllowed = [authMiddleware, accessGate()];
const User = require('../models/User');

// Avatar uploads — local disk: process.env.UPLOAD_DIR or ./uploads. Auth only persists the resulting
// path on the user; serving it back over HTTP is the consuming app's concern
// (same as any other uploaded asset), so wire a static route to the same
// directory wherever it makes sense for your deployment.
// Named here because @xeplr/utils 2 defaults an uploader to the requesting
// company's folder, and a profile picture belongs to a person, not a company:
// the same place as before — UPLOAD_DIR, or ./uploads.
const avatarUploader = new FileUploader({
  allowedTypes: ['image/*'],
  maxSize: 2 * 1024 * 1024,
  destination: process.env.UPLOAD_DIR || './uploads'
});

function logError(req, err) {
  if (req.log) req.log.error(err.message, { stack: err.stack });
}

// A refusal the person cannot fix by retrying: the server is missing a
// setting or cannot send mail. 503 with the reason, so whoever runs the app
// sees which setting to fix instead of a bare "Something went wrong".
var SERVER_NOT_READY = ['EMAIL_NOT_SET_UP', 'EMAIL_SEND_FAILED', 'ACTIVATION_URL_NOT_SET', 'RESET_URL_NOT_SET',
  'REGISTER_ROLES_NOT_SET', 'REGISTER_ROLES_UNKNOWN', 'REGISTER_ROLES_SYSTEM', 'AUTH_SETTING_INVALID', 'SMS_NOT_SET_UP',
  'GOOGLE_NOT_SET_UP'];

// What a refusal from signing in with a code, or the second step, answers.
var STEP_STATUS = {
  BAD_REQUEST: 400, BAD_METHOD: 400, BAD_CODE: 401, CODE_EXPIRED: 401, TOO_MANY_TRIES: 429,
  TOO_MANY_CODES: 429, SIGN_IN_EXPIRED: 401, METHOD_OFF: 403, REQUIRED: 409, NOT_SET_UP: 409,
  SETUP_EXPIRED: 410, USER_NOT_FOUND: 404, PHONE_TAKEN: 409,
  // Google, and the ways in on the profile
  NO_PASSWORD: 401, DEACTIVATED: 401, GOOGLE_REFUSED: 502, EMAIL_NOT_VERIFIED: 403, EMAIL_NOT_PROVEN: 409,
  OTHER_ACCOUNT_LINKED: 409, HAS_PASSWORD: 409, LAST_WAY_IN: 409, NOT_LINKED: 404,
  // a company's sign-in ticket
  NOT_A_MEMBER: 403,
  SSO_OFF: 403,
  PROVIDER_NOT_LOADED: 503,
  REFUSED_BY_COMPANY: 400
};

function sendStepError(req, res, err) {
  if (sendNotReady(res, err)) { logError(req, err); return; }
  var status = STEP_STATUS[err.code];
  if (status) return res.status(status).json({ error: err.message, code: err.code });
  logError(req, err);
  res.status(500).json({ error: 'Something went wrong' });
}

// An SMS provider's failure ("Failed to send OTP: …") is the server's problem
// to fix, not the person's; it is not one of ours, so it arrives without a code.
function sendFailure(err) {
  if (!err.code && /^Failed to send OTP/.test(err.message || '')) {
    var e = new Error('Could not send the code by text message: ' + err.message.replace(/^Failed to send OTP: /, ''));
    e.code = 'SMS_SEND_FAILED';
    return e;
  }
  return err;
}
SERVER_NOT_READY.push('SMS_SEND_FAILED');

function sendNotReady(res, err) {
  if (SERVER_NOT_READY.indexOf(err.code) === -1) return false;
  res.status(503).json({ error: err.message, code: err.code });
  return true;
}

function createAuthRouter(options = {}) {
  const router = express.Router();
  const resetBaseUrl = options.resetBaseUrl || null;

  router.post('/register', async function(req, res) {
    try {
      const { email, phoneNumber, name, password } = req.body;

      if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
      }

      const user = await register({ email, phoneNumber, name, password });
      res.status(201).json({ message: 'Registration successful. Account pending activation.', user });
    } catch (err) {
      logError(req, err);
      if (err.message === 'Email already registered') {
        return res.status(409).json({ error: err.message });
      }
      if (sendNotReady(res, err)) return;
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // Same answer whether or not the address has an account.
  router.post('/resend-activation', async function(req, res) {
    try {
      var email = req.body && req.body.email;
      if (!email) return res.status(400).json({ error: 'Email is required' });
      await resendActivation({ email: email });
      res.json({ message: 'If that account is waiting for activation, a new link has been sent.' });
    } catch (err) {
      logError(req, err);
      if (sendNotReady(res, err)) return;
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  router.get('/activate', async function(req, res) {
    try {
      var token = req.query.token;
      if (!token) {
        return res.status(400).json({ error: 'Activation token is required' });
      }

      // Carried in the activation LINK and handed straight back — see
      // authService.register. If a workflow is waiting on this person, this is
      // the key that releases it.
      var result = await activate(token, { workflowKey: req.query.workflowKey });
      res.json({ message: 'Account activated successfully', user: result });
    } catch (err) {
      logError(req, err);
      if (sendNotReady(res, err)) return;
      res.status(400).json({ error: err.message });
    }
  });

  router.get('/invite-preview', async function(req, res) {
    try {
      var token = req.query.token;
      if (!token) return res.status(400).json({ error: 'Token is required' });
      var info = await previewInvite(token);
      res.json(info);
    } catch (err) {
      logError(req, err);
      res.status(400).json({ error: err.message });
    }
  });

  router.post('/invite-accept', async function(req, res) {
    try {
      const { token, name, password } = req.body;
      if (!token || !password) {
        return res.status(400).json({ error: 'Token and password are required' });
      }
      const result = await acceptInvite({ token, name, password });
      res.json({ message: 'Invite accepted', user: result });
    } catch (err) {
      logError(req, err);
      // AUTH_REGISTER_ROLES missing or wrong: the server's setting, not the person's link.
      if (sendNotReady(res, err)) return;
      res.status(400).json({ error: err.message });
    }
  });

  router.post('/login', async function(req, res) {
    try {
      const { email, password, trustToken } = req.body;

      if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
      }

      // Tokens — or { secondStep: { ticket, … } } when a second step is asked.
      const result = await login({ email, password, trustToken });
      res.json(result);
    } catch (err) {
      logError(req, err);
      if (err.message === 'NOT_ACTIVATED') {
        return res.status(403).json({
          error: 'Your account is not activated yet. Open the activation link we emailed you.',
          code: 'NOT_ACTIVATED'
        });
      }
      if (err.message === 'Invalid email or password' || err.message === 'Account is deactivated') {
        return res.status(401).json({ error: err.message });
      }
      sendStepError(req, res, sendFailure(err));
    }
  });

  // ── Other ways in: a code instead of a password, and the second step ──
  // See lib/signInSteps.js. All public: they are how a caller gets a token.

  // Which ways in this server offers — the sign-in page draws itself from it.
  router.get('/sign-in-options', function(req, res) {
    try {
      res.json(signInSteps.signInOptions());
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  // { email } or { phoneNumber } → a code, if an account matches. The same
  // answer either way, so it cannot be used to find out who has an account.
  router.post('/login/code', async function(req, res) {
    try {
      var body = req.body || {};
      await signInSteps.requestSignInCode({ email: body.email, phoneNumber: body.phoneNumber });
      res.json({ sent: true, message: 'If an account matches, a code has been sent.' });
    } catch (err) {
      sendStepError(req, res, sendFailure(err));
    }
  });

  // { email | phoneNumber, code, trustToken? } → tokens, or { secondStep }.
  router.post('/login/code/verify', async function(req, res) {
    try {
      var body = req.body || {};
      if (!body.code) return res.status(400).json({ error: 'code is required', code: 'BAD_REQUEST' });
      res.json(await signInSteps.verifySignInCode({
        email: body.email, phoneNumber: body.phoneNumber, code: body.code, trustToken: body.trustToken
      }));
    } catch (err) {
      sendStepError(req, res, sendFailure(err));
    }
  });

  // ── Google (lib/google.js; which account it opens: authService.signInWithLogin) ──

  // → { url }: send the browser there. Google comes back to the UI's
  // /auth/google with ?code&state, which that page posts below.
  router.get('/login/google/start', async function(req, res) {
    try {
      signInSteps.requireLoginMethod(signInSteps.settings(), 'google', 'Signing in with Google');
      res.json(await google.start(linkFor('activation')));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  // { code, state, trustToken? } → tokens, or { secondStep }.
  router.post('/login/google', async function(req, res) {
    try {
      signInSteps.requireLoginMethod(signInSteps.settings(), 'google', 'Signing in with Google');
      var body = req.body || {};
      var who = await google.finish({ code: body.code, state: body.state }, linkFor('activation'));
      res.json(await signInWithLogin(Object.assign({ provider: 'google' }, who), { trustToken: body.trustToken }));
    } catch (err) {
      sendStepError(req, res, sendFailure(err));
    }
  });

  // ── Company SSO ──
  // The browser's half: { ticket, trustToken? } from a company's sign-in →
  // tokens, or { secondStep } (lib/sso.js redeem). Public, like /login.
  router.post('/sso/redeem', async function(req, res) {
    try {
      res.json(await sso.redeem(req.body || {}));
    } catch (err) {
      sendStepError(req, res, sendFailure(err));
    }
  });
  // A company's own system, with its key (lib/ssoRouter.js).
  router.use('/sso', require('./ssoRouter')());

  // { ticket, method: 'email' | 'sms' } → a (new) second-step code that way.
  router.post('/login/second-step/send', async function(req, res) {
    try {
      var body = req.body || {};
      res.json(await signInSteps.sendSecondStepCode({ ticket: body.ticket, method: body.method }));
    } catch (err) {
      sendStepError(req, res, sendFailure(err));
    }
  });

  // { ticket, method, code, trustDevice? } → tokens (+ trustToken when asked).
  router.post('/login/second-step/verify', async function(req, res) {
    try {
      var body = req.body || {};
      if (!body.code || !body.method) return res.status(400).json({ error: 'method and code are required', code: 'BAD_REQUEST' });
      res.json(await signInSteps.verifySecondStep({
        ticket: body.ticket, method: body.method, code: body.code, trustDevice: Boolean(body.trustDevice)
      }));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  router.post('/forgot-password', async function(req, res) {
    try {
      const { email } = req.body;

      if (!email) {
        return res.status(400).json({ error: 'Email is required' });
      }

      await forgotPassword({ email }, resetBaseUrl);
      res.json({ message: 'If that email exists, a reset link has been sent.' });
    } catch (err) {
      logError(req, err);
      if (sendNotReady(res, err)) return;
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  router.post('/reset-password', async function(req, res) {
    try {
      const { token, newPassword } = req.body;

      if (!token || !newPassword) {
        return res.status(400).json({ error: 'Token and new password are required' });
      }

      await resetPassword({ token, newPassword });
      res.json({ message: 'Password reset successful.' });
    } catch (err) {
      logError(req, err);
      res.status(400).json({ error: err.message });
    }
  });

  router.post('/refresh', async function(req, res) {
    try {
      const { refreshToken } = req.body;

      if (!refreshToken) {
        return res.status(400).json({ error: 'Refresh token is required' });
      }

      const session = await getSession(refreshToken);
      if (!session || !session.userId) {
        return res.status(401).json({ error: 'Invalid or expired refresh token' });
      }

      const user = await User.query().findById(session.userId).withGraphFetched('roles');
      if (!user || !user.isActive) {
        return res.status(401).json({ error: 'Account not found or deactivated' });
      }

      // Pack role names so refreshed tokens carry the same role claims as login.
      const tokenUser = {
        id: user.id,
        email: user.email,
        name: user.name,
        roles: (user.roles || []).map(function(r) { return r.name; })
      };

      const result = await rotateSession(refreshToken, tokenUser);
      if (!result) {
        return res.status(401).json({ error: 'Invalid or expired refresh token' });
      }

      const access = await getUserAccess(user.id);

      res.json({
        accessToken: result.accessToken,
        refreshToken: result.refreshToken,
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          isActivated: user.isActivated
        },
        access
      });
    } catch (err) {
      logError(req, err);
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  router.post('/logout', async function(req, res) {
    try {
      const { refreshToken } = req.body;

      if (refreshToken) {
        await destroySession(refreshToken);
      }

      res.json({ message: 'Logged out successfully' });
    } catch (err) {
      logError(req, err);
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // What this user may see and do — with x-verify-tenant ({ "l1": "<company>",
  // "l2": "<workspace>" }), as they are THERE: their own roles plus the ones
  // their membership gives them (the company they created: CompanyAdmin).
  // Not a member → 403 NOT_A_MEMBER, as /verify answers.
  router.get('/me', signedInAndAllowed, async function(req, res) {
    try {
      var tenants = null;
      if (req.headers['x-verify-tenant']) {
        tenants = readTenants(req.headers['x-verify-tenant']);
        if (!tenants) return res.status(400).json({ error: 'x-verify-tenant must be { "l1": "<id>", … }', code: 'BAD_TENANT' });
        var notMember = await refusedTenant(req.user, tenants);
        if (notMember) return res.status(403).json({ error: 'Not a member of ' + notMember.level + ' "' + notMember.value + '"', code: 'NOT_A_MEMBER' });
      }
      const access = await getUserAccess(req.user.id, tenants);
      // Waiting for approval or declined: what the app shows instead of itself.
      res.json({
        user: req.user,
        access,
        approval: await approval.summaryOf(req.user.id)
      });
    } catch (err) {
      logError(req, err);
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  // The check every app's gate asks, on every request it serves: who is this
  // (the token, with the same tolerance and sliding refresh as any route) AND
  // may they call this API. Both, always; there is no way to ask one without
  // the other. The app names the request it is serving in two headers.
  //
  // AND, when the request names a company or workspace, whether this user
  // belongs to it: x-verify-tenant, { "l1": "<company>", "l2": "<workspace>" }
  // (the levels as memberships are kept, so auth needs no app's header names).
  // Not a member → 403 NOT_A_MEMBER, before the app sees the request. The
  // answer says `tenant: 'checked'`, so a gate can tell this from an older
  // auth that ignored the header. Super Admin belongs to every one.
  // POST /catalog/register — an app tells auth what it serves, at startup
  // (lib/catalogRegister.js; sent by @xeplr/base-apis `app.mount`). Taken only
  // with a catalog token (createCatalogToken): a server sharing this auth's
  // Redis makes one; it acts as no user, so no sign-in token gets in here and
  // a catalog token gets in nowhere else. Missing rows are added, mapped to
  // Super Admin only; existing rows are never changed.
  router.post('/catalog/register', express.json({ limit: '2mb' }), async function(req, res) {
    var header = req.headers.authorization || '';
    var token = header.startsWith('Bearer ') ? header.slice(7) : '';
    var claims = isInternalToken(token) ? await readInternalToken(token).catch(function() { return null; }) : null;
    if (!claims || claims.scope !== CATALOG_SCOPE) {
      return res.status(401).json({ error: 'A catalog token is required', code: 'NOT_A_CATALOG_TOKEN' });
    }
    var catalog;
    try { catalog = checkCatalog(req.body); }
    catch (err) { return res.status(err.status || 400).json({ error: err.message, code: err.code || 'CATALOG_INVALID' }); }
    try {
      var result = await registerCatalog(User.knex(), catalog);
      if (result.added.routes.length || result.added.menus.length) await clearAllAccess();
      if (req.log) req.log.info('catalog: ' + claims.app + ' registered ' + catalog.source + ': ' +
        result.added.routes.length + ' route(s) and ' + result.added.menus.length + ' menu(s) added, ' + result.kept + ' kept');
      res.json(Object.assign({ source: catalog.source }, result));
    } catch (err) {
      if (req.log) req.log.error('catalog register failed: ' + err.message);
      res.status(500).json({ error: 'The catalog could not be saved', code: 'CATALOG_NOT_SAVED' });
    }
  });

  router.get('/verify', authMiddleware, async function(req, res) {
    var method = req.headers['x-verify-method'];
    var path = req.headers['x-verify-path'];
    if (!method || !path) {
      return res.status(400).json({ error: 'x-verify-method and x-verify-path are required', code: 'NO_REQUEST' });
    }
    var tenants = null;
    if (req.headers['x-verify-tenant']) {
      tenants = readTenants(req.headers['x-verify-tenant']);
      if (!tenants) return res.status(400).json({ error: 'x-verify-tenant must be { "l1": "<id>", … }', code: 'BAD_TENANT' });
    }
    try {
      if (tenants) {
        var refused = await refusedTenant(req.user, tenants);
        if (refused) {
          return res.status(403).json({ error: 'Not a member of ' + refused.level + ' "' + refused.value + '"', code: 'NOT_A_MEMBER' });
        }
      }
      // The roles held in the named company/workspace count too: whoever
      // created a company is its CompanyAdmin there (accessService
      // tenantRoleIdsOf), and only there.
      var answer = await requestApiState(req.user.id, method, path, tenants);
      if (answer.state === 'enabled') {
        var access = await getUserAccess(req.user.id, tenants);
        var ok = { user: req.user, access: access, state: 'enabled', api: answer.api };
        if (tenants) ok.tenant = 'checked';
        return res.json(ok);
      }
      if (answer.state === 'awaiting' || answer.state === 'declined') {
        var held = approval.refusalFor(answer.state);
        return res.status(held.status).json(Object.assign({ api: answer.api }, held.body));
      }
      if (answer.state === 'unlicensed') {
        return res.status(403).json({ error: 'This is not part of your licence', code: 'UNLICENSED', api: answer.api });
      }
      if (answer.state === 'disabled') {
        return res.status(403).json({ error: 'This is disabled for you', code: 'DISABLED', api: answer.api });
      }
      if (answer.state === 'not_in_catalog') {
        return res.status(403).json({ error: 'This route is not in the access catalog', code: 'NOT_IN_CATALOG', api: null });
      }
      if (answer.state === 'not_mapped') {
        return res.status(403).json({ error: 'No role may use this route yet', code: 'NOT_MAPPED', api: answer.api });
      }
      // hidden, or anything the gate does not know: refused.
      return res.status(403).json({ error: 'Access denied', code: 'HIDDEN', api: answer.api });
    } catch (err) {
      logError(req, err);
      res.status(500).json({ error: 'Something went wrong' });
    }
  });

  router.get('/profile', signedInAndAllowed, async function(req, res) {
    try {
      const profile = await getProfile(req.user.id);
      res.json(profile);
    } catch (err) {
      logError(req, err);
      res.status(400).json({ error: err.message });
    }
  });

  router.put('/profile', signedInAndAllowed, async function(req, res) {
    try {
      const profile = await updateProfile(req.user.id, req.body);
      res.json(profile);
    } catch (err) {
      logError(req, err);
      res.status(400).json({ error: err.message });
    }
  });

  router.post('/profile/avatar', signedInAndAllowed, ...avatarUploader.single('avatar'), async function(req, res) {
    try {
      if (!req.file) return res.status(400).json({ error: 'avatar file is required' });
      // Store just the generated filename — never the server's filesystem
      // path (leaks server layout, and isn't meaningful once you swap disk
      // storage for S3/etc). The app knows its own UPLOAD_DIR and however
      // it serves it; it builds the actual URL from this filename.
      const profile = await setProfilePic(req.user.id, req.file.filename);
      res.json(profile);
    } catch (err) {
      logError(req, err);
      res.status(400).json({ error: err.message });
    }
  });

  router.post('/change-password', signedInAndAllowed, async function(req, res) {
    try {
      const { oldPassword, newPassword } = req.body;
      if (!oldPassword || !newPassword) {
        return res.status(400).json({ error: 'oldPassword and newPassword are required' });
      }
      await changePassword(req.user.id, { oldPassword, newPassword });
      res.json({ message: 'Password changed. Please log in again.' });
    } catch (err) {
      logError(req, err);
      res.status(400).json({ error: err.message });
    }
  });

  // ── My ways in: password, Google, phone ──
  router.get('/sign-in-ways', signedInAndAllowed, async function(req, res) {
    try {
      res.json(await signInWays(req.user.id));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  // { newPassword } — a first password, for an account that came by Google.
  router.post('/set-password', signedInAndAllowed, async function(req, res) {
    try {
      res.json(await setPassword(req.user.id, req.body && req.body.newPassword));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  router.delete('/sign-in-ways/:provider', signedInAndAllowed, async function(req, res) {
    try {
      res.json(await unlinkLogin(req.user.id, req.params.provider));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  // Additive phone verification — like email activation, but for a phone
  // number attached to an already-authenticated account. Body: { phoneNumber }
  // optional (omit to re-send to the number already on file).
  router.post('/request-phone-otp', signedInAndAllowed, async function(req, res) {
    try {
      const result = await requestPhoneOtp(req.user.id, req.body.phoneNumber);
      res.json(result);
    } catch (err) {
      logError(req, err);
      if (err.code === 'PHONE_TAKEN') return res.status(409).json({ error: err.message, code: err.code });
      res.status(400).json({ error: err.message });
    }
  });

  router.post('/verify-phone-otp', signedInAndAllowed, async function(req, res) {
    try {
      if (!req.body.code) return res.status(400).json({ error: 'code is required' });
      const result = await verifyPhoneOtp(req.user.id, req.body.code);
      res.json(result);
    } catch (err) {
      logError(req, err);
      if (err.code === 'PHONE_TAKEN') return res.status(409).json({ error: err.message, code: err.code });
      res.status(400).json({ error: err.message });
    }
  });

  // ── My own second step ──
  router.get('/two-factor', signedInAndAllowed, async function(req, res) {
    try {
      res.json(await signInSteps.twoFactorStatus(req.user.id));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  // { issuer? } → { secret, otpauthUrl } for the app (a QR code, or typed in).
  // Not in use until a code from the app confirms it.
  router.post('/two-factor/authenticator', signedInAndAllowed, async function(req, res) {
    try {
      res.json(await signInSteps.startAuthenticator(req.user.id, req.body && req.body.issuer));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  router.post('/two-factor/authenticator/confirm', signedInAndAllowed, async function(req, res) {
    try {
      if (!req.body || !req.body.code) return res.status(400).json({ error: 'code is required', code: 'BAD_REQUEST' });
      res.json(await signInSteps.confirmAuthenticator(req.user.id, req.body.code));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  // { method: 'authenticator' | 'email' | 'sms' | null } — null turns it off
  // (refused when AUTH_2FA=required).
  router.post('/two-factor/method', signedInAndAllowed, async function(req, res) {
    try {
      res.json(await signInSteps.chooseMethod(req.user.id, req.body ? req.body.method : null));
    } catch (err) {
      sendStepError(req, res, err);
    }
  });

  // ── SSE ticket ────────────────────────────────────────────────────────
  //
  // Mints a short-lived, single-use ticket so a browser can open an
  // EventSource without leaking the primary session token in the URL.
  //
  // Body (optional):
  //   { scopes: [...] }   — client-requested scopes. If omitted, defaults
  //                         to the user's own namespace (['user:me:*']).
  //                         Whatever is minted here is what the SSE server
  //                         will enforce at subscribe time.
  //
  // NOTE the scopes are advisory intent — the SSE handler owns the final
  // authorization check (see xeplr-base-apis/lib/sse.js#createHandler).
  router.post('/sse-ticket', signedInAndAllowed, async function(req, res) {
    try {
      var requested = (req.body && Array.isArray(req.body.scopes)) ? req.body.scopes : ['user:me:*'];
      var { ticket, expiresIn } = await issueTicket({
        userId: req.user.id,
        scopes: requested
      });
      res.json({ ticket: ticket, expiresIn: expiresIn });
    } catch (err) {
      logError(req, err);
      res.status(500).json({ error: 'Failed to mint SSE ticket' });
    }
  });

  return router;
}

module.exports = createAuthRouter;
