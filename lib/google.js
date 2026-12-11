/**
 * SIGNING IN WITH GOOGLE — the protocol half (OpenID Connect, code flow with
 * PKCE). Which account a Google sign-in opens is authService.signInWithLogin.
 *
 *   start()   → Google's address. A one-time `state` and the PKCE secret wait
 *               in Redis for 10 minutes; the browser goes to Google.
 *   finish()  ← { code, state } from the UI page Google sent the person back
 *               to (/auth/google). The state is used once (GETDEL), the code
 *               is swapped for Google's ID token, and the token is checked:
 *               signature (Google's published keys), issuer, audience (our
 *               client id), expiry and the nonce from start().
 *
 * Settings: AUTH_LOGIN_METHODS has `google`, GOOGLE_CLIENT_ID and
 * GOOGLE_CLIENT_SECRET. Where Google sends people back is not a setting: it
 * is the UI's /auth/google, on the same site as the activation page
 * (AUTH_ACTIVATION_URL), and the boot banner prints it for whoever registers
 * the client with Google.
 */
var crypto = require('crypto');
var jwt = require('jsonwebtoken');
var utils = require('@xeplr/utils');
var { refusal } = require('./userRoles');

var GOOGLE = {
  authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenUrl: 'https://oauth2.googleapis.com/token',
  jwksUrl: 'https://www.googleapis.com/oauth2/v3/certs',
  issuers: ['https://accounts.google.com', 'accounts.google.com']
};
var _endpoints = Object.assign({}, GOOGLE);

var STATE_SECONDS = 600;
var CALL_MS = 10000;
var RETURN_PATH = '/auth/google';

/**
 * Where Google's endpoints are. Tests stand a local server in for Google
 * (signing its own tokens); nothing else calls this. No argument → Google.
 */
function useEndpoints(endpoints) {
  _endpoints = Object.assign({}, GOOGLE, endpoints || {});
  _keys = null;
}

function stateKey(state) { return 'google-state:' + state; }

function b64url(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function clientId() { return String(process.env.GOOGLE_CLIENT_ID || '').trim(); }
function clientSecret() { return String(process.env.GOOGLE_CLIENT_SECRET || '').trim(); }

/**
 * The address Google sends people back to: the UI's /auth/google, on the
 * site the activation link points at. null when that link is not set.
 */
function returnUrl(activationLink) {
  if (!activationLink) return null;
  try { return new URL(activationLink).origin + RETURN_PATH; } catch (e) { return null; }
}

/** What is missing for Google sign-in to work; [] when nothing is. */
function missing(activationLink) {
  var out = [];
  if (!clientId()) out.push('GOOGLE_CLIENT_ID');
  if (!clientSecret()) out.push('GOOGLE_CLIENT_SECRET');
  if (!returnUrl(activationLink)) out.push('AUTH_ACTIVATION_URL');
  return out;
}

function requireReady(activationLink) {
  var gaps = missing(activationLink);
  if (gaps.length) {
    throw refusal('GOOGLE_NOT_SET_UP', 'Signing in with Google is turned on (AUTH_LOGIN_METHODS has google) but ' +
      gaps.join(' and ') + (gaps.length > 1 ? ' are' : ' is') + ' not set.' +
      (gaps.indexOf('AUTH_ACTIVATION_URL') !== -1 ? ' AUTH_ACTIVATION_URL tells auth which site Google sends people back to.' : ''));
  }
}

/** → { url }: Google's sign-in page, carrying a fresh one-time state. */
async function start(activationLink) {
  requireReady(activationLink);
  var state = b64url(crypto.randomBytes(24));
  var verifier = b64url(crypto.randomBytes(32));
  var nonce = b64url(crypto.randomBytes(16));
  var challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  var client = utils.cache.getClient();
  await client.set(stateKey(state), JSON.stringify({ verifier: verifier, nonce: nonce }), 'EX', STATE_SECONDS);
  var q = new URLSearchParams({
    client_id: clientId(),
    redirect_uri: returnUrl(activationLink),
    response_type: 'code',
    scope: 'openid email profile',
    state: state,
    nonce: nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    prompt: 'select_account'
  });
  return { url: _endpoints.authUrl + '?' + q.toString() };
}

// ── Google's signing keys, kept for as long as Google says they stay ──
var _keys = null;   // { at, maxAgeMs, byKid }

async function signingKey(kid) {
  var fresh = _keys && Date.now() - _keys.at < _keys.maxAgeMs;
  if (!fresh || !_keys.byKid[kid]) {
    var res = await fetch(_endpoints.jwksUrl, { signal: AbortSignal.timeout(CALL_MS) });
    if (!res.ok) throw refusal('GOOGLE_REFUSED', 'Could not read Google\'s signing keys (' + res.status + ')');
    var body = await res.json();
    var maxAge = /max-age=(\d+)/.exec(res.headers.get('cache-control') || '');
    var byKid = {};
    (body.keys || []).forEach(function(k) { if (k.kid) byKid[k.kid] = crypto.createPublicKey({ key: k, format: 'jwk' }); });
    _keys = { at: Date.now(), maxAgeMs: maxAge ? Number(maxAge[1]) * 1000 : 3600000, byKid: byKid };
  }
  var key = _keys.byKid[kid];
  if (!key) throw refusal('GOOGLE_REFUSED', 'Google\'s answer was signed with a key Google does not publish');
  return key;
}

function readHeader(token) {
  try { return JSON.parse(Buffer.from(String(token).split('.')[0], 'base64').toString('utf8')); }
  catch (e) { return null; }
}

/**
 * { code, state } → Google's word on who this is:
 * { subject, email, emailVerified, name, picture }.
 */
async function finish({ code, state }, activationLink) {
  requireReady(activationLink);
  if (!code || !state) throw refusal('BAD_REQUEST', 'code and state are required');

  // Used once, whatever happens next: a state read twice is a replay.
  var raw = await utils.cache.getClient().getdel(stateKey(state));
  var saved = null;
  try { saved = raw ? JSON.parse(raw) : null; } catch (e) { saved = null; }
  if (!saved) throw refusal('SIGN_IN_EXPIRED', 'This sign-in has expired or was already used. Start again.');

  var res;
  try {
    res = await fetch(_endpoints.tokenUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: code,
        client_id: clientId(),
        client_secret: clientSecret(),
        redirect_uri: returnUrl(activationLink),
        grant_type: 'authorization_code',
        code_verifier: saved.verifier
      }).toString(),
      signal: AbortSignal.timeout(CALL_MS)
    });
  } catch (err) {
    throw refusal('GOOGLE_REFUSED', 'Could not reach Google: ' + err.message);
  }
  var body = null;
  try { body = await res.json(); } catch (e) { body = null; }
  if (!res.ok || !body || !body.id_token) {
    throw refusal('GOOGLE_REFUSED', 'Google refused the sign-in' + (body && body.error ? ' (' + body.error + ')' : '') + '. Start again.');
  }

  var header = readHeader(body.id_token);
  if (!header || header.alg !== 'RS256') throw refusal('GOOGLE_REFUSED', 'Google\'s answer is not signed the way Google signs');
  var claims;
  try {
    claims = jwt.verify(body.id_token, await signingKey(header.kid), {
      algorithms: ['RS256'],
      audience: clientId(),
      issuer: _endpoints.issuers,
      clockTolerance: 60
    });
  } catch (err) {
    if (err.code === 'GOOGLE_REFUSED') throw err;
    throw refusal('GOOGLE_REFUSED', 'Google\'s answer did not check out: ' + err.message);
  }
  if (claims.nonce !== saved.nonce) throw refusal('GOOGLE_REFUSED', 'Google\'s answer belongs to another sign-in');
  if (!claims.sub) throw refusal('GOOGLE_REFUSED', 'Google\'s answer names no account');

  return {
    subject: String(claims.sub),
    email: claims.email ? String(claims.email) : null,
    emailVerified: claims.email_verified === true || claims.email_verified === 'true',
    name: claims.name ? String(claims.name) : null,
    picture: claims.picture ? String(claims.picture) : null
  };
}

module.exports = {
  RETURN_PATH: RETURN_PATH,
  returnUrl: returnUrl,
  missing: missing,
  start: start,
  finish: finish,
  useEndpoints: useEndpoints
};
