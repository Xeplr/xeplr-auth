var express = require('express');
var sso = require('./sso');

// THE COMPANY'S SYSTEM — /auth/api/sso/* (lib/sso.js says what each does).
//
// Every route here takes the company key in x-xeplr-sso-key and acts
// in that key's company only; no person's token is used or accepted. Each
// call is recorded (ssoCalls): which key, which operation, which person, the
// answer. POST /sso/redeem — the browser's, the ticket → tokens — is in
// authRouter with the other ways in, so its refusals answer as theirs do.

// The install is missing a setting (e.g. AUTH_REGISTER_ROLES): the server's
// to fix, said by name — as sign-up says it.
var NOT_READY = ['REGISTER_ROLES_NOT_SET', 'REGISTER_ROLES_UNKNOWN', 'REGISTER_ROLES_SYSTEM'];

function statusOf(err) {
  if (err.status) return err.status;
  if (err.code === 'NOT_FOUND') return 404;
  if (NOT_READY.indexOf(err.code) !== -1) return 503;
  if (err.code === 'BAD_REQUEST') return 400;
  if (err.code === 'SIGN_IN_EXPIRED') return 401;
  return 500;
}

function createSsoRouter() {
  var router = express.Router();

  // Key → req.sso; the call recorded once it is answered.
  function withKey(operation, run) {
    return async function(req, res) {
      var call = { operation: operation, externalId: req.params.externalId || (req.body && req.body.externalId) || null };
      res.on('finish', function() {
        if (!req.sso) return;   // no valid key: nothing of a company's to record
        sso.recordCall({ keyId: req.sso.keyId, companyId: req.sso.companyId, operation: operation,
          externalId: call.externalId ? String(call.externalId).slice(0, 255) : null, userId: call.userId || null,
          status: res.statusCode, code: call.code || null });
      });
      try {
        req.sso = await sso.readKey(req);
        sso.readyOrRefuse(req.sso);
        var body = await sso.mapRequest(req.sso, operation, Object.assign({}, req.body || {}, req.params));
        if (body.externalId !== undefined) call.externalId = body.externalId;
        var result = await run(req.sso, body, req);
        result = await sso.afterStep(req.sso, operation, result, body);
        if (result && result.user && result.user.id) call.userId = result.user.id;
        else if (result && result.userId) call.userId = result.userId;
        res.status(result && result.created ? 201 : 200).json(result);
      } catch (err) {
        var status = statusOf(err);
        call.code = err.code || 'ERROR';
        if (status === 500) {
          if (req.log) req.log.error('sso ' + operation + ': ' + err.message, { stack: err.stack });
          return res.status(500).json({ error: 'Something went wrong', code: 'ERROR' });
        }
        res.status(status).json({ error: err.message, code: err.code });
      }
    };
  }

  router.post('/users', withKey('register', function(ctx, body) { return sso.register(ctx, body); }));
  router.get('/users/:externalId', withKey('get-user', function(ctx, body) { return sso.getUser(ctx, body.externalId); }));
  router.post('/users/:externalId/roles', withKey('give-role', function(ctx, body) { return sso.giveRole(ctx, body.externalId, body); }));
  router.delete('/users/:externalId/roles/:role', withKey('take-role', function(ctx, body, req) {
    return sso.takeRole(ctx, body.externalId, body.role, Object.assign({}, req.query, body));
  }));
  router.post('/users/:externalId/sign-out', withKey('sign-out', function(ctx, body) { return sso.signOutEverywhere(ctx, body.externalId); }));
  router.delete('/users/:externalId', withKey('remove', function(ctx, body) { return sso.remove(ctx, body.externalId); }));
  router.get('/roles', withKey('roles', function(ctx) { return sso.roles(ctx); }));
  router.post('/sign-in', withKey('sign-in', function(ctx, body) { return sso.signIn(ctx, body); }));

  // The company's own calls, added by its code (sso.provider routes). The key
  // says which company, so which code: nothing in the path names a client.
  // A sub-router reading req.path: the same on Express 4 and 5 (whose
  // wildcards are written differently).
  var own = express.Router();
  own.use(function(req, res, next) {
    var method = req.method.toLowerCase();
    if (['get', 'post', 'put', 'delete'].indexOf(method) === -1) return next();
    var path = req.path;
    return withKey('own ' + req.method + ' ' + path.slice(0, 38), function(ctx, body) {
      var route = sso.ownRoute(ctx, method, path);
      if (!route) {
        var e = new Error('This company has no call ' + req.method + ' ' + path);
        e.code = 'NOT_FOUND';
        throw e;
      }
      return sso.runOwnRoute(ctx, route, Object.assign({}, req.query, body), req);
    })(req, res);
  });
  router.use('/own', own);

  return router;
}

module.exports = createSsoRouter;
