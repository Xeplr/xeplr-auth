var approval = require('./approval');
const { verifyToken } = require('./authHelper');
const accessService = require('./accessService');
const { getApiRule, userApiState } = accessService;
const licence = require('./licence');
const { tenantsOfRequest } = require('./mtMembershipMiddleware');
const { tenantOf } = require('./tenant');

/** The 403 for a state that is not 'enabled'. Anything unknown is HIDDEN: refused. */
function refuse(res, state) {
  if (state === 'awaiting' || state === 'declined') {
    var r = approval.refusalFor(state);
    return res.status(r.status).json(r.body);
  }
  if (state === 'unlicensed') return res.status(403).json({ error: 'This is not part of your licence', code: 'UNLICENSED' });
  if (state === 'disabled') return res.status(403).json({ error: 'This is disabled for you', code: 'DISABLED' });
  if (state === 'not_in_catalog') return res.status(403).json({ error: 'This route is not in the access catalog', code: 'NOT_IN_CATALOG' });
  if (state === 'not_mapped') return res.status(403).json({ error: 'No role may use this route yet', code: 'NOT_MAPPED' });
  return res.status(403).json({ error: 'Access denied', code: 'HIDDEN' });
}

/**
 * Access-aware middleware.
 * Uses Redis-cached API rules: isPublic → unmapped → the user's state.
 * Only 'enabled' goes through; 'disabled', 'hidden' and 'unlicensed' are
 * refused, each with its own code so a UI can tell them apart.
 *
 * Usage:
 *   app.use('/api', accessMiddleware());
 *
 * Options:
 *   apiNameResolver(req) - function that returns the API name to check.
 *                          Defaults to req.baseUrl + req.path (e.g. "/api/orders")
 */
function accessMiddleware(options = {}) {
  const resolveApiName = options.apiNameResolver || ((req) => {
    return (req.baseUrl + req.path).replace(/\/+$/, '') || '/';
  });

  return async function(req, res, next) {
    const apiName = resolveApiName(req);

    // Single cached lookup for API rule (public flag + role IDs)
    const rule = await getApiRule(apiName);

    // Not in DB, or marked public, or no role mappings = open — unless the
    // row belongs to a sold module, which needs a user to check the licence of.
    var open = !rule.exists || rule.isPublic || rule.unmapped;
    const authHeader = req.headers.authorization;
    // AUTH_ROUTES=closed: no row, or a row no role is mapped to, is refused.
    var gap = accessService.gapOf(rule);
    if (gap) {
      var gapAnswer = accessService.gapState(gap, apiName);
      if (gapAnswer !== 'enabled') return refuse(res, gapAnswer);
    }
    if (open && (!rule.exists || rule.licenseModule === licence.CORE || !rule.licenseModule)) {
      // Open to everyone — but not to a sign-up waiting for approval
      // (lib/approval.js), whose token is read for this alone.
      var waiting = await heldOfHeader(authHeader);
      if (waiting && !approval.isSelfRequest(req.method, req.baseUrl + req.path)) return refuse(res, waiting);
      return next();
    }

    // From here, auth is required
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'No token provided' });
    }

    const token = authHeader.split(' ')[1];
    let decoded;
    try {
      decoded = verifyToken(token);
    } catch (err) {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }

    req.user = decoded;

    // The user's state for this API (also cached) — in the company/workspace
    // the request names, where their membership may give them a role.
    var tenants = tenantsOfRequest(req);
    if (tenants === false) return res.status(400).json({ error: 'x-verify-tenant must be { "l1": "<id>", … }', code: 'BAD_TENANT' });
    var held = await approval.heldState(decoded.id);
    if (held && !approval.isSelfRequest(req.method, req.baseUrl + req.path)) return refuse(res, held);
    var state = await userApiState(decoded.id, apiName, tenants);
    if (state === 'enabled') return next();
    refuse(res, state);
  };
}

/**
 * The access check for auth's OWN routes, in-process. The same answer the
 * other apps get from GET /verify: the catalog row this request matches
 * (method, path, :params), then the user's state for it. Mount after the
 * token check, so req.user is set.
 *
 * Refuses on error: "cannot tell" is never "allowed".
 */
/** { l1: <company> } from AUTH_TENANT_HEADER, or null (single-tenant, unset, or not sent). */
function companyTenants(req) {
  var t;
  try { t = tenantOf(req); } catch (e) { return null; }
  return t.multiTenant && t.companyId ? { l1: t.companyId } : null;
}

function accessGate() {
  return async function(req, res, next) {
    var path = (req.baseUrl || '') + (req.path || '');
    var tenants = tenantsOfRequest(req);
    if (tenants === false) return res.status(400).json({ error: 'x-verify-tenant must be { "l1": "<id>", … }', code: 'BAD_TENANT' });
    // Neither x-verify-tenant nor this process's MT headers name one: the
    // company the app names in AUTH_TENANT_HEADER (BI: x-company-id), which
    // every request from its UI carries. Then a role held IN that company
    // counts here too — a company's admin reaches the Admin pages — and the
    // admin routes act in that same company (adminRouter.js reachOf).
    if (!tenants) tenants = companyTenants(req);
    var answer;
    try {
      answer = await accessService.requestApiState(req.user && req.user.id, req.method, path, tenants);
    } catch (err) {
      if (req.log) req.log.error('access check failed: ' + err.message);
      return res.status(503).json({ error: 'Access rules are unavailable; try again shortly' });
    }
    if (answer.state === 'enabled') return next();
    refuse(res, answer.state);
  };
}

/** The held approval state of the bearer of this Authorization header, or null (none, unreadable, or in). */
async function heldOfHeader(authHeader) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  try { return await approval.heldState(verifyToken(authHeader.split(' ')[1]).id); } catch (err) { return null; }
}

/**
 * Simple role-check middleware (no DB lookup, uses roles from JWT or req.user).
 * Use after authMiddleware.
 *
 * Usage:
 *   app.use('/admin', authMiddleware, requireRole('admin'));
 */
function requireRole(...roles) {
  return function(req, res, next) {
    if (!req.user || !req.user.roles) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const userRoles = Array.isArray(req.user.roles) ? req.user.roles : [];
    const hasRole = roles.some(r => userRoles.includes(r));

    if (!hasRole) {
      return res.status(403).json({ error: 'Access denied' });
    }

    next();
  };
}

module.exports = { accessMiddleware, accessGate, requireRole };
