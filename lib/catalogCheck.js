/**
 * IS EVERY ROUTE IN THE CATALOG? — for an app's own test.
 *
 * The gate refuses a request that matches no `apis` row, or a row no role is
 * mapped to (NOT_IN_CATALOG / NOT_MAPPED). So a route added without its
 * migration row works for nobody — and nobody finds out until a screen stops.
 * This lets an app's test find that first, from the REAL routers and the
 * REAL migrations, never from a hand-kept list:
 *
 *   var check = require('@xeplr/auth').catalogCheck;
 *   check.recordRoutes(require('express'));        // BEFORE any router is built
 *   var app = buildTheApp();
 *   var routes = check.listRoutes(app);            // [{ method, path }]
 *   var catalog = await check.buildCatalog({ connectionName: 'auth', dirs: [...] });
 *   var gaps = check.findGaps({ routes, catalog, publicPaths: ['/public/'] });
 *   // gaps.notInCatalog, gaps.unmapped, gaps.superAdminOnly, gaps.noGroup
 *
 * Express 4 and 5 both: a router's layers keep no path string, so
 * recordRoutes() wraps Router `use()` / `route()` to note the path each layer
 * was mounted with. Routers built before it are invisible — listRoutes()
 * reports their layers under `unknown` rather than skipping them silently.
 */
var { matchApi } = require('./apiMatch');

var SUPER_ADMIN = 'Super Admin';
var METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

function pathsOf(args) {
  var first = args[0];
  var probe = first;
  while (Array.isArray(probe) && probe.length) probe = probe[0];
  if (typeof probe === 'function' || probe === undefined) return ['/'];
  return Array.isArray(first) ? first : [first];
}

/** Wrap Router use()/route() of this express so every layer notes its path. Idempotent. */
function recordRoutes(express) {
  // The object that OWNS use(): express 5's Router() is a function whose
  // prototype is a Router instance, express 4's one whose prototype is proto.
  var proto = Object.getPrototypeOf(express.Router());
  while (proto && !Object.prototype.hasOwnProperty.call(proto, 'use')) proto = Object.getPrototypeOf(proto);
  if (proto.__catalogCheck) return;
  var use = proto.use;
  var route = proto.route;
  proto.use = function() {
    var before = this.stack.length;
    var paths = pathsOf(arguments);
    var out = use.apply(this, arguments);
    for (var i = before; i < this.stack.length; i++) this.stack[i].__paths = paths;
    return out;
  };
  proto.route = function(path) {
    var out = route.apply(this, arguments);
    this.stack[this.stack.length - 1].__paths = Array.isArray(path) ? path : [path];
    return out;
  };
  Object.defineProperty(proto, '__catalogCheck', { value: true });
}

function join(prefix, path) {
  var p = typeof path === 'string' ? path : String(path);
  var joined = (prefix.replace(/\/+$/, '') + '/' + p.replace(/^\/+/, '')).replace(/\/+$/, '');
  return joined || '/';
}

function stackOf(handle) {
  if (!handle) return null;
  if (Array.isArray(handle.stack)) return handle.stack;
  return null;
}

/**
 * Every method + path an app (or router) answers.
 * @param appOrRouter  an express app (4 or 5) or a Router
 * @param [opts.mapPath]  (path) → the path the gate sees, for a router that rewrites req.url
 * @returns { routes: [{ method, path }], unknown: [string] }
 */
function routerOf5(app) {
  try { return app.router; } catch (e) { return null; }
}

function listRoutes(appOrRouter, opts) {
  opts = opts || {};
  var mapPath = opts.mapPath || function(p) { return p; };
  // Express 4 keeps the router in `_router` and THROWS on reading `app.router`
  // ("'app.router' is deprecated!"); Express 5 has `router`. A Router itself has neither.
  var root = appOrRouter._router || routerOf5(appOrRouter) || appOrRouter;
  var routes = [];
  var unknown = [];
  var seen = new Set();
  function walk(stack, prefix) {
    stack.forEach(function(layer) {
      var paths = layer.__paths;
      if (!paths) {
        // A layer we did not see mounted: only interesting if it holds routes.
        if (layer.route || stackOf(layer.handle)) unknown.push(prefix + ' (' + (layer.name || 'layer') + ')');
        return;
      }
      paths.forEach(function(p) {
        var full = join(prefix, p);
        if (layer.route) {
          var methods = Object.keys(layer.route.methods || {}).filter(function(m) { return layer.route.methods[m]; });
          methods.forEach(function(m) {
            var method = m === '_all' ? 'ALL' : m.toUpperCase();
            if (method === 'HEAD' || method === 'OPTIONS') return;
            var path = mapPath(full);
            var key = method + ' ' + path;
            if (seen.has(key)) return;
            seen.add(key);
            routes.push({ method: method, path: path });
          });
          return;
        }
        var inner = stackOf(layer.handle);
        if (inner) walk(inner, full);
      });
    });
  }
  walk(root.stack || [], '');
  return { routes: routes, unknown: unknown };
}

/**
 * The catalog as rows: { name, group, isPublic, scope, roles: [names] }.
 * @param knex  a knex on an auth database
 */
async function loadCatalog(knex) {
  var hasScope = await knex.schema.hasColumn('apis', 'scope');
  var rows = (await knex.raw(
    'SELECT a.name, a."apiGroup" AS "group", a."isPublic" AS "isPublic", ' + (hasScope ? 'a.scope' : 'NULL AS scope') + ', ' +
    '  array_remove(array_agg(r.name), NULL) AS roles ' +
    'FROM apis a ' +
    'LEFT JOIN "apisRolesMapping" m ON m."apiId" = a.id AND m."isActive" IS NOT FALSE ' +
    'LEFT JOIN roles r ON r.id = m."roleId" ' +
    'GROUP BY a.id ORDER BY a.name'
  )).rows;
  return rows.map(function(r) {
    return { name: r.name, group: r.group, isPublic: !!r.isPublic, scope: r.scope || null, roles: r.roles || [] };
  });
}

/**
 * Build the catalog a set of migration directories makes: a temporary
 * database on that connection, every directory applied in order (the auth
 * package's own `migrations/` first unless `dirs` says otherwise), read, dropped.
 * `${VAR}` placeholders read process.env, as on a real install.
 *
 * @param opts.connectionName  a connection already resolved with @xeplr/db resolveConfig()
 * @param [opts.dirs]  extension directories (an app's migrations-auth/, packages' ones)
 */
async function buildCatalog(opts) {
  var path = require('node:path');
  var knexLib = require('knex');
  var db = require('@xeplr/db');
  var cfg = await db.resolveConfig(opts.connectionName);
  var name = 'xeplr_catalog_check_' + process.pid + '_' + Date.now();
  var conn = { host: cfg.host, port: cfg.port, user: cfg.user, password: cfg.password, ssl: cfg.ssl };
  var admin = knexLib({ client: 'pg', connection: Object.assign({}, conn, { database: 'postgres' }), pool: { min: 0, max: 1 } });
  try {
    await admin.raw('CREATE DATABASE ??', [name]);
    try {
      await db.sqlMigrator.up({
        db: name,
        dir: path.join(__dirname, '..', 'migrations'),
        extDir: (opts.dirs || []).join(','),
        connectionName: opts.connectionName
      });
      var knex = knexLib({ client: 'pg', connection: Object.assign({}, conn, { database: name }), pool: { min: 0, max: 1 } });
      try { return await loadCatalog(knex); } finally { await knex.destroy(); }
    } finally {
      await admin.raw('DROP DATABASE IF EXISTS ?? WITH (FORCE)', [name]);
    }
  } finally {
    await admin.destroy();
  }
}

/**
 * What the gate would refuse to everyone who should reach it.
 *
 *   notInCatalog    a route no `apis` row matches — refused to everyone (NOT_IN_CATALOG)
 *   unmapped        matched, but no role mapped — refused to everyone (NOT_MAPPED)
 *   superAdminOnly  matched, mapped to Super Admin alone, and not a system API
 *   noGroup         matched, non-public row without an apiGroup
 *
 * Public paths (the app's createApp `publicPaths`, never sent to the gate)
 * and `isPublic` rows are open by design and not reported.
 *
 * @param opts.routes      from listRoutes()
 * @param opts.catalog     from loadCatalog() / buildCatalog()
 * @param [opts.publicPaths]  prefixes the app's gate skips
 * @param [opts.ignore]    (route) → true for a route this app deliberately leaves out (say why at the call)
 */
function findGaps(opts) {
  var publicPaths = opts.publicPaths || [];
  var byName = new Map();
  (opts.catalog || []).forEach(function(row) { byName.set(row.name, row); });
  var names = Array.from(byName.keys());
  var gaps = { notInCatalog: [], unmapped: [], superAdminOnly: [], noGroup: [] };
  (opts.routes || []).forEach(function(route) {
    if (publicPaths.some(function(p) { return route.path === p || route.path.indexOf(p) === 0; })) return;
    if (opts.ignore && opts.ignore(route)) return;
    var methods = route.method === 'ALL' ? METHODS : [route.method];
    methods.forEach(function(method) {
      var label = method + ' ' + route.path;
      var api = matchApi(names, method, route.path);
      if (!api) { gaps.notInCatalog.push(label); return; }
      var row = byName.get(api);
      if (row.isPublic) return;
      if (!row.group) gaps.noGroup.push(label + '  → ' + api);
      if (!row.roles.length) { gaps.unmapped.push(label + '  → ' + api); return; }
      if (row.scope === 'system') return;
      if (!row.roles.some(function(r) { return r !== SUPER_ADMIN; })) gaps.superAdminOnly.push(label + '  → ' + api + ' (' + (row.group || 'no group') + ')');
    });
  });
  Object.keys(gaps).forEach(function(k) { gaps[k] = Array.from(new Set(gaps[k])).sort(); });
  return gaps;
}

module.exports = { recordRoutes: recordRoutes, listRoutes: listRoutes, loadCatalog: loadCatalog, buildCatalog: buildCatalog, findGaps: findGaps, SUPER_ADMIN: SUPER_ADMIN };
