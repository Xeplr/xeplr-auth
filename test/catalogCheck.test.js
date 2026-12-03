// catalogCheck: the routes an app really answers, against the catalog its
// migrations really build. Real Postgres (a throwaway database, dropped
// again); skipped without one.
var { test } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var os = require('node:os');
var path = require('node:path');
var express = require('express');
var knexLib = require('knex');
var db = require('@xeplr/db');
var check = require('../lib/catalogCheck');

test('lists every method and path, nested routers included; a router built before recording is reported, not skipped', function() {
  var early = express.Router();
  early.get('/hidden', function(req, res) { res.end(); });
  check.recordRoutes(express);
  check.recordRoutes(express); // twice is harmless
  var orders = express.Router();
  orders.get('/', function(req, res) { res.end(); });
  orders.route('/:id').get(function(req, res) { res.end(); }).post(function(req, res) { res.end(); });
  orders.all('/any', function(req, res) { res.end(); });
  var app = express();
  app.use(function(req, res, next) { next(); });
  app.use('/orders', orders);
  app.use(['/a', '/b'], express.Router().get('/x', function(req, res) { res.end(); }));
  app.use('/early', early);
  app.get('/health', function(req, res) { res.end(); });
  var listed = check.listRoutes(app, { mapPath: function(p) { return p.replace('/b/', '/bee/'); } });
  assert.deepEqual(listed.routes.map(function(r) { return r.method + ' ' + r.path; }).sort(), [
    'ALL /orders/any', 'GET /a/x', 'GET /bee/x', 'GET /health', 'GET /orders', 'GET /orders/:id', 'POST /orders/:id'
  ]);
  assert.equal(listed.unknown.length, 1, 'the early router is reported: ' + listed.unknown);
  assert.match(listed.unknown[0], /^\/early /);
});

test('findGaps: no row, no role, Super Admin alone, no group; public paths, public rows and system rows are fine', function() {
  var catalog = [
    { name: 'GET /orders', group: 'orders:view', isPublic: false, scope: null, roles: ['Super Admin', 'Viewer'] },
    { name: 'POST /orders/:id', group: 'orders:edit', isPublic: false, scope: null, roles: ['Super Admin'] },
    { name: 'GET /orders/:id', group: '', isPublic: false, scope: null, roles: ['Viewer'] },
    { name: '/orders/any', group: 'orders:edit', isPublic: false, scope: null, roles: [] },
    { name: 'GET /open', group: '', isPublic: true, scope: null, roles: [] },
    { name: 'GET /system', group: 'sys:edit', isPublic: false, scope: 'system', roles: ['Super Admin'] }
  ];
  var routes = ['GET /orders', 'POST /orders/:id', 'GET /orders/:id', 'ALL /orders/any', 'GET /open', 'GET /system',
    'GET /public/file', 'GET /missing', 'GET /skipped'].map(function(s) { var p = s.split(' '); return { method: p[0], path: p[1] }; });
  var gaps = check.findGaps({ routes: routes, catalog: catalog, publicPaths: ['/public/'], ignore: function(r) { return r.path === '/skipped'; } });
  assert.deepEqual(gaps.notInCatalog, ['GET /missing']);
  assert.equal(gaps.unmapped.length, 5, 'ALL is checked for every method');
  assert.deepEqual(gaps.superAdminOnly, ['POST /orders/:id  → POST /orders/:id (orders:edit)']);
  assert.deepEqual(gaps.noGroup, ['GET /orders/:id  → GET /orders/:id']);
});

test('buildCatalog: this package\'s migrations, then the app\'s, in a database that is gone afterwards', async function(t) {
  var probe = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await probe.raw('SELECT 1'); } catch (err) { await probe.destroy(); return t.skip('no Postgres available (' + err.message + ')'); }
  var before = (await probe.raw("SELECT count(*)::int AS n FROM pg_database WHERE datname LIKE 'xeplr_catalog_check_%'")).rows[0].n;
  var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'catalog-check-'));
  fs.writeFileSync(path.join(dir, '0001_check_orders.sql'),
    "INSERT INTO \"apis\" (id, name, \"apiGroup\", \"isPublic\", \"isActive\", \"mtId1\") VALUES ('o1', 'GET /orders', 'orders:view', false, true, '*');\n" +
    "INSERT INTO \"apisRolesMapping\" (id, \"roleId\", \"apiId\", \"isActive\", \"mtId1\") SELECT 'm1', r.id, 'o1', true, '*' FROM roles r WHERE r.name = 'Viewer';\n");
  process.env.AUTH_SUPER_ADMIN_EMAIL = process.env.AUTH_SUPER_ADMIN_EMAIL || 'sa@catalog.check';
  process.env.AUTH_SUPER_ADMIN_PASSWORD = process.env.AUTH_SUPER_ADMIN_PASSWORD || 'catalogcheck1';
  try {
    await db.resolveConfig('catalogchecktest', { host: process.env.PGHOST || 'localhost', port: Number(process.env.PGPORT) || 5432, user: process.env.PGUSER || os.userInfo().username, password: process.env.PGPASSWORD || '' });
    var catalog = await check.buildCatalog({ connectionName: 'catalogchecktest', dirs: [dir] });
    var orders = catalog.find(function(r) { return r.name === 'GET /orders'; });
    assert.deepEqual(orders, { name: 'GET /orders', group: 'orders:view', isPublic: false, scope: 'company', roles: ['Viewer'] });
    assert.ok(catalog.find(function(r) { return r.name === 'GET /auth/api/admin/menu-items' && r.scope === 'system'; }), 'auth\'s own rows come first');
    var after = (await probe.raw("SELECT count(*)::int AS n FROM pg_database WHERE datname LIKE 'xeplr_catalog_check_%'")).rows[0].n;
    assert.equal(after, before, 'the throwaway database is dropped');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    await probe.destroy();
  }
});

test('listRoutes reads an Express 4 app too (whose app.router getter throws)', function() {
  var express4 = require('express4');
  var check = require('../lib/catalogCheck');
  check.recordRoutes(express4);
  var app = express4();
  var r = express4.Router();
  r.get('/runs/:id', function() {});
  app.use('/jobs', r);
  app.post('/save', function() {});
  var listed = check.listRoutes(app).routes.map(function(x) { return x.method.toUpperCase() + ' ' + x.path; }).sort();
  assert.deepEqual(listed, ['GET /jobs/runs/:id', 'POST /save']);
});
