// POST /auth/api/catalog/register on real Postgres (auth's own migrations) and
// the real Redis: an app registers what it serves at startup. Only a catalog
// token gets in, the catalog is checked whole, missing rows are added mapped to
// Super Admin only, existing rows are never touched, processes starting
// together write each row once, and the gate then answers from the new rows.
// Skipped, saying so, without Postgres or Redis, like the other suites.
process.env.REDIS_PREFIX = process.env.REDIS_PREFIX || 'xeplr-auth-test-catalog:';
process.env.AUTH_JWT_SECRET = process.env.AUTH_JWT_SECRET || 'test-secret-for-catalog-register';
var { test, before, after } = require('node:test');
var assert = require('node:assert/strict');
var fs = require('node:fs');
var path = require('node:path');
var http = require('node:http');
var express = require('express');
var knexLib = require('knex');
var { cache } = require('@xeplr/utils');
var { BaseModel } = require('@xeplr/db');

var { checkCatalog } = require('../lib/catalogRegister');
var { createCatalogToken, createInternalToken } = require('../lib/internalToken');
var authMiddleware = require('../lib/authMiddleware');
var accessService = require('../lib/accessService');

var DB = 'xeplr_auth_catalog_' + process.pid;
var admin, knex, server, base, skip = null;
var SA_USER = 'u00000000000000000000sa01';
var VIEWER_USER = 'u00000000000000000000vw01';

var JOBS = {
  source: '@xeplr/jobs',
  groups: ['jobs:view', 'jobs:run'],
  routes: [
    { method: 'GET', path: '/jobs/runs/:id', group: 'jobs:view' },
    { method: 'post', path: '/jobs/trigger/', group: 'jobs:run' },
    { method: 'GET', path: '/jobs/health', public: true }
  ],
  menus: [{ name: 'Jobs', group: 'jobs:view' }]
};

before(async function() {
  try {
    await Promise.race([cache.getClient().ping(), new Promise(function(_, no) { setTimeout(function() { no(new Error('no answer in 2 s')); }, 2000); })]);
  } catch (err) { skip = 'no Redis available (' + err.message + ')'; return; }
  admin = knexLib({ client: 'pg', connection: { database: 'postgres' } });
  try { await admin.raw('SELECT 1'); } catch (err) { skip = 'no Postgres available (' + err.message + ')'; return; }
  await admin.raw('DROP DATABASE IF EXISTS ??', [DB]);
  await admin.raw('CREATE DATABASE ??', [DB]);
  knex = knexLib({ client: 'pg', connection: { database: DB }, pool: { min: 0, max: 6 } });
  for (var f of ['0001_extensions.sql', '0002_users.sql', '0003_catalog_tables.sql', '0004_role_mappings.sql',
                 '0007_license_module.sql', '0009_menu_labels.sql', '0010_system_scope.sql', '0013_mapping_state.sql',
                 '0017_catalog_register.sql']) {
    await knex.raw(fs.readFileSync(path.join(__dirname, '..', 'migrations', f), 'utf8'));
  }
  BaseModel.knex(knex);
  await knex('roles').insert([{ id: 'rsa', name: 'Super Admin', isActive: true }, { id: 'rvw', name: 'Viewer', isActive: true }]);
  await knex('users').insert([{ id: SA_USER, email: 'sa@x.com', isActive: true }, { id: VIEWER_USER, email: 'vw@x.com', isActive: true }]);
  await knex('userRolesMapping').insert([
    { id: 'm1', userId: SA_USER, roleId: 'rsa', isActive: true },
    { id: 'm2', userId: VIEWER_USER, roleId: 'rvw', isActive: true }
  ]);
  await accessService.clearAllAccess();

  var app = express();
  app.use('/auth/api', require('../lib/authRouter')());
  server = http.createServer(app).listen(0);
  base = 'http://127.0.0.1:' + server.address().port + '/auth/api/catalog/register';
});

after(async function() {
  if (server) server.close();
  if (knex) await knex.destroy();
  if (admin) { await admin.raw('DROP DATABASE IF EXISTS ??', [DB]).catch(function() {}); await admin.destroy(); }
  try { await accessService.clearAllAccess(); cache.getClient().disconnect(); } catch (e) { /* gone */ }
});

function needsBoth(fn) { return async function(t) { if (skip) return t.skip(skip); return fn(t); }; }

async function send(body, token) {
  var res = await fetch(base, {
    method: 'POST',
    headers: Object.assign({ 'content-type': 'application/json' }, token ? { authorization: 'Bearer ' + token } : {}),
    body: JSON.stringify(body)
  });
  return { status: res.status, body: await res.json() };
}

async function rows(table, like) {
  return knex(table).where('name', 'like', like).orderBy('name').select('id', 'name', table === 'apis' ? 'apiGroup' : 'menuGroup', 'isPublic');
}

test('a catalog is checked whole: source, groups, methods, paths, no route without a group', function() {
  var ok = checkCatalog(JOBS);
  assert.deepEqual(ok.routes, [
    { name: 'GET /jobs/runs/:id', group: 'jobs:view', isPublic: false },
    { name: 'POST /jobs/trigger', group: 'jobs:run', isPublic: false },
    { name: 'GET /jobs/health', group: '', isPublic: true }
  ], 'method upper case, trailing slash dropped, public without a group');
  function refused(change, words) {
    assert.throws(function() { checkCatalog(Object.assign({}, JOBS, change)); },
      function(err) { assert.equal(err.code, 'CATALOG_INVALID'); assert.match(err.message, words); return true; });
  }
  refused({ source: '' }, /which package/);
  refused({ groups: ['Jobs View'] }, /not a group/);
  refused({ routes: [{ method: 'GET', path: '/x' }] }, /no group, and is not public/);
  refused({ routes: [{ method: 'GET', path: '/x', group: 'jobs:edit' }] }, /not in groups/);
  refused({ routes: [{ method: 'FETCH', path: '/x', group: 'jobs:view' }] }, /not a method/);
  refused({ routes: [{ method: 'GET', path: 'x', group: 'jobs:view' }] }, /starts with \//);
  refused({ routes: [{ method: 'GET', path: '/x', group: 'jobs:view' }, { method: 'get', path: '/x/', group: 'jobs:view' }] }, /listed twice/);
  refused({ menus: [{ name: 'Jobs' }] }, /menu "Jobs" has no group/);
});

test('only a catalog token gets in: none, a user\'s internal token and an unknown one are refused', needsBoth(async function() {
  assert.equal((await send(JOBS)).status, 401);
  var userToken = await createInternalToken({ id: SA_USER, roles: ['Super Admin'] });
  var r = await send(JOBS, userToken);
  assert.equal(r.status, 401);
  assert.equal(r.body.code, 'NOT_A_CATALOG_TOKEN', 'not even a Super Admin\'s token');
  assert.equal((await send(JOBS, 'xit_' + 'a'.repeat(43))).status, 401);
  assert.equal((await rows('apis', '% /jobs/%')).length, 0, 'nothing written');
}));

test('a catalog token opens nothing else: the ordinary auth check refuses it', needsBoth(async function() {
  var token = await createCatalogToken('test-app');
  var answer = await new Promise(function(resolve) {
    var req = { headers: { authorization: 'Bearer ' + token } };
    var res = { status: function(code) { return { json: function() { resolve(code); } }; }, setHeader: function() {} };
    authMiddleware(req, res, function() { resolve('next'); });
  });
  assert.equal(answer, 401);
}));

test('a wrong catalog is refused whole, naming what is wrong', needsBoth(async function() {
  var r = await send(Object.assign({}, JOBS, { routes: JOBS.routes.concat([{ method: 'GET', path: '/jobs/x', group: 'jobs:nope' }]) }), await createCatalogToken('test-app'));
  assert.equal(r.status, 400);
  assert.equal(r.body.code, 'CATALOG_INVALID');
  assert.match(r.body.error, /jobs:nope/);
  assert.equal((await rows('apis', '% /jobs/%')).length, 0, 'not even the good routes');
}));

test('missing rows of a group nobody holds are added, mapped to Super Admin only; public rows to no one', needsBoth(async function() {
  var r = await send(JOBS, await createCatalogToken('test-app'));
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { source: '@xeplr/jobs',
    added: { routes: ['GET /jobs/runs/:id', 'POST /jobs/trigger', 'GET /jobs/health'], menus: ['Jobs'] }, kept: 0 });

  var apis = await rows('apis', '% /jobs/%');
  assert.deepEqual(apis.map(function(a) { return [a.name, a.apiGroup, a.isPublic]; }), [
    ['GET /jobs/health', '', true], ['GET /jobs/runs/:id', 'jobs:view', false], ['POST /jobs/trigger', 'jobs:run', false]
  ]);
  var mapped = await knex('apisRolesMapping as m').join('apis as a', 'a.id', 'm.apiId').join('roles as r', 'r.id', 'm.roleId')
    .where('a.name', 'like', '% /jobs/%').orderBy('a.name').select('a.name', 'r.name as role');
  assert.deepEqual(mapped.map(function(m) { return m.name + ' → ' + m.role; }),
    ['GET /jobs/runs/:id → Super Admin', 'POST /jobs/trigger → Super Admin']);
  var menuMap = await knex('menuRolesMapping as m').join('menus as n', 'n.id', 'm.menuId').where('n.name', 'Jobs').select('m.roleId');
  assert.deepEqual(menuMap.map(function(m) { return m.roleId; }), ['rsa']);
}));

test('the gate answers from them at once: Super Admin may, a Viewer may not, until the app grants it', needsBoth(async function() {
  assert.deepEqual(await accessService.requestApiState(SA_USER, 'GET', '/jobs/runs/12'), { api: 'GET /jobs/runs/:id', state: 'enabled' });
  assert.deepEqual(await accessService.requestApiState(VIEWER_USER, 'GET', '/jobs/runs/12'), { api: 'GET /jobs/runs/:id', state: 'hidden' });
  assert.equal((await accessService.requestApiState(VIEWER_USER, 'GET', '/jobs/health')).state, 'enabled', 'public');

  // The app grants jobs:view to Viewer (its migration, or the access screen).
  var api = await knex('apis').where({ name: 'GET /jobs/runs/:id' }).first('id');
  await knex('apisRolesMapping').insert({ id: 'grant1', roleId: 'rvw', apiId: api.id, isActive: true, mtId1: '*' });
  await accessService.clearAllAccess();
  assert.equal((await accessService.requestApiState(VIEWER_USER, 'GET', '/jobs/runs/12')).state, 'enabled');
}));

test('registering again changes nothing: an admin\'s group and grants stay', needsBoth(async function() {
  await knex('apis').where({ name: 'POST /jobs/trigger' }).update({ apiGroup: 'jobs:admin-only' });
  var before = await rows('apis', '% /jobs/%');
  var r = await send(JOBS, await createCatalogToken('test-app'));
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.added, { routes: [], menus: [] });
  assert.equal(r.body.kept, 4);
  assert.deepEqual(await rows('apis', '% /jobs/%'), before, 'same rows, same ids, the admin\'s group kept');
  assert.ok(await knex('apisRolesMapping').where({ id: 'grant1' }).first(), 'the Viewer grant kept');
}));

test('processes starting together write each row once', needsBoth(async function() {
  var many = { source: '@xeplr/workflow-api', groups: ['workflows:view'],
    routes: Array.from({ length: 40 }, function(_, i) { return { method: 'GET', path: '/workflow/item' + i, group: 'workflows:view' }; }) };
  var answers = await Promise.all([1, 2, 3, 4, 5].map(async function() { return send(many, await createCatalogToken('test-app')); }));
  answers.forEach(function(a) { assert.equal(a.status, 200); });
  var added = answers.reduce(function(n, a) { return n + a.body.added.routes.length; }, 0);
  assert.equal(added, 40, 'all forty added, by whichever process came first');
  var counts = await knex('apis').where('name', 'like', 'GET /workflow/item%').groupBy('name').count('* as n').select('name');
  assert.equal(counts.length, 40);
  assert.ok(counts.every(function(c) { return Number(c.n) === 1; }), 'no name twice');
  var maps = await knex('apisRolesMapping as m').join('apis as a', 'a.id', 'm.apiId').where('a.name', 'like', 'GET /workflow/item%').count('* as n').first();
  assert.equal(Number(maps.n), 40, 'one Super Admin mapping each');
}));

test('a new row goes to the roles that already hold its group: state and company kept, plus Super Admin', needsBoth(async function() {
  // The app granted "List reports" (group reports:view) to Viewer in company c1
  // (disabled) and to Viewer everywhere (enabled) — the way label rows are granted today.
  await knex('roles').insert({ id: 'rcr', name: 'Creator', isActive: true });
  await knex('apis').insert({ id: 'alabel', name: 'List reports', apiGroup: 'reports:view', isActive: true, mtId1: '*' });
  await knex('apisRolesMapping').insert([
    { id: 'g1', roleId: 'rvw', apiId: 'alabel', isActive: true, mtId1: '*', state: 'enabled' },
    { id: 'g2', roleId: 'rcr', apiId: 'alabel', isActive: true, mtId1: 'c1', state: 'disabled' },
    { id: 'g3', roleId: 'rcr', apiId: 'alabel', isActive: false, mtId1: 'c2', state: 'enabled' }
  ]);
  var r = await send({ source: 'reports', groups: ['reports:view'],
    routes: [{ method: 'GET', path: '/reports/:id', group: 'reports:view' }] }, await createCatalogToken('test-app'));
  assert.equal(r.status, 200);
  var got = await knex('apisRolesMapping as m').join('apis as a', 'a.id', 'm.apiId').where('a.name', 'GET /reports/:id')
    .orderBy(['m.roleId', 'm.mtId1']).select('m.roleId', 'm.mtId1', 'm.state');
  assert.deepEqual(got.map(function(m) { return m.roleId + '@' + m.mtId1 + ':' + m.state; }),
    ['rcr@c1:disabled', 'rsa@*:enabled', 'rvw@*:enabled'], 'an inactive grant is not copied');
  await accessService.clearAllAccess();
  assert.equal((await accessService.requestApiState(VIEWER_USER, 'GET', '/reports/9')).state, 'enabled', 'the Viewer keeps working');
}));

test('a group that is Super Admin only by design (system scope) keeps its new rows that way', needsBoth(async function() {
  await knex('apis').insert({ id: 'asys', name: 'Edit roles', apiGroup: 'roles:edit', scope: 'system', isActive: true, mtId1: '*' });
  await send({ source: 'roles', groups: ['roles:edit'], routes: [{ method: 'POST', path: '/roles/save', group: 'roles:edit' }] },
    await createCatalogToken('test-app'));
  assert.equal((await knex('apis').where({ name: 'POST /roles/save' }).first('scope')).scope, 'system');
}));

test('a route naming its label row gets exactly that row\'s roles; one group may be granted unevenly', needsBoth(async function() {
  // workflows:run: a Viewer may take an inbox task but not start a run.
  await knex('apis').insert([
    { id: 'ltake', name: 'Take task', apiGroup: 'workflows:run', isActive: true, mtId1: '*' },
    { id: 'lstart', name: 'Start workflow run', apiGroup: 'workflows:run', isActive: true, mtId1: '*' }
  ]);
  await knex('apisRolesMapping').insert([
    { id: 'w1', roleId: 'rvw', apiId: 'ltake', isActive: true, mtId1: '*', state: 'enabled' },
    { id: 'w2', roleId: 'rsa', apiId: 'lstart', isActive: true, mtId1: '*', state: 'enabled' }
  ]);
  var r = await send({ source: 'wf', groups: ['workflows:run'], routes: [
    { method: 'POST', path: '/wf/tasks/:id/claim', group: 'workflows:run', label: 'Take task' },
    { method: 'POST', path: '/wf/runs/start', group: 'workflows:run', label: 'Start workflow run' },
    { method: 'POST', path: '/wf/runs/other', group: 'workflows:run', label: 'No such row' },
    { method: 'POST', path: '/wf/runs/none', group: 'workflows:run' }
  ] }, await createCatalogToken('test-app'));
  assert.equal(r.status, 200);
  async function roles(name) {
    return (await knex('apisRolesMapping as m').join('apis as a', 'a.id', 'm.apiId').where('a.name', name).orderBy('m.roleId').select('m.roleId'))
      .map(function(m) { return m.roleId; });
  }
  assert.deepEqual(await roles('POST /wf/tasks/:id/claim'), ['rsa', 'rvw'], 'the label row\'s roles');
  assert.deepEqual(await roles('POST /wf/runs/start'), ['rsa'], 'not the Viewer: that label row is not theirs');
  assert.deepEqual(await roles('POST /wf/runs/other'), ['rsa', 'rvw'], 'an unknown label: the group\'s holders');
  assert.deepEqual(await roles('POST /wf/runs/none'), ['rsa', 'rvw'], 'no label: the group\'s holders');
}));

test('a label is checked: empty or too long is refused', function() {
  assert.throws(function() { checkCatalog({ source: 's', groups: ['a:b'], routes: [{ method: 'GET', path: '/x', group: 'a:b', label: '  ' }] }); }, /label that is empty/);
  assert.equal(checkCatalog({ source: 's', groups: ['a:b'], routes: [{ method: 'GET', path: '/x', group: 'a:b', label: ' Take task ' }] }).routes[0].label, 'Take task');
});

test('a group may have more than two parts; one part or an empty part is refused', function() {
  var cat = function(g) { return { source: 's', groups: [g], routes: [{ method: 'GET', path: '/x', group: g }] }; };
  assert.deepEqual(checkCatalog(cat('configuration:access:view')).groups, ['configuration:access:view']);
  assert.throws(function() { checkCatalog(cat('jobs')); }, /is not a group/);
  assert.throws(function() { checkCatalog(cat('jobs::view')); }, /is not a group/);
  assert.throws(function() { checkCatalog(cat('jobs:view:')); }, /is not a group/);
});
