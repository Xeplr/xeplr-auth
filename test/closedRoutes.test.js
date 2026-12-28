// AUTH_ROUTES: open (default) lets a route with no catalog row or no role
// through; report lets it through and logs it once; closed refuses it.
var { test, beforeEach, afterEach } = require('node:test');
var assert = require('node:assert/strict');
var http = require('node:http');
var express = require('express');

var utils = require('@xeplr/utils');
var approval = require('../lib/approval');
var Api = require('../models/Api');
var User = require('../models/User');

// The catalog: GET /logs mapped to role r1, GET /bare with no role, GET /pub public.
var ROWS = {
  'GET /logs': { name: 'GET /logs', isPublic: false, roles: [{ id: 'r1', state: 'enabled' }] },
  'GET /bare': { name: 'GET /bare', isPublic: false, roles: [] },
  'GET /pub': { name: 'GET /pub', isPublic: true, roles: [] }
};
utils.cache.get = async function() { return null; };
utils.cache.set = async function() {};
approval.heldState = async function() { return null; };
Api.query = function() {
  return {
    select: async function() { return Object.keys(ROWS).map(function(n) { return { name: n }; }); },
    findOne: function(where) { return { withGraphFetched: async function() { return ROWS[where.name] || undefined; } }; }
  };
};
User.query = function() { return { findById: function() { return { withGraphFetched: async function() { return { roles: [{ id: 'r1' }] }; } }; } }; };

var service = require('../lib/accessService');
var saved;
beforeEach(function() { saved = process.env.AUTH_ROUTES; });
afterEach(function() { if (saved === undefined) delete process.env.AUTH_ROUTES; else process.env.AUTH_ROUTES = saved; });

test('AUTH_ROUTES: open by default, report and closed by name, any case; a typo throws naming it', function() {
  delete process.env.AUTH_ROUTES;
  assert.equal(service.routesMode(), 'open');
  process.env.AUTH_ROUTES = ' Closed ';
  assert.equal(service.routesMode(), 'closed');
  process.env.AUTH_ROUTES = 'report';
  assert.equal(service.routesMode(), 'report');
  process.env.AUTH_ROUTES = 'shut';
  assert.throws(function() { service.routesMode(); }, function(e) { return e.code === 'AUTH_SETTING_INVALID' && /AUTH_ROUTES/.test(e.message); });
});

test('a gap: no row is not_in_catalog; a row no role may use is not_mapped; public and mapped rows are none', function() {
  assert.equal(service.gapOf({ exists: false }), 'not_in_catalog');
  assert.equal(service.gapOf({ exists: true, isPublic: false, unmapped: true }), 'not_mapped');
  assert.equal(service.gapOf({ exists: true, isPublic: true, unmapped: true }), null);
  assert.equal(service.gapOf({ exists: true, isPublic: false, unmapped: false }), null);
});

test('open lets both gaps through; closed refuses them; a mapped row still answers by role', async function() {
  delete process.env.AUTH_ROUTES;
  assert.equal((await service.requestApiState('u1', 'GET', '/nowhere')).state, 'enabled');
  assert.equal((await service.requestApiState('u1', 'GET', '/bare')).state, 'enabled');

  process.env.AUTH_ROUTES = 'closed';
  assert.deepEqual(await service.requestApiState('u1', 'GET', '/nowhere'), { api: null, state: 'not_in_catalog' });
  assert.deepEqual(await service.requestApiState('u1', 'GET', '/bare'), { api: 'GET /bare', state: 'not_mapped' });
  assert.equal((await service.requestApiState('u1', 'GET', '/pub')).state, 'enabled', 'public stays open');
  assert.equal((await service.requestApiState('u1', 'GET', '/logs')).state, 'enabled', 'mapped to a role the user holds');
});

test('report lets gaps through and logs each once, naming what closed would refuse', async function() {
  process.env.AUTH_ROUTES = 'report';
  var lines = [];
  var warn = console.warn;
  console.warn = function(l) { lines.push(l); };
  try {
    assert.equal((await service.requestApiState('u1', 'GET', '/report-me')).state, 'enabled');
    assert.equal((await service.requestApiState('u1', 'GET', '/report-me')).state, 'enabled');
    assert.equal((await service.requestApiState('u1', 'GET', '/bare')).state, 'enabled');
  } finally { console.warn = warn; }
  assert.equal(lines.filter(function(l) { return /GET \/report-me has no catalog row.*NOT_IN_CATALOG/.test(l); }).length, 1);
  assert.equal(lines.filter(function(l) { return /GET \/bare has no role mapped.*NOT_MAPPED/.test(l); }).length, 1);
});

test('GET /verify and accessMiddleware answer the gaps with their own codes', async function() {
  process.env.AUTH_ROUTES = 'closed';
  require.cache[require.resolve('../lib/authMiddleware')] = {
    id: 'authMiddleware', loaded: true,
    exports: function(req, res, next) { req.user = { id: 'u1' }; next(); }
  };
  require.cache[require.resolve('../lib/authHelper')].exports.verifyToken = function() { return { id: 'u1' }; };
  delete require.cache[require.resolve('../lib/accessMiddleware')];
  var { accessMiddleware } = require('../lib/accessMiddleware');
  var createAuthRouter = require('../lib/authRouter');
  var app = express();
  app.use('/auth/api', createAuthRouter());
  app.use('/api', accessMiddleware(), function(req, res) { res.json({ ok: true }); });
  var server = http.createServer(app).listen(0);
  var base = 'http://127.0.0.1:' + server.address().port;
  async function verify(path) {
    var r = await fetch(base + '/auth/api/verify', { headers: { 'x-verify-method': 'GET', 'x-verify-path': path } });
    return { status: r.status, body: await r.json() };
  }
  try {
    var r = await verify('/nowhere');
    assert.equal(r.status, 403); assert.equal(r.body.code, 'NOT_IN_CATALOG');
    r = await verify('/bare');
    assert.equal(r.status, 403); assert.equal(r.body.code, 'NOT_MAPPED'); assert.equal(r.body.api, 'GET /bare');
    r = await fetch(base + '/api/unlisted', { headers: { authorization: 'Bearer t' } });
    assert.equal(r.status, 403); assert.equal((await r.json()).code, 'NOT_IN_CATALOG');
  } finally { server.close(); }
});
