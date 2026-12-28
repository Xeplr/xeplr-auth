// The membership check: a company or workspace in the headers needs a
// membership row, except for Super Admin, who goes anywhere.
var { test } = require('node:test');
var assert = require('node:assert/strict');

var db = require('@xeplr/db');
db.getMtConfig = function() {
  return { enabled: true, slots: { l1: { name: 'companyId', header: 'x-company-id' }, l2: { name: 'workspaceId', header: 'x-workspace-id' } } };
};
var mtMembershipMiddleware = require('../lib/mtMembershipMiddleware');

// A stand-in for the model: one membership, u1 in company c1.
var Model = { query: function() {
  var where = null;
  var q = { where: function(w) { where = w; return q; }, first: async function() {
    return (where.userId === 'u1' && where.level === 'l1' && where.value === 'c1') ? { id: 'm1' } : undefined;
  } };
  return q;
} };

function run(user, headers) {
  return new Promise(function(resolve) {
    var res = { status: function(code) { return { json: function(body) { resolve({ status: code, body: body }); } }; } };
    mtMembershipMiddleware({ userTenantsMapping: Model })({ user: user, headers: headers }, res, function() { resolve({ status: 'next' }); });
  });
}

test('a member passes, a non-member is refused', async function() {
  assert.equal((await run({ id: 'u1', roles: ['Viewer'] }, { 'x-company-id': 'c1' })).status, 'next');
  var r = await run({ id: 'u1', roles: ['Viewer'] }, { 'x-company-id': 'c2' });
  assert.equal(r.status, 403);
  assert.match(r.body.error, /companyId "c2"/);
});

test('Super Admin goes into any company and workspace without a membership row', async function() {
  assert.equal((await run({ id: 'sa', roles: ['Super Admin'] }, { 'x-company-id': 'c2', 'x-workspace-id': 'w9' })).status, 'next');
});

test('a role merely named like it does not', async function() {
  assert.equal((await run({ id: 'u2', roles: ['Super Admins', 'Admin'] }, { 'x-company-id': 'c2' })).status, 403);
});

// '*' opens a level: needs its own '*' membership row, and a real id beside it.
var Grants = function(rows) { return { query: function() {
  var where = null;
  var q = { where: function(w) { where = w; return q; }, first: async function() {
    return rows.some(function(r) { return r[0] === where.userId && r[1] === where.level && r[2] === where.value; }) ? { id: 'm' } : undefined;
  } };
  return q;
} }; };
var refusedTenant = mtMembershipMiddleware.refusedTenant;
var CLIENT = Grants([['cl', 'l1', '*'], ['cl', 'l2', 'k1']]);         // a client of many studios
var MEMBER = Grants([['m', 'l1', 'c1'], ['m', 'l2', 'w1']]);          // one company, one workspace

test('"*" with its grant and a real id beside it passes', async function() {
  assert.equal(await refusedTenant({ id: 'cl', roles: [] }, { l1: '*', l2: 'k1' }, CLIENT), null);
});

test('"*" without its own grant is refused, even beside levels the user belongs to', async function() {
  assert.deepEqual(await refusedTenant({ id: 'm', roles: [] }, { l1: 'c1', l2: '*' }, MEMBER), { level: 'l2', value: '*' });
});

test('every level "*" (each with its grant) passes: only the rows shared with everyone are read', async function() {
  var all = Grants([['cl', 'l1', '*'], ['cl', 'l2', '*']]);
  assert.equal(await refusedTenant({ id: 'cl', roles: [] }, { l1: '*', l2: '*' }, all), null);
  assert.deepEqual(await refusedTenant({ id: 'cl', roles: [] }, { l1: '*', l2: '*' }, CLIENT), { level: 'l2', value: '*' }, 'still needs each grant');
});

test('"*" with the other level left out is refused: that is not every level', async function() {
  assert.deepEqual(await refusedTenant({ id: 'cl', roles: [] }, { l1: '*' }, CLIENT), { level: 'l1', value: '*' });
});

test('the real id beside "*" must still be the user\'s', async function() {
  assert.deepEqual(await refusedTenant({ id: 'cl', roles: [] }, { l1: '*', l2: 'k2' }, CLIENT), { level: 'l2', value: 'k2' });
});

test('through the middleware: a client\'s "*" passes, a member\'s is refused 403', async function() {
  function via(M, user, headers) {
    return new Promise(function(resolve) {
      var res = { status: function(code) { return { json: function(body) { resolve({ status: code, body: body }); } }; } };
      mtMembershipMiddleware({ userTenantsMapping: M })({ user: user, headers: headers }, res, function() { resolve({ status: 'next' }); });
    });
  }
  assert.equal((await via(CLIENT, { id: 'cl', roles: [] }, { 'x-company-id': '*', 'x-workspace-id': 'k1' })).status, 'next');
  var r = await via(MEMBER, { id: 'm', roles: [] }, { 'x-company-id': 'c1', 'x-workspace-id': '*' });
  assert.equal(r.status, 403);
  assert.match(r.body.error, /workspaceId "\*"/);
});
