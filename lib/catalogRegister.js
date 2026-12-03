/**
 * catalogRegister — an app tells auth what it serves, at startup.
 *
 * A package can't write its own `apis` rows in a migration, because a row
 * holds the full path and only the app knows where it mounts the package
 * (/jobs here, /ops/jobs elsewhere). So the app sends the package's catalog
 * with the prefix already applied (`@xeplr/base-apis` `app.mount`), and this
 * writes what is missing:
 *
 *   {
 *     source: '@xeplr/jobs',
 *     groups: ['jobs:view', 'jobs:run'],
 *     routes: [{ method: 'GET', path: '/jobs/runs/:id', group: 'jobs:view', label: 'Get job occurrence' },
 *              { method: 'POST', path: '/jobs/login', public: true }],
 *     menus:  [{ name: 'Jobs', group: 'jobs:view' }]
 *   }
 *
 * - A route row is named `METHOD /path`, the way lib/apiMatch.js matches it.
 * - **Insert only.** A row whose name already exists is left as it is: its
 *   group, its public flag and its role mappings are the admin's from then on.
 *   Nothing is ever deleted (stale rows cost nothing).
 * - **A route may name the label row that guards it today** (`label: 'Take
 *   task'`): its new row gets exactly that row's roles, state and company kept,
 *   plus Super Admin. Within one group an app may grant routes unevenly.
 * - **Otherwise a new row goes to the roles that already hold its group** — every role
 *   mapped to another row of the same group (the app's migrations, the Access
 *   Matrix), with that mapping's state and company — **plus Super Admin**. A
 *   group nobody holds yet: Super Admin only, until the app grants it. (A row
 *   with no mapping at all would be open to everyone.)
 * - A route names a group from `groups`, unless it is public. A wrong catalog
 *   is refused whole, before anything is written.
 */
var crypto = require('crypto');

var METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
// module:action, or deeper (configuration:access:view — apps already hold such groups).
var GROUP = /^[a-z0-9][a-z0-9_-]*(:[a-z0-9][a-z0-9_-]*)+$/;
var SUPER_ADMIN = 'Super Admin';

function refusal(message) {
  var err = new Error(message);
  err.status = 400;
  err.code = 'CATALOG_INVALID';
  return err;
}

/**
 * The catalog, checked and tidied: { source, groups, routes, menus } with
 * routes as { name, group, isPublic }. Throws CATALOG_INVALID naming the first
 * thing wrong. Pure.
 */
function checkCatalog(body) {
  var c = body || {};
  var source = String(c.source || '').trim();
  if (!source) throw refusal('Say which package or app this catalog is (source).');
  if (!Array.isArray(c.groups)) throw refusal(source + ': groups must be a list.');
  if (!Array.isArray(c.routes)) throw refusal(source + ': routes must be a list.');
  if (c.menus != null && !Array.isArray(c.menus)) throw refusal(source + ': menus must be a list.');

  var groups = c.groups.map(function(g) { return String(g || '').trim(); });
  groups.forEach(function(g) {
    if (!GROUP.test(g)) throw refusal(source + ': "' + g + '" is not a group; a group is module:action (or deeper), e.g. jobs:view.');
  });
  var declared = new Set(groups);

  function groupOf(item, what) {
    var g = String(item.group || '').trim();
    if (item.public === true) return g && declared.has(g) ? g : '';
    if (!g) throw refusal(source + ': ' + what + ' has no group, and is not public.');
    if (!declared.has(g)) throw refusal(source + ': ' + what + ' names group "' + g + '", which is not in groups.');
    return g;
  }

  var seen = new Set();
  var routes = c.routes.map(function(r) {
    r = r || {};
    var method = String(r.method || '').trim().toUpperCase();
    var path = String(r.path || '').trim();
    if (METHODS.indexOf(method) === -1) throw refusal(source + ': "' + r.method + '" is not a method (' + METHODS.join(', ') + ').');
    if (path.charAt(0) !== '/' || /\s/.test(path)) throw refusal(source + ': "' + path + '" is not a path; a path starts with /.');
    path = path.replace(/\/{2,}/g, '/');
    if (path.length > 1) path = path.replace(/\/+$/, '');
    var name = method + ' ' + path;
    if (name.length > 255) throw refusal(source + ': "' + name + '" is longer than 255 characters.');
    if (seen.has(name)) throw refusal(source + ': "' + name + '" is listed twice.');
    seen.add(name);
    var label = r.label == null ? null : String(r.label).trim();
    if (label != null && (!label || label.length > 255)) throw refusal(source + ': "' + name + '" has a label that is empty or longer than 255 characters.');
    var out = { name: name, group: groupOf(r, name), isPublic: r.public === true };
    if (label) out.label = label;
    return out;
  });

  var menus = (c.menus || []).map(function(m) {
    m = m || {};
    var name = String(m.name || '').trim();
    if (!name) throw refusal(source + ': a menu has no name.');
    return { name: name, group: groupOf(m, 'menu "' + name + '"'), isPublic: m.public === true };
  });

  return { source: source, groups: groups, routes: routes, menus: menus };
}

function newId() { return crypto.randomBytes(12).toString('hex'); }

/**
 * Write what is missing. One transaction: a catalog lands whole or not at all.
 *
 * @param {object} knex     the auth database
 * @param {object} catalog  as checkCatalog() returns it
 * @returns { added: { routes: [names], menus: [names] }, kept: n }
 */
async function registerCatalog(knex, catalog) {
  return knex.transaction(async function(trx) {
    // Several processes of one app start together, and `name` has no unique
    // index: registrations take turns, so a name another process wrote a
    // moment ago is seen and skipped, never doubled. Released at commit.
    await trx.raw("SELECT pg_advisory_xact_lock(hashtext('xeplr-auth:catalog-register'))");
    var now = new Date();
    var superAdmin = await trx('roles').where({ name: SUPER_ADMIN }).first('id');

    async function addMissing(table, mapTable, idColumn, groupColumn, items) {
      if (!items.length) return [];
      var names = items.map(function(i) { return i.name; });
      var existing = new Set((await trx(table).whereIn('name', names).select('name')).map(function(r) { return r.name; }));
      var fresh = items.filter(function(i) { return !existing.has(i.name); });
      if (!fresh.length) return [];
      var written = fresh.map(function(i) {
        var row = { id: newId(), name: i.name, isPublic: i.isPublic, isActive: true, mtId1: '*', recordCreatedDate: now, recordModifiedDate: now };
        row[groupColumn] = i.group;
        return row;
      });
      // A group whose rows are Super Admin's alone by design (system scope,
      // lib/systemScope.js) keeps its new rows that way too.
      if (table === 'apis') {
        var system = new Set((await trx('apis').whereIn('apiGroup', Array.from(new Set(written.map(function(r) { return r.apiGroup; }))))
          .where('scope', 'system').distinct('apiGroup')).map(function(r) { return r.apiGroup; }));
        var labelled = fresh.filter(function(i) { return i.label; }).map(function(i) { return i.label; });
        var systemLabels = new Set(labelled.length ? (await trx('apis').whereIn('name', labelled).where('scope', 'system').select('name')).map(function(r) { return r.name; }) : []);
        written.forEach(function(r, at) {
          if ((r.apiGroup && system.has(r.apiGroup)) || (fresh[at].label && systemLabels.has(fresh[at].label))) r.scope = 'system';
        });
      }
      await trx(table).insert(written);
      var mapped = written.filter(function(r) { return !r.isPublic; });
      if (mapped.length) {
        // Who already holds each group: every role mapped to another row of
        // it (the app's own migrations, the Access Matrix), with its state and
        // company. A new row of the group goes to the same roles — so a
        // package registered into an app that already grants its groups
        // keeps working for those roles — plus Super Admin. A group nobody
        // holds yet: Super Admin only.
        var groups = Array.from(new Set(mapped.map(function(r) { return r[groupColumn]; })));
        var held = await trx(mapTable + ' as m').join(table + ' as t', 't.id', 'm.' + idColumn)
          .whereIn('t.' + groupColumn, groups)
          .whereNotIn('t.id', written.map(function(r) { return r.id; }))
          .where('m.isActive', true)
          .select('t.' + groupColumn + ' as grp', 'm.roleId', 'm.state', 'm.mtId1', 'm.mtId2', 'm.mtId3', 'm.mtId4');
        var RANK = { enabled: 3, disabled: 2, hidden: 1 };
        var byGroup = {};
        held.forEach(function(h) {
          var key = [h.roleId, h.mtId1, h.mtId2, h.mtId3, h.mtId4].join('|');
          var g = byGroup[h.grp] || (byGroup[h.grp] = {});
          // Several rows, several states: the most open one, as the gate reads them.
          if (!g[key] || (RANK[h.state] || 0) > (RANK[g[key].state] || 0)) g[key] = h;
        });
        // A route that names the label row guarding it today ("Take task")
        // gets exactly that row's roles: inside one group an app may grant
        // some routes to more roles than others (a Viewer takes inbox tasks
        // but does not start runs). The group's holders are the fallback.
        var labelOf = {};
        fresh.forEach(function(i, at) { if (i.label) labelOf[written[at].id] = i.label; });
        var labels = Array.from(new Set(Object.values(labelOf)));
        var byLabel = {};
        if (labels.length) {
          (await trx(table).whereIn('name', labels).select('name')).forEach(function(r) { byLabel[r.name] = byLabel[r.name] || {}; });
          (await trx(mapTable + ' as m').join(table + ' as t', 't.id', 'm.' + idColumn).whereIn('t.name', labels).where('m.isActive', true)
            .select('t.name as lbl', 'm.roleId', 'm.state', 'm.mtId1', 'm.mtId2', 'm.mtId3', 'm.mtId4')).forEach(function(h) {
            var key = [h.roleId, h.mtId1, h.mtId2, h.mtId3, h.mtId4].join('|');
            var g = byLabel[h.lbl];
            if (!g[key] || (RANK[h.state] || 0) > (RANK[g[key].state] || 0)) g[key] = h;
          });
        }
        var maps = [];
        mapped.forEach(function(r) {
          var label = labelOf[r.id];
          var holders = Object.values(label && byLabel[label] ? byLabel[label] : (byGroup[r[groupColumn]] || {}));
          var hasSuperAdmin = holders.some(function(h) { return superAdmin && h.roleId === superAdmin.id && h.mtId1 === '*'; });
          if (superAdmin && !hasSuperAdmin) holders.push({ roleId: superAdmin.id, state: 'enabled', mtId1: '*', mtId2: null, mtId3: null, mtId4: null });
          holders.forEach(function(h) {
            var m = { id: newId(), roleId: h.roleId, state: h.state || 'enabled', isActive: true,
              mtId1: h.mtId1, mtId2: h.mtId2, mtId3: h.mtId3, mtId4: h.mtId4, recordCreatedDate: now, recordModifiedDate: now };
            m[idColumn] = r.id;
            maps.push(m);
          });
        });
        if (maps.length) await trx(mapTable).insert(maps);
      }
      return written.map(function(r) { return r.name; });
    }

    var routes = await addMissing('apis', 'apisRolesMapping', 'apiId', 'apiGroup', catalog.routes);
    var menus = await addMissing('menus', 'menuRolesMapping', 'menuId', 'menuGroup', catalog.menus);
    return {
      added: { routes: routes, menus: menus },
      kept: catalog.routes.length + catalog.menus.length - routes.length - menus.length
    };
  });
}

module.exports = { checkCatalog, registerCatalog, SUPER_ADMIN };
