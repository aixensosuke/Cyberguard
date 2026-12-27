// Exercise the real dashboard script in a small DOM double. No service,
// browser session, network, real incident data, or chart rendering is used.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '../dashboard/index.html'), 'utf8');
const inline = html.match(/<script>([\s\S]*?)<\/script>/)[1];
// Append exports instead of evaluating startup fetches or polling.
const script = inline.split('// ── Boot')[0] + `\nthis.dashboard = {
  loadStats, renderList, renderCFR, cfrLabel, cfrText,
  setIncidents(value) { incidents = value; }
};`;
function makeDashboard(stats = {}) {
  const nodes = new Map();
  const document = {
    querySelectorAll: () => [],
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, {innerHTML: '', textContent: '', getContext: () => ({})});
      return nodes.get(id);
    },
  };
  const context = vm.createContext({
    document, setInterval() {},
    Chart: class { destroy() {} },
    fetch: async () => ({json: async () => stats}),
  });
  vm.runInContext(script, context);
  return {api: context.dashboard, node: id => document.getElementById(id)};
}

test('unknown and invalid scores have neutral labels, while measured zero is low', () => {
  const {api} = makeDashboard();
  for (const invalid of [null, undefined, '4', NaN, Infinity, -1, 11, true]) {
    assert.equal(api.cfrLabel(invalid), 'UNKNOWN');
    assert.equal(api.cfrText(invalid), '—');
  }
  assert.equal(api.cfrText(0), '0.00');
  assert.equal(api.cfrLabel(0), 'LOW');
  assert.equal(api.cfrText(7.25), '7.25');
  assert.equal(api.cfrLabel(7.25), 'CRITICAL');
});

test('list and detail differentiate unavailable scores from measured zero', () => {
  const {api, node} = makeDashboard();
  const unknown = {incident_id: 'fictional-unknown', cfr_score: null};
  const zero = {incident_id: 'fictional-zero', cfr_score: 0};
  api.setIncidents([unknown, zero]);
  api.renderList();
  assert.match(node('incident-list').innerHTML, />UNKNOWN<\/div>/);
  assert.match(node('incident-list').innerHTML, />—<\/div>/);
  assert.match(node('incident-list').innerHTML, />LOW<\/div>/);
  assert.match(node('incident-list').innerHTML, />0\.00<\/div>/);
  api.renderCFR(unknown);
  assert.match(node('tab-cfr').innerHTML, /CFR Score — unavailable/);
  api.renderCFR(zero);
  assert.match(node('tab-cfr').innerHTML, /CFR Score — LOW severity/);
});

test('summary displays no average when no measured score exists', async () => {
  const base = {total_incidents: 1, avg_cfr_score: 0, total_events: 0, mitre_stage_counts: {}, persistence_backend: 'SQLite'};
  let dashboard = makeDashboard({...base, scored_incidents: 0});
  await dashboard.api.loadStats();
  assert.equal(dashboard.node('stat-cfr').textContent, '—');
  dashboard = makeDashboard({...base, scored_incidents: 1});
  await dashboard.api.loadStats();
  assert.equal(dashboard.node('stat-cfr').textContent, '0.00');
});
