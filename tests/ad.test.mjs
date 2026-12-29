import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { root, read, detections, adEvents, fire } from '../scripts/lib.mjs';
const AD = 'active-directory/', json = f => JSON.parse(read(`${AD}training/${f}.json`));
const dets = detections(AD + 'detections/'), evs = adEvents(), alerts = fire(dets, evs), scenarios = json('scenarios'), paths = json('paths');

test('AD: the detections raise exactly the alerts that have a training scenario', () => {
  assert.deepEqual(alerts.map(a => a.id).sort(), Object.keys(scenarios).sort());
});
test('AD: every detection fires, and has complete details', () => {
  for (const d of dets) {
    assert.ok(alerts.some(a => a.detection === d.id), d.id);
    for (const k of ['title', 'severity', 'technique', 'entity', 'playbook', 'schedule', 'window', 'about', 'false_positives']) assert.ok(d[k], `${d.id} has no ${k}`);
    assert.ok(existsSync(new URL(`${AD}playbooks/${d.playbook}.md`, root)), d.playbook);
  }
});
test('AD: every scenario is complete, and its worked and starting searches return results', () => {
  for (const [id, s] of Object.entries(scenarios)) {
    assert.ok(['escalate', 'contained', 'benign'].includes(s.verdict), id);
    assert.equal(new Set(s.actions).size, 4, id); assert.equal(s.hints.length, 2, id);
    assert.ok(SPL.run(evs, s.query).rows.length > 0, id);
    const a = alerts.find(x => x.id === id), d = dets.find(x => x.id === a.detection), v = a.row[d.entity];
    assert.ok(SPL.run(evs, 'index=ad ' + (d.pivot ? d.pivot.replace('{}', v) : `${d.entity}="${v}"`)).rows.length > 0, id + ' start');
  }
});
test('AD: every drill answer returns a table', () => {
  for (const d of json('drills')) { const r = SPL.run(evs, d.answer); assert.equal(r.kind, 'table', d.id); assert.ok(r.rows.length, d.id); }
});
/* Is the domain still reachable once these weaknesses are fixed? */
const reach = fixed => { const seen = new Set([paths.start]), q = [paths.start]; while (q.length) { const n = q.pop(); for (const [a, b, w] of paths.edges) if (a === n && !fixed.includes(w) && !seen.has(b)) { seen.add(b); q.push(b); } } return seen.has(paths.goal); };
test('AD: the attack map can be cut with two fixes and no fewer', () => {
  const ids = paths.weaknesses.map(w => w.id);
  assert.ok(ids.every(i => reach([i])));
  assert.ok(ids.some(a => ids.some(b => !reach([a, b]))));
  for (const [a, b, w] of paths.edges) { assert.ok(paths.nodes[a] && paths.nodes[b]); assert.ok(w === null || ids.includes(w)); }
});
test('AD: the setup script knows every weakness on the map', () => {
  const ps = read(AD + 'setup/Set-Weaknesses.ps1');
  assert.deepEqual([...ps.matchAll(/^ {4}'([a-z0-9-]+)' = @\{/gm)].map(m => m[1]).sort(), paths.weaknesses.map(w => w.id).sort());
});
test('AD: the forwarder collects every event the detections use', () => {
  const want = new Set(dets.flatMap(d => [...d.spl.matchAll(/EventCode(?:=| IN \()([\d, ]+)/g)].flatMap(m => m[1].match(/\d+/g)))), have = read(AD + 'setup/inputs.conf').match(/whitelist = (.+)/)[1].split(',');
  for (const c of want) assert.ok(have.includes(c), c);
});
