import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { root, read, detections, events, fire, sshExtractions } from '../scripts/lib.mjs';
const dets = detections(), evs = events(), alerts = fire(dets, evs), scenarios = JSON.parse(read('training/scenarios.json'));

test('the detections raise exactly the alerts that have a training scenario', () => {
  assert.deepEqual(alerts.map(a => a.id).sort(), Object.keys(scenarios).sort());
});
test('every detection fires at least once and has complete details', () => {
  for (const d of dets) {
    assert.ok(alerts.some(a => a.detection === d.id), d.id);
    for (const k of ['title', 'severity', 'technique', 'entity', 'playbook', 'schedule', 'window', 'about', 'false_positives']) assert.ok(d[k], `${d.id} has no ${k}`);
    assert.match(d.technique, /^T\d{4}(\.\d{3})? /);
    assert.ok(existsSync(new URL(`playbooks/${d.playbook}.md`, root)), d.playbook);
  }
});
test('every scenario is complete and its worked query returns results', () => {
  for (const [id, s] of Object.entries(scenarios)) {
    assert.ok(['escalate', 'contained', 'benign'].includes(s.verdict), id);
    assert.equal(new Set(s.actions).size, 4, id);
    assert.equal(s.hints.length, 2, id);
    assert.ok(SPL.run(evs, s.query).rows.length > 0, id);
  }
});
test('every drill answer returns results', () => {
  for (const d of JSON.parse(read('training/drills.json'))) { const r = SPL.run(evs, d.answer); assert.equal(r.kind, 'table', d.id); assert.ok(r.rows.length, d.id); }
});
test('real nmap and hydra traffic from the lab scripts sets off the right detections', () => {
  const ex = sshExtractions(), MON = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
  const live = read('tests/fixtures/live/linux_secure.log').trim().split('\n').map(_raw => {
    const m = /^(\w{3})\s+(\d+) (\d\d):(\d\d):(\d\d) (\S+)/.exec(_raw), e = { _raw, index: 'linux', sourcetype: 'linux_secure', host: m[6], _time: Date.UTC(2026, MON.indexOf(m[1]), +m[2], +m[3], +m[4], +m[5]) / 1000, action: /Failed/.test(_raw) ? 'failure' : 'success' };
    for (const r of ex) Object.assign(e, r.exec(_raw)?.groups); return e;
  }).concat(read('tests/fixtures/live/firewall.json').trim().split('\n').map(l => { const { time, ...o } = JSON.parse(l); return { ...o, _raw: l, index: 'network', sourcetype: 'soclab:firewall', _time: Date.parse(time) / 1000 }; }));
  assert.deepEqual(fire(dets, live).map(a => a.detection).sort(), ['port-scan', 'ssh-brute-force', 'ssh-success-after-failures']);
});
test('the SPL engine explains mistakes and matches Splunk on tricky cases', () => {
  const e = [{ _time: 1, a: 'X', n: '10' }, { _time: 2, n: '9' }], rows = q => SPL.run(e, q).rows;
  assert.equal(rows('a=x').length, 1);              // search ignores case
  assert.equal(rows('* | where a="x"').length, 0);  // where does not
  assert.equal(rows('a!=y').length, 1);             // != needs the field to exist
  assert.equal(rows('NOT a=y').length, 2);          // NOT does not
  assert.equal(rows('* | sort n')[0].n, '9');       // numbers sort as numbers
  assert.equal(rows('* | stats count by a').length, 1);
  assert.equal(rows('* | bin span=5m _time as w | stats count as c by w | where c=2').length, 1);
  assert.throws(() => rows('* | timechart count'), /isn't supported/);
  assert.throws(() => rows('a="x'), /never closed/);
  assert.throws(() => rows('* | where constructor(a)=1'), /isn't supported/);
});
