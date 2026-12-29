// Shared by the build and the tests: reads detections, parses the logs the way Splunk's props.conf would.
import { readFileSync, readdirSync } from 'node:fs';
import '../docs/spl.js';
export const root = new URL('..', import.meta.url);
export const read = p => readFileSync(new URL(p, root), 'utf8');

export function detections(dir = 'detections/') {
  return readdirSync(new URL(dir, root)).filter(f => f.endsWith('.spl')).sort().map(f => {
    const [head, spl] = read(dir + f).split('\n---\n'), d = { id: f.replace('.spl', '') };
    for (const line of head.split('\n')) { const i = line.indexOf(': '); d[line.slice(0, i)] = line.slice(i + 2); }
    return { ...d, spl: spl.trim() };
  });
}
/* Uses the real EXTRACT lines from props.conf, so a broken regex there fails the tests. */
export function sshExtractions() {
  const stanza = read('splunk/soc_lab/default/props.conf').split(/^\[/m).find(s => s.startsWith('linux_secure]'));
  return [...stanza.matchAll(/^EXTRACT-\w+ = (.+)$/gm)].map(m => new RegExp(m[1]));
}
export function events(dir = 'data/sample/') {
  const out = [], lines = f => read(dir + f).trim().split('\n'), ex = sshExtractions();
  const MON = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
  for (const _raw of lines('linux_secure.log')) {
    const m = /^(\w{3})\s+(\d+) (\d\d):(\d\d):(\d\d) (\S+)/.exec(_raw);
    const e = { _time: Date.UTC(2026, MON.indexOf(m[1]), +m[2], +m[3], +m[4], +m[5]) / 1000, index: 'linux', sourcetype: 'linux_secure', host: m[6], _raw };
    for (const r of ex) { const x = r.exec(_raw); if (x) Object.assign(e, x.groups); }
    if (/Failed password/.test(_raw)) e.action = 'failure'; else if (/Accepted (password|publickey)/.test(_raw)) e.action = 'success';
    out.push(e);
  }
  for (const _raw of lines('access.log')) {
    const m = /^(\S+) \S+ \S+ \[(\d+)\/(\w+)\/(\d+):(\d+):(\d+):(\d+) \+0000\] "(\S+) (\S+) [^"]+" (\d+) (\d+) "[^"]*" "([^"]*)"$/.exec(_raw);
    out.push({ _time: Date.UTC(+m[4], MON.indexOf(m[3]), +m[2], +m[5], +m[6], +m[7]) / 1000, index: 'web', sourcetype: 'access_combined', host: 'web01', clientip: m[1], method: m[8], uri: m[9], uri_path: m[9].split('?')[0], status: +m[10], bytes: +m[11], useragent: m[12], _raw });
  }
  for (const [f, index, sourcetype, host] of [['winsec.json', 'windows', 'soclab:winsec'], ['sysmon.json', 'windows', 'soclab:sysmon'], ['firewall.json', 'network', 'soclab:firewall', 'fw01'], ['dns.json', 'network', 'soclab:dns', 'dns01']])
    for (const _raw of lines(f)) { const { time, ...o } = JSON.parse(_raw); out.push({ _time: Date.parse(time) / 1000, index, sourcetype, host: host || o.Computer, ...o, _raw }); }
  return out.sort((a, b) => a._time - b._time);
}
export const adEvents = () => read('active-directory/data/sample/adsec.json').trim().split('\n').map(_raw => { const { time, ...o } = JSON.parse(_raw); return { _time: Date.parse(time) / 1000, index: 'ad', sourcetype: 'adlab:security', host: o.Computer, ...o, _raw }; });
export function fire(dets = detections(), evs = events()) {
  return dets.flatMap(d => SPL.run(evs, d.spl).rows.map(row => ({ id: `${d.id}--${String(row[d.entity]).split(/[\\/]/).pop()}`.toLowerCase().replace(/[^a-z0-9]+/g, '-'), detection: d.id, row }))).sort((a, b) => a.row.last_seen - b.row.last_seen);
}
