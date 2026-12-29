// Text builders shared by build.mjs (SOC lab) and build-ad.mjs (Active Directory lab).
const SEV = { low: 2, medium: 3, high: 4, critical: 5 };
export const readable = '\n| convert ctime(first_seen) ctime(last_seen)';
const throttle = d => [...new Set([d.entity, 'host'])].filter(f => new RegExp(`by[^|]*\\b${f}\\b`).test(d.spl)).join(',');
export const savedsearches = (dets, prefix, dir) => `# Generated from ${dir} by "npm run build". Edit the .spl files, not this file.\n` + dets.map(d => `
[${prefix} - ${d.title}]
description = ${d.about} ATT&CK ${d.technique}. Playbook: ${d.playbook}.
search = ${(d.spl + readable).split('\n').join(' \\\n')}
enableSched = 1
cron_schedule = ${d.schedule}
dispatch.earliest_time = ${d.window}
dispatch.latest_time = now
counttype = number of events
relation = greater than
quantity = 0
alert.track = 1
alert.severity = ${SEV[d.severity]}
alert.digest_mode = 0
alert.suppress = 1
alert.suppress.period = 60m
alert.suppress.fields = ${throttle(d)}
`).join('');

export const xml = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
export const panel = (title, q, viz = 'table', opts = '') => `    <panel>
      <title>${xml(title)}</title>
      <${viz}>
        <search>
          <query>${xml(q).replaceAll('$', '$$$$')}</query>
          <earliest>$time.earliest$</earliest>
          <latest>$time.latest$</latest>
        </search>
${opts}      </${viz}>
    </panel>`;
export const detectionRows = dets => { const rows = []; for (let i = 0; i < dets.length; i += 2) rows.push(`  <row>\n${dets.slice(i, i + 2).map(d => panel(d.title, d.spl + readable)).join('\n')}\n  </row>`); return rows.join('\n'); };
export const detectionTable = dets => '| Detection | ATT&CK | Severity | Playbook |\n|---|---|---|---|\n' + dets.map(d => `| [${d.title}](detections/${d.id}.spl) | [${d.technique}](https://attack.mitre.org/techniques/${d.technique.split(' ')[0].replace('.', '/')}/) | ${d.severity} | [${d.playbook}](playbooks/${d.playbook}.md) |`).join('\n');
