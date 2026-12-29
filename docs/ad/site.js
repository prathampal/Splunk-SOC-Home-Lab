/* What makes this site different from First Shift. ../app.js reads LAB.site. */
{
const rows = (head, body) => `<div class="scroll"><table><thead><tr>${head.map(h => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${body.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
const codes = rows(['Code', 'What it means'], [
  ['4768', 'A sign-in ticket was requested. PreAuthType 0 means no password was needed to ask'],
  ['4769', 'A ticket to one service was requested'],
  ['4771', 'A Kerberos sign-in failed. Status 0x18 is a wrong password'],
  ['4624', 'A logon worked. TargetLogonId names the session'],
  ['4662', 'A right was used on a directory object'],
  ['5136', 'A directory object was changed'],
  ['4728', 'A member was added to a group'],
  ['4741', 'A computer account was created'],
  ['4697', 'A service was installed'],
  ['0x12, 0x17', 'Ticket encryption: AES-256, and the weaker RC4'],
  ['1131f6ad-…', 'The right to replicate all directory changes, passwords included'],
]) + '<p style="margin-top:14px"><strong>Follow a session.</strong> Changes carry a <code>SubjectLogonId</code>. Search 4624 events for the same value in <code>TargetLogonId</code> to get the address it came from.</p>';

/* ---------- attack map ---------- */
const { nodes, edges, weaknesses, start, goal } = LAB.paths, number = Object.fromEntries(weaknesses.map((w, i) => [w.id, i + 1]));
const open = fixed => edges.filter(([, , w]) => !fixed.includes(w));
const walk = (from, list, a, b) => { const seen = new Set([from]), q = [from]; while (q.length) { const n = q.pop(); for (const e of list) if (e[a] === n && !seen.has(e[b])) { seen.add(e[b]); q.push(e[b]); } } return seen; };
const routes = (list, n = start) => (n === goal ? 1 : list.filter(e => e[0] === n).reduce((s, e) => s + routes(list, e[1]), 0));
function draw(fixed) {
  const live = open(fixed), got = walk(start, live, 0, 1), leads = walk(goal, live, 1, 0);
  const at = ([a, b], k) => [nodes[a][1] + (nodes[b][1] - nodes[a][1]) * k, nodes[a][2] + (nodes[b][2] - nodes[a][2]) * k];
  const lines = edges.map(e => { const [x1, y1] = at(e, 0), [x2, y2] = at(e, 1), c = fixed.includes(e[2]) ? 'cut' : got.has(e[0]) && leads.has(e[1]) ? (e[2] ? '' : 'fixedlink') : 'dead'; return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" class="${c}"/>`; }).join('');
  const marks = edges.map(e => { const [x, y] = at(e, .5); return e[2] ? `<circle cx="${x}" cy="${y}" r="14" class="${fixed.includes(e[2]) ? 'cutb' : 'badge'}"/><text x="${x}" y="${y + 5}" class="num">${number[e[2]]}</text>` : `<text x="${x}" y="${y + 5}" class="why">${e[3]}</text>`; }).join('');
  const stops = Object.entries(nodes).map(([k, [t, x, y, dx, dy]]) => `<circle cx="${x}" cy="${y}" r="13" class="stop${got.has(k) ? ' lost' : ''}"/><text x="${x + dx}" y="${y + dy}">${t}</text>`).join('');
  return `<svg class="net" viewBox="0 0 1050 410" role="img" aria-label="Map of routes from any staff account to the whole domain. ${got.size - 1} places can be reached.">${lines}${marks}${stops}</svg>`;
}
function mapPage({ main, saved, save, esc }) {
  const ids = weaknesses.map(w => w.id); let fixed = Array.isArray(saved.fixed) ? saved.fixed.filter(x => ids.includes(x)) : [];
  main.innerHTML = `<div class="wrap page"><h1>Close every route to the domain</h1>
    <p>One stolen staff account can reach everything at Kestrel Logistics. Fix weaknesses until no route is left. How few fixes does it take?</p>
    <div class="map scroll" tabindex="0" role="region" aria-label="Attack map"></div>
    <p class="sub">Filled stops can be reached by the attacker. Numbered links are weaknesses you can fix. The others are how the company works.</p>
    <p class="verdict" role="status"></p><div class="row"><button type="button" id="undo">Undo every fix</button></div>
    <section><h2>Weaknesses</h2><ul class="fixes">${weaknesses.map((w, i) => { const d = LAB.detections.find(x => x.id === w.detection); return `<li><label for="fix-${w.id}"><b>${i + 1}</b><input type="checkbox" id="fix-${w.id}" value="${w.id}"><span><strong>${esc(w.title)}</strong><small>${esc(w.abuse)}</small><small>Fix: ${esc(w.fix)}</small><small>${d ? `Detected by: ${esc(d.title)}` : 'No detection in this lab. Event ID 4724 records password resets.'}</small></span></label></li>`; }).join('')}</ul></section>
    <section><h2>Try it in your own lab</h2><p>The setup script adds these eight weaknesses to a real domain, checks them and fixes them.</p><pre id="cmd"></pre></section></div>`;
  const $ = s => main.querySelector(s), boxes = [...main.querySelectorAll('.fixes input')];
  const paint = () => {
    const n = routes(open(fixed)), k = fixed.length;
    $('.map').innerHTML = draw(fixed); boxes.forEach(b => { b.checked = fixed.includes(b.value); }); $('#undo').disabled = !k;
    $('.verdict').textContent = n ? `${n} ${n === 1 ? 'route is' : 'routes are'} still open, with ${k} ${k === 1 ? 'fix' : 'fixes'} made.` : k === 2 ? 'Closed with two fixes, the fewest possible. Fix the shared links first, then the other six.' : `Closed with ${k} fixes. It can be done with two. Look for links that several routes share.`;
    $('#cmd').textContent = '.\\Set-Weaknesses.ps1 -Action ' + (k ? 'Fix -Id ' + fixed.join(', ') : 'Check');
  };
  const set = v => { fixed = saved.fixed = v; save(); paint(); };
  boxes.forEach(b => b.addEventListener('change', () => set(ids.filter(i => (i === b.value ? b.checked : fixed.includes(i))))));
  $('#undo').addEventListener('click', () => set([])); paint();
}

LAB.site = {
  name: 'Second Shift', key: 'second-shift-ad-v1', date: '15 December 2026', codes, pages: { map: mapPage },
  headline: '18 alerts came in on Tuesday. How far did the attacker get?',
  intro: 'You are the analyst on duty at Kestrel Logistics, watching its Active Directory. Search the logs, decide what each alert means, and see what you missed.',
  drillsIntro: "Eight questions on Tuesday's domain controller logs, from a simple count to a detection of your own.",
  fields: [
    ['ad', 'Tickets and logons (4768, 4769, 4771, 4624)', 'EventCode, TargetUserName, IpAddress, ServiceName, Status, PreAuthType, TicketEncryptionType, TargetLogonId'],
    ['ad', 'Directory use and changes (4662, 5136, 4728, 4741)', 'SubjectUserName, SubjectLogonId, ObjectDN, AttributeLDAPDisplayName, MemberName, Properties'],
    ['ad', 'New services (4697)', 'host, ServiceName, ServiceFileName, SubjectUserName'],
  ],
  splHelp: [
    ['index=ad EventCode=4769', 'Terms side by side must all match'], ['IpAddress=*10.10.10.41', '* matches anything, such as ::ffff: in front'], ['EventCode IN (4728, 4741) NOT SubjectUserName=*$', 'Match a list, or leave things out'],
    ['| stats count by TargetUserName', 'Count for each account'], ['| stats dc(ServiceName) as services by TargetUserName', 'Count different services'], ['| where services > 3', 'Keep rows that pass a test'],
    ['| rex field=IpAddress "(?&lt;ip&gt;[\\d.]+)$"'.replace('&lt;', '<').replace('&gt;', '>'), 'Pull a new field out of another'], ['| bin span=10m _time as window', 'Group time into blocks'], ['| sort _time | table _time EventCode IpAddress', 'Oldest first, chosen columns'],
  ],
  chain: ['no-preauth-ticket-10-10-10-41', 'service-ticket-burst-t-nowak', 'computer-account-created-t-nowak', 'privileged-group-change-svc-sql', 'protected-object-permissions-svc-sql', 'directory-replication-svc-sql', 'service-on-server-dc01', 'protected-object-permissions-administrator', 'group-policy-change-h-mori'],
  steps: ['OPS-WS04 collects replies for two accounts, to guess their passwords', 'It asks for tickets to six service accounts, for the same reason', 'It creates a computer account it controls', "With svc_sql's password guessed, it joins Server Admins", 'It changes the permissions of the domain', 'It copies every password', 'As Administrator, it runs a program on the domain controller', 'It hides a way back in', "Hours later, it edits a policy for every machine with h.mori's account"],
  chainIntro: 'Nine of these alerts were one attack, all from OPS-WS04:',
  lab: `<h1>Build the domain at home</h1><p>A Windows domain with the same people, weaknesses and detections, in two virtual machines on your own computer. Its logs go to the Splunk lab from First Shift.</p>
  <section><h2>What you need</h2><ul><li>A computer with 16 GB of memory</li><li>VirtualBox or Hyper-V, and Microsoft's free evaluation copies of Windows Server and Windows 11 Enterprise</li><li>The Docker lab, for Splunk</li></ul></section>
  <section><h2>Build it</h2><p>On the server, as administrator. Run the first script twice, with a restart after each run.</p><pre>.\\01-New-Domain.ps1 -InterfaceAlias 'Ethernet'
.\\02-New-Company.ps1
.\\03-Enable-Auditing.ps1
.\\Set-Weaknesses.ps1 -Action Add</pre><p>Then join the Windows 11 machine with <code>Join-Workstation.ps1</code>, and set off nine of the ten detections with <code>Invoke-LabEvents.ps1</code>.</p>
  <p>Keep both machines on a host-only network. The domain is weak on purpose. <a href="https://github.com/prathampal/Splunk-SOC-Home-Lab/tree/main/active-directory#readme">Read the full guide on GitHub</a>.</p></section>`,
};
}
