{
const { detections, alerts, context, drills, playbooks, events } = LAB;
const SITE = LAB.site || {}; // text and pages that differ between the sites built on this file
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
for (const e of events) e._raw ??= JSON.stringify(e);
const START = events[0]._time - 86400, END = events[events.length - 1]._time + 86400;
const clock = t => new Date(t * 1000).toISOString().slice(11, 19), hm = t => clock(t).slice(0, 5);
const show = v => (Array.isArray(v) ? v.map(show).join(', ') : typeof v === 'number' && v > START && v < END ? clock(v) : typeof v === 'number' && !Number.isInteger(v) ? String(Math.round(v * 100) / 100) : String(v ?? ''));
const det = id => detections.find(d => d.id === id);
const VERDICT = {
  escalate: ['Escalate', 'Real, and someone needs to act now'],
  contained: ['Real, but contained', 'An attack that achieved nothing. Block, note and close'],
  benign: ['Benign', 'Expected activity. Fix or tune, then close'],
};
const LABEL = { TargetUserName: 'Account', IpAddress: 'Source address', src_ip: 'Source address', clientip: 'Source address', dest_ip: 'Destination address', dest_port: 'Destination port', host: 'Machine', hosts: 'Machines', User: 'User', SubjectUserName: 'Done by', ParentImage: 'Started by', CommandLine: 'Command', sub_status: 'Sub-status', megabytes: 'Megabytes sent', dc_uri: 'Pages', distinct_urls: 'Different URLs', average_length: 'Average name length', times_cleared: 'Times cleared', added_account: 'Account added', logon_id: 'Logon ID', new_computer: 'New computer', installed_by: 'Installed by', service_names: 'Service accounts' };
const label = k => LABEL[k] || k[0].toUpperCase() + k.slice(1).replace(/_/g, ' ');

/* ---------- saved progress ---------- */
const KEY = SITE.key || 'first-shift-v1';
let saved = { cases: {}, drills: {} };
try { const s = JSON.parse(localStorage.getItem(KEY)); if (s && s.cases && s.drills) saved = s; } catch {}
const save = () => { try { localStorage.setItem(KEY, JSON.stringify(saved)); } catch {} };
const of = id => (saved.cases[id] ??= { hints: 0 });

/* The same four options always appear in the same mixed order. */
const mix = (list, seed) => list.map((x, i) => { let h = 2166136261; for (const c of seed + x + i) h = Math.imul(h ^ c.charCodeAt(0), 16777619); h ^= h >>> 15; return [Math.imul(h, 2246822507) >>> 0, x]; }).sort((a, b) => a[0] - b[0]).map(x => x[1]);
const techniques = a => { const right = det(a.detection).technique, others = [...new Set(detections.map(d => d.technique))].filter(t => t !== right && !t.startsWith(right.split(' ')[0] + '.') && !right.startsWith(t.split(' ')[0] + '.')); return mix([right, ...mix(others, a.id).slice(0, 3)], a.id + 't'); };
function marks(a, c) {
  const v = c.verdict === a.verdict ? 50 : 0, t = c.technique === det(a.detection).technique ? 20 : 0, x = c.action === a.actions[0] ? 30 : 0;
  return { v, t, x, total: Math.max(0, v + t + x - c.hints * 5) };
}
const closed = () => alerts.filter(a => saved.cases[a.id]?.done);
const average = () => { const c = closed(); return c.length ? Math.round(c.reduce((s, a) => s + marks(a, saved.cases[a.id]).total, 0) / c.length) : 0; };

/* ---------- log search ---------- */
function searchBox(id, value, starters = []) {
  return `<div class="search" data-search>
    <label class="l" for="${id}">Search the logs</label>
    <textarea class="code" id="${id}" rows="3" spellcheck="false" autocapitalize="off" autocomplete="off">${esc(value)}</textarea>
    <div class="row"><button type="button" class="main" data-run>Run search</button>${starters.map(([t, q]) => `<button type="button" class="link" data-q="${esc(q)}">${esc(t)}</button>`).join('')}</div>
    <p class="status" role="status" style="margin:12px 0 0"></p><div class="out" tabindex="0" role="region" aria-label="Search results"></div></div>`;
}
const HIDE = new Set(['_time', '_raw', 'index']);
function eventRow(e) {
  const f = Object.entries(e).filter(([k, v]) => !HIDE.has(k) && v !== '' && v != null);
  const raw = e._raw && e._raw[0] !== '{' ? `<div>${esc(e._raw)}</div>` : '';
  return `<div class="ev"><b>${e._time ? clock(e._time) : ''}</b>${esc(e.index || '')}${raw}<div class="f">${f.map(([k, v]) => `<button type="button" data-add="${esc(`${k}="${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`)}" title="Add to the search">${esc(k)}=${esc(v)}</button>`).join('')}</div></div>`;
}
function results(r, limit) {
  if (!r.rows.length) return '';
  if (r.kind === 'events') return r.rows.slice(0, limit).map(eventRow).join('');
  return `<table><thead><tr>${r.columns.map(c => `<th scope="col">${esc(c)}</th>`).join('')}</tr></thead><tbody>${r.rows.slice(0, limit).map(x => `<tr>${r.columns.map(c => `<td>${esc(show(x[c]))}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}
function wireSearch(box, onChange, onResult) {
  const ta = $('textarea', box), st = $('.status', box), out = $('.out', box); let last, limit;
  const paint = () => {
    const n = r => `${r.toLocaleString('en')} ${r === 1 ? 'result' : 'results'}`, ev = c => `${c.toLocaleString('en')} ${c === 1 ? 'event' : 'events'}`, r = last;
    st.className = 'status';
    st.textContent = !r.matched ? 'No events matched. Check the index and field names, or remove a filter.' : !r.rows.length ? `${ev(r.matched)} matched, but a later step removed everything.` : r.kind === 'events' ? `${ev(r.matched)}, newest first${r.rows.length > limit ? `, showing ${limit}` : ''}. Select a field to add it to the search.` : `${n(r.rows.length)} from ${ev(r.matched)}.`;
    out.innerHTML = results(r, limit) + (r.rows.length > limit ? '<p style="margin:12px 0"><button type="button" data-more>Show 100 more</button></p>' : '');
  };
  const run = () => {
    onChange?.(ta.value); limit = 100;
    try { last = SPL.run(events, ta.value); paint(); out.scrollTop = 0; onResult?.(last); }
    catch (e) { out.innerHTML = ''; st.className = 'status err'; st.textContent = e instanceof SPL.SPLError ? e.message : 'That search could not be run. Check it for typing mistakes.'; onResult?.(null); }
  };
  box.addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    if ('run' in b.dataset) run();
    if (b.dataset.q) { ta.value = b.dataset.q; run(); }
    if ('more' in b.dataset) { limit += 100; paint(); }
    if (b.dataset.add) { const [first, ...rest] = ta.value.split('|'); ta.value = [first.trim() + ' ' + b.dataset.add + (rest.length ? ' ' : ''), ...rest].join('|'); run(); ta.focus(); }
  });
  ta.addEventListener('input', () => onChange?.(ta.value));
  ta.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); run(); } });
  return run;
}

/* ---------- reference pieces ---------- */
const table = (head, rows) => `<div class="scroll"><table><thead><tr>${head.map(h => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
const inline = s => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
const md = s => { let list = false, h = ''; for (const l of s.split('\n').slice(1)) { const li = l.startsWith('- '); if (li !== list) { h += li ? '<ul>' : '</ul>'; list = li; } if (li) h += `<li>${inline(l.slice(2))}</li>`; else if (l.startsWith('## ')) h += `<h3>${inline(l.slice(3))}</h3>`; else if (l.trim()) h += `<p>${inline(l)}</p>`; } return `<div class="md">${h}${list ? '</ul>' : ''}</div>`; };
const bookTitle = k => playbooks[k].split('\n')[0].slice(2);
const companyBlock = () => `<h3>Assets</h3>${table(['Name', 'Address', 'What it is'], context.assets.map(a => a.slice(0, 3)))}
  <h3 style="margin-top:20px">Changes and schedules</h3>${table(['Change', 'When', 'What'], context.changes)}
  <h3 style="margin-top:20px">Approved services</h3>${table(['Service', 'What it does'], context.services)}
  <h3 style="margin-top:20px">House rules</h3><ul>${context.notes.map(n => `<li>${esc(n)}</li>`).join('')}</ul>`;
const decoder = id => `<div data-decoder><label class="l" for="${id}" style="margin-top:0">Encoded text</label><textarea class="code" id="${id}" rows="3" spellcheck="false" placeholder="Paste the part after -enc or -EncodedCommand"></textarea><p class="status" style="margin:12px 0 6px">Decoded text appears here. Nothing is run.</p><pre hidden></pre></div>`;
function wireDecoder(box) {
  $('textarea', box).addEventListener('input', e => {
    const p = $('pre', box), st = $('.status', box), v = e.target.value.trim().split(/\s+/).pop(); p.hidden = true;
    if (!v) { st.textContent = 'Decoded text appears here. Nothing is run.'; return; }
    try {
      const b = Uint8Array.from(atob(v), c => c.charCodeAt(0)), wide = b.length > 1 && b.filter((x, i) => i % 2 && x === 0).length > b.length / 4;
      p.textContent = new TextDecoder(wide ? 'utf-16le' : 'utf-8').decode(b); p.hidden = false; st.textContent = wide ? 'Decoded as UTF-16, which is what PowerShell uses.' : 'Decoded as UTF-8.';
    } catch { st.textContent = 'That is not valid Base64. Copy only the encoded part, with nothing before or after it.'; }
  });
}
const FIELDS = SITE.fields || [
  ['linux', 'SSH logins, sudo and new users', 'host, user, src_ip, action'],
  ['windows', 'Logons (4624, 4625), groups (4732), cleared logs (1102), new processes (1)', 'host, EventCode, TargetUserName, IpAddress, Image, ParentImage, CommandLine'],
  ['network', 'Firewall (soclab:firewall) and DNS (soclab:dns)', 'src_ip, dest_ip, dest_port, action, bytes_out, query, answer'],
  ['web', 'Requests to the public website', 'clientip, method, uri, status, bytes'],
];
const SPLHELP = SITE.splHelp || [
  ['index=linux action=failure', 'Terms side by side must all match'], ['CommandLine=*powershell*', '* matches anything'], ['status>=400 NOT clientip=192.0.2.*', 'Compare numbers, or leave things out'],
  ['| stats count by src_ip', 'Count for each source'], ['| stats dc(user) as users by src_ip', 'Count different users'], ['| where count > 20', 'Keep rows that pass a test'],
  ['| eval mb=round(bytes/1048576)', 'Work out a new field'], ['| bin span=5m _time as window', 'Group time into blocks'], ['| sort -count | head 5', 'Largest first, top five'], ['| table _time host user', 'Choose the columns'],
];
const splBlock = () => `${table(['Index', 'What it holds', 'Useful fields'], FIELDS)}<h3 style="margin:20px 0 6px">Building a search</h3><div class="scroll"><table><tbody>${SPLHELP.map(([q, t]) => `<tr><td><code>${esc(q)}</code></td><td>${esc(t)}</td></tr>`).join('')}</tbody></table></div>`;

/* ---------- alerts page ---------- */
function shiftPage(id) {
  const open = alerts.find(a => a.id === id), cur = open || alerts[0], done = closed();
  $('#main').innerHTML = `${done.length === alerts.length ? endOfShift() : ''}
  <div class="wrap"><div class="intro${open ? ' reading' : ''}"${done.length === alerts.length ? ' hidden' : ''}><div><h1>${SITE.headline || '16 alerts came in on Monday. Which ones matter?'}</h1>
    <p>${SITE.intro || 'You are the analyst on duty at Kestrel Logistics. Search the logs, decide what each alert means, and see what you missed.'}</p></div>
    <div class="tally"><b>${done.length}/${alerts.length}</b><span>closed${done.length ? `, average score ${average()}` : ''}</span></div></div>
  <div class="desk${open ? ' open' : ''}"><ol class="queue">${alerts.map(a => {
    const d = det(a.detection), c = saved.cases[a.id];
    return `<li><a href="#${a.id}" class="${['critical', 'high'].includes(d.severity) ? 'hot' : ''}"${a === cur ? ' aria-current="true"' : ''}><time>${hm(a.last)}</time><span class="t">${esc(d.title)}</span><span class="s">${c?.done ? marks(a, c).total + '/100' : ''}</span><span class="m">${d.severity[0].toUpperCase() + d.severity.slice(1)}, ${esc(String(a.entity).split('\\').pop())}</span></a></li>`;
  }).join('')}</ol><article class="case" id="case"></article></div></div>`;
  casePanel(cur);
  $('#copy')?.addEventListener('click', e => copy(e.target, report()));
  $('#reset')?.addEventListener('click', e => { if (e.target.dataset.sure) { saved.cases = {}; save(); location.hash = 'shift'; route(); } else { e.target.dataset.sure = 1; e.target.textContent = `Select again to erase all ${alerts.length} answers`; } });
}
function casePanel(a) {
  const d = det(a.detection), c = saved.cases[a.id] || { hints: 0 }, box = $('#case'), first = a.row[d.entity];
  const field = d.entity, value = String(first).replace(/\\/g, '\\\\');
  const opts = (name, list) => list.map((o, i) => { const [v, t, s] = Array.isArray(o) ? o : [o, o]; return `<label class="opt"><input type="radio" name="${name}" id="${name}-${i}" value="${esc(v)}"${c[name] === v ? ' checked' : ''}><span>${esc(t)}${s ? `<small style="display:block">${esc(s)}</small>` : ''}</span></label>`; }).join('');
  box.innerHTML = `<a class="back" href="#shift">All alerts</a><h2>${esc(d.title)}</h2><p class="sub">${esc(d.about)}</p>
  <dl class="facts"><dt>Seen</dt><dd>${clock(a.first)}${a.last !== a.first ? ' to ' + clock(a.last) : ''} UTC</dd>${Object.entries(a.row).map(([k, v]) => `<dt>${esc(label(k))}</dt><dd${k === 'CommandLine' ? ' class="long"' : ''}>${esc(show(v))}</dd>`).join('')}</dl>
  <section><h3>Investigate</h3>${searchBox('q', c.query ?? `index=${/index=(\w+)/.exec(d.spl)[1]} ${d.pivot ? d.pivot.replace('{}', value) : `${field}="${value}"`}`, [['Show the rule that fired', d.spl]])}</section>
  <section style="margin-top:20px"><div id="hints"></div>
  <details><summary>Assets, changes and house rules</summary><div>${companyBlock()}</div></details>
  <details><summary>Playbook: ${esc(bookTitle(d.playbook))}</summary><div>${md(playbooks[d.playbook])}</div></details>
  <details><summary>Search help</summary><div>${splBlock()}</div></details>
  ${SITE.codes ? `<details><summary>Event and error codes</summary><div>${SITE.codes}</div></details>` : `<details><summary>Base64 decoder</summary><div>${decoder('dec')}</div></details>`}</section>
  <section id="decide"></section>`;
  wireSearch($('[data-search]', box), v => { of(a.id).query = v; save(); }); if (!SITE.codes) wireDecoder($('[data-decoder]', box));
  const hints = () => {
    const n = c.hints;
    $('#hints').innerHTML = `${a.hints.slice(0, n).map(h => `<p><strong>Hint:</strong> ${esc(h)}</p>`).join('')}${n < 2 && !c.done ? `<p><button type="button" class="link" id="hint">${n ? 'Show another hint' : 'Show a hint'} (costs 5 points)</button></p>` : ''}`;
    $('#hint')?.addEventListener('click', () => { const k = of(a.id); k.hints = c.hints = n + 1; save(); hints(); ($('#hint') || $('#q')).focus(); });
  };
  hints();
  if (c.done) return resultPanel(a, c);
  $('#decide').innerHTML = `<h3>Decide</h3><form id="f"><fieldset><legend>What is it?</legend>${opts('verdict', Object.entries(VERDICT).map(([k, [t, s]]) => [k, t, s]))}</fieldset>
    <fieldset><legend>Which ATT&amp;CK technique does this rule look for?</legend>${opts('technique', techniques(a))}</fieldset>
    <fieldset><legend>What do you do?</legend>${opts('action', mix(a.actions, a.id))}</fieldset>
    <label class="l" for="note">Your case note</label><textarea id="note" rows="4" placeholder="What happened, how you know, and what should happen next">${esc(c.note)}</textarea>
    <p class="sub" style="margin:6px 0 14px">Not scored. You can compare it with a model note afterwards.</p><button class="main">Close alert</button> <p class="err" role="alert" id="msg" style="margin-top:10px"></p></form>`;
  const f = $('#f');
  f.addEventListener('input', () => { const k = Object.assign(of(a.id), Object.fromEntries(new FormData(f)), { note: $('#note').value }); k.hints ??= 0; save(); });
  f.addEventListener('submit', e => {
    e.preventDefault(); const k = Object.fromEntries(new FormData(f));
    if (!k.verdict || !k.technique || !k.action) { $('#msg').textContent = 'Answer all three questions to close the alert.'; return; }
    Object.assign(of(a.id), k, { note: $('#note').value, done: true }); save(); shiftPage(a.id);
    const r = $('#decide'); r.scrollIntoView({ block: 'start' }); $('h3', r).focus({ preventScroll: true });
  });
}
function resultPanel(a, c) {
  const m = marks(a, c), d = det(a.detection), next = alerts.find(x => !saved.cases[x.id]?.done);
  const line = (ok, q, right, mine) => `<li><span class="${ok ? 'ok' : 'bad'}">${ok ? 'Correct' : 'Missed'}</span>: ${q} ${ok ? esc(right) : `The answer is “${esc(right)}”. You chose “${esc(mine)}”.`}</li>`;
  $('#decide').innerHTML = `<div class="result"><h3 tabindex="-1">Your score</h3><p class="big" style="margin:8px 0 0">${m.total}</p>
    <ul class="marks">${line(m.v, 'What it was.', VERDICT[a.verdict][0], VERDICT[c.verdict][0])}${line(m.t, 'Technique.', d.technique, c.technique)}${line(m.x, 'What to do.', a.actions[0], c.action)}${c.hints ? `<li>${c.hints} ${c.hints === 1 ? 'hint' : 'hints'} used, ${c.hints * 5} points off</li>` : ''}</ul>
    <h3>Why</h3><p style="margin-top:6px">${esc(a.why)}</p><p><button type="button" class="link" id="worked">Run the search that shows it</button></p>
    ${c.note ? `<h3>Your note</h3><blockquote><p>${esc(c.note)}</p></blockquote>` : ''}<h3>A model note</h3><blockquote><p>${esc(a.note)}</p></blockquote>
    <div class="row">${next ? `<button type="button" class="main" id="next">Next alert</button>` : ''}<button type="button" id="again">Try this one again</button></div></div>`;
  $('#worked').addEventListener('click', () => { $('#q').value = a.query; $('#case [data-run]').click(); $('#q').scrollIntoView({ block: 'center' }); });
  $('#next')?.addEventListener('click', () => { location.hash = next.id; });
  $('#again').addEventListener('click', () => { saved.cases[a.id] = { hints: 0, query: c.query }; save(); shiftPage(a.id); $('#decide').scrollIntoView(); });
}
function tally() {
  const miss = alerts.filter(a => a.verdict === 'escalate' && saved.cases[a.id].verdict !== 'escalate').length, noise = alerts.filter(a => a.verdict !== 'escalate' && saved.cases[a.id].verdict === 'escalate').length;
  return { miss, noise };
}
const CHAIN = SITE.chain || ['encoded-powershell-winword-exe', 'scheduled-task-user-path-fin-ws07', 'dns-tunnel-10-10-10-27', 'large-outbound-transfer-10-10-10-27', 'security-log-cleared-fin-ws07'];
const STEP = SITE.steps || ['A phishing document starts PowerShell and downloads a program', 'A scheduled task keeps that program running', 'The program talks to its owner through DNS lookups', '680 MB leaves for the address that served the download', 'The attacker clears the security log'];
const plural = (n, one, many) => `${n || 'no'} ${n === 1 ? one : many}`;
function endOfShift() {
  const { miss, noise } = tally();
  return `<section class="end"><div class="wrap"><h1>Shift finished. Average score ${average()}.</h1>
    <p>You missed ${plural(miss, 'alert', 'alerts')} that needed escalating, and escalated ${plural(noise, 'alert', 'alerts')} that didn't.</p>
    <p><strong>${SITE.chainIntro || 'Five of these alerts were one break-in on FIN-WS07:'}</strong></p><dl class="chain">${CHAIN.map((id, i) => `<dt>${hm(alerts.find(a => a.id === id).last)}</dt><dd>${STEP[i]}</dd>`).join('')}</dl>
    <div class="row"><button type="button" id="copy">Copy shift report</button><button type="button" id="reset">Start the shift again</button></div></div></section>`;
}
const report = () => `# Shift report, Kestrel Logistics, ${SITE.date || '14 December 2026'}\n\n${SITE.name || 'First Shift'} practice. Average score ${average()}.\n\n` + alerts.map(a => { const c = saved.cases[a.id]; return `## ${hm(a.last)} ${det(a.detection).title}\n- Decision: ${VERDICT[c.verdict][0]}\n- Technique: ${c.technique}\n- Action: ${c.action}\n${c.note ? `- Note: ${c.note}\n` : ''}`; }).join('\n');
async function copy(b, text) { try { await navigator.clipboard.writeText(text); b.textContent = 'Copied'; } catch { b.textContent = 'Your browser blocked copying'; } }

/* ---------- drills ---------- */
const cell = v => { const n = Number(v); return v !== '' && v != null && !isNaN(n) ? String(Math.round(n * 1e4) / 1e4) : show(v).toLowerCase(); };
const shape = r => r.rows.map(x => r.columns.map(c => cell(x[c])).sort().join('\u0001')).sort().join('\u0002');
function check(d, r) {
  const want = SPL.run(events, d.answer);
  if (r.kind !== 'table') return [false, 'You have the raw events. Finish with stats or table to answer the question.'];
  if (shape(r) === shape(want)) return [true, 'Correct.'];
  if (r.columns.length !== want.columns.length) return [false, `Your result has ${r.columns.length} ${r.columns.length === 1 ? 'column' : 'columns'}. The answer has ${want.columns.length}.`];
  if (r.rows.length !== want.rows.length) return [false, `Your result has ${r.rows.length} ${r.rows.length === 1 ? 'row' : 'rows'}. The answer has ${want.rows.length}.`];
  return [false, 'The right shape, but the values are different. Check your filters.'];
}
function drillsPage() {
  const n = () => drills.filter(d => saved.drills[d.id]?.done).length;
  $('#main').innerHTML = `<div class="wrap page"><h1>Learn to search the logs</h1><p>${SITE.drillsIntro || "Ten questions on Monday's logs, from a simple count to a detection of your own."} <strong id="dn">${n()} of ${drills.length} answered.</strong></p>
    <details style="margin-top:20px"><summary>Search help</summary><div>${splBlock()}</div></details>
    ${drills.map((d, i) => { const s = saved.drills[d.id] || {}; return `<section class="drill${s.done ? ' done' : ''}" data-d="${d.id}" style="margin-top:${i ? 0 : 26}px"><div class="no">${i + 1}</div><div><h3>${esc(d.ask)}</h3><p class="sub">${esc(d.teaches)}</p>${searchBox('d-' + d.id, s.query || '')}
      <p class="v" role="status" style="margin-top:12px;font-weight:700">${s.done ? 'Correct.' : ''}</p><div class="row"><button type="button" class="link" data-hint>Show a hint</button><button type="button" class="link" data-answer>Show an answer</button></div><p class="h" style="margin-top:8px"></p></div></section>`; }).join('')}</div>`;
  for (const el of $$('.drill')) {
    const d = drills.find(x => x.id === el.dataset.d), v = $('.v', el), mine = () => (saved.drills[d.id] ??= {});
    wireSearch($('[data-search]', el), q => { mine().query = q; save(); }, r => {
      if (!r) { v.textContent = ''; return; } const [ok, msg] = check(d, r); v.textContent = msg; v.className = ok ? 'v' : 'v err';
      if (ok) { mine().done = true; save(); el.classList.add('done'); $('#dn').textContent = `${n()} of ${drills.length} answered.`; }
    });
    $('[data-hint]', el).addEventListener('click', () => { $('.h', el).textContent = d.hint; });
    $('[data-answer]', el).addEventListener('click', () => { $('.h', el).innerHTML = `<code>${esc(d.answer)}</code>`; });
  }
}

/* ---------- handbook and lab ---------- */
function handbookPage() {
  $('#main').innerHTML = `<div class="wrap page"><h1>Handbook</h1><p>What an analyst at Kestrel Logistics keeps open during a shift.</p>
  <section><h2>The company</h2>${companyBlock()}</section>
  <section><h2>Playbooks</h2>${Object.keys(playbooks).map(k => `<details><summary>${esc(bookTitle(k))}</summary><div>${md(playbooks[k])}</div></details>`).join('')}</section>
  <section><h2>Searching the logs</h2>${splBlock()}<p style="margin-top:14px">The search here covers the common parts of Splunk's language. It skips the rest, including timechart, join and subsearches.</p></section>
  ${SITE.codes ? `<section><h2>Event and error codes</h2>${SITE.codes}</section>` : `<section><h2>Base64 decoder</h2>${decoder('dec')}</section>`}</div>`;
  if (!SITE.codes) wireDecoder($('[data-decoder]'));
}
const rulesBlock = () => `<section><h2>The ${detections.length} detections</h2>${detections.map(d => `<details><summary>${esc(d.title)}</summary><div><p>${esc(d.about)}</p><pre>${esc(d.spl)}</pre><p><strong>Technique:</strong> ${esc(d.technique)}</p><p><strong>False positives:</strong> ${esc(d.false_positives)}</p></div></details>`).join('')}</section>`;
function labPage() {
  if (SITE.lab) { $('#main').innerHTML = `<div class="wrap page">${SITE.lab}${rulesBlock()}</div>`; return; }
  $('#main').innerHTML = `<div class="wrap page"><h1>Run the real thing at home</h1><p>The same logs and detections come as a home lab: Splunk, a weak server to attack and an attacker machine, all in Docker on your own computer.</p>
  <section><h2>Start it</h2><p>You need Docker, about 4 GB of free memory and an x86-64 computer.</p><pre>git clone https://github.com/prathampal/Splunk-SOC-Home-Lab.git
cd Splunk-SOC-Home-Lab
cp .env.example .env      # set a password and accept Splunk's terms
docker compose up -d --build</pre><p>Open <code>http://localhost:8000</code>, then set off some alerts:</p><pre>docker compose run --rm attacker scan
docker compose run --rm attacker brute-force</pre><p>The attacker can only reach the lab's own target. <a href="https://github.com/prathampal/Splunk-SOC-Home-Lab#readme">Read the full guide on GitHub</a>.</p></section>
  ${rulesBlock()}</div>`;
}

/* ---------- pages ---------- */
let prev;
function route() {
  const h = location.hash.slice(1), page = { drills: drillsPage, handbook: handbookPage, lab: labPage, ...(SITE.pages && Object.fromEntries(Object.entries(SITE.pages).map(([k, f]) => [k, () => f({ main: $('#main'), saved, save, copy, esc })]))) }[h], isAlert = alerts.some(a => a.id === h);
  page ? page() : shiftPage(h);
  for (const a of $$('.top nav a')) { if (a.hash.slice(1) === (page ? h : 'shift')) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
  if (prev !== undefined) { if (isAlert && innerWidth > 960) $('.desk').scrollIntoView(); else scrollTo(0, 0); $('#main').focus({ preventScroll: true }); }
  prev = h;
}
addEventListener('hashchange', route); route();
}
