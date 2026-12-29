/* A small, dependency-free subset of Splunk's Search Processing Language.
   It runs in the browser for the practice site and in Node for the detection tests.
   Use: SPL.run(events, 'index=linux action=failure | stats count by src_ip') -> {rows, columns, kind, matched} */
{
const COMMANDS = ['search','where','eval','stats','bin','bucket','table','fields','sort','head','tail','dedup','top','rare','rename','rex'];
class SPLError extends Error {}
const fail = m => { throw new SPLError(m); };
const isNil = v => v === undefined || v === null || v === '';
const num = v => (typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' && !isNaN(v) ? Number(v) : NaN);
const list = v => (Array.isArray(v) ? v : [v]);

/* Split on pipes that are outside double quotes. */
function pipes(q) {
  const out = ['']; let quoted = false;
  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    if (c === '\\' && quoted) { out[out.length - 1] += c + (q[++i] ?? ''); continue; }
    if (c === '"') quoted = !quoted;
    if (c === '|' && !quoted) out.push(''); else out[out.length - 1] += c;
  }
  if (quoted) fail('A double quote is opened but never closed.');
  return out.map(s => s.trim());
}
const unquote = s => s.replace(/\\(["\\])/g, '$1');

/* ---------- search: field=value terms, wildcards, AND / OR / NOT, IN ---------- */
function wildcard(pattern) {
  const body = String(pattern).split('*').map(s => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[\\s\\S]*');
  return new RegExp('^' + body + '$', 'i');
}
function searchTokens(s) {
  const re = /\s*(?:(\()|(\))|(,)|(!=|<=|>=|=|<|>)|"((?:[^"\\]|\\.)*)"|([^\s()=<>!,"]+))/gy;
  const out = []; let m; re.lastIndex = 0;
  while (re.lastIndex < s.length) {
    if (!s.slice(re.lastIndex).trim()) break;
    const at = re.lastIndex; m = re.exec(s);
    if (!m) fail(`Can't read the search near "${s.slice(at, at + 20).trim()}".`);
    if (m[1]) out.push({ t: '(' }); else if (m[2]) out.push({ t: ')' }); else if (m[3]) out.push({ t: ',' });
    else if (m[4]) out.push({ t: 'op', v: m[4] });
    else if (m[5] !== undefined) out.push({ t: 'str', v: unquote(m[5]) });
    else out.push({ t: 'word', v: m[6] });
  }
  return out;
}
function searchFilter(s) {
  const tk = searchTokens(s); let i = 0;
  const kw = w => tk[i]?.t === 'word' && tk[i].v === w;
  const or = () => { let a = and(); while (kw('OR')) { i++; const l = a, r = and(); a = e => l(e) || r(e); } return a; };
  const and = () => {
    let a = not();
    while (i < tk.length && tk[i].t !== ')' && !kw('OR')) { if (kw('AND')) i++; const l = a, r = not(); a = e => l(e) && r(e); }
    return a;
  };
  const not = () => { if (kw('NOT')) { i++; const r = not(); return e => !r(e); } return atom(); };
  const value = () => { const t = tk[i++]; if (!t || (t.t !== 'word' && t.t !== 'str')) fail('A value is missing after a comparison.'); return t.v; };
  const atom = () => {
    const t = tk[i++];
    if (!t) fail('The search ends too early. Is a term missing?');
    if (t.t === '(') { const r = or(); if (tk[i++]?.t !== ')') fail('A bracket is opened but never closed.'); return r; }
    if (t.t !== 'word' && t.t !== 'str') fail(`Unexpected "${t.v || t.t}" in the search.`);
    const next = tk[i];
    if (next?.t === 'op') {
      i++; const v = value(), f = t.v, op = next.v;
      if (op === '=' || op === '!=') {
        const re = wildcard(v), hit = e => !isNil(e[f]) && list(e[f]).some(x => re.test(String(x)));
        return op === '=' ? hit : e => !isNil(e[f]) && !hit(e);
      }
      const n = num(v); if (isNaN(n)) fail(`${f}${op}${v} needs a number on the right.`);
      return e => { const x = num(e[f]); return op === '<' ? x < n : op === '>' ? x > n : op === '<=' ? x <= n : x >= n; };
    }
    if (next?.t === 'word' && next.v.toUpperCase() === 'IN' && tk[i + 1]?.t === '(') {
      i += 2; const vals = [];
      while (tk[i] && tk[i].t !== ')') { if (tk[i].t === ',') i++; else vals.push(wildcard(value())); }
      if (tk[i++]?.t !== ')') fail('IN (...) is missing its closing bracket.');
      return e => !isNil(e[t.v]) && list(e[t.v]).some(x => vals.some(r => r.test(String(x))));
    }
    if (t.v === '*') return () => true;
    const re = new RegExp(String(t.v).split('*').map(x => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*'), 'i');
    return e => re.test(e._raw ?? '');
  };
  if (!tk.length) return () => true;
  const r = or(); if (i < tk.length) fail('There is an extra closing bracket in the search.');
  return r;
}

/* ---------- eval / where expressions ---------- */
const like = (s, p) => new RegExp('^' + String(p).replace(/[.+?^${}()|[\]\\*]/g, '\\$&').replace(/%/g, '[\\s\\S]*').replace(/_/g, '.') + '$').test(String(s));
const pad = n => String(n).padStart(2, '0');
const strftime = (t, f) => { const d = new Date(num(t) * 1000); return isNaN(d) ? null : String(f).replace(/%([YmdHMSFT%])/g, (_, c) => ({ Y: d.getUTCFullYear(), m: pad(d.getUTCMonth() + 1), d: pad(d.getUTCDate()), H: pad(d.getUTCHours()), M: pad(d.getUTCMinutes()), S: pad(d.getUTCSeconds()), F: d.toISOString().slice(0, 10), T: d.toISOString().slice(11, 19), '%': '%' })[c]); };
const FN = {
  if: (e, a) => (a[0](e) === true ? a[1](e) : a[2](e)),
  case: (e, a) => { for (let i = 0; i + 1 < a.length; i += 2) if (a[i](e) === true) return a[i + 1](e); return null; },
  coalesce: (e, a) => { for (const f of a) { const v = f(e); if (!isNil(v)) return v; } return null; },
  isnull: (e, a) => isNil(a[0](e)), isnotnull: (e, a) => !isNil(a[0](e)),
  true: () => true, false: () => false, null: () => null, now: () => Math.floor(Date.now() / 1000),
  len: (e, a) => { const v = a[0](e); return isNil(v) ? null : String(v).length; },
  lower: (e, a) => { const v = a[0](e); return isNil(v) ? null : String(v).toLowerCase(); },
  upper: (e, a) => { const v = a[0](e); return isNil(v) ? null : String(v).toUpperCase(); },
  like: (e, a) => { const v = a[0](e); return !isNil(v) && like(v, a[1](e)); },
  match: (e, a) => { const v = a[0](e); return !isNil(v) && regex(a[1](e)).test(String(v)); },
  round: (e, a) => { const p = 10 ** (a[1] ? a[1](e) : 0); return Math.round(num(a[0](e)) * p) / p; },
  floor: (e, a) => Math.floor(num(a[0](e))), ceiling: (e, a) => Math.ceil(num(a[0](e))), abs: (e, a) => Math.abs(num(a[0](e))),
  tonumber: (e, a) => { const n = num(a[0](e)); return isNaN(n) ? null : n; }, tostring: (e, a) => String(a[0](e)),
  mvcount: (e, a) => { const v = a[0](e); return isNil(v) ? null : list(v).length; },
  strftime: (e, a) => strftime(a[0](e), a[1](e)),
};
function regex(src) {
  let flags = ''; src = String(src).replace(/^\(\?i\)/, () => { flags = 'i'; return ''; }).replace(/\(\?P</g, '(?<');
  try { return new RegExp(src, flags); } catch { fail(`That regular expression isn't valid: ${src}`); }
}
function exprTokens(s) {
  const re = /\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|(\d+(?:\.\d+)?)(?![\w.])|([A-Za-z_][\w:]*)|(==|!=|<=|>=|[=<>+\-*\/%.(),]))/gy;
  const out = []; re.lastIndex = 0;
  while (s.slice(re.lastIndex).trim()) {
    const at = re.lastIndex, m = re.exec(s);
    if (!m) fail(`Can't read the expression near "${s.slice(at, at + 20).trim()}".`);
    if (m[1] !== undefined) out.push({ t: 'str', v: m[1].replace(/\\"/g, '"') });
    else if (m[2] !== undefined) out.push({ t: 'id', v: m[2], q: true }); else if (m[3]) out.push({ t: 'num', v: Number(m[3]) });
    else if (m[4]) out.push({ t: 'id', v: m[4] }); else out.push({ t: m[5] });
  }
  return out;
}
function expression(s) {
  const tk = exprTokens(s); let i = 0;
  if (!tk.length) fail('An expression is missing.');
  const kw = w => tk[i]?.t === 'id' && !tk[i].q && tk[i].v.toUpperCase() === w;
  const or = () => { let a = and(); while (kw('OR')) { i++; const l = a, r = and(); a = e => l(e) === true || r(e) === true; } return a; };
  const and = () => { let a = not(); while (kw('AND')) { i++; const l = a, r = not(); a = e => l(e) === true && r(e) === true; } return a; };
  const not = () => { if (kw('NOT')) { i++; const r = not(); return e => r(e) !== true; } return cmp(); };
  const cmp = () => {
    const a = add(), op = tk[i]?.t;
    if (!['=', '==', '!=', '<', '>', '<=', '>='].includes(op)) return a;
    i++; const b = add();
    return e => {
      let x = a(e), y = b(e); if (isNil(x) || isNil(y)) return false;
      const n = num(x), m = num(y); if (!isNaN(n) && !isNaN(m)) { x = n; y = m; } else { x = String(x); y = String(y); }
      return op === '!=' ? x !== y : op === '<' ? x < y : op === '>' ? x > y : op === '<=' ? x <= y : op === '>=' ? x >= y : x === y;
    };
  };
  const add = () => {
    let a = mul();
    while (['+', '-', '.'].includes(tk[i]?.t)) {
      const op = tk[i++].t, l = a, r = mul();
      a = e => { const x = l(e), y = r(e); if (isNil(x) || isNil(y)) return null; if (op === '.') return String(x) + String(y);
        const n = num(x), m = num(y); return op === '-' ? n - m : isNaN(n) || isNaN(m) ? String(x) + String(y) : n + m; };
    }
    return a;
  };
  const mul = () => { let a = unary(); while (['*', '/', '%'].includes(tk[i]?.t)) { const op = tk[i++].t, l = a, r = unary(); a = e => { const n = num(l(e)), m = num(r(e)), v = op === '*' ? n * m : op === '/' ? n / m : n % m; return isFinite(v) ? v : null; }; } return a; };
  const unary = () => { if (tk[i]?.t === '-') { i++; const r = unary(); return e => -num(r(e)); } return atom(); };
  const atom = () => {
    const t = tk[i++]; if (!t) fail('The expression ends too early.');
    if (t.t === 'str' || t.t === 'num') return () => t.v;
    if (t.t === '(') { const r = or(); if (tk[i++]?.t !== ')') fail('A bracket is opened but never closed.'); return r; }
    if (t.t !== 'id') fail(`Unexpected "${t.t}" in the expression.`);
    if (tk[i]?.t !== '(' || t.q) return e => e[t.v];
    const fn = Object.hasOwn(FN, t.v.toLowerCase()) && FN[t.v.toLowerCase()]; if (!fn) fail(`${t.v}() isn't supported here. Try: ${Object.keys(FN).join(', ')}.`);
    i++; const args = [];
    while (tk[i] && tk[i].t !== ')') { args.push(or()); if (tk[i]?.t === ',') i++; else break; }
    if (tk[i++]?.t !== ')') fail(`${t.v}(...) is missing its closing bracket.`);
    return e => fn(e, args);
  };
  const r = or(); if (i < tk.length) fail(`Unexpected "${tk[i].v ?? tk[i].t}" in the expression.`);
  return r;
}

/* ---------- commands ---------- */
const words = s => { const out = []; s.replace(/"((?:[^"\\]|\\.)*)"|'([^']*)'|[^\s,"']+/g, (m, a, b) => { out.push(a ?? b ?? m); }); return out; };
const compare = (a, b) => { const x = num(a), y = num(b); if (!isNaN(x) && !isNaN(y)) return x - y; return String(a ?? '') < String(b ?? '') ? -1 : String(a ?? '') > String(b ?? '') ? 1 : 0; };
const seconds = s => { const m = /^(\d+)(s|m|h|d)[a-z]*$/i.exec(s || ''); if (!m) fail('bin needs a time span such as span=5m or span=1h.'); return m[1] * { s: 1, m: 60, h: 3600, d: 86400 }[m[2].toLowerCase()]; };
const AGG = {
  count: v => v.length, dc: v => new Set(v.map(String)).size, sum: v => v.map(num).filter(n => !isNaN(n)).reduce((a, b) => a + b, 0),
  avg: v => { const n = v.map(num).filter(x => !isNaN(x)); return n.length ? n.reduce((a, b) => a + b, 0) / n.length : null; },
  min: v => (v.length ? v.reduce((a, b) => (compare(b, a) < 0 ? b : a)) : null), max: v => (v.length ? v.reduce((a, b) => (compare(b, a) > 0 ? b : a)) : null),
  values: v => { const u = [...new Set(v.map(String))].sort(); return u.length > 1 ? u : u[0] ?? null; },
  list: v => (v.length > 1 ? v.slice(0, 100) : v[0] ?? null),
};
const TIMED = { earliest: v => v[0], latest: v => v[v.length - 1] };
function groupBy(rows, by) {
  const g = new Map();
  for (const r of rows) {
    if (by.some(f => isNil(r[f]))) continue;
    const k = JSON.stringify(by.map(f => r[f])); if (!g.has(k)) g.set(k, []); g.get(k).push(r);
  }
  return [...g.values()];
}
function stats(rows, arg) {
  const m = /^([\s\S]*?)(?:\s+by\s+([\s\S]+))?$/i.exec(arg), by = m[2] ? words(m[2]) : [];
  const re = /\s*,?\s*([a-z_]+)(?:\(\s*("[^"]+"|[^)]*?)\s*\))?(?:\s+as\s+("[^"]+"|[\w.]+))?\s*,?/gyi, aggs = []; re.lastIndex = 0;
  while (m[1].slice(re.lastIndex).trim()) {
    const x = re.exec(m[1]); if (!x) fail(`stats can't read "${m[1].trim()}". Example: stats count dc(user) as users by src_ip`);
    let fn = x[1].toLowerCase(); if (fn === 'distinct_count') fn = 'dc'; if (fn === 'c') fn = 'count'; if (fn === 'mean') fn = 'avg';
    if (!Object.hasOwn(AGG, fn) && !Object.hasOwn(TIMED, fn)) fail(`stats doesn't know ${x[1]}(). Try: ${[...Object.keys(AGG), ...Object.keys(TIMED)].join(', ')}.`);
    if (fn !== 'count' && !x[2]) fail(`${fn} needs a field, such as ${fn}(user).`);
    const f = x[2]?.replace(/"/g, ''); aggs.push({ fn, f, as: x[3]?.replace(/"/g, '') || (f ? `${fn}(${f})` : fn) });
  }
  if (!aggs.length) fail('stats needs at least one function, such as stats count by src_ip');
  const groups = by.length ? groupBy(rows, by) : [rows];
  const out = groups.map(g => {
    const o = {}; by.forEach(f => (o[f] = g[0][f]));
    for (const a of aggs) {
      if (!a.f) { o[a.as] = g.length; continue; }
      const src = TIMED[a.fn] ? [...g].sort((p, q) => p._time - q._time) : g, v = src.filter(r => !isNil(r[a.f])).flatMap(r => list(r[a.f]));
      o[a.as] = (AGG[a.fn] || TIMED[a.fn])(v) ?? null;
    }
    return o;
  });
  out.sort((a, b) => { for (const f of by) { const c = compare(a[f], b[f]); if (c) return c; } return 0; });
  return { rows: out, columns: [...by, ...aggs.map(a => a.as)] };
}
function command(name, arg, st) {
  const set = (rows, columns = st.columns, kind = st.kind) => ({ rows, columns, kind });
  const need = eg => arg || fail(`${name} needs something after it, such as: ${eg}`);
  switch (name) {
    case 'search': return set(st.rows.filter(searchFilter(arg)));
    case 'where': { need('where count > 20'); const f = expression(arg); return set(st.rows.filter(r => f(r) === true)); }
    case 'eval': {
      need('eval size=len(query)'); let depth = 0, q = false, parts = [''];
      for (const c of arg) { if (c === '"') q = !q; if (!q && c === '(') depth++; if (!q && c === ')') depth--; if (c === ',' && !q && !depth) parts.push(''); else parts[parts.length - 1] += c; }
      const sets = parts.map(p => { const m = /^\s*(?:"([^"]+)"|([\w.]+))\s*=(?!=)([\s\S]+)$/.exec(p); if (!m) fail('eval needs the form eval newfield=expression'); return [m[1] || m[2], expression(m[3])]; });
      return set(st.rows.map(r => { const o = { ...r }; for (const [f, x] of sets) o[f] = x(o); return o; }), st.columns && [...new Set([...st.columns, ...sets.map(s => s[0])])]);
    }
    case 'bin': case 'bucket': {
      const m = /^(?:span=(\S+)\s+)?(\w+)(?:\s+span=(\S+))?(?:\s+as\s+(\w+))?(?:\s+span=(\S+))?$/i.exec(need('bin span=5m _time as window')); if (!m) fail('bin needs the form: bin span=5m _time as window');
      const s = seconds(m[1] || m[3] || m[5]), to = m[4] || m[2];
      return set(st.rows.map(r => ({ ...r, [to]: Math.floor(num(r[m[2]]) / s) * s })), st.columns && [...new Set([...st.columns, to])]);
    }
    case 'stats': return { ...stats(st.rows, need('stats count by src_ip')), kind: 'table' };
    case 'table': { const c = words(need('table _time host user')); return set(st.rows.map(r => Object.fromEntries(c.map(f => [f, r[f]]))), c, 'table'); }
    case 'fields': {
      const w = words(need('fields src_ip user')), drop = w[0] === '-', c = w.filter(x => x !== '-' && x !== '+');
      if (drop) return set(st.rows.map(r => { const o = { ...r }; c.forEach(f => delete o[f]); return o; }), st.columns?.filter(f => !c.includes(f)));
      return set(st.rows.map(r => Object.fromEntries([...new Set([...c, ...(st.kind === 'events' ? ['_time', '_raw'] : [])])].filter(f => f in r).map(f => [f, r[f]]))), st.columns && c);
    }
    case 'sort': {
      const w = words(need('sort -count').replace(/([+-])\s+/g, '$1')); let n = 10000; if (/^\d+$/.test(w[0])) n = Number(w.shift()) || Infinity;
      const keys = w.map(k => ({ f: k.replace(/^[+-]/, ''), d: k[0] === '-' ? -1 : 1 }));
      return set([...st.rows].sort((a, b) => { for (const k of keys) { const c = compare(a[k.f], b[k.f]) * k.d; if (c) return c; } return 0; }).slice(0, n));
    }
    case 'head': return set(st.rows.slice(0, Number(arg || 10)));
    case 'tail': return set(st.rows.slice(-Number(arg || 10)).reverse());
    case 'dedup': { const c = words(need('dedup src_ip')); return set(groupBy(st.rows, c).map(g => g[0])); }
    case 'top': case 'rare': {
      const m = /^(?:limit=)?(\d+)?\s*([\s\S]+)$/.exec(need(name + ' src_ip')), c = words(m[2]), groups = groupBy(st.rows, c), total = groups.reduce((a, g) => a + g.length, 0);
      if (c.some(x => x.toLowerCase() === 'by')) fail(`${name} ... by isn't supported here. Use stats count by, then sort.`);
      const rows = groups.map(g => ({ ...Object.fromEntries(c.map(f => [f, g[0][f]])), count: g.length, percent: Math.round(g.length / total * 1e4) / 100 }));
      return { rows: rows.sort((a, b) => (b.count - a.count) * (name === 'top' ? 1 : -1)).slice(0, Number(m[1] || 10)), columns: [...c, 'count', 'percent'], kind: 'table' };
    }
    case 'rename': {
      const map = {}; need('rename count as failures').replace(/("[^"]+"|[^\s,]+)\s+as\s+("[^"]+"|[^\s,]+)/gi, (_, a, b) => { map[a.replace(/"/g, '')] = b.replace(/"/g, ''); });
      if (!Object.keys(map).length) fail('rename needs the form: rename old as new');
      return set(st.rows.map(r => Object.fromEntries(Object.entries(r).map(([k, v]) => [Object.hasOwn(map, k) ? map[k] : k, v]))), st.columns?.map(c => (Object.hasOwn(map, c) ? map[c] : c)));
    }
    case 'rex': {
      const m = /^(?:field=(\w+)\s+)?"((?:[^"\\]|\\.)*)"$/.exec(need('rex field=query "(?<domain>[^.]+\\.[^.]+)$"')); if (!m) fail('rex needs the form: rex field=name "(?<new>pattern)"');
      const re = regex(m[2].replace(/\\"/g, '"')), names = [...re.source.matchAll(/\(\?<(\w+)>/g)].map(x => x[1]); if (!names.length) fail('rex needs a named group, such as (?<domain>...).');
      return set(st.rows.map(r => { const x = re.exec(String(r[m[1] || '_raw'] ?? '')); return x ? { ...r, ...x.groups } : r; }), st.columns && [...new Set([...st.columns, ...names])]);
    }
  }
}
function run(events, query) {
  const parts = pipes(query.replace(/```[\s\S]*?```/g, ' ').replace(/\s+/g, ' ').trim());
  if (!parts[0] && parts.length === 1) fail('Type a search first. For example: index=linux action=failure');
  let st = { rows: events, columns: null, kind: 'events' };
  st = command('search', parts[0].replace(/^search\s+/i, ''), st);
  st.rows = [...st.rows].sort((a, b) => b._time - a._time); // Splunk returns newest first
  const matched = st.rows.length;
  for (const p of parts.slice(1)) {
    const m = /^(\w+)\s*([\s\S]*)$/.exec(p); if (!m) fail('There is an empty step between two pipes.');
    const n = m[1].toLowerCase(); if (!COMMANDS.includes(n)) fail(`"${m[1]}" isn't supported in this practice search. Available: ${COMMANDS.join(', ')}.`);
    st = command(n, m[2].trim(), st);
  }
  return { ...st, matched };
}
globalThis.SPL = { run, SPLError, COMMANDS, strftime };
}
