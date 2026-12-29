// Writes one day of synthetic domain controller logs (15 Dec 2026, UTC) for "Kestrel Logistics", a made-up company.
import { writeFileSync } from 'node:fs';
const DAY = Date.UTC(2026, 11, 15) / 1000, DN = 'DC=ad,DC=kestrel,DC=test';
let seed = 20261215;
const rnd = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32; };
const int = (a, b) => a + Math.floor(rnd() * (b - a + 1)), pick = a => a[int(0, a.length - 1)];
const at = (h, m = 0, s = 0) => DAY + h * 3600 + m * 60 + s, work = () => at(int(8, 17), int(0, 59), int(0, 59));
const out = [], ev = (t, Computer, EventCode, o) => out.push([t, JSON.stringify({ time: new Date(t * 1000).toISOString().replace('.000', ''), Computer, EventCode, ...o })]);
let id = 0x100000; const logonId = () => '0x' + (id += int(300, 4000)).toString(16);

const six = ip => '::ffff:' + ip, REALM = '@AD.KESTREL.TEST';
const tgt = (t, user, ip, o = {}, dc = 'DC01') => ev(t, dc, 4768, { TargetUserName: user, ServiceName: 'krbtgt', Status: '0x0', PreAuthType: 2, TicketEncryptionType: '0x12', IpAddress: six(ip), ...o });
const tgs = (t, user, service, ip, enc = '0x12', dc = 'DC01') => ev(t, dc, 4769, { TargetUserName: user + REALM, ServiceName: service, Status: '0x0', TicketEncryptionType: enc, IpAddress: six(ip) });
const logon = (t, host, user, ip, TargetLogonId = logonId()) => { ev(t, host, 4624, { TargetUserName: user, IpAddress: ip, LogonType: 3, TargetLogonId }); return TargetLogonId; };
const attr = (t, user, SubjectLogonId, ObjectDN, ObjectClass, AttributeLDAPDisplayName) => ev(t, 'DC01', 5136, { SubjectUserName: user, SubjectLogonId, ObjectDN, ObjectClass, AttributeLDAPDisplayName, OperationType: 'Value Added' });
const group = (t, user, SubjectLogonId, member) => ev(t, 'DC01', 4728, { SubjectUserName: user, SubjectLogonId, TargetUserName: 'Server Admins', MemberName: member });
const replicate = (t, dc, user, SubjectLogonId) => ev(t, dc, 4662, { SubjectUserName: user, SubjectLogonId, ObjectName: DN, AccessMask: '0x100', Properties: 'Control Access {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}' });

const staff = [['m.osei', '10.10.10.27'], ['l.varga', '10.10.10.33'], ['r.banerjee', '10.10.10.12'], ['t.nowak', '10.10.10.41'], ['a.silva', '10.10.10.42'], ['j.kim', '10.10.10.28'], ['h.mori', '10.10.10.52']];
const others = ['n.patel', 'c.dubois', 'e.lindqvist', 'f.moreau', 'g.okafor', 'i.petrov', 'k.tanaka', 'o.haddad', 'p.costa', 's.meyer', 'u.demir', 'v.rossi', 'w.zhang', 'y.cohen', 'b.nguyen'];
const services = ['svc_sql', 'svc_web', 'svc_reports', 'svc_archive', 'svc_backup', 'svc_print'];

// ---------- ordinary activity ----------
for (const [user, ip] of staff) {
  const dc = () => pick(['DC01', 'DC01', 'DC02']), start = at(7, int(35, 59), int(0, 59));
  tgt(start, user, ip, {}, dc()); logon(start + 2, 'DC01', user, ip);
  for (let i = 0; i < 2; i++) tgt(work(), user, ip, {}, dc());
  for (let i = 0; i < 16; i++) tgs(work(), user, pick(['FS01$', 'FS01$', 'DC01$', 'DC02$', 'SQL01$']), ip, '0x12', dc());
  for (const s of ['svc_sql', 'svc_web']) for (const h of [8, 13]) tgs(at(h, int(0, 59), int(0, 59)), user, s, ip, '0x12', dc());
  for (let i = 0; i < 9; i++) logon(work(), pick(['FS01', 'FS01', 'DC01', 'SQL01']), user, ip);
  if (int(0, 1)) { const t = work(); ev(t, 'DC01', 4771, { TargetUserName: user, Status: '0x18', PreAuthType: 2, IpAddress: six(ip) }); tgt(t + 9, user, ip); }
}
for (let h = 0; h < 24; h++) {
  replicate(at(h, int(0, 59), int(0, 59)), pick(['DC01', 'DC02']), pick(['DC01$', 'DC02$']), '0x3e7');
  logon(at(h, 5, int(0, 50)), 'SQL01', 'svc_sql', '10.10.20.14'); tgt(at(h, 4, int(0, 50)), 'svc_sql', '10.10.20.14');
}

// ---------- expected, but worth a look ----------
let sync; for (let i = 0; i < 720; i++) { if (i % 30 === 0) { sync = logonId(); logon(DAY + i * 120 + 5, 'DC01', 'MSOL_7f3c21ab92d4', '10.10.20.9', sync); } replicate(DAY + i * 120 + 8, 'DC01', 'MSOL_7f3c21ab92d4', sync); }
tgt(at(3, 4, 1), 'svc_inventory', '10.10.20.50'); services.forEach((s, i) => tgs(at(3, 4, 5 + i * 20), 'svc_inventory', s, '10.10.20.50'));
for (const h of [8, 10, 13, 15, 17]) tgt(at(h, int(10, 50), int(0, 59)), 'svc_mfp', '10.10.20.40', { PreAuthType: 0 });
[...others, ...staff.map(s => s[0])].forEach((u, i) => ev(at(8, 6, 3 + i * 40), 'DC01', 4771, { TargetUserName: u, Status: '0x18', PreAuthType: 2, IpAddress: six('10.10.20.15') }));
const mori = logon(at(11, 38, 20), 'DC01', 'h.mori', '10.10.10.52'); [[41, 1], [52, 2], [64, 3]].forEach(([m, n]) => ev(at(11, m, 12), 'DC01', 4741, { SubjectUserName: 'h.mori', SubjectLogonId: mori, TargetUserName: `OPS-LT2${n}$` }));
const ban = logon(at(13, 9, 41), 'DC01', 'r.banerjee', '10.10.10.12'); attr(at(13, 12, 30), 'r.banerjee', ban, `CN={6C1E9A52-7D34-4F0B-9B7E-2A51C8D0E613},CN=Policies,CN=System,${DN}`, 'groupPolicyContainer', 'versionNumber');
const ban2 = logon(at(14, 4, 10), 'DC01', 'r.banerjee', '10.10.10.12'); group(at(14, 6, 22), 'r.banerjee', ban2, `CN=n.patel,OU=Staff,OU=Kestrel,${DN}`);
const dep = logon(at(15, 17, 50), 'FS01', 'svc_deploy', '10.10.20.21'); ev(at(15, 18, 4), 'FS01', 4697, { SubjectUserName: 'svc_deploy', SubjectLogonId: dep, ServiceName: 'EndpointMgr', ServiceFileName: 'C:\\Program Files\\EndpointMgr\\agent.exe' });
for (const [h, m, u] of [[15, 32, 'a.silva'], [17, 10, 'j.kim']]) attr(at(h, m, 14), 'MSOL_7f3c21ab92d4', logon(at(h, m, 9), 'DC01', 'MSOL_7f3c21ab92d4', '10.10.20.9'), `CN=${u},OU=Staff,OU=Kestrel,${DN}`, 'user', 'msDS-KeyCredentialLink');

// ---------- the attack, all from OPS-WS04 (10.10.10.41) ----------
const bad = '10.10.10.41', sql = '0x5a3e91', adm = '0x71c0d4', gpo = '0x9e44b7';
['svc_archive', 'svc_mfp'].forEach((u, i) => tgt(at(9, 33, 10 + i), u, bad, { PreAuthType: 0, TicketEncryptionType: '0x17' }));
services.forEach((s, i) => tgs(at(9, 41, 2 + i), 't.nowak', s, bad, '0x17'));
ev(at(9, 52, 37), 'DC01', 4741, { SubjectUserName: 't.nowak', SubjectLogonId: logon(at(9, 52, 30), 'DC01', 't.nowak', bad), TargetUserName: 'DESKTOP-9QK2$' });
tgt(at(10, 26, 8), 'svc_sql', bad); logon(at(10, 26, 11), 'DC01', 'svc_sql', bad, sql);
group(at(10, 34, 19), 'svc_sql', sql, `CN=svc_sql,OU=Service Accounts,OU=Kestrel,${DN}`);
attr(at(10, 38, 2), 'svc_sql', sql, DN, 'domainDNS', 'nTSecurityDescriptor');
for (const s of [5, 6, 9]) replicate(at(10, 41, s), 'DC01', 'svc_sql', sql);
logon(at(10, 57, 48), 'DC01', 'Administrator', bad, adm);
ev(at(10, 58, 1), 'DC01', 4697, { SubjectUserName: 'Administrator', SubjectLogonId: adm, ServiceName: 'XkqTzB', ServiceFileName: '%SystemRoot%\\XkqTzB.exe' });
attr(at(11, 7, 33), 'Administrator', adm, `CN=AdminSDHolder,CN=System,${DN}`, 'container', 'nTSecurityDescriptor');
logon(at(16, 46, 12), 'DC01', 'h.mori', bad, gpo);
attr(at(16, 48, 55), 'h.mori', gpo, `CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,${DN}`, 'groupPolicyContainer', 'versionNumber');

out.sort((a, b) => a[0] - b[0]);
writeFileSync(new URL('../active-directory/data/sample/adsec.json', import.meta.url), out.map(x => x[1]).join('\n') + '\n');
console.log(out.length, 'events');
