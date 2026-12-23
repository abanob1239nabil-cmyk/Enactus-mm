// Headless smoke test for the Enactus Alex app.
// Boots index.html in headless Chrome, unlocks it with a seeded state, and walks
// every screen as an admin and as a member at two phone widths. Fails on a dead
// screen, a console error, a stray "undefined" in the page text, or horizontal
// overflow.
//
// No dependencies: it speaks the Chrome DevTools Protocol directly and uses
// Node's built-in WebSocket (Node 22+).
//
// Run: node test/smoke.mjs [path/to/index.html]
// Chrome: set CHROME_PATH, or google-chrome / chromium must be on PATH.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';

const file = path.resolve(process.argv[2] || 'index.html');
const root = path.dirname(file);
const entry = '/' + path.basename(file);
const chrome = process.env.CHROME_PATH || 'google-chrome';
const sleep = ms => new Promise(r => setTimeout(r, ms));

const TABS = ['dash', 'members', 'sessions', 'tasks', 'todo', 'points', 'chat', 'more', 'lead',
  'admin', 'setp', 'board', 'team', 'mhub', 'track', 'cand', 'content', 'camp', 'season',
  'links', 'week', 'tree', 'hub', 'projects', 'designs', 'sheet', 'owe', 'profile'];

const MIME = { '.html': 'text/html', '.json': 'application/json', '.png': 'image/png', '.webp': 'image/webp', '.ttf': 'font/ttf' };

const server = http.createServer((req, res) => {
  const p = path.join(root, decodeURIComponent(req.url.split('?')[0]));
  if (!p.startsWith(root) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) {
    res.writeHead(404); res.end('not found'); return;
  }
  res.writeHead(200, { 'content-type': MIME[path.extname(p)] || 'application/octet-stream' });
  fs.createReadStream(p).pipe(res);
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const port = server.address().port;

const profile = fs.mkdtempSync('/tmp/smoke-');
const child = spawn(chrome, ['--headless=new', '--disable-gpu', '--no-sandbox', '--disable-dev-shm-usage',
  '--no-first-run', '--hide-scrollbars', '--window-size=390,844', '--remote-debugging-port=0',
  '--user-data-dir=' + profile, 'about:blank'], { stdio: ['ignore', 'pipe', 'pipe'] });

let devtools = '';
for (let i = 0; i < 150; i++) {
  try { devtools = fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8'); if (devtools.trim()) break; } catch (e) {}
  await sleep(100);
}
if (!devtools.trim()) { console.log('FAIL could not start ' + chrome); process.exit(1); }
const dbgPort = devtools.trim().split('\n')[0];
let wsUrl = '';
for (let i = 0; i < 40; i++) {
  try {
    const list = await (await fetch(`http://127.0.0.1:${dbgPort}/json/list`)).json();
    const page = list.find(t => t.type === 'page');
    if (page) { wsUrl = page.webSocketDebuggerUrl; break; }
  } catch (e) {}
  await sleep(150);
}
const sock = new WebSocket(wsUrl);
let seq = 0;
const waiting = new Map();
sock.addEventListener('message', e => {
  const m = JSON.parse(e.data);
  if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); }
});
await new Promise(r => (sock.readyState === 1 ? r() : sock.addEventListener('open', () => r(), { once: true })));
const send = (method, params) => new Promise(r => { const id = ++seq; waiting.set(id, r); sock.send(JSON.stringify({ id, method, params: params || {} })); });
const evaluate = async expression => {
  const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.result && r.result.exceptionDetails) return '__THROW__ ' + ((r.result.exceptionDetails.exception || {}).description || '').slice(0, 200);
  return r.result && r.result.result ? r.result.result.value : undefined;
};

const logs = [];
await send('Runtime.enable');
await send('Page.enable');
await send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
sock.addEventListener('message', e => {
  const m = JSON.parse(e.data);
  if (m.method === 'Fetch.requestPaused') {
    const u = m.params.request.url;
    // the app talks to Supabase; the smoke test runs offline on purpose
    if (u.includes('supabase')) send('Fetch.failRequest', { requestId: m.params.requestId, reason: 'Aborted' });
    else send('Fetch.continueRequest', { requestId: m.params.requestId });
  }
  if (m.method === 'Runtime.exceptionThrown') {
    try { logs.push('EXC: ' + ((m.params.exceptionDetails.exception || {}).description || '').slice(0, 160)); } catch (e) {}
  }
  if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') {
    try { logs.push('ERR: ' + m.params.args.map(a => a.value || a.description || '').join(' ').slice(0, 160)); } catch (e) {}
  }
});

// a small but realistic team: two committees, sessions, attendance, tasks
const members = [
  { id: 'm1', name: 'Ahmed Wagdy', track: 'MM' },
  { id: 'm2', name: 'Mariam Hassan', track: 'MM' },
  { id: 'm3', name: 'Omar Fathy', track: 'HR' },
];
const sessions = [{ id: 's1', n: 1, title: 'Kickoff', date: '2026-11-02' }, { id: 's2', n: 2, title: 'Recruitment week', date: '2026-11-09' }];
const att = { m1: { s1: 'present', s2: 'absent' }, m2: { s1: 'present', s2: 'present' }, m3: { s1: 'absent', s2: 'present' } };
const tasks = [{ id: 't1', title: 'Design the poster', sessionId: 's1', deadline: '2026-11-05' }, { id: 't2', title: 'Book the room', sessionId: 's2' }];
const committee = { members, sessions, tasks, att, subs: {}, excuse: {}, pts: {}, goal: 10, dec: [], cand: [], need: [], audit: [], log: [] };
const seed = {
  members, sessions, tasks, att, subs: {}, excuse: {}, rates: {}, goal: 10, dec: [], cand: [], need: [],
  audit: [], log: [], assets: [], announce: [], materials: {}, roster: [], hn: [],
  __c: { mm: committee, hr: { ...committee, members: [members[2]], sessions: [sessions[0]], tasks: [] } },
};

await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
await send('Page.addScriptToEvaluateOnNewDocument', {
  source: `try{localStorage.setItem('mnchub_v1',${JSON.stringify(JSON.stringify(seed))});localStorage.setItem('mnc_onb','1');localStorage.setItem('mnc_reg','1');}catch(e){}`,
});
await send('Page.navigate', { url: `http://127.0.0.1:${port}${entry}` });
await sleep(4500);

const boot = await evaluate(`(function(){try{
  localStorage.setItem('mnc_pin_off',pinHash('1234'));
  GATE.mode='off';GATE.pin='1234';App.gateOffGo();
  Cloud.pos='president';Cloud.admin=true;Cloud.role='admin';Cloud.comm='mm';Cloud.user='Tester';
  S.lang='ar';Cloud.rpc=function(){return Promise.resolve({error:'offline'})};
  save();render();
  return JSON.stringify({ver:APP_VER,tab:App.tab,members:(S.members||[]).length});
}catch(e){return '__THROW__ '+e.message}})()`);
const fails = [];
let bootInfo = {};
try { bootInfo = JSON.parse(boot); } catch (e) { fails.push('boot: ' + boot); }
if (!bootInfo.ver) fails.push('boot did not report a version: ' + boot);
console.log('boot', JSON.stringify(bootInfo));

const sweep = async (w, h, role) => {
  await send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: true });
  await sleep(200);
  await evaluate(`(function(){try{
    Cloud.pos='${role === 'admin' ? 'president' : 'member'}';Cloud.admin=${role === 'admin'};Cloud.role='${role === 'admin' ? 'admin' : 'member'}';
    save();render();return 1}catch(e){return 0}})()`);
  await sleep(200);
  const res = await evaluate(`(function(){
    var bad=[];
    ${JSON.stringify(TABS)}.forEach(function(tb){
      try{App.go(tb)}catch(e){bad.push(tb+':threw '+e.message);return}
      var v=document.getElementById('view');
      var t=v?(v.innerText||''):'';
      if(!v){bad.push(tb+':no view');return}
      if(t.indexOf('did not render')>=0)bad.push(tb+':error card');
      if(/\\bundefined\\b/.test(t))bad.push(tb+':undefined in text');
      if(document.documentElement.scrollWidth>window.innerWidth+2)bad.push(tb+':overflows horizontally');
      if(t.trim()==='')bad.push(tb+':blank screen');
    });
    return JSON.stringify(bad);
  })()`);
  let bad = [];
  try { bad = JSON.parse(res); } catch (e) { bad = ['sweep threw: ' + res]; }
  console.log(`sweep ${w}x${h} ${role}: ${bad.length ? 'FAIL' : 'ok'}`);
  for (const b of bad) fails.push(`${w}x${h} ${role} ${b}`);
};

await sweep(390, 844, 'admin');
await sweep(390, 844, 'member');
await sweep(360, 780, 'admin');
await sweep(360, 780, 'member');

for (const l of logs.slice(0, 10)) fails.push('console ' + l);

sock.close();
try { child.kill(); } catch (e) {}
server.close();

if (fails.length) {
  console.log('\n' + fails.length + ' failure(s):');
  for (const f of fails) console.log(' - ' + f);
  process.exit(1);
}
console.log('\nsmoke test passed on ' + bootInfo.ver);
