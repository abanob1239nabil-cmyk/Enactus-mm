// Static checks for the Enactus Alex app: syntax of every script block,
// duplicate top-level function definitions, and release marker consistency.
// No dependencies. Run: node test/check.mjs [path/to/index.html]
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';

const file = process.argv[2] || 'index.html';
const src = fs.readFileSync(file, 'utf8');
const fail = [];
const ok = [];

// 1. every inline script block must compile on its own
{
  const re = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let m, i = 0, bad = 0;
  while ((m = re.exec(src))) {
    i++;
    const code = m[1];
    if (!code.trim()) continue;
    try { new vm.Script(code, { filename: 'block' + i }); }
    catch (e) { bad++; fail.push(`script block ${i} does not compile: ${e.message}`); }
  }
  ok.push(`${i} script blocks compile`);
  if (bad) fail.push(`${bad} script block(s) broken`);
}

// 2. no function may be defined twice at the top level: the later copy silently
//    wins, which is how a fix lands in one copy and the old one keeps running.
const ALLOWED_DUPLICATES = new Set([
  // known, still live, and deliberately left alone: both are wrapped at runtime
  // by later code, so their earlier copy is part of the chain.
  'navOn', 'navOnTab', '_dash326',
]);
{
  const blocks = [];
  const re = /<script\b[^>]*>/gi;
  let m;
  while ((m = re.exec(src))) {
    const end = src.indexOf('</script>', m.index);
    if (end >= 0) blocks.push(src.slice(m.index + m[0].length, end));
  }

  // index just past the `}` that closes the body starting at `from`
  const endOfBody = (block, from) => {
    if (from < 0) return block.length;
    let d = 0, i = from, n = block.length;
    while (i < n) {
      const c = block[i];
      if (c === '"' || c === "'" || c === '`') {
        const q = c; i++;
        while (i < n) { if (block[i] === '\\') { i += 2; continue; } if (block[i] === q) break; i++; }
        i++;
        continue;
      }
      if (c === '{') d++;
      else if (c === '}') { d--; if (d === 0) return i + 1; }
      i++;
    }
    return n;
  };

  // walks one script block and reports every `function name(` that sits at the
  // top level of that block, skipping strings, comments and regex literals
  const scan = block => {
    const out = [];
    const REGEX_PREV = new Set('(,=:[!&|?{};+-*%<>~^'.split(''));
    let i = 0, n = block.length, depth = 0;
    while (i < n) {
      const c = block[i];
      if (c === '/' && block[i + 1] === '/') { const j = block.indexOf('\n', i); i = j < 0 ? n : j; continue; }
      if (c === '/' && block[i + 1] === '*') { const j = block.indexOf('*/', i + 2); i = j < 0 ? n : j + 2; continue; }
      if (c === '"' || c === "'" || c === '`') {
        const q = c; i++;
        while (i < n) { if (block[i] === '\\') { i += 2; continue; } if (block[i] === q) { i++; break; } i++; }
        continue;
      }
      if (c === '/') {
        let k = i - 1;
        while (k >= 0 && ' \t\r\n'.includes(block[k])) k--;
        const prev = k >= 0 ? block[k] : '';
        if (prev === '' || REGEX_PREV.has(prev)) {
          i++;
          let inClass = false;
          while (i < n) {
            if (block[i] === '\\') { i += 2; continue; }
            if (block[i] === '[') inClass = true;
            else if (block[i] === ']') inClass = false;
            else if (block[i] === '/' && !inClass) { i++; break; }
            else if (block[i] === '\n') break;
            i++;
          }
          while (i < n && 'gimsuy'.includes(block[i])) i++;
          continue;
        }
      }
      if (c === '{') { depth++; i++; continue; }
      if (c === '}') { depth = Math.max(0, depth - 1); i++; continue; }
      if (depth === 0 && block.startsWith('function', i)) {
        const fm = /^function\s+([A-Za-z_$][\w$]*)\s*\(/.exec(block.slice(i, i + 200));
        if (fm && (i === 0 || !/[\w$.]/.test(block[i - 1]))) {
          out.push(fm[1]);
          // step over the whole body: parsing inside a body is where a scanner
          // like this loses its place, and inner functions are not our business
          i = endOfBody(block, block.indexOf('{', i));
          continue;
        }
      }
      i++;
    }
    return out;
  };

  const names = new Map();
  for (const block of blocks) for (const name of scan(block)) names.set(name, (names.get(name) || 0) + 1);

  const dupes = [...names.entries()].filter(([k, v]) => v > 1 && !ALLOWED_DUPLICATES.has(k));
  ok.push(`${names.size} top-level functions, ${dupes.length} unexpected duplicates`);
  for (const [k, v] of dupes) fail.push(`function ${k} is defined ${v} times at the top level`);
}

// 3. the public artifact must not carry personal data: the repo is public
//    (free GitHub Pages), so a real name or mobile number in this file is
//    readable by anyone with the URL.
{
  const eg = src.match(/\b01[0-9]{9}\b/g) || [];
  const intl = src.match(/(?:\+20|0020)1[0-9]{9}/g) || [];
  const seeded = (src.match(/phone:"[^"]*"/g) || []).filter(x => /[0-9]{7,}/.test(x));
  if (eg.length) fail.push(`${eg.length} mobile number(s) in the file`);
  if (intl.length) fail.push(`${intl.length} international mobile number(s) in the file`);
  if (seeded.length) fail.push(`${seeded.length} seeded member phone number(s)`);
  if (!eg.length && !intl.length && !seeded.length) ok.push('no phone numbers or seeded personal data');
}

// 4. release markers must agree with each other and with version.json
{
  const ver = (src.match(/APP_VER="([0-9.]+)"/) || [])[1];
  const meta = (src.match(/<meta name="mnc-ver" content="([0-9.]+)">/) || [])[1];
  const cl = (src.match(/CHANGELOG=\[\{v:"([0-9.]+)"/) || [])[1];
  if (!ver) fail.push('APP_VER not found');
  if (ver !== meta) fail.push(`APP_VER ${ver} != <meta mnc-ver> ${meta}`);
  if (ver !== cl) fail.push(`APP_VER ${ver} != first CHANGELOG entry ${cl}`);
  const vj = path.join(path.dirname(file), 'version.json');
  if (fs.existsSync(vj)) {
    const v = JSON.parse(fs.readFileSync(vj, 'utf8'));
    if (String(v.version) !== String(ver)) fail.push(`version.json ${v.version} != APP_VER ${ver}`);
    ok.push(`version.json matches APP_VER ${ver}`);
  }
  if (ver) ok.push(`markers agree on ${ver}`);
}

for (const line of ok) console.log('ok  ' + line);
for (const line of fail) console.log('FAIL ' + line);
console.log(fail.length ? `\n${fail.length} check(s) failed` : '\nall checks passed');
process.exit(fail.length ? 1 : 0);
