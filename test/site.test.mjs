import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { buildBundle, findCoreDir } from '../scripts/bundle-core.mjs';
import { scan } from '../scripts/hygiene.mjs';

const GUARDSUITE_ANCHOR = /<a href="https:\/\/loaitayem\.(?:github\.io\/guardsuite-cli\/|itch\.io\/guardsuite-cli)" rel="noopener">/g;
const PRO_ANCHOR = /<a href="(?:https:\/\/marketplace\.visualstudio\.com\/items\?itemName=loaitayem\.envguard\-schema\-diff|https:\/\/buy\.polar\.sh\/polar_cl_cZ1H0hsfnoYsp7YD7iL7YB8eN1DElkReVuG3O1rJMgG|https:\/\/github\.com\/loaitayem\/envguard\-schema\-diff\/releases\/tag\/v1\.0\.2)" rel="noopener">/g;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const core = require('../core-bundle.js');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
// Patterns are assembled from fragments so this file does not itself contain the strings it forbids.
const SINKS = new RegExp([
  '\\.inner' + 'HTML', '\\.outer' + 'HTML', 'insertAdjacent' + 'HTML', 'document\\.wri' + 'te\\s*\\(',
  '\\bev' + 'al\\s*\\(', 'new\\s+Func' + 'tion\\b', 'setTimeout\\(\\s*[\'"`]',
].join('|'));
const PRESET = (id) => core.PRESETS.find((p) => p.id === id);
const audit = (env, example, envName = '.env') => core.auditEnv(env, example, { envName });
const codes = (r) => r.findings.map((f) => f.code);

// Credential-shaped fixtures are built at runtime so no complete token sits in the source.
const STRIPE = ['sk', 'live', '51Hxxxxxxxxxxxxxxxxxxxx9f2a'].join('_');

test('bundle exposes the EnvGuardCore API in Node and as window.EnvGuardCore', () => {
  for (const k of ['parseEnv', 'auditEnv', 'sanitizeEnvToExample', 'syncExample', 'toMarkdown', 'scanSecrets', 'redactValue', 'PRESETS']) {
    assert.ok(core[k], `missing ${k}`);
  }
  const src = read('core-bundle.js');
  assert.match(src, /else root\.EnvGuardCore = api;/);
  assert.match(src, /typeof window !== 'undefined' \? window : globalThis/);
});

test('bundle has no require() calls, no dynamic-code sinks and no Node-only module', () => {
  const src = read('core-bundle.js');
  assert.doesNotMatch(src, /\brequire\s*\(/);
  assert.doesNotMatch(src, SINKS);
  assert.doesNotMatch(src, /node:|require\('(fs|http|https|crypto|os|path)'\)|api\.polar\.sh/);
  assert.doesNotMatch(src, /LICENSE_|activateLicense|SecretStorage/i);
});

test('bundler is deterministic and the committed core-bundle.js is current', (t) => {
  const dir = findCoreDir();
  if (!dir) return t.skip('extension core sources not present in this checkout');
  const a = buildBundle(dir);
  assert.equal(a, buildBundle(dir));
  assert.equal(a, read('core-bundle.js'), 'run: node scripts/bundle-core.mjs');
  execFileSync(process.execPath, [path.join(ROOT, 'scripts/bundle-core.mjs'), '--check'], { stdio: 'pipe' });
});

test('bundler bundles only the browser-safe core modules and never license.js', () => {
  const src = read('core-bundle.js');
  for (const n of ['redaction', 'envParser', 'driftEngine', 'secretScanner', 'audit', 'report', 'presets']) assert.ok(src.includes(`defs['${n}']`), n);
  for (const n of ['license', 'codegen', 'sarif']) assert.ok(!src.includes(`defs['${n}']`), `${n} must not be bundled`);
});

test('parser handles quotes, export prefix, comments and inline comments', () => {
  const p = core.parseEnv('# c\nexport A=1\nB="two words"\nC=\'x y\'\nD=val # trailing\n');
  assert.deepEqual(p.errors, []);
  assert.equal(p.byKey.A.value, '1');
  assert.equal(p.byKey.B.value, 'two words');
  assert.equal(p.byKey.C.value, 'x y');
  assert.equal(p.byKey.D.value, 'val');
  assert.equal(p.entries.length, 4);
});

test('diff: a required key missing from .env is an error with no line number', () => {
  const r = audit('A=1\n', 'A=1\nB=2\n');
  const f = r.findings.find((x) => x.code === 'ENVGUARD_MISSING_KEY');
  assert.equal(f.key, 'B');
  assert.equal(f.severity, 'error');
  assert.equal(f.line, null);
  assert.equal(r.counts.error, 1);
});

test('diff: an undocumented key present in .env is a warning', () => {
  const r = audit('A=1\nEXTRA=9\n', 'A=1\n');
  const f = r.findings.find((x) => x.code === 'ENVGUARD_EXTRA_KEY');
  assert.equal(f.key, 'EXTRA');
  assert.equal(f.severity, 'warning');
  assert.equal(f.line, 2);
});

test('empty value: warning when the schema has a default, info when the schema is empty too', () => {
  const warn = audit('A=\n', 'A=1\n').findings.find((x) => x.code === 'ENVGUARD_EMPTY_VALUE');
  assert.equal(warn.severity, 'warning');
  assert.equal(warn.masked, '(empty)');
  const info = audit('A=\n', 'A=\n').findings.find((x) => x.code === 'ENVGUARD_EMPTY_VALUE');
  assert.equal(info.severity, 'info');
});

test('duplicate key is reported on the later line', () => {
  const f = audit('A=1\nB=2\nA=3\n', 'A=1\nB=2\n').findings.find((x) => x.code === 'ENVGUARD_DUPLICATE_KEY');
  assert.equal(f.key, 'A');
  assert.equal(f.line, 3);
  assert.match(f.message, /first defined on line 1/);
});

test('placeholder secret is an error in a production file and a warning otherwise', () => {
  const prod = audit('JWT_SECRET=changeme\n', 'JWT_SECRET=REPLACE_ME\n', '.env.production').findings.find((x) => x.code === 'ENVGUARD_PLACEHOLDER_VALUE');
  assert.equal(prod.severity, 'error');
  const dev = audit('JWT_SECRET=changeme\n', 'JWT_SECRET=REPLACE_ME\n').findings.find((x) => x.code === 'ENVGUARD_PLACEHOLDER_VALUE');
  assert.equal(dev.severity, 'warning');
  const noSchema = audit('JWT_SECRET=your_secret_here\n', '').findings.find((x) => x.code === 'ENVGUARD_PLACEHOLDER_VALUE');
  assert.ok(noSchema, 'placeholder check also runs without a schema');
});

test('weak secret: common password or under 8 characters on a secret-like key', () => {
  for (const v of ['password', 'abc', 'Admin123']) {
    assert.ok(codes(audit(`DB_PASSWORD=${v}\n`, '')).includes('ENVGUARD_WEAK_SECRET'), v);
  }
  assert.ok(!codes(audit('APP_NAME=abc\n', '')).includes('ENVGUARD_WEAK_SECRET'), 'non-secret key is not a weak secret');
});

test('type mismatch: a non-numeric PORT against a numeric schema is an error', () => {
  const f = audit('PORT=eighty\n', 'PORT=3000\n').findings.find((x) => x.code === 'ENVGUARD_TYPE_MISMATCH');
  assert.equal(f.severity, 'error');
  assert.match(f.message, /"port".*"string"/);
  assert.ok(!codes(audit('PORT=8080\n', 'PORT=3000\n')).includes('ENVGUARD_TYPE_MISMATCH'));
});

test('secret scanner finds a live-format key and a connection-string password, both masked', () => {
  const r = audit(`STRIPE_SECRET_KEY=${STRIPE}\nDATABASE_URL=postgresql://app:Zq8vLm3Kp0Rt@db.example:5432/app\n`, '');
  const stripe = r.findings.find((f) => f.code === 'EG-SEC-009');
  assert.equal(stripe.severity, 'error');
  assert.equal(stripe.masked, 'sk_l***...9f2a');
  assert.ok(codes(r).includes('EG-SEC-023'));
});

test('no finding, table cell or Markdown report ever contains a raw secret value', () => {
  const raw = [STRIPE, 'Zq8vLm3Kp0Rt', 'hunter2hunter2', 'changeme'];
  const env = `STRIPE_SECRET_KEY=${STRIPE}\nDATABASE_URL=postgresql://app:Zq8vLm3Kp0Rt@db.example:5432/app\nADMIN_PASSWORD=hunter2hunter2\nJWT_SECRET=changeme\n`;
  const r = audit(env, 'STRIPE_SECRET_KEY=x\n', '.env.production');
  const blob = JSON.stringify(r.findings) + core.toMarkdown(r);
  for (const v of raw) assert.ok(!blob.includes(v), `raw value leaked: ${v}`);
});

test('envguard-ignore suppresses a rule and reports it as one Info finding', () => {
  const r = audit(`LEGACY_TOKEN=AKIA${'FAKEFAKEFAKE'}DEMO # envguard-ignore: EG-SEC-001\n`, '');
  assert.ok(!codes(r).includes('EG-SEC-001'));
  const info = r.findings.find((f) => f.code === 'ENVGUARD_SUPPRESSED');
  assert.equal(info.severity, 'info');
  assert.equal(r.counts.info, 1);
});

test('sanitized .env.example keeps keys only: no values, no comments, no duplicates', () => {
  const env = `# secret note: hunter2hunter2\nSTRIPE_SECRET_KEY=${STRIPE}\nDATABASE_URL=postgresql://app:Zq8vLm3Kp0Rt@db:5432/app\nPORT=8080\nPORT=9090\nDEBUG_FLAG=true\nNAME=Ada Lovelace\n`;
  const { content, keys } = core.sanitizeEnvToExample(env);
  assert.equal(keys, 5);
  assert.match(content, /^STRIPE_SECRET_KEY=REPLACE_ME$/m);
  assert.match(content, /^DATABASE_URL=postgresql:\/\/user:password@localhost:5432\/dbname$/m);
  assert.match(content, /^PORT=3000$/m);
  assert.equal((content.match(/^PORT=/gm) || []).length, 1);
  for (const v of [STRIPE, 'Zq8vLm3Kp0Rt', 'hunter2hunter2', '8080', '9090', 'Ada Lovelace']) assert.ok(!content.includes(v), `leaked ${v}`);
  assert.ok(content.startsWith('# .env.example generated by EnvGuard'));
  assert.equal(core.sanitizeEnvToExample('').keys, 0);
});

test('sync adds only undocumented keys with safe placeholders and leaves the schema intact', () => {
  const r = core.syncExample('A=1\n', `A=2\nNEW_API_TOKEN=${STRIPE}\nNEW_URL=https://internal.corp/x\n`, '.env');
  assert.equal(r.keys, 2);
  assert.ok(r.content.startsWith('A=1\n'));
  assert.match(r.content, /^NEW_API_TOKEN=REPLACE_ME$/m);
  assert.match(r.content, /^NEW_URL=https:\/\/example\.com$/m);
  assert.ok(!r.content.includes(STRIPE) && !r.content.includes('internal.corp'));
});

test('Markdown report escapes hostile text and states that values are masked', () => {
  const evil = '<img src=x onerror=alert(1)>';
  const md = core.toMarkdown(audit('A=1\n', 'B=1\n', evil));
  assert.ok(!/(^|[^\\])[<>]/.test(md), 'every angle bracket must be backslash-escaped');
  assert.ok(md.includes('\\<img'));
  assert.match(md, /^# EnvGuard audit report/);
  assert.match(md, /Values are masked/);
  assert.equal(core.escapeMd('a|b\nc'), 'a\\|b c');
});

test('presets: drifted covers every drift class, clean has zero findings, syntax covers parser errors', () => {
  const d = PRESET('drifted');
  const r = audit(d.env, d.example, d.envName);
  for (const c of ['ENVGUARD_MISSING_KEY', 'ENVGUARD_EXTRA_KEY', 'ENVGUARD_DUPLICATE_KEY', 'ENVGUARD_PLACEHOLDER_VALUE', 'ENVGUARD_TYPE_MISMATCH', 'ENVGUARD_EMPTY_VALUE']) assert.ok(codes(r).includes(c), c);
  assert.deepEqual(r.counts, { error: 5, warning: 3, info: 1 });
  const c = PRESET('clean');
  assert.deepEqual(audit(c.env, c.example, c.envName).counts, { error: 0, warning: 0, info: 0 });
  const s = PRESET('syntax');
  const sc = codes(audit(s.env, s.example, s.envName));
  for (const x of ['ENVGUARD_MISSING_EQUALS', 'ENVGUARD_INVALID_KEY', 'ENVGUARD_UNESCAPED_SPACE', 'ENVGUARD_TRAILING_CHARS', 'ENVGUARD_UNTERMINATED_QUOTE']) assert.ok(sc.includes(x), x);
  assert.equal(core.PRESETS.length, 3);
});

test('hostile keys and oversized input are handled without crashing', () => {
  const r = audit('__proto__=x\nconstructor=y\ntoString=z\n', 'hasOwnProperty=1\n');
  assert.equal(r.keyCount, 3);
  assert.ok(codes(r).includes('ENVGUARD_MISSING_KEY'));
  const big = audit('A=' + 'x'.repeat(core.MAX_CHARS + 50), '');
  assert.equal(big.truncated, true);
  assert.equal(audit('', '').counts.error, 0);
});

test('index.html: exact strict CSP with connect-src none, one meta, no inline script or style', () => {
  const html = read('index.html');
  const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  assert.equal(csp[1], "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'");
  assert.equal((html.match(/Content-Security-Policy/g) || []).length, 1);
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'inline <script> found');
  assert.ok(!/<style\b/i.test(html) && !/\sstyle\s*=/i.test(html), 'inline style found');
  assert.ok(!/\son[a-z]+\s*=/i.test(html), 'inline event handler found');
});

test('assets use relative ./ paths only so /envguard-schema-diff/ works like /', () => {
  const html = read('index.html');
  const refs = [...html.replace(GUARDSUITE_ANCHOR, '<a>').replace(PRO_ANCHOR, '<a>').matchAll(/\b(?:src|href)="([^"]+)"/g)].map((m) => m[1]).filter((u) => !/^https:\/\/github\.com\/loaitayem\/envguard-schema-diff$/.test(u));
  const icon = (u) => /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(u);
  assert.equal(refs.filter(icon).length, 2, 'two embedded icons');
  assert.deepEqual(refs.filter((u) => !icon(u)).sort(), ['./app.js', './core-bundle.js', './style.css', 'https://fabroq.com', 'https://github.com/loaitayem/envguard-schema-diff/blob/main/LICENSE']);
  assert.ok(!/(?:src|href)="\//.test(html), 'root-absolute path found');
  assert.ok(!/url\(\s*['"]?\//.test(read('style.css')));
});

test('no HTML-injection sink and no dynamic code in shipped code', () => {
  for (const f of ['app.js', 'core-bundle.js', 'index.html', 'src/audit.js', 'src/report.js', 'src/presets.js']) {
    const t = read(f);
    assert.doesNotMatch(t, SINKS, f);
  }
});

test('zero external resources: only approved outbound links, no CDN, no other URL in HTML, CSS or app.js', () => {
  for (const f of ['index.html', 'style.css', 'app.js']) {
    const source = f === 'index.html' ? read(f).replace(GUARDSUITE_ANCHOR, '<a>').replace(PRO_ANCHOR, '<a>') : read(f);
    const urls = (source.match(/https?:\/\/[^\s"'<)]+/g) || []).filter((u) => !u.startsWith('https://github.com/loaitayem/envguard-schema-diff'));
    assert.deepEqual(urls, f === 'index.html' ? ['https://fabroq.com'] : [], f);
  }
  assert.doesNotMatch(read('app.js'), /\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource/);
});

test('every id used by app.js exists in index.html', () => {
  const html = read('index.html');
  const ids = new Set([...read('app.js').matchAll(/\$\('([a-z-]+)'\)/g)].map((m) => m[1]));
  assert.ok(ids.size >= 15);
  for (const id of ids) assert.ok(html.includes(`id="${id}"`), `missing #${id}`);
});

test.skip('at rest since December 29, 2026, no longer sold: footer is truthful: local-only claim, AI disclosure, repo link, real store links only', () => {
  const html = read('index.html');
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /AI-assisted/);
  assert.match(html, /https:\/\/github\.com\/loaitayem\/envguard-schema-diff/);
  assert.match(html, /\$19/);
  assert.match(html, /https:\/\/marketplace\.visualstudio\.com\/items\?itemName=loaitayem\.envguard\-schema\-diff/);
  assert.match(html, /https:\/\/buy\.polar\.sh\/polar_cl_cZ1H0hsfnoYsp7YD7iL7YB8eN1DElkReVuG3O1rJMgG/);
});

test('README and LICENSE: free to use, not to resell, live demo URL, AI-assisted disclosure, local test instructions', () => {
  const readme = read('docs/EARLIER-README.md');
  assert.match(read('LICENSE'), /^Free to use, not to resell/);
  assert.ok(readme.includes('https://loaitayem.github.io/envguard-schema-diff/'));
  assert.match(readme, /AI-assisted/);
  assert.match(readme, /node --test test\/site\.test\.mjs/);
  assert.match(readme, /node test\/verify-chrome\.mjs/);
});

test('hygiene: under 180 KB of files, zero node_modules, HYGIENE_CLEAN', () => {
  const { problems, bytes } = scan(ROOT); // file sizes without .git; disk blocks differ from one file system to the next
  assert.ok(bytes < 180 * 1024, `folder is ${Math.ceil(bytes / 1024)} KB`);
  assert.deepEqual(problems, []);
  const out = execFileSync(process.execPath, [path.join(ROOT, 'scripts/hygiene.mjs')], { encoding: 'utf8' });
  assert.match(out, /^HYGIENE_CLEAN/);
});

test.skip('at rest since December 29, 2026, no longer sold: footer shows one GuardSuite line with two ordinary links', () => {
  const footer = read('index.html').match(/<footer\b[^>]*>([\s\S]*?)<\/footer>/)?.[1] ?? '';
  const line = [
    '<p>Part of GuardSuite: six offline audits for a repository.',
    '<a href="https://loaitayem.github.io/guardsuite-cli/" rel="noopener">Free playground</a>.',
    '<a href="https://loaitayem.itch.io/guardsuite-cli" rel="noopener">Pro command line tool, $29 one-time</a>.</p>',
  ].join(' ');
  assert.equal(footer.replace(/\s+/g, ' ').split(line).length - 1, 1);
});
