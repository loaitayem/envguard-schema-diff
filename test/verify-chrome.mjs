#!/usr/bin/env node
/**
 * Headless Chrome end-to-end check for the EnvGuard browser demo.
 *
 * - Serves this folder on 127.0.0.1 (ephemeral ports) at "/" and at "/envguard-schema-diff/"
 *   to prove relative asset paths survive GitHub Pages project-path hosting.
 * - Launches macOS Google Chrome --headless=new with a fresh temp profile and talks to it over the
 *   DevTools Protocol using Node's built-in WebSocket (no npm packages).
 * - Runs 7 user flows per mount and fails on any console error, uncaught page exception,
 *   failed or >= 400 network request, or request to a non-local origin.
 * - Always kills Chrome and deletes the temp profile in `finally`.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CHROME_PATH = process.env.CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FILES = {
  'index.html': 'text/html; charset=utf-8',
  'app.js': 'text/javascript; charset=utf-8',
  'core-bundle.js': 'text/javascript; charset=utf-8',
  'style.css': 'text/css; charset=utf-8',
};

function serve(mount) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (!url.pathname.startsWith(mount)) {
      res.writeHead(404).end('not found');
      return;
    }
    const rel = url.pathname.slice(mount.length) || 'index.html';
    const type = FILES[rel];
    if (!type) {
      res.writeHead(404).end('not found');
      return;
    }
    res.writeHead(200, { 'content-type': type, 'cache-control': 'no-store' });
    res.end(fs.readFileSync(path.join(ROOT, rel)));
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForDevTools(port, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (res.ok) {
        const page = (await res.json()).find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
        if (page) return page;
      }
    } catch {
      // Chrome still starting
    }
    await sleep(150);
  }
  throw new Error(`Chrome DevTools not ready on port ${port}`);
}

class Cdp {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.id = 1;
    this.pending = new Map();
    this.handlers = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (evt) => {
      const msg = JSON.parse(String(evt.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method) {
        for (const fn of this.handlers.get(msg.method) || []) fn(msg.params);
      }
    });
  }
  on(method, fn) {
    this.handlers.set(method, [...(this.handlers.get(method) || []), fn]);
  }
  async send(method, params = {}) {
    await this.ready;
    const id = this.id++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evaluate(expression) {
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) throw new Error(`Runtime exception: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`);
    return res.result.value;
  }
  close() {
    try { this.ws.close(); } catch { /* ignore */ }
  }
}

/** The user flows, evaluated inside the page. Each returns plain data that is asserted in Node. */
const FLOWS = {
  load: `(() => ({
    title: document.title,
    csp: document.querySelector('meta[http-equiv="Content-Security-Policy"]').content,
    core: typeof window.EnvGuardCore,
    presets: [...document.querySelectorAll('[data-preset]')].map((b) => b.textContent),
    rows: document.querySelectorAll('#findings-body tr').length,
  }))()`,
  clean: `(async () => {
    document.querySelector('[data-preset="drifted"]').click();
    document.querySelector('[data-preset="clean"]').click();
    await new Promise((r) => setTimeout(r, 50));
    return {
      errors: document.getElementById('badge-error').textContent,
      warnings: document.getElementById('badge-warning').textContent,
      info: document.getElementById('badge-info').textContent,
      empty: document.getElementById('findings-empty').textContent,
      emptyHidden: document.getElementById('findings-empty').hidden,
      tableHidden: document.getElementById('findings-table').hidden,
      rows: document.querySelectorAll('#findings-body tr').length,
    };
  })()`,
  drifted: `(async () => {
    document.querySelector('[data-preset="drifted"]').click();
    await new Promise((r) => setTimeout(r, 50));
    const rows = [...document.querySelectorAll('#findings-body tr')];
    return {
      codes: rows.map((r) => r.querySelector('.code').textContent),
      masked: rows.map((r) => r.querySelector('.masked').textContent),
      keys: rows.map((r) => r.querySelector('.key').textContent),
      errors: document.getElementById('badge-error').textContent,
      warnings: document.getElementById('badge-warning').textContent,
      info: document.getElementById('badge-info').textContent,
      envName: document.getElementById('env-name').value,
      tableText: document.getElementById('findings-table').textContent,
      pageText: document.body.textContent,
    };
  })()`,
  exportExample: `(async () => {
    document.querySelector('[data-preset="drifted"]').click();
    const blobs = [];
    const orig = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (b) => { blobs.push(b); return orig(b); };
    document.getElementById('btn-sanitize').click();
    await new Promise((r) => setTimeout(r, 50));
    const shown = document.getElementById('example-out').textContent;
    document.getElementById('btn-copy-example').click();
    await new Promise((r) => setTimeout(r, 400));
    const copyStatus = document.getElementById('export-status').textContent;
    let clipboard = null;
    try { clipboard = await navigator.clipboard.readText(); } catch (e) { clipboard = 'unreadable'; }
    document.getElementById('btn-download-example').click();
    const dlStatus = document.getElementById('export-status').textContent;
    document.getElementById('btn-sync').click();
    const synced = document.getElementById('example-out').textContent;
    return { shown, copyStatus, clipboard, dlStatus, blobCount: blobs.length, blobText: await blobs[0].text(), blobType: blobs[0].type, env: document.getElementById('env-input').value, synced };
  })()`,
  exportMd: `(async () => {
    document.querySelector('[data-preset="drifted"]').click();
    const blobs = [];
    const orig = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (b) => { blobs.push(b); return orig(b); };
    await new Promise((r) => setTimeout(r, 50));
    const preview = document.getElementById('md-preview').textContent;
    document.getElementById('btn-copy-md').click();
    await new Promise((r) => setTimeout(r, 400));
    const copyStatus = document.getElementById('export-status').textContent;
    document.getElementById('btn-download-md').click();
    return { preview, copyStatus, mdStatus: document.getElementById('export-status').textContent, blobCount: blobs.length, mdType: blobs[0].type, mdText: await blobs[0].text() };
  })()`,
  xss: `(async () => {
    window.__pwned = 0;
    const evil = '<img src=x onerror=window.__pwned=1>';
    const env = document.getElementById('env-input');
    env.value = 'BAD_' + evil + '=1\\nHOSTILE_KEY=' + evil + '\\nSAFE_SECRET=<script>window.__pwned=1</script>\\n';
    env.dispatchEvent(new Event('input', { bubbles: true }));
    const example = document.getElementById('example-input');
    example.value = 'ONLY_IN_EXAMPLE=1\\n';
    example.dispatchEvent(new Event('input', { bubbles: true }));
    const name = document.getElementById('env-name');
    const evilName = '<img src=x onerror=window.__pwned=2>';
    name.value = evilName;
    name.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('btn-sanitize').click();
    await new Promise((r) => setTimeout(r, 300));
    return {
      pwned: window.__pwned,
      imgs: document.querySelectorAll('img').length,
      scripts: document.querySelectorAll('script').length,
      links: [...document.querySelectorAll('a')].map((a) => a.href),
      shown: document.getElementById('findings-table').textContent.includes('<img src=x'),
      md: document.getElementById('md-preview').textContent,
      masked: [...document.querySelectorAll('#findings-body .masked')].map((n) => n.textContent),
      out: document.getElementById('example-out').textContent,
    };
  })()`,
  syntax: `(async () => {
    document.querySelector('[data-preset="syntax"]').click();
    await new Promise((r) => setTimeout(r, 50));
    const rows = [...document.querySelectorAll('#findings-body tr')];
    const live = document.getElementById('env-input');
    live.value = 'A="open\\n';
    live.dispatchEvent(new Event('input', { bubbles: true }));
    const after = [...document.querySelectorAll('#findings-body tr')].map((r) => r.querySelector('.code').textContent);
    live.value = '';
    live.dispatchEvent(new Event('input', { bubbles: true }));
    return {
      codes: rows.map((r) => r.querySelector('.code').textContent),
      lines: rows.map((r) => r.querySelector('.ln').textContent),
      errors: document.getElementById('badge-error').textContent,
      after,
      emptyText: document.getElementById('findings-empty').textContent,
      tableHidden: document.getElementById('findings-table').hidden,
    };
  })()`,
};

async function runMount(cdp, url, label, state) {
  await cdp.send('Page.navigate', { url });
  await sleep(900);
  const out = { label, url, flows: [] };
  const ok = (name) => out.flows.push(name);

  const load = await cdp.evaluate(FLOWS.load);
  assert.match(load.title, /EnvGuard/, `${label} title`);
  assert.equal(load.core, 'object', `${label}: core-bundle.js failed to load`);
  assert.ok(load.csp.includes("connect-src 'none'") && load.csp.includes("script-src 'self'"), `${label} csp`);
  assert.deepEqual(load.presets, ['Drifted Production .env', 'Clean Synchronized .env', 'Syntax & Quote Errors']);
  assert.ok(load.rows > 0, `${label}: default drifted sample should show findings`);
  ok('page-loads-with-relative-assets');

  const clean = await cdp.evaluate(FLOWS.clean);
  assert.deepEqual([clean.errors, clean.warnings, clean.info], ['0 Errors', '0 Warnings', '0 Info']);
  assert.equal(clean.rows, 0);
  assert.equal(clean.tableHidden, true);
  assert.equal(clean.emptyHidden, false);
  assert.match(clean.empty, /^No findings\./);
  ok('flow-1-clean-synchronized-preset');

  const dr = await cdp.evaluate(FLOWS.drifted);
  for (const code of ['ENVGUARD_MISSING_KEY', 'ENVGUARD_EXTRA_KEY', 'ENVGUARD_DUPLICATE_KEY', 'ENVGUARD_PLACEHOLDER_VALUE', 'ENVGUARD_TYPE_MISMATCH', 'ENVGUARD_EMPTY_VALUE', 'EG-SEC-009']) {
    assert.ok(dr.codes.includes(code), `${label} drifted missing ${code}: ${dr.codes}`);
  }
  assert.deepEqual([dr.errors, dr.warnings, dr.info], ['5 Errors', '3 Warnings', '1 Info']);
  assert.equal(dr.envName, '.env.production');
  assert.ok(dr.masked.includes('sk_l***...9f2a'), 'masked Stripe value shown');
  assert.ok(!/51Hxxxxxxxxxxxxxxxxxxxx9f2a/.test(dr.pageText), 'raw Stripe value must not appear on the page');
  assert.ok(!/Zq8vLm3Kp0Rt/.test(dr.pageText), 'raw DB password must not appear on the page');
  assert.ok(!/FAKEFAKEFAKE/.test(dr.tableText), 'raw AWS-shaped value must not appear in findings');
  ok('flow-2-drifted-production-preset');

  const ex = await cdp.evaluate(FLOWS.exportExample);
  assert.match(ex.shown, /^# \.env\.example generated by EnvGuard/);
  assert.match(ex.shown, /^JWT_SECRET=REPLACE_ME$/m);
  assert.match(ex.shown, /^STRIPE_SECRET_KEY=REPLACE_ME$/m);
  for (const raw of ['changeme', '51Hxxxxxxxxxxxxxxxxxxxx9f2a', 'Zq8vLm3Kp0Rt', 'FAKEFAKEFAKE', 'eighty']) {
    assert.ok(!ex.shown.includes(raw) && !ex.blobText.includes(raw) && !ex.synced.includes(raw), `${label}: raw value ${raw} leaked into .env.example output`);
  }
  assert.ok(/copied to clipboard/.test(ex.copyStatus) || /blocked by the browser/.test(ex.copyStatus), `copy status: ${ex.copyStatus}`);
  if (/copied/.test(ex.copyStatus) && ex.clipboard !== 'unreadable') assert.equal(ex.clipboard, ex.shown);
  assert.equal(ex.blobCount, 1);
  assert.match(ex.blobType, /^text\/plain/);
  assert.equal(ex.blobText, ex.shown);
  assert.match(ex.dlStatus, /^Downloaded \.env\.example$/);
  assert.match(ex.synced, /^LEGACY_ADMIN_TOKEN=REPLACE_ME$/m);
  assert.match(ex.synced, /^# Synced by EnvGuard/m);
  state.clipboardWorked ||= /copied/.test(ex.copyStatus) && ex.clipboard === ex.shown;
  ok('flow-3-sanitized-env-example-copy-download-sync');

  const md = await cdp.evaluate(FLOWS.exportMd);
  assert.match(md.preview, /^# EnvGuard audit report/);
  assert.ok(md.preview.includes('ENVGUARD\\_MISSING\\_KEY'), 'escaped code in markdown');
  assert.ok(!/51Hxxxxxxxxxxxxxxxxxxxx9f2a|Zq8vLm3Kp0Rt/.test(md.preview), 'markdown must not contain raw values');
  assert.ok(/copied to clipboard|blocked by the browser/.test(md.copyStatus));
  assert.equal(md.blobCount, 1);
  assert.match(md.mdType, /^text\/markdown/);
  assert.equal(md.mdText, md.preview);
  assert.match(md.mdStatus, /^Downloaded envguard-env\.production\.md$/);
  ok('flow-4-markdown-audit-copy-download');

  const syn = await cdp.evaluate(FLOWS.syntax);
  for (const c of ['ENVGUARD_MISSING_EQUALS', 'ENVGUARD_INVALID_KEY', 'ENVGUARD_UNESCAPED_SPACE', 'ENVGUARD_TRAILING_CHARS', 'ENVGUARD_UNTERMINATED_QUOTE']) assert.ok(syn.codes.includes(c), `${label} syntax missing ${c}`);
  assert.match(syn.errors, /^[3-9] Errors$/);
  assert.ok(syn.after.includes('ENVGUARD_UNTERMINATED_QUOTE'), 'live edit re-audits');
  assert.equal(syn.tableHidden, true);
  assert.match(syn.emptyText, /^Paste a \.env file/);
  ok('flow-5-syntax-and-quote-errors-live-edit-empty-input');

  const xss = await cdp.evaluate(FLOWS.xss);
  assert.equal(xss.pwned, 0, 'script executed from untrusted input');
  assert.equal(xss.imgs, 0, 'untrusted <img> became a DOM element');
  assert.equal(xss.scripts, 2, 'only the two bundled scripts exist');
  assert.deepEqual(xss.links, [
    'https://github.com/loaitayem/envguard-schema-diff',
    'https://loaitayem.github.io/guardsuite-cli/',
    'https://loaitayem.itch.io/guardsuite-cli',
  ]);
  assert.equal(xss.shown, true, 'payload should be shown as plain text');
  assert.ok(xss.md.includes('\\<img src=x'), 'markdown escapes the payload');
  assert.ok(!xss.masked.some((m) => m.includes('onerror')), 'hostile values stay masked');
  assert.ok(xss.out.startsWith('# .env.example generated'), 'sanitized output still generated');
  assert.ok(!xss.out.includes('<script>'), 'raw hostile value must not reach the sanitized output');
  ok('flow-6-xss-payload-rendered-as-text');
  return out;
}

async function run() {
  assert.ok(fs.existsSync(CHROME_PATH), `Chrome not found at ${CHROME_PATH}`);
  const rootServer = await serve('/');
  const subServer = await serve('/envguard-schema-diff/');
  const rootPort = rootServer.address().port;
  const subPort = subServer.address().port;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-chrome-'));
  const debugPort = 43000 + Math.floor(Math.random() * 10000);
  let chrome = null;
  let cdp = null;
  try {
    chrome = spawn(
      CHROME_PATH,
      ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
        `--remote-debugging-port=${debugPort}`, `--user-data-dir=${profile}`, 'about:blank'],
      { stdio: 'ignore' }
    );
    const page = await waitForDevTools(debugPort);
    cdp = new Cdp(page.webSocketDebuggerUrl);
    const consoleErrors = [];
    const pageErrors = [];
    const failedRequests = [];
    const foreignRequests = [];
    const origins = [`http://127.0.0.1:${rootPort}/`, `http://127.0.0.1:${subPort}/`];
    for (const d of ['Page', 'Runtime', 'Log', 'Network']) await cdp.send(`${d}.enable`);
    await cdp.send('Emulation.setFocusEmulationEnabled', { enabled: true }).catch(() => {}); // headless pages are unfocused; real clipboard writes need focus
    await cdp.send('Browser.setDownloadBehavior', { behavior: 'deny' }).catch(() => {});
    for (const o of origins) {
      await cdp.send('Browser.grantPermissions', { origin: o.slice(0, -1), permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'] }).catch(() => {});
    }
    cdp.on('Runtime.consoleAPICalled', (p) => {
      if (p.type === 'error' || p.type === 'assert') consoleErrors.push(p.args.map((a) => a.value ?? a.description).join(' '));
    });
    cdp.on('Runtime.exceptionThrown', (p) => pageErrors.push(p.exceptionDetails?.exception?.description || p.exceptionDetails?.text));
    cdp.on('Log.entryAdded', (p) => { if (p.entry?.level === 'error') consoleErrors.push(`${p.entry.text} ${p.entry.url || ''}`); });
    const urls = new Map();
    cdp.on('Network.requestWillBeSent', (p) => {
      const u = p.request.url;
      urls.set(p.requestId, u);
      if (!origins.some((o) => u.startsWith(o)) && !/^(data:|blob:|about:blank)/.test(u)) foreignRequests.push(u);
    });
    cdp.on('Network.responseReceived', (p) => { if (p.response.status >= 400) failedRequests.push(`${p.response.status} ${p.response.url}`); });
    cdp.on('Network.loadingFailed', (p) => {
      const u = urls.get(p.requestId) || '';
      if (!u.startsWith('blob:')) failedRequests.push(`${p.errorText} ${u}`); // blob: = the denied download, not a network request
    });

    const state = { clipboardWorked: false };
    const results = [];
    results.push(await runMount(cdp, `http://127.0.0.1:${rootPort}/`, 'root mount /', state));
    results.push(await runMount(cdp, `http://127.0.0.1:${subPort}/envguard-schema-diff/`, 'subpath mount /envguard-schema-diff/', state));

    assert.deepEqual(consoleErrors, [], `console errors: ${consoleErrors.join('; ')}`);
    assert.deepEqual(pageErrors, [], `page errors: ${pageErrors.join('; ')}`);
    assert.deepEqual(failedRequests, [], `failed requests: ${failedRequests.join('; ')}`);
    assert.deepEqual(foreignRequests, [], `non-local requests: ${foreignRequests.join('; ')}`);

    console.log(JSON.stringify({
      ok: true,
      mounts: results.map((r) => ({ label: r.label, url: r.url, flowsPassed: r.flows.length, flows: r.flows })),
      flowsPerMount: results[0].flows.length,
      consoleErrors: consoleErrors.length,
      pageErrors: pageErrors.length,
      failedRequests: failedRequests.length,
      nonLocalRequests: foreignRequests.length,
      realClipboardRoundTrip: state.clipboardWorked,
    }, null, 2));
  } finally {
    if (cdp) cdp.close();
    if (chrome && !chrome.killed) chrome.kill('SIGKILL');
    rootServer.close();
    subServer.close();
    await sleep(300);
    fs.rmSync(profile, { recursive: true, force: true });
    assert.equal(fs.existsSync(profile), false, 'temp Chrome profile must be deleted');
  }
}

run().catch((err) => {
  console.error('verify-chrome failed:', err);
  process.exit(1);
});
