'use strict';

/**
 * Browser-demo auditor. Combines the EnvGuard core (strict parser, schema drift engine, secret scanner)
 * into one normalized finding list for a pasted .env and an optional .env.example.
 * Values never appear in a finding: every value shown is passed through the core redaction helper.
 */

const { parseEnv } = require('./envParser');
const { redactValue, isHighRiskKeyName, scrubSecretsFromText } = require('./redaction');
const { analyzeSingleEnv, analyzeMultiEnvMatrix, inferValueType, safePlaceholderForKey, generateSafeExampleSync } = require('./driftEngine');
const { scanSecrets } = require('./secretScanner');

const MAX_CHARS = 200000;
const SEV_ORDER = { error: 0, warning: 1, info: 2 };
const WEAK_SECRETS = new Set([
  'password', 'passw0rd', 'secret', 'admin', 'root', 'test', 'qwerty', 'letmein', 'default', 'guest',
  '123456', '1234567', '12345678', '123456789', 'password1', 'password123', 'admin123', 'secret123',
]);

function isProductionName(name) {
  return /prod(uction)?/i.test(name);
}

function mask(entry) {
  if (!entry) return '';
  return entry.isEmpty ? '(empty)' : redactValue(entry.value);
}

function normalizeSeverity(sev) {
  if (sev === 'critical' || sev === 'high' || sev === 'error') return 'error';
  if (sev === 'medium' || sev === 'warning') return 'warning';
  return 'info';
}

/**
 * @param {string} envText      contents of the .env file
 * @param {string} exampleText  contents of the .env.example schema (may be empty)
 * @param {{envName?: string, exampleName?: string}} [options]
 */
function auditEnv(envText, exampleText, options = {}) {
  const envName = (options.envName || '.env').slice(0, 80);
  const exampleName = (options.exampleName || '.env.example').slice(0, 80);
  const env = String(envText || '').slice(0, MAX_CHARS);
  const example = String(exampleText || '').slice(0, MAX_CHARS);
  const hasExample = example.trim() !== '';
  const production = isProductionName(envName);

  const single = analyzeSingleEnv(env, hasExample ? example : null, { envFileName: envName, exampleFileName: exampleName });
  const parsedEnv = single.parsedEnv;
  const parsedExample = hasExample ? parseEnv(example, { fileName: exampleName }) : null;
  const findings = [];
  const push = (f) => findings.push({ code: f.code, severity: normalizeSeverity(f.severity), key: f.key || '', file: f.file, line: f.line || null, message: f.message, masked: f.masked || '' });

  // 1. Syntax errors, duplicates, missing and undocumented keys (core drift engine).
  for (const raw of single.diagnostics) {
    const dup = raw.code === 'ENVGUARD_DUPLICATE_KEY' ? parsedEnv.duplicates.find((x) => x.duplicateLine === raw.line) : null;
    const d = dup ? { ...raw, key: dup.key } : raw;
    const entry = d.key ? parsedEnv.byKey[d.key] : null;
    const missing = d.code === 'ENVGUARD_MISSING_KEY';
    push({ ...d, file: d.fileName || envName, line: missing ? null : d.line, masked: missing ? '' : mask(entry) });
  }

  // 2. Syntax problems in the schema file itself.
  if (parsedExample) {
    for (const d of [...parsedExample.errors, ...parsedExample.warnings]) {
      push({ ...d, severity: d.severity === 'error' ? 'warning' : d.severity, file: exampleName, message: `${exampleName}: ${d.message}`, masked: '' });
    }
  }

  // 3. Placeholder values and cross-file type mismatches (core matrix engine on [example, env]).
  if (hasExample) {
    const matrix = analyzeMultiEnvMatrix([
      { name: exampleName, content: example, isExample: true },
      { name: envName, content: env, isExample: false },
    ]);
    for (const f of matrix.findings) {
      if (f.code !== 'MATRIX_PLACEHOLDER_VALUE' && f.code !== 'MATRIX_TYPE_MISMATCH') continue;
      push({ ...f, code: f.code.replace('MATRIX_', 'ENVGUARD_'), file: f.fileName, masked: mask(parsedEnv.byKey[f.key]) });
    }
  } else {
    for (const entry of parsedEnv.entries) {
      if (entry.ignored || inferValueType(entry.key, entry.value) !== 'placeholder') continue;
      push({ code: 'ENVGUARD_PLACEHOLDER_VALUE', severity: production ? 'error' : 'warning', key: entry.key, file: envName, line: entry.line, message: `Placeholder value detected for "${entry.key}" in ${envName} (line ${entry.line}).`, masked: mask(entry) });
    }
  }

  // 4. Empty values and weak secrets.
  for (const entry of parsedEnv.entries) {
    if (entry.ignored) continue;
    if (entry.isEmpty) {
      const ex = parsedExample && parsedExample.byKey[entry.key];
      const optional = ex && ex.isEmpty;
      push({ code: 'ENVGUARD_EMPTY_VALUE', severity: optional || !hasExample && !isHighRiskKeyName(entry.key) ? 'info' : 'warning', key: entry.key, file: envName, line: entry.line, message: optional ? `Key "${entry.key}" is empty, and its ${exampleName} default is empty too.` : `Key "${entry.key}" is set but has an empty value.`, masked: '(empty)' });
      continue;
    }
    if (isHighRiskKeyName(entry.key) && inferValueType(entry.key, entry.value) !== 'placeholder') {
      const v = entry.value.trim();
      if (WEAK_SECRETS.has(v.toLowerCase()) || v.length < 8) {
        push({ code: 'ENVGUARD_WEAK_SECRET', severity: production ? 'error' : 'warning', key: entry.key, file: envName, line: entry.line, message: `Secret-like key "${entry.key}" has a weak value (common password or fewer than 8 characters).`, masked: mask(entry) });
      }
    }
  }

  // 5. Known credential formats and high-entropy values (core secret scanner).
  const scan = scanSecrets(env, { fileName: envName });
  for (const f of scan.findings) {
    push({ code: f.ruleId, severity: f.severity, key: f.key, file: envName, line: f.line, message: f.message, masked: f.redactedValue });
  }
  if (scan.ignoredCount > 0) {
    push({ code: 'ENVGUARD_SUPPRESSED', severity: 'info', file: envName, line: null, message: `${scan.ignoredCount} secret finding${scan.ignoredCount === 1 ? '' : 's'} suppressed by envguard-ignore comments.` });
  }

  // Defense in depth: scrub any raw secret-key value that leaked into a message.
  const raw = parsedEnv.entries.filter((e) => isHighRiskKeyName(e.key) && e.value).map((e) => e.value);
  for (const f of findings) f.message = scrubSecretsFromText(f.message, raw);

  findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || (a.line || 0) - (b.line || 0) || a.code.localeCompare(b.code) || a.key.localeCompare(b.key));
  const counts = { error: 0, warning: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return {
    envName,
    exampleName,
    hasExample,
    truncated: String(envText || '').length > MAX_CHARS || String(exampleText || '').length > MAX_CHARS,
    keyCount: Object.keys(parsedEnv.byKey).length,
    counts,
    findings,
    summary: single.summary,
  };
}

/**
 * Build a .env.example from a .env: keys only, in file order, first occurrence wins.
 * Every value is replaced by a safe placeholder derived from the key name and value type, never from the value itself.
 * Comments are dropped because they can hold secrets.
 */
function sanitizeEnvToExample(envText) {
  const parsed = parseEnv(String(envText || '').slice(0, MAX_CHARS), { fileName: '.env' });
  const seen = new Set();
  const lines = [];
  for (const entry of parsed.entries) {
    if (seen.has(entry.key)) continue;
    seen.add(entry.key);
    lines.push(`${entry.key}=${safePlaceholderForKey(entry.key, inferValueType(entry.key, entry.value))}`);
  }
  const header = '# .env.example generated by EnvGuard. Values are safe placeholders; no original value was kept.';
  return { keys: lines.length, content: `${header}\n${lines.join('\n')}${lines.length ? '\n' : ''}` };
}

/** Add keys that exist in the .env but not in the .env.example, using safe placeholders only. */
function syncExample(exampleText, envText, envName) {
  const r = generateSafeExampleSync(String(exampleText || '').slice(0, MAX_CHARS), [{ name: envName || '.env', content: String(envText || '').slice(0, MAX_CHARS) }]);
  return { keys: r.addedKeys.length, content: r.content };
}

module.exports = { MAX_CHARS, auditEnv, sanitizeEnvToExample, syncExample };
