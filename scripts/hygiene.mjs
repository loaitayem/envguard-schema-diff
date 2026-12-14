#!/usr/bin/env node
/** Hygiene gate: prints HYGIENE_CLEAN when the folder has no node_modules, secrets, internal terms or dynamic code. */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_HANDLE = 'loaitayem'; // the public GitHub account that hosts the repository; allowed in URLs
const T = ['col' + 'ony', 'tow' + 'er', 'ant wor' + 'ker', 'lo' + 'ai'];
const BAD = [
  [new RegExp(`\\b(${T.join('|')})\\b`, 'i'), 'internal term'],
  [new RegExp('\\bev' + 'al\\s*\\('), 'dynamic code'],
  [new RegExp('new\\s+Func' + 'tion\\b'), 'dynamic code'],
  [new RegExp('\\.inner' + 'HTML\\s*=|\\.outer' + 'HTML\\s*=|insertAdjacent' + 'HTML|document\\.wri' + 'te\\('), 'html injection sink'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key'],
  [/\b(?:sk_live|ghp_|gho_|AKIA|xox[bp]-)[A-Za-z0-9_-]{10,}/, 'secret-like token'],
];

export function scan(root = ROOT) {
  const problems = [];
  let bytes = 0;
  (function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.name === 'node_modules') problems.push(`node_modules present: ${p}`);
      if (e.isDirectory()) {
        if (e.name !== '.git') walk(p);
      } else {
        bytes += fs.statSync(p).size;
        if (/\.(js|mjs|json|md|txt|yml|html|css)$/.test(e.name) && e.name !== 'hygiene.mjs') {
          const text = fs.readFileSync(p, 'utf8').split(PUBLIC_HANDLE).join('');
          for (const [re, why] of BAD) if (re.test(text)) problems.push(`${why} in ${path.relative(root, p)}`);
        }
      }
    }
  })(root);
  return { problems, bytes };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { problems, bytes } = scan();
  if (problems.length) {
    console.log(`HYGIENE_FAIL\n${problems.join('\n')}`);
    process.exit(1);
  }
  console.log(`HYGIENE_CLEAN (${(bytes / 1024).toFixed(1)} KB scanned, 0 node_modules)`);
}
