'use strict';

/**
 * Markdown audit report. Every string that came from the pasted files is escaped, and values are
 * only ever the masked form, so a report can be pasted into a ticket without leaking a credential.
 */

const VERSION = '1.0.0';

function escapeMd(value) {
  return String(value)
    .replace(/\r?\n/g, ' ')
    .replace(/[\\`*_{}[\]<>()#+!|~&]/g, '\\$&');
}

function toMarkdown(result) {
  const c = result.counts;
  const out = [];
  out.push('# EnvGuard audit report');
  out.push('');
  out.push(`File: ${escapeMd(result.envName)}${result.hasExample ? ` compared with ${escapeMd(result.exampleName)}` : ' (no schema file)'}`);
  out.push('');
  out.push(`Errors: ${c.error} | Warnings: ${c.warning} | Info: ${c.info}`);
  out.push('');
  if (result.findings.length === 0) {
    out.push('No findings.');
  } else {
    out.push('| Line | Severity | Code | Key | Masked value | Finding |');
    out.push('| --- | --- | --- | --- | --- | --- |');
    for (const f of result.findings) {
      out.push(`| ${f.line || '-'} | ${f.severity} | ${escapeMd(f.code)} | ${escapeMd(f.key || '-')} | ${escapeMd(f.masked || '-')} | ${escapeMd(f.message)} |`);
    }
  }
  out.push('');
  out.push('Values are masked. Generated locally in the browser by EnvGuard (MIT); nothing was uploaded.');
  return out.join('\n') + '\n';
}

module.exports = { VERSION, escapeMd, toMarkdown };
