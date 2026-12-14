/* EnvGuard browser demo. All DOM is built with createElement + textContent; no HTML strings, no dynamic code. */
(function () {
  'use strict';
  var core = window.EnvGuardCore;

  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }

  var envInput = $('env-input');
  var exampleInput = $('example-input');
  var envName = $('env-name');
  var lastResult = null;
  var exampleOut = '';

  /* ---------- Audit ---------- */
  function currentName() { return envName.value.trim() || '.env'; }

  function renderAudit() {
    var result = core.auditEnv(envInput.value, exampleInput.value, { envName: currentName() });
    lastResult = result;

    var note = $('size-note');
    if (result.truncated) {
      note.textContent = 'Input is larger than ' + core.MAX_CHARS + ' characters; only the first ' + core.MAX_CHARS + ' of each file are audited.';
      note.hidden = false;
    } else {
      note.hidden = true;
    }

    $('badge-error').textContent = plural(result.counts.error, 'Error');
    $('badge-warning').textContent = plural(result.counts.warning, 'Warning');
    $('badge-info').textContent = result.counts.info + ' Info';

    var body = $('findings-body');
    clear(body);
    var empty = $('findings-empty');
    var table = $('findings-table');
    if (envInput.value.trim() === '') {
      table.hidden = true;
      empty.hidden = false;
      empty.textContent = 'Paste a .env file or pick a sample to begin.';
      $('summary-text').textContent = '';
    } else if (result.findings.length === 0) {
      table.hidden = true;
      empty.hidden = false;
      empty.textContent = 'No findings. ' + plural(result.keyCount, 'key') + ' checked' + (result.hasExample ? ' against the schema.' : '; add a .env.example to also check for drift.');
      $('summary-text').textContent = 'Clean';
    } else {
      table.hidden = false;
      empty.hidden = true;
      $('summary-text').textContent = plural(result.findings.length, 'finding') + ' in ' + plural(result.keyCount, 'key');
      result.findings.forEach(function (f) {
        var tr = el('tr');
        tr.appendChild(el('td', 'ln', f.line || '-'));
        var sev = el('td');
        sev.appendChild(el('span', 'sev ' + f.severity, f.severity));
        tr.appendChild(sev);
        tr.appendChild(el('td', 'code mono', f.code));
        tr.appendChild(el('td', 'key mono', f.key || '-'));
        tr.appendChild(el('td', 'masked mono', f.masked || '-'));
        tr.appendChild(el('td', 'msg', f.message));
        body.appendChild(tr);
      });
    }
    $('md-preview').textContent = core.toMarkdown(result);
  }

  envInput.addEventListener('input', renderAudit);
  exampleInput.addEventListener('input', renderAudit);
  envName.addEventListener('input', renderAudit);

  document.querySelectorAll('[data-preset]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var id = btn.getAttribute('data-preset');
      var preset = core.PRESETS.filter(function (p) { return p.id === id; })[0];
      if (!preset) return;
      envInput.value = preset.env;
      exampleInput.value = preset.example;
      envName.value = preset.envName;
      exampleOut = '';
      $('example-out').textContent = '';
      renderAudit();
    });
  });

  /* ---------- Helpers: status, download, copy ---------- */
  function setStatus(message) { $('export-status').textContent = message; }

  function download(name, mime, content) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = el('a');
    a.href = url;
    a.download = name;
    a.hidden = true;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    setStatus('Downloaded ' + name);
  }

  function fallbackCopy(text) {
    var ta = el('textarea');
    ta.value = text;
    ta.className = 'sr-only';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }

  function copy(text, what) {
    function done(ok) { setStatus(ok ? what + ' copied to clipboard' : 'Copy was blocked by the browser; select the preview text and copy it manually.'); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallbackCopy(text)); });
    } else {
      done(fallbackCopy(text));
    }
  }

  /* ---------- Sanitized .env.example ---------- */
  function showExample(r, label) {
    exampleOut = r.content;
    $('example-out').textContent = r.content;
    setStatus(label + ': ' + plural(r.keys, 'key') + '. No original values were kept.');
  }

  $('btn-sanitize').addEventListener('click', function () {
    showExample(core.sanitizeEnvToExample(envInput.value), 'Generated .env.example');
  });
  $('btn-sync').addEventListener('click', function () {
    showExample(core.syncExample(exampleInput.value, envInput.value, currentName()), 'Added to .env.example');
  });
  $('btn-copy-example').addEventListener('click', function () {
    if (!exampleOut) showExample(core.sanitizeEnvToExample(envInput.value), 'Generated .env.example');
    copy(exampleOut, '.env.example');
  });
  $('btn-download-example').addEventListener('click', function () {
    if (!exampleOut) showExample(core.sanitizeEnvToExample(envInput.value), 'Generated .env.example');
    download('.env.example', 'text/plain', exampleOut);
  });

  /* ---------- Markdown report ---------- */
  $('btn-copy-md').addEventListener('click', function () {
    if (!lastResult) renderAudit();
    copy(core.toMarkdown(lastResult), 'Markdown');
  });
  $('btn-download-md').addEventListener('click', function () {
    if (!lastResult) renderAudit();
    var base = currentName().replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '') || 'env';
    download('envguard-' + base + '.md', 'text/markdown', core.toMarkdown(lastResult));
  });

  /* ---------- Boot ---------- */
  document.querySelector('[data-preset="drifted"]').click();
})();
