// Tiny progressive enhancement; the UI works without it (CSP forbids inline script).
document.addEventListener('submit', function (e) {
  // The question can be on the form or on the button that was pressed.
  const by = e.submitter;
  const msg = (by && by.getAttribute('data-confirm')) || (e.target.getAttribute && e.target.getAttribute('data-confirm'));
  if (!msg) { return; }
  if (!window.confirm(msg)) { e.preventDefault(); return; }
  // data-confirm-field: the server wants to know that the question was answered with yes.
  const name = e.target.getAttribute('data-confirm-field');
  if (name && !e.target.elements[name]) {
    const f = document.createElement('input');
    f.type = 'hidden'; f.name = name; f.value = '1';
    e.target.appendChild(f);
  }
});
document.addEventListener('click', function (e) {
  if (e.target && e.target.hasAttribute && e.target.hasAttribute('data-print')) { window.print(); }
});
// Copy buttons: data-copy names the element whose text is copied (Settings → AI assistants).
document.addEventListener('click', function (e) {
  const btn = e.target && e.target.closest && e.target.closest('button[data-copy]');
  if (!btn) { return; }
  const src = document.getElementById(btn.getAttribute('data-copy'));
  if (!src || !navigator.clipboard) { return; }
  navigator.clipboard.writeText(src.textContent.trim()).then(function () {
    const was = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(function () { btn.textContent = was; }, 1500);
  }).catch(function () {});
});
// Long-running actions (e.g. connection checks): show progress and prevent double submits.
document.addEventListener('submit', function (e) {
  if (e.defaultPrevented) { return; }
  const btn = e.target.querySelector && e.target.querySelector('button[data-busy]');
  if (btn) {
    const label = btn.getAttribute('data-busy');
    setTimeout(function () { btn.disabled = true; btn.textContent = label; }, 0);
  }
});

// Live scan progress: poll /progress.json and update any bars on the page.
(function () {
  const bars = function () { return document.querySelectorAll('[data-prog]'); };
  if (!bars().length || !window.fetch) { return; }
  const set = function (el, k, v) { const n = el.querySelector('[data-p="' + k + '"]'); if (n) { n.textContent = v; } };
  const tick = function () {
    fetch('/progress.json', { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (list) {
        if (!list) { return; }
        const seen = {};
        list.forEach(function (p) { seen[p.id] = p; });
        let finished = false;
        bars().forEach(function (el) {
          const p = seen[el.getAttribute('data-prog')];
          if (!p) { finished = true; return; }
          el.querySelector('progress').value = p.percent;
          set(el, 'pct', p.percent + '%');
          set(el, 'mode', p.active ? 'Active checks · ' : '');
          set(el, 'stage', p.stage);
          set(el, 'detail', p.detail ? ' \u00b7 ' + p.detail : '');
          set(el, 'stall', p.idle > 90 ? ' \u00b7 no progress for ' + p.idle + 's (a source is slow; it will time out and continue)' : '');
        });
        if (finished) { window.location.reload(); }
      })
      .catch(function () {});
  };
  setInterval(tick, 2000);
})();

// Settings: choose a file to fill a text box (certificate and key upload).
document.addEventListener('change', function (e) {
  const inp = e.target;
  if (!inp || !inp.hasAttribute || !inp.hasAttribute('data-fill') || !inp.files || !inp.files[0]) { return; }
  const box = document.getElementById(inp.getAttribute('data-fill'));
  if (!box || inp.files[0].size > 200000) { return; }
  const rd = new FileReader();
  rd.onload = function () { box.value = String(rd.result); };
  rd.readAsText(inp.files[0]);
});

// A picture is sent as text in a hidden field, because the forms take no file uploads.
document.addEventListener('change', function (e) {
  const inp = e.target;
  if (!inp || !inp.hasAttribute || !inp.hasAttribute('data-fill-data')) { return; }
  const box = document.getElementById(inp.getAttribute('data-fill-data'));
  if (!box) { return; }
  box.value = '';
  inp.setCustomValidity('');
  const file = inp.files && inp.files[0];
  if (!file) { return; }
  if (file.size > 500 * 1024) { inp.setCustomValidity('Choose a picture of at most 500 KB.'); inp.reportValidity(); return; }
  const rd = new FileReader();
  rd.onload = function () { box.value = String(rd.result); };
  rd.readAsDataURL(file);
});

// First-administrator setup: the agent opens /setup#code=... on the computer it was
// started on. The fragment never reaches the server or its logs; it is copied into the
// field and removed from the address bar (and so from the history entry).
(function () {
  const fill = function () {
    const box = document.getElementById('setup-code');
    const m = /^#code=([A-Za-z0-9-]{1,40})$/.exec(window.location.hash);
    if (!box || !m) { return; }
    box.value = m[1];
    if (window.history && window.history.replaceState) { window.history.replaceState(null, '', window.location.pathname); }
  };
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', fill); } else { fill(); }
})();

// Top bar: "/" jumps to the search box (unless typing in a field already).
document.addEventListener('keydown', function (e) {
  if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) { return; }
  const t = e.target;
  if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) { return; }
  const box = document.querySelector('.gsearch input');
  if (box) { e.preventDefault(); box.focus(); box.select(); }
});

// Theme toggle: while following the system, switch to the opposite of what the system shows.
document.addEventListener('submit', function (e) {
  const btn = e.target.querySelector && e.target.querySelector('[data-theme-toggle]');
  const inp = e.target.querySelector && e.target.querySelector('input[name="theme"]');
  if (!btn || !inp || inp.value) { return; }
  const dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  inp.value = dark ? 'light' : 'dark';
});
// Findings: the header box ticks every finding shown, and the bulk bar counts what is ticked.
(function () {
  const all = document.querySelector('[data-pick-all]');
  const out = document.querySelector('[data-pick-count]');
  if (!all && !out) { return; }
  const boxes = function () { return document.querySelectorAll('input[name="id"][form="bulk"]'); };
  const count = function () {
    const n = Array.prototype.filter.call(boxes(), function (b) { return b.checked; }).length;
    if (out) { out.textContent = n ? n + ' ticked.' : ''; }
    if (all) { all.checked = n > 0 && n === boxes().length; all.indeterminate = n > 0 && n < boxes().length; }
  };
  if (all) { all.addEventListener('change', function () { boxes().forEach(function (b) { b.checked = all.checked; }); count(); }); }
  document.addEventListener('change', function (e) { if (e.target && e.target.matches && e.target.matches('input[name="id"][form="bulk"]')) { count(); } });
  count();
})();

// A table wider than its box scrolls sideways: let the keyboard reach it too.
(function () {
  function mark() {
    document.querySelectorAll('.scroll, .tabs').forEach(function (el) {
      if (el.scrollWidth > el.clientWidth) { el.tabIndex = 0; } else { el.removeAttribute('tabindex'); }
    });
  }
  mark();
  window.addEventListener('resize', mark);
})();
