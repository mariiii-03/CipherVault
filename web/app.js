// CipherVault — UI wiring.
// All RSA math runs in rsa.cpp, compiled to WebAssembly (rsa-wasm.js).
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  const els = {
    p: $('p'),
    q: $('q'),
    e: $('e'),
    n: $('n'),
    phi: $('phi'),
    d: $('d'),
    k: $('k'),
    generate: $('generate'),
    keyStatus: $('keyStatus'),
    plaintext: $('plaintext'),
    encrypt: $('encrypt'),
    encStatus: $('encStatus'),
    cipher: $('cipher'),
    copyCipher: $('copyCipher'),
    pipeline: $('pipeline'),
    ciphertext: $('ciphertext'),
    stripPad: $('stripPad'),
    decrypt: $('decrypt'),
    decStatus: $('decStatus'),
    decrypted: $('decrypted'),
    encResult: $('encResult'),
    decResult: $('decResult'),
  };

  // The Emscripten module, resolved once rsa-wasm.js boots.
  let cv = null;

  // A result section only appears after a successful run, and only while its
  // tab is active. Switching keys invalidates both.
  let encHasResult = false;
  let decHasResult = false;
  let lastCipher = '';

  // Calls an exported C function that returns a JSON string.
  function call(name, args) {
    if (!cv) throw new Error('C++ module is still loading');
    const raw = cv.ccall(name, 'string', args.map(() => 'string'), args);
    const data = JSON.parse(raw);
    if (data.error) throw new Error(data.error);
    return data;
  }

  // Digits only; the C++ side does the real parsing and range checks.
  function digits(value, name) {
    const s = String(value).trim();
    if (!/^\d+$/.test(s)) throw new Error(`${name} must be a whole number`);
    return s;
  }

  function setError(el, message) {
    el.textContent = message || '';
  }

  // Restart a CSS animation by removing the class and forcing a reflow.
  function flash(el) {
    if (!el) return;
    el.classList.remove('flash');
    void el.offsetWidth;
    el.classList.add('flash');
  }

  function activeMode() {
    const tab = document.querySelector('[role="tab"][aria-selected="true"]');
    return tab ? tab.id : 'tab-encrypt';
  }

  function syncResults() {
    const mode = activeMode();
    els.encResult.hidden = !(encHasResult && mode === 'tab-encrypt');
    els.decResult.hidden = !(decHasResult && mode === 'tab-decrypt');
  }

  function generate() {
    try {
      const p = digits(els.p.value, 'p');
      const q = digits(els.q.value, 'q');
      const e = digits(els.e.value, 'e');

      const { n, phi, d, k } = call('cv_keygen', [p, q, e]);

      els.n.value = n;
      els.phi.textContent = phi;
      els.d.value = d;
      els.k.textContent = `${k} letters`;
      setError(els.keyStatus, '');

      flash(els.n.closest('.readout'));
      flash(els.d.closest('.readout'));

      encHasResult = false;
      decHasResult = false;
      lastCipher = '';
      syncResults();
    } catch (err) {
      setError(els.keyStatus, err.message);
    }
  }

  function encrypt() {
    try {
      const n = digits(els.n.value, 'n');
      const e = digits(els.e.value, 'e');
      const text = els.plaintext.value;
      if (!text.trim()) throw new Error('Enter a message to encrypt');

      const data = call('cv_encrypt', [text, n, e]);
      if (!data.blocks.length) throw new Error('Enter a message to encrypt');

      els.cipher.textContent = data.cipher.replace(/ /g, '  ');
      lastCipher = data.cipher;

      renderPipeline(data.k, data.letters, data.blocks, data.cipher.split(' '));
      setError(els.encStatus, '');

      encHasResult = true;
      syncResults();
      return lastCipher;
    } catch (err) {
      setError(els.encStatus, err.message);
      return '';
    }
  }

  function renderPipeline(k, letters, blocks, ciphers) {
    els.pipeline.innerHTML = '';
    if (!blocks.length) {
      els.pipeline.hidden = true;
      return;
    }
    els.pipeline.hidden = false;

    const header = document.createElement('div');
    header.className = 'row';
    header.setAttribute('role', 'row');
    ['Letters', 'M', 'C'].forEach((label) => {
      const span = document.createElement('span');
      span.className = 'head';
      span.setAttribute('role', 'columnheader');
      span.textContent = label;
      header.appendChild(span);
    });
    els.pipeline.appendChild(header);

    blocks.forEach((m, i) => {
      const row = document.createElement('div');
      row.className = 'row';
      row.setAttribute('role', 'row');

      const cells = [
        ['chip chip-letters', letters.slice(i * k, i * k + k)],
        ['chip chip-m', String(m)],
        ['chip chip-c', ciphers[i]],
      ];

      cells.forEach(([className, value]) => {
        const chip = document.createElement('span');
        chip.className = className;
        chip.setAttribute('role', 'cell');
        chip.textContent = value;
        row.appendChild(chip);
      });

      els.pipeline.appendChild(row);
    });
  }

  function decrypt() {
    try {
      const n = digits(els.n.value, 'n');
      const d = digits(els.d.value, 'd');
      if (!els.ciphertext.value.trim()) throw new Error('Enter ciphertext to decrypt');

      const data = call('cv_decrypt', [els.ciphertext.value, n, d]);
      let text = data.text;
      if (els.stripPad.checked) text = text.replace(/X+$/, '');
      els.decrypted.textContent = text || '—';
      setError(els.decStatus, '');

      decHasResult = true;
      syncResults();
    } catch (err) {
      setError(els.decStatus, err.message);
    }
  }

  // Tabs
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));

  function selectTab(tab) {
    tabs.forEach((t) => {
      const selected = t === tab;
      t.setAttribute('aria-selected', selected ? 'true' : 'false');
      t.tabIndex = selected ? 0 : -1;
      const pane = document.getElementById(t.getAttribute('aria-controls'));
      if (pane) pane.hidden = !selected;
    });

    // Carry the last ciphertext over so decrypting your own output is one click.
    if (tab.id === 'tab-decrypt' && !els.ciphertext.value.trim() && lastCipher) {
      els.ciphertext.value = lastCipher;
    }

    syncResults();
  }

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => selectTab(tab));
    tab.addEventListener('keydown', (ev) => {
      if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
      ev.preventDefault();
      const i = tabs.indexOf(tab);
      const step = ev.key === 'ArrowRight' ? 1 : -1;
      const next = tabs[(i + step + tabs.length) % tabs.length];
      next.focus();
      selectTab(next);
    });
  });

  // Clipboard with a fallback for non-secure contexts.
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {
      /* fall through */
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (_) {
      return false;
    }
  }

  els.generate.addEventListener('click', generate);
  els.encrypt.addEventListener('click', encrypt);
  els.decrypt.addEventListener('click', decrypt);

  els.copyCipher.addEventListener('click', async () => {
    const text = els.cipher.textContent.trim();
    if (!text || text === '—') return;
    const ok = await copyText(text);
    if (!ok) return;
    els.copyCipher.classList.add('copied');
    els.copyCipher.setAttribute('aria-label', 'Copied');
    setTimeout(() => {
      els.copyCipher.classList.remove('copied');
      els.copyCipher.setAttribute('aria-label', 'Copy ciphertext');
    }, 1200);
  });

  // Boot the C++ module, then show the demo key. Results stay hidden until
  // the user acts.
  if (typeof createCipherVault !== 'function') {
    setError(els.keyStatus, 'C++ module missing (run build-wasm.sh)');
    return;
  }

  createCipherVault()
    .then((module) => {
      cv = module;
      generate();
      selectTab(tabs[0]);
    })
    .catch(() => {
      setError(els.keyStatus, 'Failed to load the C++ module');
    });
})();
