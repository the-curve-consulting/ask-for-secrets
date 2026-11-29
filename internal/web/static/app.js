// Reads the link secret from the URL fragment (which browsers never send to a
// server), fetches and decrypts the request description, encrypts the answers
// with hpke.js and posts only ciphertext.
// Everything taken from the description is rendered with textContent.
'use strict';
(function () {
  const $ = (id) => document.getElementById(id);
  const te = new TextEncoder();
  const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
  const ID_RE = /^[A-Za-z0-9_-]{22}$/;

  function fail(msg) {
    $('form').hidden = true;
    $('fields').replaceChildren(); // nothing typed stays in the page
    $('warn').hidden = true;
    $('error').textContent = msg;
    $('error').hidden = false;
  }

  function b64urlDecode(s) {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  function b64url(bytes) {
    return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function hkdf(secret, info, len) {
    const k = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode(info) }, k, len * 8));
  }

  // Text supplied by whoever made the request: cut to length, with control and
  // text-direction characters removed so it cannot reorder what is around it.
  function clean(v, max) {
    return String(v).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, max);
  }

  // The link carries one 128-bit value: a hash of the requester's public key
  // and a salt. The session id and the key for the request description (public
  // key, field names, note) are derived from it, so the server, which never
  // sees the fragment, can neither read nor replace them. Because the value is
  // a hash of the public key, somebody who merely knows the link cannot swap in
  // a key of their own either.
  async function loadRequest() {
    const raw = location.hash.slice(1);
    if (!ID_RE.test(raw)) throw new Error('This link is not valid.');
    const secret = b64urlDecode(raw);
    const id = b64url(await hkdf(secret, 'ask-for-secrets/v3 id', 16));
    const key = await crypto.subtle.importKey('raw', await hkdf(secret, 'ask-for-secrets/v3 meta', 32), 'AES-GCM', false, ['decrypt']);
    const res = await fetch('api/s/' + id + '/meta');
    if (res.status === 404) throw new Error('This request has expired or was cancelled. Ask for a new link.');
    if (!res.ok) throw new Error('The server could not load this request (' + res.status + ').');
    const blob = new Uint8Array(await res.arrayBuffer());
    let plain;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12), additionalData: te.encode(id) }, key, blob.slice(12));
    } catch (_) {
      throw new Error('This request could not be verified, so it is not safe to answer. Ask for a new link.');
    }
    const req = JSON.parse(new TextDecoder().decode(plain));
    if (req.v !== 3 || typeof req.pk !== 'string' || typeof req.salt !== 'string' || !Array.isArray(req.fields) || !req.fields.length || req.fields.length > 20) {
      throw new Error('This link is not valid.');
    }
    for (const f of req.fields) if (!NAME_RE.test(f.name)) throw new Error('This link is not valid.');
    req.id = id;
    req.pk = b64urlDecode(req.pk);
    const commit = new Uint8Array(await crypto.subtle.digest('SHA-256',
      Uint8Array.from([...te.encode('ask-for-secrets/v3 link'), ...req.pk, ...b64urlDecode(req.salt)])));
    if (req.pk.length !== 32 || b64url(commit.slice(0, 16)) !== raw) {
      throw new Error('This request could not be verified, so it is not safe to answer. Ask for a new link.');
    }
    // Find out now, not after the value has been typed, whether this browser can encrypt to the key.
    try {
      await crypto.subtle.importKey('raw', req.pk, { name: 'X25519' }, false, []);
    } catch (_) {
      throw new Error('This browser does not support X25519 in WebCrypto. Use a current Chrome, Firefox or Safari.');
    }
    return req;
  }

  function render(req) {
    $('intro').textContent = 'Asking for ' + (req.fields.length === 1 ? 'one value' : req.fields.length + ' values') +
      '. The requester describes itself as: ' + (req.from ? clean(req.from, 120) : 'a local process');
    if (req.note) { $('note').textContent = 'Note from the requester: ' + clean(req.note, 500); $('note').hidden = false; }

    req.fields.forEach((f, i) => {
      const wrap = document.createElement('div');
      wrap.className = 'field';
      const label = document.createElement('label');
      label.htmlFor = 'f' + i;
      label.textContent = f.label ? clean(f.label, 120) : f.name;
      const name = document.createElement('div');
      name.className = 'name';
      name.textContent = f.name;
      const row = document.createElement('div');
      row.className = 'row';
      const input = document.createElement(f.multiline ? 'textarea' : 'input');
      input.id = 'f' + i;
      input.required = true;
      input.spellcheck = false;
      input.autocomplete = 'off';
      input.setAttribute('autocapitalize', 'off');
      input.setAttribute('autocorrect', 'off');
      // Masked with CSS rather than type=password, and marked to be ignored, so
      // password managers do not offer to save a one-off value against this site.
      const cssMask = f.multiline || (globalThis.CSS && CSS.supports('-webkit-text-security', 'disc'));
      if (cssMask) input.className = 'masked'; else input.type = 'password';
      if (!f.multiline && cssMask) input.type = 'text';
      input.setAttribute('data-1p-ignore', '');
      input.setAttribute('data-lpignore', 'true');
      input.setAttribute('data-bwignore', 'true');
      input.setAttribute('data-form-type', 'other');
      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.textContent = 'Show';
      toggle.addEventListener('click', () => {
        const hidden = cssMask ? input.classList.toggle('masked') : (input.type = input.type === 'password' ? 'text' : 'password') === 'password';
        toggle.textContent = hidden ? 'Show' : 'Hide';
      });
      row.append(input, toggle);
      wrap.append(label, name, row);
      $('fields').append(wrap);
    });
    $('form').hidden = false;
    $('f0').focus();
  }

  // The code is exported from the encryption context, so only this page and the
  // holder of the private key can compute it: not the server, and not somebody
  // who knows the link.
  function code(exported) {
    const s = String(new DataView(exported.buffer, exported.byteOffset).getUint32(0) % 1000000).padStart(6, '0');
    return s.slice(0, 3) + '-' + s.slice(3);
  }

  function ended(msg) {
    $('result-title').textContent = msg;
    $('result-title').className = 'err';
    $('confirm').hidden = true;
  }

  // Follows the request to its end. The status call is held open by the
  // server until the state changes, so the page reacts at once.
  async function watch(id) {
    let state = 'submitted';
    const deadline = Date.now() + 45 * 60 * 1000;
    let refused = 0;
    while (Date.now() < deadline) {
      try {
        const res = await fetch('api/s/' + id + '/status?wait=' + state);
        if (res.status === 404) {
          return ended('This request ended without storing anything. If that is not what you expected, ask for a new link.');
        }
        if (res.status === 429 && ++refused >= 5) {
          return ended('This page cannot follow the request any further. Check your chat with Claude for the outcome.');
        }
        if (!res.ok) throw new TypeError('status ' + res.status);
        ({ state } = await res.json());
      } catch (_) {
        await new Promise((r) => setTimeout(r, 2000));
        continue;
      }
      if (state === 'delivered') {
        $('result-title').textContent = 'Stored.';
        $('confirm').hidden = true;
        $('close').hidden = false;
        $('close').focus();
        return;
      }
      if (state === 'waiting') return ended('The receiver rejected what was sent and stored nothing. Ask for a new link.');
    }
    ended('This page stopped following the request. Check your chat with Claude for the outcome.');
  }

  let sealed = null;

  async function submit(req) {
    const values = {};
    req.fields.forEach((f, i) => {
      const el = $('f' + i);
      values[f.name] = el.value;
    });
    // Pad to a multiple of 256 bytes, so the relay learns the size of the answers only to that granularity.
    let json = JSON.stringify(values);
    const len = te.encode(json).length;
    json += ' '.repeat((256 - (len % 256)) % 256);
    // After a network failure the same bytes are sent again: if the first try
    // did arrive, the relay recognises them and this page still gets its code.
    if (!sealed || sealed.json !== json) {
      sealed = await hpkeSeal(req.pk, te.encode('ask-for-secrets/v3|' + req.id), te.encode(json), 'ask-for-secrets/v3 code', 4);
      sealed.json = json;
    }
    const { wire, exported } = sealed;
    const res = await fetch('api/s/' + req.id + '/submit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: wire,
    });
    if (res.status === 404) throw new Error('This request has expired. Ask for a new link.');
    if (res.status === 409) throw new Error('This link has already been used, so nothing you typed was sent. If that was not you, tell Claude the value it received did not come from you.');
    if (!res.ok) throw new Error('The server refused the submission (' + res.status + ').');
    sealed = null;
    $('form').hidden = true;
    $('warn').hidden = true;
    $('fields').replaceChildren();
    $('result-title').textContent = 'Sent, encrypted. One more step.';
    $('code').textContent = code(exported);
    $('confirm').hidden = false;
    $('result').hidden = false;
    watch(req.id);
  }

  $('operator').textContent = 'Served by ' + location.host + '.';

  // Opened without a request: show what this site is and how to install the skill.
  if (!location.hash.slice(1)) {
    $('ask').hidden = true;
    $('warn').hidden = true;
    if (location.protocol === 'https:') {
      $('relay-cmd').textContent = 'asksecret relay set ' + location.origin;
      $('relay').hidden = false;
    }
    $('home').hidden = false;
    return;
  }

  // A one-time share: the link holds the key, the server holds the sealed
  // value and gives it out once. Nothing is fetched until the button is
  // pressed, so a link preview or a scanner does not use the link up.
  async function view(raw) {
    const stop = (msg) => {
      $('view-ready').hidden = true;
      $('view-error').textContent = msg;
      $('view-error').hidden = false;
    };
    const opened = (when) => 'This link has already been opened' + (when ? ' (' + new Date(when * 1000).toLocaleString() + ')' : '') +
      ', and it only works once. If that was not you, tell the person who sent it: someone else has seen the value and it should be replaced.';
    const gone = 'This link has expired or was withdrawn. Ask the sender for a new one.';
    document.title = 'A secret for you';
    $('ask').hidden = true;
    $('view').hidden = false;
    try {
      if (!globalThis.crypto || !crypto.subtle) throw new Error('This browser has no WebCrypto here (it needs HTTPS or localhost).');
      if (!ID_RE.test(raw)) throw new Error('This link is not valid.');
      const secret = b64urlDecode(raw);
      const id = b64url(await hkdf(secret, 'ask-for-secrets/v3 share id', 16));
      const key = await crypto.subtle.importKey('raw', await hkdf(secret, 'ask-for-secrets/v3 share key', 32), 'AES-GCM', false, ['decrypt']);
      const res = await fetch('api/d/' + id);
      if (res.status === 404) return stop(gone);
      if (!res.ok) throw new Error('The server could not look this link up (' + res.status + ').');
      const st = await res.json();
      if (st.state !== 'waiting') return stop(opened(st.opened));
      $('view-ready').hidden = false;
      $('reveal').addEventListener('click', async () => {
        $('reveal').disabled = true;
        try {
          const got = await fetch('api/d/' + id + '/open', { method: 'POST' });
          if (got.status === 410) return stop(opened());
          if (got.status === 404) return stop(gone);
          if (got.status === 429) throw new Error('The server is busy. Nothing was used up; try again in a moment.');
          if (!got.ok) return stop('The server answered with an error (' + got.status + '). Reload this page to see whether the link can still be opened.');
          const blob = new Uint8Array(await got.arrayBuffer());
          let msg;
          try {
            const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12), additionalData: te.encode(id) }, key, blob.slice(12));
            msg = JSON.parse(new TextDecoder().decode(plain));
            if (msg.v !== 3 || !Array.isArray(msg.items) || !msg.items.length || msg.items.length > 20) throw new Error('bad');
            for (const it of msg.items) if (typeof it.value !== 'string' || !NAME_RE.test(it.name)) throw new Error('bad');
          } catch (_) {
            history.replaceState(null, '', location.pathname);
            return stop('What the server sent could not be decrypted with this link, and the link is now used up. Ask the sender for a new one.');
          }
          // Only now does the key leave the address bar and the history.
          history.replaceState(null, '', location.pathname);
          show(msg);
        } catch (e) {
          if (e instanceof TypeError) {
            return stop('The connection failed while fetching it. Reload this page: if it then says the link was already opened, the value was lost on the way and the sender needs to share it again.');
          }
          $('reveal').disabled = false;
          $('view-error').textContent = e.message;
          $('view-error').hidden = false;
        }
      });
    } catch (e) {
      stop(e instanceof TypeError ? 'Could not reach the server. Check your connection and reload.'
        : e instanceof SyntaxError || e.name === 'InvalidCharacterError' ? 'This link is not valid.' : e.message);
    }
  }

  function show(msg) {
    $('view-ready').hidden = true;
    $('view-error').hidden = true;
    if (msg.note) { $('view-note').textContent = 'Note from the sender: ' + clean(msg.note, 500); $('view-note').hidden = false; }
    for (const it of msg.items) {
      const wrap = document.createElement('div');
      wrap.className = 'item';
      const label = document.createElement('label');
      label.textContent = it.label ? clean(it.label, 120) : it.name;
      const name = document.createElement('div');
      name.className = 'name';
      name.textContent = it.name;
      const value = document.createElement('pre');
      value.className = 'value';
      value.textContent = it.value;
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.textContent = 'Copy';
      copy.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(it.value);
          copy.textContent = 'Copied';
        } catch (_) {
          getSelection().selectAllChildren(value);
          copy.textContent = 'Selected: press Ctrl+C or Cmd+C';
        }
      });
      wrap.append(label, name, value, copy);
      $('items').append(wrap);
    }
    $('view-shown').hidden = false;
  }

  if (location.hash.startsWith('#view.')) {
    view(location.hash.slice(6));
    return;
  }

  // Browsers only let a page close a tab that has no earlier history, so say so if it stays open.
  $('close').addEventListener('click', () => {
    window.close();
    setTimeout(() => { $('close').hidden = true; $('close-help').hidden = false; }, 400);
  });

  let req;
  (async () => {
    try {
      if (!globalThis.crypto || !crypto.subtle) throw new Error('This browser has no WebCrypto here (it needs HTTPS or localhost).');
      req = await loadRequest();
      // Drop the fragment from the address bar and history once read.
      history.replaceState(null, '', location.pathname);
      render(req);
    } catch (e) {
      fail(e instanceof TypeError ? 'Could not reach the server. Check your connection and reload.'
        : e instanceof SyntaxError || e.name === 'InvalidCharacterError' ? 'This link is not valid.' : e.message);
    }
  })();

  $('form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    $('send').disabled = true;
    $('error').hidden = true;
    try {
      await submit(req);
    } catch (e) {
      if (e instanceof TypeError) {
        // Network failure: keep what was typed so it can be sent again.
        $('error').textContent = 'Could not reach the server. Check your connection and try again.';
        $('error').hidden = false;
        $('send').disabled = false;
        return;
      }
      fail(e.name === 'NotSupportedError' ? 'This browser does not support X25519 in WebCrypto. Use a current Chrome, Firefox or Safari.' : e.message);
    }
  });
})();
