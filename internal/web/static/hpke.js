// HPKE (RFC 9180) base-mode single-shot Seal, on WebCrypto only.
// Suite: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM.
// Returns { wire, exported }: wire is enc (32 bytes) || ciphertext, as Go's
// crypto/hpke opens it, and exported is the HPKE secret export for
// exporterContext, which only the sender and the key holder can compute.
'use strict';
(function () {
  const te = new TextEncoder();
  const EMPTY = new Uint8Array(0);
  const KEM_SUITE = cat(te.encode('KEM'), Uint8Array.of(0x00, 0x20));
  const HPKE_SUITE = cat(te.encode('HPKE'), Uint8Array.of(0x00, 0x20, 0x00, 0x01, 0x00, 0x02));

  function cat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  async function hmac(key, data) {
    const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
  }

  // An empty HKDF salt is defined as HashLen zero bytes.
  const extract = (salt, ikm) => hmac(salt.length ? salt : new Uint8Array(32), ikm);

  async function expand(prk, info, len) {
    let t = EMPTY, out = EMPTY;
    for (let i = 1; out.length < len; i++) {
      t = await hmac(prk, cat(t, info, Uint8Array.of(i)));
      out = cat(out, t);
    }
    return out.slice(0, len);
  }

  const labeledExtract = (suite, salt, label, ikm) =>
    extract(salt, cat(te.encode('HPKE-v1'), suite, te.encode(label), ikm));

  const labeledExpand = (suite, prk, label, info, len) =>
    expand(prk, cat(Uint8Array.of(len >> 8, len & 0xff), te.encode('HPKE-v1'), suite, te.encode(label), info), len);

  async function hpkeSeal(recipientPublicKey, info, plaintext, exporterContext, exportLength) {
    if (recipientPublicKey.length !== 32) throw new Error('bad public key');
    const pkR = await crypto.subtle.importKey('raw', recipientPublicKey, { name: 'X25519' }, false, []);
    const eph = await crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
    const enc = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: pkR }, eph.privateKey, 256));

    const eaePrk = await labeledExtract(KEM_SUITE, EMPTY, 'eae_prk', dh);
    const shared = await labeledExpand(KEM_SUITE, eaePrk, 'shared_secret', cat(enc, recipientPublicKey), 32);

    const pskIdHash = await labeledExtract(HPKE_SUITE, EMPTY, 'psk_id_hash', EMPTY);
    const infoHash = await labeledExtract(HPKE_SUITE, EMPTY, 'info_hash', info);
    const context = cat(Uint8Array.of(0), pskIdHash, infoHash);
    const secret = await labeledExtract(HPKE_SUITE, shared, 'secret', EMPTY);
    const key = await labeledExpand(HPKE_SUITE, secret, 'key', context, 32);
    const nonce = await labeledExpand(HPKE_SUITE, secret, 'base_nonce', context, 12);

    const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aes, plaintext));
    const exporterSecret = await labeledExpand(HPKE_SUITE, secret, 'exp', context, 32);
    const exported = await labeledExpand(HPKE_SUITE, exporterSecret, 'sec', te.encode(exporterContext), exportLength);
    return { wire: cat(enc, ct), exported };
  }

  globalThis.hpkeSeal = hpkeSeal;
})();
