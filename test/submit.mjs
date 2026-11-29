// Stands in for the browser: runs the page's own hpke.js and does what app.js does.
// usage: node submit.mjs HPKE_JS URL NAME=VALUE...
import { readFileSync } from 'node:fs';
const [hpkePath, url, ...pairs] = process.argv.slice(2);
(0, eval)(readFileSync(hpkePath, 'utf8'));
const te = new TextEncoder();
const u = new URL(url);
const base = u.origin + u.pathname;
const secret = Buffer.from(u.hash.slice(1), 'base64url');
const hkdf = async (info, len) => {
  const k = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode(info) }, k, len * 8));
};
const id = Buffer.from(await hkdf('ask-for-secrets/v3 id', 16)).toString('base64url');
const key = await crypto.subtle.importKey('raw', await hkdf('ask-for-secrets/v3 meta', 32), 'AES-GCM', false, ['decrypt']);
const blob = new Uint8Array(await (await fetch(new URL('api/s/' + id + '/meta', base))).arrayBuffer());
const req = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12), additionalData: te.encode(id) }, key, blob.slice(12))));
const pk = new Uint8Array(Buffer.from(req.pk, 'base64url'));
const commit = new Uint8Array(await crypto.subtle.digest('SHA-256', Buffer.concat([Buffer.from('ask-for-secrets/v3 link'), pk, Buffer.from(req.salt, 'base64url')])));
if (Buffer.from(commit.slice(0, 16)).toString('base64url') !== u.hash.slice(1)) { console.log('public key does not match the link'); process.exit(1); }
const values = Object.fromEntries(pairs.map((p) => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]));
let json = JSON.stringify(values);
json += ' '.repeat((256 - (Buffer.byteLength(json) % 256)) % 256);
const { wire, exported } = await hpkeSeal(pk, te.encode('ask-for-secrets/v3|' + id), te.encode(json), 'ask-for-secrets/v3 code', 4);
const digits = String(Buffer.from(exported).readUInt32BE(0) % 1000000).padStart(6, '0');
const res = await fetch(new URL('api/s/' + id + '/submit', base), { method: 'POST', body: wire });
console.log('submit status', res.status, 'bytes', wire.length);
console.log('code ' + digits.slice(0, 3) + '-' + digits.slice(3));
