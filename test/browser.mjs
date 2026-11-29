// Drives the real page in headless Chromium over CDP: fills the form, submits,
// prints the verification code the page shows.
// usage: node browser.mjs URL VALUE...   (values in field order)
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [url, ...values] = process.argv.slice(2);
const chrome = spawn(process.env.CHROMIUM || 'chromium', [
  '--headless=new', '--remote-debugging-port=0', '--no-first-run', '--disable-gpu',
  '--user-data-dir=' + mkdtempSync(join(tmpdir(), 'asksecret-chrome-')), 'about:blank',
], { stdio: ['ignore', 'ignore', 'pipe'] });
const wsUrl = await new Promise((resolve, reject) => {
  let buf = '';
  chrome.stderr.on('data', (d) => { buf += d; const m = buf.match(/DevTools listening on (ws:\/\/\S+)/); if (m) resolve(m[1]); });
  setTimeout(() => reject(new Error('chromium did not start: ' + buf)), 15000);
});
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener('open', r));
let seq = 0;
const pending = new Map();
ws.addEventListener('message', (ev) => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } });
const send = (method, params = {}, sessionId) => new Promise((resolve) => { const id = ++seq; pending.set(id, resolve); ws.send(JSON.stringify({ id, method, params, sessionId })); });
const evaluate = async (sessionId, expression) => {
  const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
  if (r.result.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails));
  return r.result.result.value;
};
try {
  const { result: { targetId } } = await send('Target.createTarget', { url });
  const { result: { sessionId } } = await send('Target.attachToTarget', { targetId, flatten: true });
  const until = async (expr, what) => {
    for (let i = 0; i < 100; i++) { if (await evaluate(sessionId, expr)) return; await new Promise((r) => setTimeout(r, 100)); }
    throw new Error('timed out waiting for ' + what + '; error text: ' + await evaluate(sessionId, `(document.getElementById('error') || {}).textContent`));
  };
  await until(`document.readyState === 'complete' && !!document.getElementById('form') && (!document.getElementById('form').hidden || !document.getElementById('error').hidden)`, 'page');
  console.log('address bar after load:', await evaluate(sessionId, 'location.href'));
  console.log('intro:', await evaluate(sessionId, `document.getElementById('intro').textContent`));
  await evaluate(sessionId, `(${JSON.stringify(values)}).forEach((v, i) => { document.getElementById('f' + i).value = v; }); document.getElementById('send').click();`);
  await until(`!document.getElementById('result').hidden`, 'result');
  let c0 = 0;
  const code = await evaluate(sessionId, `document.getElementById('confirm').hidden ? '' : document.getElementById('code').textContent`);
  console.log('page title:', await evaluate(sessionId, `document.getElementById('result-title').textContent`));
  console.log('page code:', code || '(none: no confirmation needed)');
  // With a confirmation code, run the command given in CONFIRM_CMD (CODE is replaced) while the page stays open.
  if (code && process.env.CONFIRM_CMD) {
    const { execSync } = await import('node:child_process');
    c0 = Date.now();
    try { console.log(execSync(process.env.CONFIRM_CMD.replaceAll('CODE', code), { encoding: 'utf8' }).trim()); } catch (e) { console.log(String(e.stdout).trim(), '(exit ' + e.status + ')'); }
  }
  if (code && process.env.CONFIRM_CMD) console.log('confirm command took', Date.now() - c0, 'ms');
  if (!code || process.env.CONFIRM_CMD) {
    const t0 = Date.now();
    await until(`/Stored|rejected/.test(document.getElementById('result-title').textContent)`, 'final state');
    console.log('page reacted in', Date.now() - t0, 'ms');
    console.log('page status:', await evaluate(sessionId, `document.getElementById('result-title').textContent`));
  }
} finally {
  ws.close();
  chrome.kill();
}
