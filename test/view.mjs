// Drives the one-time view in headless Chromium over CDP: opens a share link,
// presses the button, and checks what is shown against the environment
// variables of the same names without printing either. Then loads the link
// again to see it refuse.
// usage: asksecret exec --name NAME -- node view.mjs URL
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [url] = process.argv.slice(2);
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
const open = async () => {
  const { result: { targetId } } = await send('Target.createTarget', { url });
  const { result: { sessionId } } = await send('Target.attachToTarget', { targetId, flatten: true });
  const evaluate = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.result.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails));
    return r.result.result.value;
  };
  const until = async (expr, what) => {
    for (let i = 0; i < 100; i++) { if (await evaluate(expr)) return; await new Promise((r) => setTimeout(r, 100)); }
    throw new Error('timed out waiting for ' + what);
  };
  await until(`document.readyState === 'complete' && !!document.getElementById('view-ready') && (!document.getElementById('view-ready').hidden || !document.getElementById('view-error').hidden)`, 'page');
  return { evaluate, until };
};
let failed = false;
try {
  const first = await open();
  console.log('address bar after load:', await first.evaluate('location.href'));
  console.log('first visit error:', await first.evaluate(`document.getElementById('view-error').hidden ? '(none)' : document.getElementById('view-error').textContent`));
  await first.evaluate(`document.getElementById('reveal').click()`);
  await first.until(`!document.getElementById('view-shown').hidden || !document.getElementById('view-error').hidden`, 'reveal');
  const shown = await first.evaluate(`[...document.querySelectorAll('#items .item')].map((d) => [d.querySelector('.name').textContent, d.querySelector('label').textContent, d.querySelector('.value').textContent])`);
  for (const [name, label, value] of shown) {
    const ok = value === process.env[name];
    failed ||= !ok;
    console.log(`shown: ${name} (label "${label}") matches the stored value: ${ok}`);
  }
  if (!shown.length) { failed = true; console.log('nothing shown:', await first.evaluate(`document.getElementById('view-error').textContent`)); }
  console.log('address bar after reveal:', await first.evaluate('location.href'));
  console.log('note:', await first.evaluate(`document.getElementById('view-note').textContent`));
  const second = await open();
  const again = await second.evaluate(`document.getElementById('view-error').hidden ? '' : document.getElementById('view-error').textContent`);
  failed ||= !/already been opened/.test(again);
  console.log('second visit:', again || '(no refusal!)');
} finally {
  ws.close();
  chrome.kill();
}
process.exit(failed ? 1 : 0);
