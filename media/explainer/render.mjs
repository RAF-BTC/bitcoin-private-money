#!/usr/bin/env node
/* Renders the film to numbered PNG frames with a headless Chrome driven over the DevTools protocol.
   usage: node render.mjs --out DIR [--lang en] [--stills 2,7.5,31] [--chrome PATH] */
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const args = {};
for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
if (!args.out) {
  console.error('usage: node render.mjs --out DIR [--lang en] [--stills 2,7.5,31] [--chrome PATH]');
  process.exit(2);
}
const lang = args.lang || 'en';
const chrome = args.chrome || process.env.CHROME || (process.platform === 'darwin'
  ? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
  : 'google-chrome');
const here = path.dirname(fileURLToPath(import.meta.url));
const page = pathToFileURL(path.join(here, 'index.html'));
page.search = `?render=1&lang=${lang}`;

const profile = await mkdtemp(path.join(os.tmpdir(), 'explainer-'));
const browser = spawn(chrome, [
  '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
  '--no-default-browser-check', '--hide-scrollbars', '--mute-audio', '--force-device-scale-factor=1',
  '--window-size=1920,1080', 'about:blank',
], { stdio: ['ignore', 'ignore', 'pipe'] });

try {
  const endpoint = await new Promise((resolve, reject) => {
    let log = '';
    browser.stderr.on('data', (d) => {
      log += d;
      const m = log.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) resolve(m[1]);
    });
    browser.on('exit', () => reject(new Error('the browser exited before it was ready')));
  });
  const ws = new WebSocket(endpoint);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });
  let seq = 0;
  const waiting = new Map();
  ws.addEventListener('message', (e) => {
    const m = JSON.parse(e.data);
    const w = waiting.get(m.id);
    if (!w) return;
    waiting.delete(m.id);
    if (m.error) w.reject(new Error(m.error.message));
    else w.resolve(m.result);
  });
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++seq;
    waiting.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
  const evaluate = async (expression, sessionId) => {
    const r = await send('Runtime.evaluate', { expression, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };

  const { targetId } = await send('Target.createTarget', { url: page.href });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  for (let i = 0; !(await evaluate('window.filmReady === true', sessionId)); i++) {
    if (i > 200) throw new Error('the page did not become ready');
    await new Promise((r) => setTimeout(r, 50));
  }
  const fps = await evaluate('Film.FPS', sessionId), duration = await evaluate('Film.DURATION', sessionId);
  const frames = args.stills
    ? args.stills.split(',').map((s) => Math.round(Number(s) * fps))
    : Array.from({ length: Math.round(duration * fps) }, (_, i) => i);

  await mkdir(args.out, { recursive: true });
  const started = Date.now();
  for (const [n, i] of frames.entries()) {
    const png = await evaluate(`renderFrame(${i})`, sessionId);
    const name = args.stills ? `still-${lang}-${(i / fps).toFixed(2).padStart(5, '0')}.png` : `f${String(i).padStart(5, '0')}.png`;
    await writeFile(path.join(args.out, name), Buffer.from(png, 'base64'));
    if (!args.stills && n % 300 === 299) console.log(`${n + 1} / ${frames.length} frames`);
  }
  console.log(`${frames.length} frames, ${lang}, ${((Date.now() - started) / 1000).toFixed(1)} s`);
  ws.close();
} finally {
  browser.kill();
  await new Promise((r) => setTimeout(r, 300));
  await rm(profile, { recursive: true, force: true });
}
