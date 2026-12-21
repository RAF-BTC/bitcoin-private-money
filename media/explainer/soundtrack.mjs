#!/usr/bin/env node
/* Synthesises the soundtrack of the film as a 48 kHz stereo WAV. No samples are used: every sound
   is computed here, at the times of the events drawn in film.js.
   usage: node soundtrack.mjs OUT.wav */
import { writeFile } from 'node:fs/promises';

const SR = 48000, LEN = 86, N = SR * LEN;
const dry = [new Float32Array(N), new Float32Array(N)], send = [new Float32Array(N), new Float32Array(N)];
const hz = (m) => 440 * 2 ** ((m - 69) / 12);
let seed = 7;
const rnd = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 31) - 1;

function add(t, dur, gain, pan, wet, fn) {
  const s = Math.round(t * SR), n = Math.round(dur * SR);
  const l = Math.cos((pan + 1) * Math.PI / 4) * gain, r = Math.sin((pan + 1) * Math.PI / 4) * gain;
  for (let i = 0; i < n && s + i < N; i++) {
    const v = fn(i / SR, i / n);
    dry[0][s + i] += v * l; dry[1][s + i] += v * r;
    send[0][s + i] += v * l * wet; send[1][s + i] += v * r * wet;
  }
}
const sin = (f, x) => Math.sin(2 * Math.PI * f * x);

function pad(t, dur, notes) {
  notes.forEach((m, i) => {
    const f = hz(m), total = dur + 1.6;
    for (const [det, pan] of [[0.9975, -0.7], [1.0025, 0.7]]) {
      add(t, total, 0.034, pan * (i % 2 ? 1 : 0.6), 0.6, (x) => {
        const env = Math.min(1, x / 1.4) * Math.min(1, (total - x) / 1.6);
        const move = 0.75 + 0.25 * sin(0.11 + i * 0.03, x);
        return env * move * (sin(f * det, x) + 0.32 * sin(2 * f * det, x) + 0.1 * sin(3 * f * det, x));
      });
    }
  });
}
const pluck = (t, m, g, pan) => add(t, 0.9, g, pan, 0.5, (x) =>
  Math.min(1, x / 0.004) * (Math.exp(-6 * x) * sin(hz(m), x) + 0.35 * Math.exp(-13 * x) * sin(2 * hz(m), x)));
const bass = (t, m, g = 0.16) => add(t, 1.5, g, 0, 0.08, (x, k) =>
  Math.min(1, x / 0.012) * Math.exp(-2.2 * x) * (1 - k) * (sin(hz(m), x) + 0.25 * sin(2 * hz(m), x)));
const block = (t) => add(t, 0.8, 0.5, 0.35, 0.25, (x) =>
  Math.exp(-7 * x) * Math.sin(2 * Math.PI * (48 * x + 5 * (1 - Math.exp(-22 * x)))) + 0.12 * Math.exp(-90 * x) * rnd());
const tick = (t, m = 86, pan = 0, g = 0.13) => add(t, 0.35, g, pan, 0.45, (x) =>
  Math.min(1, x / 0.002) * (Math.exp(-20 * x) * sin(hz(m), x) + 0.4 * Math.exp(-120 * x) * rnd()));
function wipe(t, dur, pan = 0, g = 0.12) {
  let a = 0, b = 0;
  add(t, dur, g, pan, 0.3, (x, k) => {
    const c = 0.06 + 0.3 * k;
    a += c * (rnd() - a); b += c * 0.35 * (a - b);
    return Math.sin(Math.PI * k) ** 1.5 * (a - b) * 3;
  });
}
const paper = (t, pan) => add(t, 0.09, 0.1, pan, 0.25, (x) => Math.exp(-55 * x) * rnd());
const reject = (t, pan) => add(t, 0.5, 0.15, pan, 0.25, (x) =>
  Math.min(1, x / 0.005) * Math.exp(-7 * x) * (sin(116.5, x) + 0.8 * sin(123.5, x) + 0.3 * sin(349, x)));
const chime = (t, notes, pan) => notes.forEach((m, i) => add(t + i * 0.09, 1.8, 0.12, pan, 0.8, (x) =>
  Math.min(1, x / 0.003) * Math.exp(-3.2 * x) * (sin(hz(m), x) + 0.25 * Math.exp(-5 * x) * sin(2.76 * hz(m), x))));

// [start, bass, chord]
const HARMONY = [
  [0, 38, [50, 57, 62, 65]], [5, 34, [50, 53, 58, 65]], [12.5, 41, [53, 57, 60, 67]], [18, 36, [52, 55, 60, 67]],
  [22.5, 38, [50, 57, 62, 65]], [27.5, 34, [50, 53, 58, 65]], [33, 31, [50, 55, 58, 65]], [39.5, 38, [50, 57, 60, 65]],
  [46, 34, [50, 53, 58, 62]], [53, 41, [53, 57, 60, 67]], [59, 31, [50, 55, 58, 62]], [64, 34, [50, 53, 58, 65]],
  [68, 36, [52, 55, 60, 67]], [72, 38, [50, 57, 62, 65]], [76, 34, [50, 53, 58, 65]], [80, 41, [53, 57, 60, 64]],
];
HARMONY.forEach(([t, b, chord], i) => {
  const end = i + 1 < HARMONY.length ? HARMONY[i + 1][0] : 84;
  pad(t, end - t, chord);
  for (let x = t; x < end - 0.4; x += 2) if (x >= 5) bass(x, b);
  const order = [0, 2, 1, 3, 2, 1, 3, 2];
  for (let x = t, n = 0; x < end - 0.05; x += 0.5, n++) {
    if (x < 3 || x > 82) continue;
    pluck(x, chord[order[n % 8]] + 12, n % 4 === 0 ? 0.075 : 0.045, n % 2 ? 0.45 : -0.45);
  }
});

wipe(1.7, 0.8, 0, 0.2);
[8.8, 19.3, 31.5, 47.9, 59.5, 68.5, 77.5].forEach((t) => block(t + 0.35));
[6.9, 7.6, 8.3].forEach((t, i) => tick(t, 74 + [0, 3, 7][i], [-0.6, 0, 0.6][i]));
[[15.1, 0.55], [15.45, 0.4], [15.65, 0.5]].forEach(([t, d]) => wipe(t, d, -0.4));
for (let i = 0; i < 9; i++) tick(16.7 + i * 0.12, 91, -0.2, 0.035);
[0, 1, 2, 3, 4].forEach((i) => tick(18.2 + i * 0.34, 72 + [0, 4, 7, 12, 16][i], 0.5, 0.07));
[22.9, 23.1, 23.4, 23.6, 23.8].forEach((t, i) => paper(t + 0.1, i < 2 ? -0.7 : 0.7));
[28.0, 28.4, 28.9, 29.3, 29.7].forEach((t, i) => { wipe(t, 0.36, i < 2 ? -0.7 : 0.7, 0.14); tick(t + 0.8, 81, i < 2 ? -0.7 : 0.7, 0.06); });
[0, 1, 2, 3, 4].forEach((i) => wipe(30.6 + i * 0.12, 0.4, -0.3 + i * 0.15, 0.09));
[33.95, 34.65, 35.35].forEach((t, i) => tick(t, 77 + [0, 5, 9][i], 0));
wipe(36.0, 1.0, 0, 0.16);
wipe(37.8, 1.1, 0, 0.1);
[0, 1, 2, 3].forEach((i) => tick(40.55 + i * 0.3, 74 + [0, 3, 7, 10][i], -0.7 + i * 0.25, 0.07));
for (let i = 0; i < 10; i++) paper(45.45 + i * 0.07, -0.5 + i * 0.1);
wipe(48.0, 0.85, 0.3, 0.2);
block(48.85);
[49.95, 50.55].forEach((t, i) => tick(t, 77 + i * 5));
reject(51.1, 0);
[54.55, 55.35, 56.15, 57.15].forEach((t, i) => tick(t, 74 + [0, 3, 7, 12][i], -0.6, 0.1));
[54.7, 55.5, 56.8, 57.8].forEach((t, i) => tick(t, 74 + [0, 3, 7, 12][i], 0.6, 0.1));
chime(59.0, [77, 81], 0);
reject(61.0, -0.6);
reject(61.65, 0.6);
for (let i = 0; i < 6; i++) if (i !== 3) tick(65.2 + i * 0.52, 67, 0, 0.05);
chime(66.95, [74, 77, 82], 0.2);
chime(67.95, [84], 0.7);
chime(69.05, [79], -0.7);
[0, 1, 2, 3].forEach((i) => tick(72.7 + i * 0.35, 74 + [0, 3, 7, 10][i], -0.5, 0.07));
[0, 1, 2].forEach((i) => wipe(75.9 + i * 0.4, 0.5, 0.5, 0.16));
chime(80.35, [65, 72, 76, 81], 0);

// Reverb: four damped combs and two all-passes per side.
for (const c of [0, 1]) {
  const x = send[c], out = new Float32Array(N);
  for (const d of [1687, 1931, 2053, 2251].map((v) => v + c * 37)) {
    const buf = new Float32Array(d);
    for (let i = 0, p = 0, lp = 0; i < N; i++, p = (p + 1) % d) {
      const y = buf[p];
      lp += 0.45 * (y - lp);
      buf[p] = x[i] + 0.84 * lp;
      out[i] += y * 0.25;
    }
  }
  for (const d of [389, 127]) {
    const buf = new Float32Array(d);
    for (let i = 0, p = 0; i < N; i++, p = (p + 1) % d) {
      const y = buf[p] - 0.6 * out[i];
      buf[p] = out[i] + 0.6 * y;
      out[i] = y;
    }
  }
  for (let i = 0; i < N; i++) dry[c][i] += 0.55 * out[i];
}

let peak = 0;
for (let i = 0; i < N; i++) {
  const t = i / SR, fade = Math.min(1, t / 0.4) * Math.min(1, (LEN - t) / 2.5);
  for (const c of [0, 1]) {
    dry[c][i] = Math.tanh(dry[c][i] * 1.5 * fade);
    peak = Math.max(peak, Math.abs(dry[c][i]));
  }
}
const g = 0.8 / peak, wav = Buffer.alloc(44 + N * 4);
wav.write('RIFF', 0); wav.writeUInt32LE(36 + N * 4, 4); wav.write('WAVEfmt ', 8);
wav.writeUInt32LE(16, 16); wav.writeUInt16LE(1, 20); wav.writeUInt16LE(2, 22); wav.writeUInt32LE(SR, 24);
wav.writeUInt32LE(SR * 4, 28); wav.writeUInt16LE(4, 32); wav.writeUInt16LE(16, 34);
wav.write('data', 36); wav.writeUInt32LE(N * 4, 40);
for (let i = 0; i < N; i++) for (const c of [0, 1]) wav.writeInt16LE(Math.round(dry[c][i] * g * 32767), 44 + i * 4 + c * 2);
await writeFile(process.argv[2], wav);

const db = (v) => (20 * Math.log10(v + 1e-9)).toFixed(1);
const cuts = [0, 5, 12.5, 22.5, 27.6, 33.2, 39.5, 53, 64, 72, 80, 86];
console.log('peak', db(0.8), 'dBFS; RMS per scene:', cuts.slice(0, -1).map((a, k) => {
  let s = 0;
  const i0 = a * SR | 0, i1 = cuts[k + 1] * SR | 0;
  for (let i = i0; i < i1; i++) s += (dry[0][i] ** 2 + dry[1][i] ** 2) / 2;
  return db(Math.sqrt(s / (i1 - i0)) * g);
}).join(' '));
