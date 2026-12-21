'use strict';
/* One private payment, drawn as a pure function of time: Film.draw(ctx, seconds, lang). */
(function (root) {
  const W = 1920, H = 1080, FPS = 30, DURATION = 86;

  const C = {
    paper: '#F1EDE4', card: '#FBF9F4', ink: '#15120F', mute: '#7A7368', faint: '#B4AC9E',
    line: '#D4CCBD', orange: '#F7931A', red: '#C23B2A',
  };
  const SANS = '"Helvetica Neue", Helvetica, Arial, sans-serif';
  const MONO = 'Menlo, "DejaVu Sans Mono", Consolas, monospace';

  const T = {
    en: {
      brand: 'PrivateBIT',
      tag: 'PrivateBIT · research prototype · regtest only',
      title: ['A ', 'private', ' payment'], title2: 'on Bitcoin.',
      titleSub: 'What actually happens, step by step.',
      regtest: 'regtest · local test network',
      h: {
        1: 'A normal Bitcoin payment is public.',
        2: 'Here, money is a sealed note.',
        3: 'Alice pays Bob 37.',
        4: 'Her wallet seals everything.',
        5: 'And proves it without showing it.',
        6: 'It travels inside a normal Bitcoin transaction.',
        7: 'Everyone’s own software checks it.',
        8: 'Bob’s wallet tries its key on every record.',
        9: 'What the chain shows. What it hides.',
      },
      s: {
        '1': 'Who paid, who was paid, how much. Anyone can read it, forever.',
        '2a': 'Only its fingerprint goes on Bitcoin: 32 bytes that reveal nothing.',
        '2b': 'All fingerprints sit in one tree. Nobody can tell whose is whose.',
        '3': 'Always two notes in, three notes out. Every payment has the same shape.',
        '4': 'Two spent-marks, three new fingerprints, three encrypted notes.',
        '5': 'A zero-knowledge proof: the notes exist, they are hers, the amounts add up.',
        '6': 'Miners store it and put it in order. Bitcoin never checks the proof.',
        '7a': 'Two readers, written independently, reach the same state.',
        '7b': 'A forged record changes nothing.',
        '8': 'One note opens: 37. No server told him.',
        '9': 'Amounts, sender and recipient stay inside the wallets.',
      },
      colFrom: 'FROM', colTo: 'TO', colAmt: 'AMOUNT',
      who: 'who paid', whom: 'who was paid', much: 'how much',
      forever: 'readable by anyone, forever',
      note: 'NOTE · TEST ASSET', owner: 'owner', secret: 'secret', bytes32: '32 bytes',
      fingerprint: 'fingerprint', tree: 'every note ever created', root: 'root',
      in: 'IN', out: 'OUT', inSealed: '2 SPENT-MARKS', outSealed: '3 FINGERPRINTS + 3 ENCRYPTED NOTES',
      cards: ['Alice’s note', 'empty', 'to Bob', 'change, back to Alice', 'fee slot · empty'],
      nfCap: 'spent-mark', cmCap: 'fingerprint + encrypted note',
      eqLabel: 'THE AMOUNTS MUST ADD UP',
      chk: ['the spent notes exist', 'they belong to the payer', 'in = out'],
      proof: 'PROOF · 4,224 BYTES',
      record: 'ONE RECORD · 4,696 BYTES',
      seg: ['2 spent-marks', '3 fingerprints', '3 encrypted notes', 'the proof: 90% of the record'],
      tx: 'BITCOIN TRANSACTION', witness: 'WITNESS DATA',
      vb: '1,440 vB of block space, about 9 times a normal payment',
      jobTitle: 'WHAT BITCOIN DOES', job: ['stores the bytes', 'puts them in order', 'checks the proof'],
      notJob: 'not its job',
      readers: ['READER A · RUST', 'READER B · PYTHON'],
      rd: ['PBIT record found', 'spent-marks never seen before', 'proof valid', '+2 spent-marks, +3 notes'],
      times: ['7 ms', '0.2 s'], state: 'STATE', same: 'same state',
      fg: ['a record with one altered byte', 'proof invalid', 'ignored · state unchanged'],
      wallets: ['ALICE’S WALLET', 'BOB’S WALLET'], balance: 'BALANCE', onchain: 'RECORDS ON THE CHAIN',
      change: 'back as change', received: 'received',
      shows: 'THE CHAIN SHOWS', hides: 'THE CHAIN HIDES',
      showItems: ['that a record was published', 'two notes in, three notes out', 'when it happened',
        'who paid the Bitcoin fee, unless a relayer did'],
      hideItems: [['amount', '37 PBIT'], ['sender', 'Alice'], ['recipient', 'Bob']],
      crowd: 'Privacy depends on the crowd: with few users it is weak.',
      end1: 'A new test asset with all its data on Bitcoin. Not BTC itself.',
      end2: 'Research prototype · regtest only · no real funds · not audited',
      url: 'github.com/RAF-BTC/bitcoin-private-money',
    },
    it: {
      brand: 'PrivateBIT',
      tag: 'PrivateBIT · prototipo di ricerca · solo regtest',
      title: ['Un pagamento ', 'privato', ''], title2: 'su Bitcoin.',
      titleSub: 'Cosa succede davvero, passo per passo.',
      regtest: 'regtest · rete di prova locale',
      h: {
        1: 'Un normale pagamento Bitcoin è pubblico.',
        2: 'Qui il denaro è una nota sigillata.',
        3: 'Alice paga 37 a Bob.',
        4: 'Il suo wallet sigilla tutto.',
        5: 'E lo dimostra senza mostrarlo.',
        6: 'Viaggia dentro una normale transazione Bitcoin.',
        7: 'A controllare è il programma di ciascuno.',
        8: 'Il wallet di Bob prova la sua chiave su ogni record.',
        9: 'Cosa mostra la catena. Cosa nasconde.',
      },
      s: {
        '1': 'Chi paga, chi riceve, quanto. Chiunque può leggerlo, per sempre.',
        '2a': 'Su Bitcoin finisce solo la sua impronta: 32 byte che non rivelano nulla.',
        '2b': 'Tutte le impronte stanno in un solo albero. Nessuno sa di chi è quale.',
        '3': 'Sempre due note in entrata e tre in uscita. Ogni pagamento ha la stessa forma.',
        '4': 'Due marchi di spesa, tre nuove impronte, tre note cifrate.',
        '5': 'Una prova a conoscenza zero: le note esistono, sono sue, i conti tornano.',
        '6': 'I miner la conservano e la mettono in ordine. Bitcoin non controlla mai la prova.',
        '7a': 'Due lettori, scritti in modo indipendente, arrivano allo stesso stato.',
        '7b': 'Un record falso non cambia nulla.',
        '8': 'Una nota si apre: 37. Nessun server glielo ha detto.',
        '9': 'Importi, mittente e destinatario restano nei wallet.',
      },
      colFrom: 'DA', colTo: 'A', colAmt: 'IMPORTO',
      who: 'chi paga', whom: 'chi riceve', much: 'quanto',
      forever: 'leggibile da chiunque, per sempre',
      note: 'NOTA · ASSET DI PROVA', owner: 'titolare', secret: 'segreto', bytes32: '32 byte',
      fingerprint: 'impronta', tree: 'tutte le note mai create', root: 'radice',
      in: 'ENTRATA', out: 'USCITA', inSealed: '2 MARCHI DI SPESA', outSealed: '3 IMPRONTE + 3 NOTE CIFRATE',
      cards: ['nota di Alice', 'vuota', 'a Bob', 'resto, torna ad Alice', 'posto per la fee · vuoto'],
      nfCap: 'marchio di spesa', cmCap: 'impronta + nota cifrata',
      eqLabel: 'I CONTI DEVONO TORNARE',
      chk: ['le note spese esistono', 'appartengono a chi paga', 'entrate = uscite'],
      proof: 'PROVA · 4.224 BYTE',
      record: 'UN RECORD · 4.696 BYTE',
      seg: ['2 marchi di spesa', '3 impronte', '3 note cifrate', 'la prova: il 90% del record'],
      tx: 'TRANSAZIONE BITCOIN', witness: 'DATI NEL WITNESS',
      vb: '1.440 vB di spazio nel blocco, circa 9 volte un pagamento normale',
      jobTitle: 'COSA FA BITCOIN', job: ['conserva i byte', 'li mette in ordine', 'controlla la prova'],
      notJob: 'non è compito suo',
      readers: ['LETTORE A · RUST', 'LETTORE B · PYTHON'],
      rd: ['record PBIT trovato', 'marchi di spesa mai visti prima', 'prova valida', '+2 marchi di spesa, +3 note'],
      times: ['7 ms', '0,2 s'], state: 'STATO', same: 'stesso stato',
      fg: ['un record con un byte alterato', 'prova non valida', 'ignorato · stato invariato'],
      wallets: ['WALLET DI ALICE', 'WALLET DI BOB'], balance: 'SALDO', onchain: 'RECORD SULLA CATENA',
      change: 'di resto', received: 'ricevuti',
      shows: 'LA CATENA MOSTRA', hides: 'LA CATENA NASCONDE',
      showItems: ['che un record è stato pubblicato', 'due note in entrata, tre in uscita', 'quando è successo',
        'chi paga la fee Bitcoin, se non lo fa un relayer'],
      hideItems: [['importo', '37 PBIT'], ['chi paga', 'Alice'], ['chi riceve', 'Bob']],
      crowd: 'La privacy dipende dalla folla: con pochi utenti è debole.',
      end1: 'Un asset di prova nuovo, con tutti i dati su Bitcoin. Non è BTC.',
      end2: 'Prototipo di ricerca · solo regtest · nessun fondo reale · senza audit',
      url: 'github.com/RAF-BTC/bitcoin-private-money',
    },
  };

  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
  const lerp = (a, b, k) => a + (b - a) * k;
  const prog = (t, a, b) => clamp((t - a) / (b - a));
  const eOut = (k) => 1 - Math.pow(1 - k, 3);
  const eIn = (k) => k * k * k;
  const eInOut = (k) => (k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2);
  const win = (t, a, b, fin = 0.4, fout = 0.35) => Math.min(eOut(prog(t, a, a + fin)), 1 - eIn(prog(t, b - fout, b)));

  function rng(seed) {
    let s = seed >>> 0;
    return () => {
      s = (s + 0x6d2b79f5) >>> 0;
      let x = s;
      x = Math.imul(x ^ (x >>> 15), x | 1);
      x ^= x + Math.imul(x ^ (x >>> 7), x | 61);
      return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
    };
  }
  function hex(seed, n) {
    const r = rng(seed);
    let o = '';
    for (let i = 0; i < n; i++) o += '0123456789abcdef'[Math.floor(r() * 16)];
    return o;
  }
  const groups = (s) => s.match(/.{1,4}/g).join(' ');
  /* Characters past the settled fraction k flicker; the string is fixed once k reaches 1. */
  function scramble(s, k, t) {
    const r = rng(Math.floor(t * 15) + 77);
    const settled = Math.floor(s.length * k);
    let o = '';
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      o += i < settled || c === ' ' || c === '…' ? c : '0123456789abcdef'[Math.floor(r() * 16)];
    }
    return o;
  }

  function setFont(ctx, o) {
    ctx.font = `${o.weight || 400} ${o.size || 32}px ${o.font || SANS}`;
    ctx.letterSpacing = `${o.track || 0}px`;
  }
  function measure(ctx, s, o = {}) {
    ctx.save();
    setFont(ctx, o);
    const w = ctx.measureText(s).width;
    ctx.restore();
    return w;
  }
  function text(ctx, s, x, y, o = {}) {
    const alpha = o.alpha === undefined ? 1 : o.alpha;
    if (alpha <= 0) return 0;
    ctx.save();
    ctx.globalAlpha *= alpha;
    setFont(ctx, o);
    ctx.fillStyle = o.color || C.ink;
    ctx.textAlign = o.align || 'left';
    ctx.textBaseline = 'alphabetic';
    ctx.fillText(s, x, y);
    const w = ctx.measureText(s).width;
    ctx.restore();
    return w;
  }
  function tfit(ctx, s, x, y, maxW, o = {}) {
    let size = o.size || 32;
    while (size > 12 && measure(ctx, s, { ...o, size }) > maxW) size -= 1;
    return text(ctx, s, x, y, { ...o, size });
  }
  function rrect(ctx, x, y, w, h, r, o = {}) {
    ctx.save();
    if (o.alpha !== undefined) ctx.globalAlpha *= o.alpha;
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, r);
    if (o.fill) {
      ctx.fillStyle = o.fill;
      ctx.fill();
    }
    if (o.stroke) {
      ctx.strokeStyle = o.stroke;
      ctx.lineWidth = o.lw || 2;
      ctx.setLineDash(o.dash || []);
      ctx.stroke();
    }
    ctx.restore();
  }
  function line(ctx, x1, y1, x2, y2, o = {}) {
    ctx.save();
    if (o.alpha !== undefined) ctx.globalAlpha *= o.alpha;
    ctx.strokeStyle = o.color || C.ink;
    ctx.lineWidth = o.lw || 2;
    ctx.setLineDash(o.dash || []);
    ctx.lineDashOffset = o.offset || 0;
    ctx.lineCap = o.cap || 'butt';
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x2, y2);
    ctx.stroke();
    ctx.restore();
  }
  function arrow(ctx, x1, y1, x2, y2, k, color, lw = 2) {
    if (k <= 0) return;
    const x = lerp(x1, x2, k), y = lerp(y1, y2, k);
    line(ctx, x1, y1, x, y, { color, lw });
    const a = Math.atan2(y2 - y1, x2 - x1), s = 9 + lw * 2;
    ctx.save();
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.moveTo(x + Math.cos(a) * s * 0.6, y + Math.sin(a) * s * 0.6);
    ctx.lineTo(x + Math.cos(a + 2.5) * s, y + Math.sin(a + 2.5) * s);
    ctx.lineTo(x + Math.cos(a - 2.5) * s, y + Math.sin(a - 2.5) * s);
    ctx.fill();
    ctx.restore();
  }
  function curve(ctx, x1, y1, x2, y2, k, color, lw = 2) {
    if (k <= 0) return;
    const mx = (x1 + x2) / 2, n = Math.max(2, Math.round(40 * k));
    ctx.save();
    ctx.strokeStyle = color;
    ctx.lineWidth = lw;
    ctx.beginPath();
    for (let i = 0; i <= n; i++) {
      const u = (i / n) * k, v = 1 - u;
      const x = v * v * v * x1 + 3 * v * v * u * mx + 3 * v * u * u * mx + u * u * u * x2;
      const y = v * v * v * y1 + 3 * v * v * u * y1 + 3 * v * u * u * y2 + u * u * u * y2;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.restore();
  }
  function tick(ctx, x, y, s, k, color, lw = 4) {
    if (k <= 0) return;
    const pts = [[0, 0.55], [0.36, 0.9], [1, 0.12]];
    ctx.save();
    ctx.strokeStyle = color;
    ctx.lineWidth = lw;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.beginPath();
    ctx.moveTo(x + pts[0][0] * s, y + pts[0][1] * s);
    const k1 = clamp(k / 0.4), k2 = clamp((k - 0.4) / 0.6);
    ctx.lineTo(x + lerp(pts[0][0], pts[1][0], k1) * s, y + lerp(pts[0][1], pts[1][1], k1) * s);
    if (k2 > 0) ctx.lineTo(x + lerp(pts[1][0], pts[2][0], k2) * s, y + lerp(pts[1][1], pts[2][1], k2) * s);
    ctx.stroke();
    ctx.restore();
  }
  function cross(ctx, x, y, s, k, color, lw = 4) {
    if (k <= 0) return;
    const k1 = clamp(k / 0.5), k2 = clamp((k - 0.5) / 0.5);
    line(ctx, x, y, x + s * k1, y + s * k1, { color, lw, cap: 'round' });
    if (k2 > 0) line(ctx, x + s, y, x + s - s * k2, y + s * k2, { color, lw, cap: 'round' });
  }
  function lock(ctx, x, y, s, color, open = 0) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.fillStyle = color;
    ctx.lineWidth = Math.max(1.6, s * 0.13);
    ctx.beginPath();
    ctx.roundRect(x, y + s * 0.46, s, s * 0.62, s * 0.12);
    ctx.fill();
    ctx.translate(x + s * 0.5, y + s * 0.5 - open * s * 0.16);
    ctx.rotate(-open * 0.55);
    ctx.beginPath();
    ctx.arc(0, 0, s * 0.29, Math.PI, 0);
    ctx.lineTo(s * 0.29, s * 0.02);
    ctx.moveTo(-s * 0.29, 0);
    ctx.lineTo(-s * 0.29, s * 0.02);
    ctx.stroke();
    ctx.restore();
  }
  function key(ctx, x, y, s, color) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.lineWidth = s * 0.14;
    ctx.lineCap = 'round';
    ctx.beginPath();
    ctx.arc(x + s * 0.24, y, s * 0.2, 0, Math.PI * 2);
    ctx.moveTo(x + s * 0.44, y);
    ctx.lineTo(x + s, y);
    ctx.moveTo(x + s * 0.78, y);
    ctx.lineTo(x + s * 0.78, y + s * 0.2);
    ctx.moveTo(x + s * 0.94, y);
    ctx.lineTo(x + s * 0.94, y + s * 0.16);
    ctx.stroke();
    ctx.restore();
  }
  function reveal(ctx, k, x, y, w, h, fn) {
    if (k <= 0) return;
    ctx.save();
    ctx.beginPath();
    ctx.rect(x, y, w, h);
    ctx.clip();
    ctx.translate(0, (1 - k) * h * 0.9);
    ctx.globalAlpha *= clamp(k * 1.8);
    fn();
    ctx.restore();
  }
  /* A redaction bar that wipes in from the left (kIn) and off to the right (kOut). */
  function redact(ctx, x, y, w, h, kIn, kOut = 0) {
    if (kIn <= 0 || kOut >= 1) return;
    ctx.save();
    ctx.fillStyle = C.ink;
    ctx.fillRect(x + w * kOut, y, w * (kIn - kOut), h);
    ctx.restore();
  }
  function dataTexture(ctx, x, y, w, h, seed, k = 1) {
    const cols = Math.floor(w / 9), rows = Math.floor(h / 8);
    const ox = x + (w - cols * 9) / 2 + 1.5, oy = y + (h - rows * 8) / 2 + 2;
    const r = rng(seed);
    ctx.save();
    ctx.fillStyle = C.ink;
    const base = ctx.globalAlpha;
    for (let c = 0; c < cols; c++) {
      for (let q = 0; q < rows; q++) {
        const v = r();
        if (c / cols > k) continue;
        ctx.globalAlpha = base * (0.14 + 0.72 * v * v);
        ctx.fillRect(ox + c * 9, oy + q * 8, 6, 4);
      }
    }
    ctx.restore();
  }

  const RAIL_Y = 962, BLOCK = 80, PITCH = 128, TIP_X = 1500, BASE = 3;
  const MINES = [8.8, 19.3, 31.5, 47.9, 59.5, 68.5, 77.5];
  function chainPos(t) {
    let p = BASE - 1;
    for (const m of MINES) p += eInOut(prog(t, m, m + 0.7));
    return p;
  }

  function background(ctx, t) {
    ctx.fillStyle = C.paper;
    ctx.fillRect(0, 0, W, H);
    const g = win(t, 4.7, 80.3, 0.5, 0.5);
    if (g > 0) {
      ctx.save();
      ctx.globalAlpha = g;
      ctx.fillStyle = C.line;
      for (let y = 304; y <= 844; y += 45) for (let x = 120; x <= 1800; x += 42) ctx.fillRect(x - 1, y - 1, 2, 2);
      ctx.fillRect(120, 266, 1680, 1.5);
      ctx.restore();
    }
    ctx.fillStyle = C.line;
    ctx.fillRect(120, 872, 1680, 1.5);
  }

  function chain(ctx, t, L) {
    const w = text(ctx, 'BITCOIN', 120, 903, { font: MONO, size: 17, weight: 700, color: C.orange, track: 3 });
    text(ctx, L.regtest, 120 + w + 14, 903, { font: MONO, size: 17, color: C.mute, track: 0.5 });
    const pos = chainPos(t), last = BASE - 1 + MINES.length;
    for (let i = Math.floor(pos) - 12; i <= last; i++) {
      const born = i < BASE ? -1 : MINES[i - BASE];
      if (t < born) continue;
      const x = TIP_X + (i - pos) * PITCH;
      if (x < 40 || x > W + 60) continue;
      const a = (i < BASE ? 1 : eOut(prog(t, born, born + 0.5))) * prog(x, 70, 230);
      ctx.save();
      ctx.globalAlpha = a;
      line(ctx, x - PITCH + BLOCK / 2, RAIL_Y, x - BLOCK / 2, RAIL_Y, { color: C.ink, lw: 2 });
      rrect(ctx, x - BLOCK / 2, RAIL_Y - BLOCK / 2, BLOCK, BLOCK, 7, { fill: C.card, stroke: C.ink, lw: 2 });
      const r = rng(i * 97 + 11), n = 3 + Math.floor(r() * 3);
      for (let j = 0; j < n; j++) {
        const lw = 22 + r() * 30, ly = RAIL_Y - 24 + j * (48 / (n - 1 || 1));
        ctx.fillStyle = i === 3 && j === 1 ? C.orange : C.line;
        ctx.fillRect(x - 28, ly - 2, lw, 4);
      }
      if (i === 6) {
        const k = eOut(prog(t, 48.8, 49.2));
        rrect(ctx, x - 29, RAIL_Y - 29, 58, 58, 3, { fill: C.orange, alpha: k });
      }
      if (i === 7) {
        const k = eOut(prog(t, 59.9, 60.3));
        rrect(ctx, x - 29, RAIL_Y - 12, 58, 24, 3, { fill: C.red, alpha: k });
      }
      text(ctx, String(812 + i), x, RAIL_Y + BLOCK / 2 + 24, { font: MONO, size: 14, color: C.faint, align: 'center' });
      ctx.restore();
    }
  }

  function title(ctx, t, L) {
    const a = win(t, 0, 5.0, 0.01, 0.45);
    if (a <= 0) return;
    ctx.save();
    ctx.globalAlpha = a;
    text(ctx, L.tag.toUpperCase(), 124, 150, { font: MONO, size: 20, color: C.mute, track: 2.5, alpha: eOut(prog(t, 0.2, 0.8)) });
    const o = { size: 138, weight: 700, track: -4.5 };
    const [pre, word, post] = L.title;
    const wPre = measure(ctx, pre, o), wWord = measure(ctx, word, o);
    reveal(ctx, eOut(prog(t, 0.3, 1.1)), 100, 300, 1720, 176, () => {
      text(ctx, pre, 120, 440, o);
      text(ctx, word, 120 + wPre, 440, o);
      text(ctx, post, 120 + wPre + wWord, 440, o);
      redact(ctx, 120 + wPre - 6, 334, wWord + 8, 126, 1, eInOut(prog(t, 1.7, 2.5)));
    });
    reveal(ctx, eOut(prog(t, 0.55, 1.35)), 100, 462, 1720, 176, () => {
      text(ctx, L.title2, 120, 600, { ...o, color: C.orange });
    });
    text(ctx, L.titleSub, 124, 706, { size: 46, color: C.mute, alpha: eOut(prog(t, 2.6, 3.3)) });
    ctx.restore();
  }

  const STEPS = [
    { n: 1, a: 5.0, b: 12.5, subs: [['1', 5.0, 12.5]] },
    { n: 2, a: 12.5, b: 22.5, subs: [['2a', 12.5, 18.0], ['2b', 18.0, 22.5]] },
    { n: 3, a: 22.5, b: 27.6, subs: [['3', 22.5, 27.6]] },
    { n: 4, a: 27.6, b: 33.2, subs: [['4', 27.6, 33.2]] },
    { n: 5, a: 33.2, b: 39.5, subs: [['5', 33.2, 39.5]] },
    { n: 6, a: 39.5, b: 53.0, subs: [['6', 39.5, 53.0]] },
    { n: 7, a: 53.0, b: 64.0, subs: [['7a', 53.0, 59.2], ['7b', 59.2, 64.0]] },
    { n: 8, a: 64.0, b: 72.0, subs: [['8', 64.0, 72.0]] },
    { n: 9, a: 72.0, b: 80.0, subs: [['9', 72.0, 80.0]] },
  ];

  function header(ctx, t, L) {
    const vis = win(t, 5.0, 80.0, 0.4, 0.4);
    if (vis <= 0) return;
    ctx.save();
    ctx.globalAlpha = vis;
    text(ctx, L.brand, 1800, 104, { font: MONO, size: 17, color: C.mute, align: 'right', track: 1 });
    const cur = STEPS.findIndex((s) => t >= s.a && t < s.b);
    STEPS.forEach((s, i) => {
      ctx.fillStyle = i === cur ? C.orange : i < cur ? C.ink : C.line;
      ctx.fillRect(1800 - (STEPS.length - i) * 30 + 6, 122, 24, 4);
    });
    for (const s of STEPS) {
      const o = 1 - eIn(prog(t, s.b - 0.3, s.b));
      if (t < s.a || o <= 0) continue;
      ctx.save();
      ctx.globalAlpha *= o;
      const k = eOut(prog(t, s.a + 0.05, s.a + 0.65));
      const nw = text(ctx, String(s.n).padStart(2, '0'), 122, 104, { font: MONO, size: 17, weight: 700, color: C.orange, track: 2, alpha: k });
      text(ctx, ' / 09', 122 + nw, 104, { font: MONO, size: 17, color: C.faint, track: 2, alpha: k });
      reveal(ctx, k, 100, 114, 1720, 84, () => tfit(ctx, L.h[s.n], 120, 180, 1600, { size: 62, weight: 700, track: -1.6 }));
      for (const [id, a, b] of s.subs) {
        const sa = win(t, a + 0.3, b, 0.5, 0.3);
        tfit(ctx, L.s[id], 122, 238, 1660, { size: 32, color: C.mute, alpha: sa });
      }
      ctx.restore();
    }
    ctx.restore();
  }

  function scenePublic(ctx, t, L) {
    const a = win(t, 5.0, 12.5);
    if (a <= 0) return;
    const u = t - 5;
    ctx.save();
    ctx.globalAlpha = a;
    const xF = 160, xT = 800, xA = 1640, y0 = 392, dy = 78;
    const hk = eOut(prog(u, 0.25, 0.7));
    text(ctx, L.colFrom, xF, 328, { font: MONO, size: 17, color: C.mute, track: 2.5, alpha: hk });
    text(ctx, L.colTo, xT, 328, { font: MONO, size: 17, color: C.mute, track: 2.5, alpha: hk });
    text(ctx, L.colAmt, xA, 328, { font: MONO, size: 17, color: C.mute, track: 2.5, align: 'right', alpha: hk });
    const rows = [
      ['bc1q7k…4f2a', 'bc1qm3…x9d0', '0.0125'],
      ['bc1p0z…h2we', 'bc1q4n…8ktu', '1.2000'],
      ['bc1qd5…mm3c', 'bc1qe8…07pl', '0.3310'],
      ['bc1qal…1ce5', 'bc1qb0…b77b', '0.0370'],
    ];
    rows.forEach((r, i) => {
      const k = eOut(prog(u, 0.35 + i * 0.13, 0.9 + i * 0.13));
      if (k <= 0) return;
      const y = y0 + i * dy + (1 - k) * 16, mine = i === 3;
      const col = mine ? C.ink : C.faint, weight = mine ? 700 : 400;
      ctx.save();
      ctx.globalAlpha *= k;
      text(ctx, r[0], xF, y, { font: MONO, size: 36, weight, color: col });
      arrow(ctx, xF + 300, y - 12, xT - 50, y - 12, 1, col, 2);
      text(ctx, r[1], xT, y, { font: MONO, size: 36, weight, color: col });
      text(ctx, r[2], xA, y, { font: MONO, size: 36, weight, color: col, align: 'right' });
      text(ctx, 'BTC', xA + 18, y, { font: MONO, size: 22, color: mine ? C.mute : C.faint });
      ctx.fillStyle = C.line;
      ctx.fillRect(xF, y + 26, 1600, 1.5);
      ctx.restore();
    });
    const yr = y0 + 3 * dy;
    [[xF, xF + 262, L.who], [xT, xT + 262, L.whom], [xA - 132, xA + 74, L.much]].forEach(([x0, x1, label], i) => {
      const k = eOut(prog(u, 1.9 + i * 0.7, 2.4 + i * 0.7));
      if (k <= 0) return;
      ctx.fillStyle = C.orange;
      ctx.fillRect(x0, yr + 36, (x1 - x0) * k, 5);
      text(ctx, label, x0, yr + 82, { size: 30, weight: 700, color: C.orange, alpha: k });
    });
    const kd = eInOut(prog(u, 3.7, 4.6));
    if (kd > 0) {
      const y = lerp(736, 912, kd);
      line(ctx, TIP_X, 736, TIP_X, y, { color: C.orange, lw: 3, dash: [3, 9], cap: 'round' });
      rrect(ctx, TIP_X - 9, y - 9, 18, 18, 3, { fill: C.orange });
    }
    text(ctx, L.forever, TIP_X - 26, 818, { font: MONO, size: 20, color: C.orange, align: 'right', alpha: eOut(prog(u, 4.8, 5.4)) });
    ctx.restore();
  }

  function sceneNote(ctx, t, L) {
    const a = win(t, 12.5, 22.5);
    if (a <= 0) return;
    const u = t - 12.5;
    ctx.save();
    ctx.globalAlpha = a;
    const cx = 160, cy = 322, cw = 500, ch = 306;
    const kc = eOut(prog(u, 0.3, 0.95));
    if (kc > 0) {
      ctx.save();
      ctx.globalAlpha *= kc;
      ctx.translate(0, (1 - kc) * 22);
      rrect(ctx, cx, cy, cw, ch, 12, { fill: C.card, stroke: C.ink, lw: 2.5 });
      text(ctx, L.note, cx + 30, cy + 50, { font: MONO, size: 17, color: C.mute, track: 2.5 });
      const vo = { size: 128, weight: 700, track: -4 };
      const vw = text(ctx, '100', cx + 26, cy + 182, vo);
      const uw = text(ctx, 'PBIT', cx + 26 + vw + 18, cy + 182, { font: MONO, size: 28, color: C.mute });
      text(ctx, L.owner, cx + 30, cy + 236, { font: MONO, size: 22, color: C.mute });
      text(ctx, 'Alice', cx + 170, cy + 236, { size: 28, weight: 700 });
      text(ctx, L.secret, cx + 30, cy + 276, { font: MONO, size: 22, color: C.mute });
      text(ctx, '8f3c 21d9 a07e 55b1', cx + 170, cy + 276, { font: MONO, size: 22 });
      redact(ctx, cx + 20, cy + 82, vw + uw + 34, 112, eInOut(prog(u, 2.6, 3.15)));
      redact(ctx, cx + 164, cy + 208, 96, 36, eInOut(prog(u, 2.95, 3.35)));
      redact(ctx, cx + 164, cy + 250, 270, 36, eInOut(prog(u, 3.15, 3.65)));
      ctx.restore();
    }
    const chipY = 704, chipW = 780;
    arrow(ctx, cx + 70, cy + ch + 12, cx + 70, chipY - 14, eOut(prog(u, 3.7, 4.2)), C.ink, 2.5);
    text(ctx, L.fingerprint, cx + 92, cy + ch + 46, { font: MONO, size: 18, color: C.mute, alpha: eOut(prog(u, 3.9, 4.4)) });
    const kch = eOut(prog(u, 4.0, 4.6));
    if (kch > 0) {
      ctx.save();
      ctx.globalAlpha *= kch;
      rrect(ctx, cx, chipY, chipW, 76, 10, { fill: C.card, stroke: C.orange, lw: 3 });
      text(ctx, 'cm', cx + 26, chipY + 49, { font: MONO, size: 26, weight: 700, color: C.orange });
      const full = '3f9a c41e 77d0 0b52 … e61c 07b2';
      text(ctx, scramble(full, prog(u, 4.2, 5.3), t), cx + 84, chipY + 49, { font: MONO, size: 26 });
      text(ctx, L.bytes32, cx + chipW - 26, chipY + 47, { font: MONO, size: 18, color: C.mute, align: 'right' });
      ctx.restore();
    }

    const lx = (i, lvl) => 1060 + (i + 0.5) * (44 * Math.pow(2, lvl)) - 22;
    const ly = (lvl) => 776 - lvl * 86;
    const mine = 10;
    for (let lvl = 0; lvl <= 4; lvl++) {
      const k = eOut(prog(u, 5.6 + lvl * 0.34, 6.2 + lvl * 0.34));
      if (k <= 0) continue;
      const n = 16 >> lvl;
      for (let i = 0; i < n; i++) {
        const x = lx(i, lvl) + 22, y = ly(lvl);
        if (lvl > 0) {
          line(ctx, lx(2 * i, lvl - 1) + 22, ly(lvl - 1) - 13, x, lerp(ly(lvl - 1) - 13, y + 13, k), { color: C.faint, lw: 1.5 });
          line(ctx, lx(2 * i + 1, lvl - 1) + 22, ly(lvl - 1) - 13, x, lerp(ly(lvl - 1) - 13, y + 13, k), { color: C.faint, lw: 1.5 });
        }
        if (lvl === 0 && i === mine) continue;
        const s = lvl === 4 ? 30 : 24;
        rrect(ctx, x - s / 2, y - s / 2, s, s, 4, { fill: lvl === 0 ? '#D9D2C4' : C.card, stroke: C.ink, lw: lvl === 4 ? 2.5 : 1.5, alpha: k });
      }
    }
    text(ctx, L.root, lx(0, 4) + 22 + 30, ly(4) + 6, { font: MONO, size: 17, color: C.mute, alpha: eOut(prog(u, 7.0, 7.5)) });
    text(ctx, L.tree, 1412, 828, { font: MONO, size: 17, color: C.mute, align: 'center', alpha: eOut(prog(u, 6.0, 6.6)) });
    const kf = eInOut(prog(u, 6.0, 7.1));
    if (kf > 0) {
      const tx = lx(mine, 0) + 22, ty = ly(0);
      const sx = cx + chipW - 120, sy = chipY + 38;
      const x = lerp(sx, tx, kf), y = lerp(sy, ty, kf) - Math.sin(kf * Math.PI) * 150;
      const blend = eInOut(prog(u, 8.6, 9.5));
      rrect(ctx, x - 12, y - 12, 24, 24, 4, { fill: '#D9D2C4', stroke: C.ink, lw: 1.5 });
      rrect(ctx, x - 12, y - 12, 24, 24, 4, { fill: C.orange, stroke: C.orange, lw: 1.5, alpha: 1 - blend });
    }
    ctx.restore();
  }

  function noteCard(ctx, x, y, w, h, t, o) {
    const kIn = eInOut(prog(t, o.seal, o.seal + 0.36)), kOut = eInOut(prog(t, o.seal + 0.5, o.seal + 0.86));
    const sealed = kOut > 0;
    rrect(ctx, x, y, w, h, 10, {
      fill: C.card, stroke: sealed ? C.orange : o.empty ? C.faint : C.ink, lw: sealed ? 3 : 2.5,
      dash: o.empty && !sealed ? [7, 7] : [],
    });
    ctx.save();
    ctx.beginPath();
    ctx.rect(x + 3, y + 3, w - 6, h - 6);
    ctx.clip();
    if (!sealed || kOut < 1) {
      text(ctx, o.value, x + 24, y + 80, { size: 68, weight: 700, track: -2, color: o.empty ? C.faint : C.ink });
      tfit(ctx, o.caption, x + 24, y + 118, w - 48, { size: 24, color: o.empty ? C.faint : C.mute });
    }
    if (sealed) {
      ctx.save();
      ctx.beginPath();
      ctx.rect(x, y, w * kOut, h);
      ctx.clip();
      ctx.fillStyle = C.card;
      ctx.fillRect(x + 3, y + 3, w - 6, h - 6);
      if (o.kind === 'in') {
        text(ctx, 'nf', x + 24, y + 62, { font: MONO, size: 24, weight: 700, color: C.orange });
        text(ctx, groups(hex(o.seed, 12)) + ' …', x + 68, y + 62, { font: MONO, size: 24 });
        tfit(ctx, o.sealedCaption, x + 24, y + 104, w - 48, { size: 22, color: C.mute });
      } else {
        text(ctx, 'cm', x + 24, y + 50, { font: MONO, size: 24, weight: 700, color: C.orange });
        text(ctx, groups(hex(o.seed, 12)) + ' …', x + 68, y + 50, { font: MONO, size: 24 });
        lock(ctx, x + 26, y + 66, 20, C.mute);
        text(ctx, groups(hex(o.seed + 5, 12)) + ' …', x + 68, y + 86, { font: MONO, size: 24, color: C.mute });
        tfit(ctx, o.sealedCaption, x + 24, y + 120, w - 48, { size: 20, color: C.mute });
      }
      ctx.restore();
    }
    redact(ctx, x + 3, y + 3, w - 6, h - 6, kIn, kOut);
    ctx.restore();
  }

  function sceneBuild(ctx, t, L) {
    const a = win(t, 22.5, 38.3, 0.4, 0.6);
    if (a <= 0) return;
    const u = t - 22.5;
    ctx.save();
    ctx.globalAlpha = a;
    const cw = 330, ch = 140, xi = 160, xo = 1430;
    const ins = [{ y: 392, value: '100', caption: L.cards[0], seal: 28.0, seed: 41 }, { y: 557, value: '0', caption: L.cards[1], seal: 28.4, seed: 42, empty: true }];
    const outs = [
      { y: 318, value: '37', caption: L.cards[2], seal: 28.9, seed: 51 },
      { y: 483, value: '63', caption: L.cards[3], seal: 29.3, seed: 52 },
      { y: 648, value: '0', caption: L.cards[4], seal: 29.7, seed: 53, empty: true },
    ];
    const lab = (s1, s2, x, y, align, ts) => {
      const k = eInOut(prog(t, ts, ts + 0.5));
      text(ctx, s1, x, y, { font: MONO, size: 17, color: C.mute, track: 2.5, align, alpha: (1 - k) * eOut(prog(u, 0.3, 0.8)) });
      text(ctx, s2, x, y, { font: MONO, size: 17, weight: 700, color: C.orange, track: 1.5, align, alpha: k });
    };
    lab(L.in, L.inSealed, xi, 370, 'left', 28.9);
    lab(L.out, L.outSealed, xo + cw, 296, 'right', 30.2);
    ins.forEach((c, i) => {
      const k = eOut(prog(u, 0.4 + i * 0.2, 0.95 + i * 0.2));
      if (k <= 0) return;
      ctx.save();
      ctx.globalAlpha *= k;
      ctx.translate((k - 1) * 30, 0);
      noteCard(ctx, xi, c.y, cw, ch, t, { ...c, kind: 'in', sealedCaption: L.nfCap });
      ctx.restore();
      curve(ctx, xi + cw + 6, c.y + ch / 2, 652, 560, eInOut(prog(u, 1.6 + i * 0.1, 2.3 + i * 0.1)), C.ink, 2);
    });
    outs.forEach((c, i) => {
      const k = eOut(prog(u, 0.9 + i * 0.2, 1.45 + i * 0.2));
      if (k <= 0) return;
      ctx.save();
      ctx.globalAlpha *= k;
      ctx.translate((1 - k) * 30, 0);
      noteCard(ctx, xo, c.y, cw, ch, t, { ...c, kind: 'out', sealedCaption: L.cmCap });
      ctx.restore();
      curve(ctx, 1268, 560, xo - 6, c.y + ch / 2, eInOut(prog(u, 1.9 + i * 0.1, 2.6 + i * 0.1)), C.ink, 2);
    });

    const kEq = eOut(prog(u, 2.4, 3.0));
    if (kEq > 0) {
      const toks = ['100', '+', '0', '=', '37', '+', '63', '+', '0'];
      const fo = { font: MONO, size: 50, weight: 700 }, gap = 20;
      const ws = toks.map((s) => measure(ctx, s, fo));
      let x = 960 - (ws.reduce((p, q) => p + q, 0) + gap * (toks.length - 1)) / 2;
      text(ctx, L.eqLabel, 960, 492, { font: MONO, size: 17, color: C.mute, track: 2.5, align: 'center', alpha: kEq });
      let n = 0;
      toks.forEach((s, i) => {
        const num = /\d/.test(s);
        text(ctx, s, x, 578, { ...fo, color: num ? C.ink : C.mute, alpha: kEq });
        if (num) {
          redact(ctx, x - 5, 532, ws[i] + 10, 56, eInOut(prog(t, 30.6 + n * 0.12, 31.05 + n * 0.12)));
          n++;
        }
        x += ws[i] + gap;
      });
    }
    const gone = 1 - eIn(prog(t, 35.5, 35.9));
    L.chk.forEach((s, i) => {
      const k = eOut(prog(t, 33.7 + i * 0.7, 34.2 + i * 0.7)) * gone;
      if (k <= 0) return;
      const y = 660 + i * 52;
      tick(ctx, 742, y - 24, 26, prog(t, 33.8 + i * 0.7, 34.25 + i * 0.7) * gone, C.orange, 4.5);
      text(ctx, s, 790, y, { size: 32, alpha: k });
    });
    const kp = eOut(prog(t, 35.8, 36.4));
    if (kp > 0) {
      ctx.save();
      ctx.globalAlpha *= kp;
      const px = 700, py = 628, pw = 520, ph = 148;
      rrect(ctx, px, py, pw, ph, 8, { fill: C.card, stroke: C.ink, lw: 2.5 });
      ctx.save();
      ctx.beginPath();
      ctx.rect(px + 8, py + 8, pw - 16, ph - 16);
      ctx.clip();
      dataTexture(ctx, px + 8, py + 8, pw - 16, ph - 16, 9001, eInOut(prog(t, 36.0, 37.0)));
      ctx.restore();
      const lw = measure(ctx, L.proof, { font: MONO, size: 18, weight: 700, track: 2 });
      rrect(ctx, px + 16, py + 16, lw + 26, 36, 4, { fill: C.ink });
      text(ctx, L.proof, px + 29, py + 41, { font: MONO, size: 18, weight: 700, track: 2, color: C.paper });
      ctx.restore();
    }
    ctx.restore();
  }

  const LATE = 4;
  const SEG = [[11, 'hdr'], [64, 'nf'], [96, 'cm'], [300, 'enc'], [4224, 'proof'], [1, 'tail']];
  const RECORD = 4696;
  function strip(ctx, x, y, w, h) {
    let px = x;
    for (const [b, kind] of SEG) {
      const sw = (w * b) / RECORD;
      if (kind === 'proof') {
        ctx.fillStyle = C.card;
        ctx.fillRect(px, y, sw, h);
        dataTexture(ctx, px + 2, y + 2, sw - 4, h - 4, 9001);
      } else {
        ctx.fillStyle = { hdr: C.faint, nf: C.ink, cm: C.orange, enc: C.mute, tail: C.faint }[kind];
        ctx.fillRect(px, y, Math.max(0, sw - 1.5), h);
      }
      px += sw;
    }
    ctx.save();
    ctx.strokeStyle = C.ink;
    ctx.lineWidth = 2;
    ctx.strokeRect(x, y, w, h);
    ctx.restore();
  }
  function stripRegion(ctx, s0, s1, dx, dy, dw, dh) {
    ctx.save();
    ctx.beginPath();
    ctx.rect(dx, dy, dw, dh);
    ctx.clip();
    const sc = dw / (s1 - s0);
    ctx.translate(dx - s0 * sc, dy);
    ctx.scale(sc, dh / 64);
    strip(ctx, 0, 0, 1680, 64);
    ctx.restore();
    ctx.save();
    ctx.strokeStyle = C.ink;
    ctx.lineWidth = 1.5;
    ctx.strokeRect(dx, dy, dw, dh);
    ctx.restore();
  }

  function sceneInscribe(ctx, t, L) {
    if (t < 37.8 || t >= 53) return;
    ctx.save();
    ctx.globalAlpha = 1 - eIn(prog(t, 52.6, 53));
    const sx = 120, sw = 1680, sh = 64;
    const sy = lerp(528, 334, eInOut(prog(t, 39.5, 40.4)));
    const kGrow = eInOut(prog(t, 37.8, 38.9));
    const kSplit = eInOut(prog(t, 43.8, 44.5));
    text(ctx, L.record, sx, sy - 20, { font: MONO, size: 19, weight: 700, track: 2, alpha: eOut(prog(t, 38.7, 39.2)) * (1 - prog(t, 44.3, 44.7)) });

    const kd = eInOut(prog(t, 48.0, 48.9));
    const dropAlpha = 1 - prog(t, 48.65, 48.9);
    const inTx = () => {
      const s = lerp(1, 0.08, kd);
      ctx.translate(lerp(960, TIP_X, kd), lerp(620, RAIL_Y, kd));
      ctx.scale(s, s);
      ctx.translate(-960, -620);
    };
    const kBox = eOut(prog(t, 44.0, 44.6));
    if (kBox > 0 && dropAlpha > 0) {
      ctx.save();
      ctx.globalAlpha *= kBox * dropAlpha;
      inTx();
      rrect(ctx, 560, 470, 800, 300, 12, { fill: C.card, stroke: C.ink, lw: 2.5 });
      text(ctx, L.tx, 592, 516, { font: MONO, size: 18, weight: 700, track: 2.5 });
      ctx.fillStyle = C.line;
      ctx.fillRect(592, 534, 736, 1.5);
      [[592, 552, 230], [836, 552, 170], [1020, 552, 110], [592, 580, 320]].forEach(([x, y, w]) => rrect(ctx, x, y, w, 14, 3, { fill: C.line }));
      text(ctx, L.witness, 592, 626, { font: MONO, size: 15, color: C.mute, track: 2 });
      rrect(ctx, 592, 638, 736, 112, 8, { stroke: C.orange, lw: 2.5, dash: [8, 6] });
      rrect(ctx, 608, 654, 84, 36, 5, { fill: C.orange });
      text(ctx, 'PBIT', 650, 680, { font: MONO, size: 20, weight: 700, color: C.card, align: 'center' });
      ctx.restore();
    }

    if (kGrow > 0 && dropAlpha > 0) {
      if (kSplit <= 0) {
        ctx.save();
        ctx.beginPath();
        ctx.rect(960 - (sw / 2) * kGrow - 2, sy - 2, sw * kGrow + 4, sh + 4);
        ctx.clip();
        strip(ctx, sx, sy, sw, sh);
        ctx.restore();
      } else {
        ctx.save();
        ctx.globalAlpha *= dropAlpha;
        if (kd > 0) inTx();
        for (let i = 0; i < 10; i++) {
          const kf = eInOut(prog(t, 44.6 + i * 0.07, 45.5 + i * 0.07));
          const w0 = lerp(168, 154, kSplit), x0 = sx + i * 168 + (168 - w0) / 2;
          const col = i % 5, row = Math.floor(i / 5);
          const x1 = 712 + col * 122, y1 = 656 + row * 46;
          const lift = Math.sin(kf * Math.PI) * 30;
          stripRegion(ctx, i * 168, (i + 1) * 168, lerp(x0, x1, kf), lerp(sy, y1, kf) - lift, lerp(w0, 110, kf), lerp(sh, 34, kf));
        }
        ctx.restore();
      }
    }

    const kLab = (i) => eOut(prog(t, 40.5 + i * 0.3, 41.0 + i * 0.3)) * (1 - prog(t, 43.3, 43.7));
    const centers = [];
    let acc = 0;
    for (const [b] of SEG) {
      centers.push(sx + (sw * (acc + b / 2)) / RECORD);
      acc += b;
    }
    [[centers[3], 60, L.seg[2]], [centers[2], 106, L.seg[1]], [centers[1], 152, L.seg[0]]].forEach(([x, dyy, label], i) => {
      const k = kLab(i);
      if (k <= 0) return;
      line(ctx, x, sy + sh + 6, x, sy + sh + dyy - 9, { color: C.ink, lw: 1.5, alpha: k });
      line(ctx, x, sy + sh + dyy - 9, x + 10, sy + sh + dyy - 9, { color: C.ink, lw: 1.5, alpha: k });
      text(ctx, label, x + 18, sy + sh + dyy, { size: 26, alpha: k });
    });
    const kProof = kLab(3);
    if (kProof > 0) {
      const p0 = sx + (sw * 471) / RECORD, p1 = sx + (sw * 4695) / RECORD;
      line(ctx, p0, sy + sh + 16, p1, sy + sh + 16, { color: C.ink, lw: 1.5, alpha: kProof });
      line(ctx, p0, sy + sh + 8, p0, sy + sh + 24, { color: C.ink, lw: 1.5, alpha: kProof });
      line(ctx, p1, sy + sh + 8, p1, sy + sh + 24, { color: C.ink, lw: 1.5, alpha: kProof });
      text(ctx, L.seg[3], (p0 + p1) / 2, sy + sh + 60, { size: 26, weight: 700, align: 'center', alpha: kProof });
    }

    tfit(ctx, L.vb, 960, 816, 1500, { size: 26, color: C.mute, align: 'center', alpha: win(t, 45.4, 47.95, 0.4, 0.3) });

    const kj = eOut(prog(t, 49.3, 49.9));
    if (kj > 0) {
      ctx.save();
      ctx.globalAlpha *= kj;
      rrect(ctx, 560, 470, 800, 300, 12, { fill: C.card, stroke: C.ink, lw: 2.5 });
      text(ctx, L.jobTitle, 600, 522, { font: MONO, size: 18, weight: 700, color: C.orange, track: 2.5 });
      L.job.forEach((s, i) => {
        const k = eOut(prog(t, 49.7 + i * 0.6, 50.2 + i * 0.6));
        const y = 596 + i * 62;
        if (i < 2) tick(ctx, 602, y - 27, 28, prog(t, 49.75 + i * 0.6, 50.2 + i * 0.6), C.orange, 5);
        else cross(ctx, 604, y - 25, 24, prog(t, 49.75 + i * 0.6, 50.2 + i * 0.6), C.red, 5);
        const w = text(ctx, s, 654, y, { size: 36, weight: i === 2 ? 700 : 400, alpha: k });
        if (i === 2) text(ctx, '— ' + L.notJob, 654 + w + 16, y, { size: 30, color: C.mute, alpha: eOut(prog(t, 51.5, 52.0)) });
      });
      const kl = eInOut(prog(t, 49.4, 50.1));
      line(ctx, 1360, 700, lerp(1360, TIP_X, clamp(kl * 2)), 700, { color: C.ink, lw: 2 });
      if (kl > 0.5) line(ctx, TIP_X, 700, TIP_X, lerp(700, RAIL_Y - BLOCK / 2 - 8, (kl - 0.5) * 2), { color: C.ink, lw: 2 });
      ctx.restore();
    }
    ctx.restore();
  }

  function readerPanel(ctx, t, L, x, name, delay, slow, ms) {
    const y = 300, w = 740, h = 540;
    const k = eOut(prog(t, 49.3 + delay, 49.85 + delay));
    if (k <= 0) return;
    ctx.save();
    ctx.globalAlpha *= k;
    ctx.translate(0, (1 - k) * 18);
    rrect(ctx, x, y, w, h, 12, { fill: C.card, stroke: C.ink, lw: 2.5 });
    text(ctx, name, x + 28, y + 48, { font: MONO, size: 19, weight: 700, track: 2.5 });
    ctx.fillStyle = C.line;
    ctx.fillRect(x + 28, y + 68, w - 56, 1.5);
    const at = [50.4, 51.2, 52.0 + slow, 53.0 + slow].map((v) => v + delay);
    L.rd.forEach((s, i) => {
      const kk = eOut(prog(t, at[i], at[i] + 0.45));
      if (kk <= 0) return;
      const yy = y + 122 + i * 50;
      tick(ctx, x + 30, yy - 23, 24, prog(t, at[i] + 0.05, at[i] + 0.45), C.orange, 4.5);
      text(ctx, s, x + 74, yy, { size: 29, alpha: kk });
      if (i === 2) text(ctx, ms, x + w - 28, yy, { font: MONO, size: 22, color: C.mute, align: 'right', alpha: kk });
    });
    const ks = eOut(prog(t, 53.9 + delay + slow, 54.4 + delay + slow));
    text(ctx, L.state, x + 30, y + 338, { font: MONO, size: 15, color: C.mute, track: 2.5, alpha: ks });
    text(ctx, scramble('e41c 93b0 5a7d … 22f6 9b07', prog(t, 53.9 + delay + slow, 54.7 + delay + slow), t), x + 30, y + 378, { font: MONO, size: 30, weight: 700, alpha: ks });
    const kf = eOut(prog(t, 56.0 + delay, 56.5 + delay));
    if (kf > 0) {
      line(ctx, x + 28, y + 406, x + w - 28, y + 406, { color: C.faint, lw: 1.5, dash: [5, 6], alpha: kf });
      rrect(ctx, x + 32, y + 428, 20, 20, 3, { fill: C.red, alpha: kf });
      text(ctx, L.fg[0], x + 74, y + 446, { size: 28, alpha: kf });
      const k2 = eOut(prog(t, 56.9 + delay + slow, 57.4 + delay + slow));
      cross(ctx, x + 32, y + 470, 20, prog(t, 56.95 + delay + slow, 57.4 + delay + slow), C.red, 4.5);
      text(ctx, L.fg[1], x + 74, y + 490, { size: 28, weight: 700, color: C.red, alpha: k2 });
      text(ctx, L.fg[2], x + w - 28, y + 490, { font: MONO, size: 19, color: C.mute, align: 'right', alpha: eOut(prog(t, 57.8 + delay + slow, 58.3 + delay + slow)) });
    }
    ctx.restore();
    line(ctx, x + w / 2, y + h + 4, x + w / 2, 870, { color: C.orange, lw: 3, dash: [3, 9], cap: 'round', offset: -t * 30, alpha: k });
  }

  function sceneVerify(ctx, t, L) {
    t -= LATE;
    const a = win(t, 49, 60);
    if (a <= 0) return;
    ctx.save();
    ctx.globalAlpha = a;
    readerPanel(ctx, t, L, 160, L.readers[0], 0, 0, L.times[0]);
    readerPanel(ctx, t, L, 1020, L.readers[1], 0.15, 0.5, L.times[1]);
    const ke = eOut(prog(t, 55.0, 55.5));
    text(ctx, '=', 960, 300 + 386, { size: 76, weight: 700, color: C.orange, align: 'center', alpha: ke });
    text(ctx, L.same, 960, 300 + 418, { font: MONO, size: 14, color: C.mute, align: 'center', alpha: ke });
    ctx.restore();
  }

  function walletPanel(ctx, t, L, x, name, from, to, at, caption) {
    const y = 372, w = 400, h = 316;
    rrect(ctx, x, y, w, h, 12, { fill: C.card, stroke: C.ink, lw: 2.5 });
    text(ctx, name, x + 28, y + 48, { font: MONO, size: 19, weight: 700, track: 2.5 });
    ctx.fillStyle = C.line;
    ctx.fillRect(x + 28, y + 68, w - 56, 1.5);
    text(ctx, L.balance, x + 30, y + 112, { font: MONO, size: 15, color: C.mute, track: 2.5 });
    const k = eInOut(prog(t, at, at + 0.5));
    const o = { size: 124, weight: 700, track: -4 };
    const w1 = text(ctx, from, x + 26, y + 232 - k * 14, { ...o, color: C.faint, alpha: 1 - k });
    const w2 = text(ctx, to, x + 26, y + 232 + (1 - k) * 14, { ...o, alpha: k });
    text(ctx, 'PBIT', x + 26 + lerp(w1, w2, k) + 16, y + 232, { font: MONO, size: 26, color: C.mute });
    text(ctx, caption, x + 30, y + 282, { size: 24, color: C.orange, weight: 700, alpha: k });
  }

  function sceneReceive(ctx, t, L) {
    t -= LATE;
    const a = win(t, 60, 68);
    if (a <= 0) return;
    const u = t - 60;
    ctx.save();
    ctx.globalAlpha = a;
    const kp = eOut(prog(u, 0.3, 0.9));
    ctx.save();
    ctx.globalAlpha *= kp;
    walletPanel(ctx, t, L, 160, L.wallets[0], '100', '63', 65.0, '63 ' + L.change);
    walletPanel(ctx, t, L, 1360, L.wallets[1], '0', '37', 63.9, '+37 ' + L.received);
    ctx.restore();

    const rx = 650, rw = 620, rh = 58, ry = (i) => 346 + i * 76;
    text(ctx, L.onchain, rx, 322, { font: MONO, size: 15, color: C.mute, track: 2.5, alpha: kp });
    const ours = 3, start = 1.1, per = 0.52;
    for (let i = 0; i < 6; i++) {
      const k = eOut(prog(u, 0.4 + i * 0.08, 0.9 + i * 0.08));
      if (k <= 0) continue;
      const tried = prog(u, start + i * per + 0.3, start + i * per + 0.6);
      const dim = i === ours ? 1 : lerp(1, 0.38, tried);
      ctx.save();
      ctx.globalAlpha *= k * dim;
      rrect(ctx, rx, ry(i), rw, rh, 8, { fill: C.card, stroke: C.faint, lw: 1.5 });
      for (let j = 0; j < 3; j++) {
        const cxx = rx + 14 + j * 200, open = i === ours && j < 2 ? eOut(prog(u, j === 0 ? 2.95 : 4.15, j === 0 ? 3.35 : 4.55)) : 0;
        rrect(ctx, cxx, ry(i) + 10, 186, rh - 20, 6, { fill: open > 0.5 ? '#FDEBD0' : C.paper, stroke: open > 0 ? C.orange : C.line, lw: open > 0 ? 2.5 : 1.5 });
        lock(ctx, cxx + 12, ry(i) + 16, 18, open > 0 ? C.orange : C.mute, open);
        text(ctx, groups(hex(i * 31 + j * 7 + 3, 8)), cxx + 44, ry(i) + 37, { font: MONO, size: 17, color: open > 0 ? C.ink : C.mute });
      }
      ctx.restore();
    }
    const scan = clamp((u - start) / per, 0, 5.999);
    if (u >= start && u < start + 6 * per + 0.2) {
      const i = Math.floor(scan), f = scan - i;
      const yy = lerp(ry(i), ry(Math.min(5, i + 1)), eInOut(clamp((f - 0.75) / 0.25)));
      const al = 1 - prog(u, start + 6 * per - 0.1, start + 6 * per + 0.2);
      rrect(ctx, rx - 7, yy - 7, rw + 14, rh + 14, 12, { stroke: C.orange, lw: 3.5, alpha: al });
      ctx.save();
      ctx.globalAlpha *= al;
      key(ctx, rx + rw + 22, yy + rh / 2, 44, C.orange);
      ctx.restore();
    }
    const fly = (k, x0, y0, x1, y1, label) => {
      if (k <= 0 || k >= 1) return;
      const x = lerp(x0, x1, k), y = lerp(y0, y1, k) - Math.sin(k * Math.PI) * 60;
      rrect(ctx, x - 62, y - 34, 124, 68, 8, { fill: C.card, stroke: C.orange, lw: 3 });
      text(ctx, label, x, y + 15, { size: 42, weight: 700, align: 'center', track: -1 });
    };
    fly(eInOut(prog(u, 3.3, 4.1)), rx + 107, ry(ours) + rh / 2, 1560, 560, '37');
    fly(eInOut(prog(u, 4.5, 5.3)), rx + 307, ry(ours) + rh / 2, 360, 560, '63');
    ctx.restore();
  }

  function sceneSeen(ctx, t, L) {
    t -= LATE;
    const a = win(t, 68, 76);
    if (a <= 0) return;
    const u = t - 68;
    ctx.save();
    ctx.globalAlpha = a;
    text(ctx, L.shows, 160, 348, { font: MONO, size: 20, weight: 700, color: C.orange, track: 3, alpha: eOut(prog(u, 0.3, 0.8)) });
    L.showItems.forEach((s, i) => {
      const k = eOut(prog(u, 0.6 + i * 0.35, 1.1 + i * 0.35));
      const y = 428 + i * 74;
      rrect(ctx, 160, y - 24, 16, 16, 2, { fill: C.orange, alpha: k });
      tfit(ctx, s, 198 + (1 - k) * 18, y, 780, { size: 38, alpha: k });
    });
    ctx.fillStyle = C.line;
    ctx.fillRect(1040, 320, 1.5, 400);
    text(ctx, L.hides, 1100, 348, { font: MONO, size: 20, weight: 700, track: 3, alpha: eOut(prog(u, 2.2, 2.7)) });
    L.hideItems.forEach(([label, value], i) => {
      const k = eOut(prog(u, 2.5 + i * 0.35, 3.0 + i * 0.35));
      const y = 428 + i * 74;
      text(ctx, label, 1100, y, { size: 38, color: C.mute, alpha: k });
      const vw = text(ctx, value, 1400, y, { size: 38, weight: 700, alpha: k });
      redact(ctx, 1392, y - 38, Math.max(vw + 16, 200), 50, eInOut(prog(u, 3.9 + i * 0.4, 4.4 + i * 0.4)));
    });
    const kc = eOut(prog(u, 5.2, 5.8));
    ctx.fillStyle = C.line;
    ctx.globalAlpha = a * kc;
    ctx.fillRect(160, 756, 1600, 1.5);
    ctx.globalAlpha = a;
    tfit(ctx, L.crowd, 160, 808, 1600, { size: 30, color: C.ink, alpha: kc });
    ctx.restore();
  }

  function sceneEnd(ctx, t, L) {
    t -= LATE;
    if (t < 76) return;
    const u = t - 76;
    ctx.save();
    reveal(ctx, eOut(prog(u, 0.3, 1.1)), 100, 300, 1720, 190, () => {
      text(ctx, L.brand, 120, 452, { size: 150, weight: 700, track: -5 });
    });
    tfit(ctx, L.end1, 124, 562, 1660, { size: 46, alpha: eOut(prog(u, 0.9, 1.5)) });
    tfit(ctx, L.end2, 124, 636, 1660, { font: MONO, size: 24, color: C.mute, track: 1, alpha: eOut(prog(u, 1.4, 2.0)) });
    const ku = eOut(prog(u, 2.0, 2.6));
    const uw = measure(ctx, L.url, { font: MONO, size: 34, weight: 700 });
    ctx.fillStyle = C.orange;
    ctx.fillRect(124, 778, uw * ku, 4);
    text(ctx, L.url, 124, 758, { font: MONO, size: 34, weight: 700, alpha: ku });
    ctx.restore();
  }

  function draw(ctx, t, lang) {
    const L = T[lang] || T.en;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.globalAlpha = 1;
    background(ctx, t);
    chain(ctx, t, L);
    title(ctx, t, L);
    header(ctx, t, L);
    scenePublic(ctx, t, L);
    sceneNote(ctx, t, L);
    sceneBuild(ctx, t, L);
    sceneInscribe(ctx, t, L);
    sceneVerify(ctx, t, L);
    sceneReceive(ctx, t, L);
    sceneSeen(ctx, t, L);
    sceneEnd(ctx, t, L);
  }

  root.Film = { W, H, FPS, DURATION, draw, langs: Object.keys(T) };
})(globalThis);
