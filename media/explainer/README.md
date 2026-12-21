# Explainer film

An 86-second animation of one private payment, from the wallet to a Bitcoin block and back to the
recipient's wallet. English and Italian. It describes the prototype on regtest and the Halo 2 record
of spec DRAFT 0.13.

The film is a pure function of time drawn on a canvas: `Film.draw(ctx, seconds, lang)` in `film.js`.
Nothing is recorded from a screen, so every render gives the same frames.

## Preview

Open `index.html` in a browser. Space plays and pauses; the slider seeks; the menu switches language.

## Render

Needs Node 22 or later and Chrome. The encoder uses AVFoundation, so it builds on macOS only.

```sh
node render.mjs --out /tmp/frames-en --lang en      # 2,580 PNG frames, about 40 s
swiftc -O encode.swift -o /tmp/encode
/tmp/encode /tmp/frames-en /tmp/silent-en.mp4 30 6000000
node soundtrack.mjs /tmp/score.wav
afconvert -f m4af -d aac -b 192000 /tmp/score.wav /tmp/score.m4a
cp mux.swift /tmp/main.swift && swiftc -O /tmp/main.swift -o /tmp/mux
/tmp/mux /tmp/silent-en.mp4 /tmp/score.m4a out/private-payment-en.mp4
python3 strip_mp4.py out/private-payment-en.mp4     # clears times and handler names
```

On other systems encode the frames with any tool, for example
`ffmpeg -framerate 30 -i f%05d.png -c:v libx264 -pix_fmt yuv420p -map_metadata -1 out.mp4`.

`node render.mjs --out DIR --lang it --stills 12,31.8,46.5` writes single frames at those seconds.

The soundtrack is synthesised by `soundtrack.mjs`, without samples, at the times of the events in
`film.js`: if a scene moves there, its sounds must move too.

The text uses Helvetica Neue and Menlo, which ship with macOS; elsewhere the browser falls back to
Arial and its default monospace font and the layout shifts slightly.

## Where the figures come from

| On screen | Source |
|---|---|
| two notes in, three notes out | spec §5 |
| record of 4,696 bytes, proof of 4,224 bytes, strip drawn to scale | spec §6.2 |
| 1,440 vB for one payment published alone | `transport/large_records.csv` |
| 7 ms per proof in the Rust reader | `benchmarks/results/halo2_spam.csv` |
| 0.2 s per proof in the Python reader | `acceptance/results/halo2/verifier-results.json` |
| Alice 100, Bob 37, change 63 | first payment of the acceptance scenario |
| what an observer sees and does not see | `docs/PLAIN-LANGUAGE.md` |

The rendered files go to `out/`, which is not tracked.
