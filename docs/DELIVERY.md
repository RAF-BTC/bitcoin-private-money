# Consegna: condizioni del mandato e stato di ogni voce

Riferimento: `docs/MANDATE.md` §5. Stati possibili: **eseguito**, **fallito**, **simulato**, **non verificato**, **non rivendicato**.

Aggiornato al 2026-12-22, spec DRAFT 0.15 (Halo 2). "Un test superato non equivale a un audit": nessuna voce qui sostituisce una revisione esterna.

## Condizioni di accettazione

| Condizione | Stato | Evidenza |
|---|---|---|
| Scenario completo con tre wallet isolati, saldi 63 / 25 / 12, nessun database privato condiviso | eseguito | `acceptance/results/scenario/`: 12 passi su 12 in entrambe le modalità |
| Lo stesso scenario senza servizi opzionali (senza relayer, pubblicazione in proprio) | eseguito | modalità `self` dello scenario, stessi file |
| Due ricostruzioni indipendenti concordano su radice, nullifier e supply | eseguito | lettore Python di F e `pbit-ledger` di B: digest uguali a ogni altezza, `acceptance/results/live/cross-results.json` (53 altezze, 17 record accettati, 141 rifiutati) |
| Dopo una riorganizzazione convergono sulla nuova storia | eseguito | reorg di 2 blocchi nello scenario e in `run_cross`; casi live 46/46 |
| Un record invalido non altera lo stato | eseguito | casi V1, V7 dello scenario; 90 record con due prove false in coda al relayer, scartate (`research/A-core/REPORT-wave5-relayer.md`) |
| Recupero con il backup dichiarato (12 parole e altezza di nascita) e i blocchi | eseguito | ripristino di Bob da zero: 25 (scenario); T23: con nodo pruned fallisce e lo segnala, come dichiarato |
| Privacy ZK: prova reale verificata, rifiutata dopo alterazione | eseguito | test del circuito, 2.251 prove alterate giudicate allo stesso modo dal verificatore Rust e da quello Python (`acceptance/results/halo2/`) |
| Riscattabilità in BTC | non rivendicato | nessun percorso di uscita in BTC: impossibile senza operatore con Bitcoin Core v32.1 (`decision.md` §1) |
| Compatibilità con Runes | non rivendicato | ricerca di B su ord e Runes (`research/B-ordinals/REPORT.md`); il prototipo usa un envelope generico, non Runes |

## Materiali richiesti

| Materiale | Stato | Dove |
|---|---|---|
| README con comandi ripetibili da ambiente pulito | eseguito per build e test Rust (vedi in fondo); scenario regtest rieseguito da F | `README.md`, `acceptance/README.md` |
| projects.csv | eseguito | `projects.csv`, più uno per ogni ruolo in `research/*/projects.csv` |
| Fonti e query | eseguito | `research/*/sources.md`, `research/*/queries.md` |
| decision.md | eseguito | `decision.md` |
| Specifica versionata | eseguito | `spec/PBIT-v0.md` (DRAFT 0.15, Δ2–Δ15), `spec/APPENDIX-A-serialization.md` |
| Diagrammi | eseguito | `docs/ARCHITECTURE.md` |
| Modello delle minacce | eseguito | `research/F-adversary/threat-model.md` |
| Codice | eseguito | `crates/`, `acceptance/`, `transport/` |
| Test | eseguito | `cargo test` (165 test Rust e 76 Python senza nodo), test regtest di A, piano di accettazione di F |
| Log | eseguito | `research/*/logs/`, `acceptance/logs/`, `infra/logs/` |
| Vettori | eseguito | `vectors/`, `transport/vectors/` |
| Misure CSV | eseguito; alcune voci sono modelli e lo dichiarano nella colonna `kind` | `benchmarks/results/` |
| Lista dei rischi residui | eseguito | `research/F-adversary/REVIEW-wave3.md` §5–6, aggiornata in `REVIEW-wave4.md`; per Halo 2 `REPORT-wave5-reader.md` e `URGENT.md` |
| Pagina in linguaggio semplice | eseguito | `docs/PLAIN-LANGUAGE.md` |

## Misure: misurato o simulato

| Voce | Stato |
|---|---|
| Byte e vsize di record, commit e reveal | eseguito su regtest (E, A) |
| Fee per pagamento a 1–100 sat/vB | simulato: vsize misurata moltiplicata per la tariffa (`kind` in `fees.csv`) |
| Tempo di verifica delle prove | eseguito (D, F) |
| Costo della CPU contro lo spam (T19) | eseguito sul lettore completo, senza altri lavori pesanti in corso, su due disposizioni del blocco: 5,8–6,0 µs/vB con un thread, 6,0–6,4 con 4 (predefinito), contro una soglia di 10 (`acceptance/results/T19/halo2-*.json`) |
| Revisione indipendente completa della versione Halo 2 | non eseguita: collaudi rifatti dal coordinatore, verificatore indipendente di F |
| Collegamento degli utenti (privacy) | simulato su dati sintetici (F, simulatore) |
| Correlazione temporale e di rete, insieme di anonimato reale | non verificato |
| Verifica su hardware lento (telefono) | non verificato |

## Rieseguire i comandi documentati

Eseguito il 2026-12-22 dal coordinatore su un clone nuovo del repository pubblico, con una directory di build vuota (macOS arm64, rustc 1.100.1).

| Comando del README | Commit | Esito |
|---|---|---|
| `cargo build --locked --release` | `14a4f4a` | eseguito in 33 s, nessun errore |
| `cargo test --locked --release -p pbit-core -p pbit-circuit -p pbit-ledger -p pbit-btc -p pbit-relayer --lib` | `14a4f4a` | eseguito: 44 + 19 + 31 + 17 + 18 test superati |
| `cargo test --locked --release -p pbit-wallet --bins` | `14a4f4a` | eseguito: 36 test superati |
| `python3 -I acceptance/tests/run_offline.py` | `14a4f4a` | **fallito**: 2 test su 76 leggevano i vettori di BIP 340 e BIP 341 da una cartella non pubblicata |
| lo stesso, dopo la correzione | `ae65c12` | eseguito: 76 su 76. Il codice Rust è identico a quello di `14a4f4a` |

I collaudi con un nodo (scenario, casi live, T14, T15, T19, T21, T23, T34) sono stati eseguiti nello stesso giorno dalla cartella di lavoro, non dal clone: richiedono Bitcoin Core e, per T21 con il wallet, ord. I comandi sono in `acceptance/README.md`.
