# Consegna: condizioni del mandato e stato di ogni voce

Riferimento: `docs/MANDATE.md` §5. Stati possibili: **eseguito**, **fallito**, **simulato**, **non verificato**, **non rivendicato**.

Aggiornato al 2026-12-20, spec DRAFT 0.11. "Un test superato non equivale a un audit": nessuna voce qui sostituisce una revisione esterna.

## Condizioni di accettazione

| Condizione | Stato | Evidenza |
|---|---|---|
| Scenario completo con tre wallet isolati, saldi 63 / 25 / 12, nessun database privato condiviso | eseguito | `acceptance/results/scenario/`, `research/F-adversary/REVIEW-wave4.md`: 22/22 |
| Lo stesso scenario senza servizi opzionali (senza relayer, pubblicazione in proprio) | eseguito | modalità `self` dello scenario, stessi file |
| Due ricostruzioni indipendenti concordano su radice, nullifier e supply | eseguito | lettore Python di F e `pbit-ledger` di B: digest uguali, 38/38 altezze (REVIEW-wave3 §3) |
| Dopo una riorganizzazione convergono sulla nuova storia | eseguito | reorg di 2 blocchi nello scenario e nei test live (33/33) |
| Un record invalido non altera lo stato | eseguito | casi V1, V7 dello scenario; prova casuale minata da Core e scartata (`research/A-core/REPORT.md` §7) |
| Recupero con il backup dichiarato (12 parole e altezza di nascita) e i blocchi | eseguito | "ripristino di Bob da zero: 25" (`infra/logs/coordinator-scenario-rerun-20261217T1125Z.log`); T23: con nodo pruned fallisce e lo segnala, come dichiarato |
| Privacy ZK: prova reale verificata, rifiutata dopo alterazione | eseguito | test del circuito (25), mutanti di F (5 vincoli su 14 alterati), vettori `vectors/crypto/groth16.json` |
| Riscattabilità in BTC | non rivendicato | nessun percorso di uscita in BTC: impossibile senza operatore con Bitcoin Core v32.1 (`decision.md` §1) |
| Compatibilità con Runes | non rivendicato | ricerca di B su ord e Runes (`research/B-ordinals/REPORT.md`); il prototipo usa un envelope generico, non Runes |

## Materiali richiesti

| Materiale | Stato | Dove |
|---|---|---|
| README con comandi ripetibili da ambiente pulito | eseguito per build e test Rust (vedi in fondo); scenario regtest rieseguito da F | `README.md`, `acceptance/README.md` |
| projects.csv | eseguito | `projects.csv`, più uno per ogni ruolo in `research/*/projects.csv` |
| Fonti e query | eseguito | `research/*/sources.md`, `research/*/queries.md` |
| decision.md | eseguito | `decision.md` |
| Specifica versionata | eseguito | `spec/PBIT-v0.md` (DRAFT 0.11, Δ2–Δ11), `spec/APPENDIX-A-serialization.md` |
| Diagrammi | eseguito | `docs/ARCHITECTURE.md` |
| Modello delle minacce | eseguito | `research/F-adversary/threat-model.md` |
| Codice | eseguito | `crates/`, `acceptance/`, `transport/` |
| Test | eseguito | `cargo test` (140 test unitari), test regtest di A, piano di accettazione di F |
| Log | eseguito | `research/*/logs/`, `acceptance/logs/`, `infra/logs/` |
| Vettori | eseguito | `vectors/`, `transport/vectors/` |
| Misure CSV | eseguito; alcune voci sono modelli e lo dichiarano nella colonna `kind` | `benchmarks/results/` |
| Lista dei rischi residui | eseguito | `research/F-adversary/REVIEW-wave3.md` §5–6, aggiornata in `REVIEW-wave4.md` |
| Pagina in linguaggio semplice | eseguito | `docs/PLAIN-LANGUAGE.md` |

## Misure: misurato o simulato

| Voce | Stato |
|---|---|
| Byte e vsize di record, commit e reveal | eseguito su regtest (E, A) |
| Fee per pagamento a 1–100 sat/vB | simulato: vsize misurata moltiplicata per la tariffa (`kind` in `fees.csv`) |
| Tempo di verifica delle prove | eseguito (D, F) |
| Costo della CPU contro lo spam (T19) | eseguito a macchina libera sul lettore completo (F, REVIEW-wave4): 7,1 µs/vB con un thread per envelope, 7,8–8,4 con 4 thread, contro una soglia di 10 |
| Collegamento degli utenti (privacy) | simulato su dati sintetici (F, simulatore) |
| Correlazione temporale e di rete, insieme di anonimato reale | non verificato |
| Verifica su hardware lento (telefono) | non verificato |

## Rieseguire i comandi documentati

Eseguito il 2026-12-20 alle 14:55 UTC dal coordinatore, su un clone nuovo del repository pubblico (commit `823d2eb`) con una directory di build vuota (macOS arm64, rustc 1.100.1). Log: `infra/logs/coordinator-clean-clone-20261220T1455Z.log`.

| Comando del README | Esito |
|---|---|
| `cargo build --locked --release` | eseguito, nessun errore |
| `cargo test --locked --release -p pbit-core -p pbit-circuit -p pbit-ledger -p pbit-btc -p pbit-relayer --lib` | eseguito: 7 + 25 + 35 + 29 + 14 test superati |
| `cargo test --locked --release -p pbit-wallet --bins` | eseguito: 30 test superati |
| Scenario a tre wallet su regtest (`acceptance/README.md`) | eseguito da F sullo stesso codice (REVIEW-wave4): 22/22 in entrambe le modalità |

Non rieseguito da un clone pulito: i test su regtest di A e lo scenario, perché richiedono Bitcoin Core e ord installati. Sono documentati in `acceptance/README.md` e nei log di A e F.
