# Piano di test eseguibile T01–T36 (spec PBIT-v0 DRAFT 0.2) — F

Origine: `research/F-adversary/acceptance-plan.md` (T01–T29), adattato alla spec 0.2. T30–T36 sono nuovi e coprono le regole Δ2.

## Livelli e legenda

| Livello | Cosa si osserva |
|---|---|
| Core | `testmempoolaccept` (mempool) e inclusione con `generateblock` (consenso) |
| ord | ord 0.29.2 standard |
| Rust | `pbit-ledger` di B |
| Python | `acceptance/reader` di F |

Esiti: **A** = accetta / include; **R** = rifiuta; **I** = ignora; codici del lettore Python come in `reader/ledger.py`.

Nei test live (`run_live.py`, `run_cross.py`) le prove sono **simulate** con una VK di test a trapdoor nota (`tools/fakevk.py`). Esercitano il ledger e snarkjs, ma non dimostrano nulla sul circuito di D. Lo scenario (`scenario/run_scenario.py`) usa invece prove **reali** del circuito di D (setup a una parte, insicuro per costruzione), verificate da F con snarkjs e da B con arkworks.

Stato:
- **eseguito** = test live su regtest F (`tests/run_live.py`, risultati in `results/live/live-results.json`) oppure test unitario (`tests/test_unit.py`);
- **in attesa** = richiede binari non ancora consegnati;
- **non applicabile** = fuori ambito per v0.

## Nota sulla colonna ord

ord 0.29.2 non riconosce l'envelope generico `PBIT` (non contiene il protocol id `ord`). L'esito atteso per ord è quindi **I** in tutti i test, salvo T21 (artefatti G5 inscritti come inscription ord). Non l'ho rieseguito test per test: A lo ha misurato sul caso D3 (`research/A-core/REPORT.md` §7).

## Matrice

| T | Caso | Core atteso | Rust atteso | Python atteso | Osservato (Core / Python) | Id live | Stato |
|---|---|---|---|---|---|---|---|
| T01 | prova alterata | A | R | R: `V2_PROOF_POINT` se il punto non è valido, `V7` se è valido ma sbagliato | A,A / `V2_PROOF_POINT`; A,A / `V7_BATCH_FAILED`; AT1 batch [onesto, A = ∞]: `ACCEPTED`, `V2_PROOF_POINT` | L03a, L03b, L24 | eseguito (Python); Rust concorde sui digest (`run_cross.py`, binario B delle 12:21:03) |
| T02 | autorizzazione errata (v0: firma dell'emittente del MINT) | A | R `V5` | R `V5_MINT_SIG` | A,A / `V5_MINT_SIG` | L13 | eseguito (Python) |
| T03 | radice ignota: `anchor_height` fuori finestra o futura | A | R `V3` | R `V3_ANCHOR_WINDOW` | A,A / `V3_ANCHOR_WINDOW` | L12 | eseguito (Python) |
| T04a | nullifier già speso (replay del record) | A | R `V4` | R `V4_NF_SPENT` | A,A / `V4_NF_SPENT` | L06 | eseguito (Python) |
| T04b | stesso nullifier in due record della stessa tx | A | il primo A, il secondo R senza annullare il primo | `ACCEPTED`, `V4_NF_SPENT` | A,A / come atteso | L07 | eseguito (Python) |
| T04c | `nf_0 = nf_1` | A | R (C13 rende la prova impossibile; V4) | R `V4_NF_EQUAL` | A,A / `V4_NF_EQUAL` | L04 | eseguito (Python) |
| T04d | `nf + r` | A | R `V2` | R `V2_NONCANONICAL` | A,A / `V2_NONCANONICAL` | L05 | eseguito (Python) |
| T04e | due tx dello stesso blocco con lo stesso nullifier | A (il mempool accetta entrambe) | vince la prima nell'ordine del blocco | `ACCEPTED`, `V4_NF_SPENT` | A,A / come atteso | L09 | eseguito (Python) |
| T05 | valore fuori intervallo | A | nessun testimone possibile (C2/C6/C9) | — | — | — | in attesa (prover di D; attacchi A2/A5 già eseguiti sul prototipo, `research/F-adversary/attack-D/`) |
| T06 | asset diverso | A | R: `asset_pub ≠ asset` fa fallire V7 | R `V7` | — | — | in attesa (prova reale) |
| T07a | byte del leaf alterato dopo la firma | **R per consenso** | — | — | misurato da A (`research/A-core/REPORT.md` §3) | — | eseguito da A |
| T07b | ciphertext o output alterati dopo la prova | A | R `V7` | R `V7_BATCH_FAILED` | A,A / `V7_BATCH_FAILED` | L21 | eseguito (Python) |
| T08 | record malformato: coda, kind ignoto, vk ignoto, troncato; payload con coda; push non minimale | A | R / I | `V1_FORMAT`, `V1_UNKNOWN_KIND`, `V1_UNKNOWN_VK`, `V1_FORMAT`; `ENVELOPE_PAYLOAD`; `ENVELOPE` | A,A / come atteso | L17, L17b, L20 | eseguito (Python) |
| T08b | push da 521 B | **R** sia dal mempool sia in blocco | — | — | R,R ("Push value size limit exceeded") | L19 | eseguito (Core) |
| T09a | replay su un'altra rete | A | R (magic diverso in M → V7) | R `V7` | — | — | **non applicabile**: la spec definisce un solo magic, quindi non c'è una seconda rete PBIT |
| T09b | prova legata all'hash di blocco di un altro ramo | A | R `V7` | R `V7_BATCH_FAILED` | A,A / `V7_BATCH_FAILED` | L22 | eseguito (Python) |
| T10 | record copiato in un'altra tx | A | R `V4` | R `V4_NF_SPENT` | come T04a | L06 | eseguito (Python) |
| T11 | reorg di 2 blocchi con stato | segue la catena più lavorata | converge sulla nuova storia | digest del follower = lettore nuovo a ogni altezza; record dei blocchi orfani rimossi; record del nuovo ramo accettato | vero, vero, vero; B segue la reorg dal proprio stato (`rolled_back 2`) con digest uguali a F | L23, cross | eseguito (Python e Rust) |
| T12 | riavvio a metà blocco | — | stato atomico dopo il riavvio | il lettore Python è senza stato persistente: rifà la sincronizzazione da zero (deterministica) | — | — | in attesa (Rust: `save`/`load` di B) |
| T13 | ripristino del beneficiario da zero | — | — | — | Bob cancellato e ripristinato da 12 parole + altezza di nascita: 25 | scenario | eseguito (wallet C, prove reali D) |
| T14 | relayer indisponibile | — | — | idempotente: un solo `ACCEPTED`, duplicati `V4_NF_SPENT` | — | `run_extra ext` (relayer) | **eseguito**: autopubblicazione e ripubblicazione nello stesso blocco ok; il secondo relayer rifiuta (`FeeNoteUnreadable`); il wallet ripubblica un record già minato (URGENT 18) |
| T15 | privacy via fee: autopubblicazione contro relayer | — | — | — | — | `run_extra ext` | **eseguito**: in autopubblicazione la portante è finanziata da chi paga e le pubblicazioni dello stesso utente si collegano via resto; con relayer chi paga non compare |
| T16 | ciphertext illeggibile | A | A (E1: valore bloccato, limite dichiarato) | A | — | — | in attesa (wallet C) |
| T17 | uscita (BURN) senza operatore | A | A se `v_pub_out ≤ S` | `ACCEPTED` | A,A / `ACCEPTED` | L15b | eseguito (Python, prova simulata) |
| T18 | falsificatore con trapdoor | A | A (indistinguibile) | conio accettato; le uscite si fermano a S | 2 TRANSFER arbitrari `ACCEPTED`; BURN = S `ACCEPTED`; BURN oltre S `V5_TURNSTILE` | L16a-c | eseguito (Python). Dimostra FC-FORGE-2/3: il danno massimo è l'intero S |
| T19 | spam di record invalidi | A | tempo per blocco | `V7_BATCH_FAILED` per tutti; 55 s per 100 portanti (Python, non rappresentativo) | B: 4,7–5,3 µs/vB in batch, 28–39 µs/vB con 1 record per portante | `run_t19_t34` | **eseguito**: soglia di 10 µs/vB superata nel caso peggiore, su macchina carica; da ripetere a macchina scarica |
| T20 | manifest o VK nuovi non autorizzati | A | I (§9: nessuna adozione automatica) | I: il lettore carica solo i manifest e le VK passati in configurazione | per costruzione | — | eseguito per costruzione (nessun codice di adozione) |
| T21 | ricostruzione da manifest inscritto | — | — | byte riestratti = file = `/content` di ord; pin ok | wallet e B con l'id reale | `run_extra ext` | **eseguito**; lacuna: parametri e spec non sono raggiungibili dal manifest (URGENT 17) |
| T22 | Runes | — | — | — | — | — | non applicabile in v0 (un solo nuovo asset) |
| T23 | nodo pruned | — | — | `HALT` (codice 3) | B e wallet si fermano con messaggi fuorvianti | `run_extra t23` | **eseguito, fallisce come atteso**: mancano 633 blocchi (159 948 B) dalla nascita |
| T24 | scenario 100 → 37/63 → 12/25 | — | 63, 25, 12 | digest uguali al Rust | 63/25/12 in entrambe le modalità (senza servizi; con relayer di A); digest uguali a ogni altezza | scenario | eseguito |
| T25 | runestone difettoso | — | — | — | — | — | non applicabile in v0 |
| T26 | byte OP_SUCCESS fuori da una push | **R mempool, A in blocco** | I | I (`ENVELOPE: non-push opcode 0x50`) | R,A / come atteso | L18 | eseguito (Core, Python) |
| T27 | mutazione del circuito (range check) | — | la suite di D deve fallire sul mutante | — | — | `cargo test -p pbit-circuit` | **eseguito**: 22/22; mutanti C2/C6/C9, C4, C11, C13, C14 rilevati |
| T28 | emissione non autorizzata | A | R | R `V5_MINT_SIG` | come T02 | L13 | eseguito (Python) |
| T29 | record a valore zero | — | C14: nessuna prova possibile | — | — | — | in attesa (prover di D) |
| T30 | V-1, tx portante sotto 1 sat/vB | A (0,5 sat/vB ≥ minrelay 0,1) | I per tutti i record | `V-1_FEE_FLOOR` | A,A / come atteso | L10 | eseguito (Python) |
| T31 | batch tutto o niente nella tx portante | A | una prova invalida annulla tutti i record della tx | `V7_BATCH_FAILED_BY_OTHER`, `V7_BATCH_FAILED` | A,A / come atteso | L08 | eseguito (Python) |
| T32 | ogni byte di M lega la prova | A | R `V7` | R | livello hash: 379/379 byte di M (TRANSFER, memo vuoto) cambiano `ext_hash` (test unitario); live: L21, L22 | L21, L22 | eseguito (Python) |
| T33 | `expiry_height` superata | A | R | `V3_EXPIRED` | A,A / come atteso | L11 | eseguito (Python) |
| T34 | finestra dell'anchor (W = 2016) | A | R | età 2016 `ACCEPTED`, 2017 `V3_ANCHOR_WINDOW` | B concorda (2023 altezze) | L12, `run_t19_t34` | **eseguito** |
| T35 | supply cap e turnstile | A | R | `V5_SUPPLY_CAP`; `V5_TURNSTILE` | A,A / come atteso | L14, L15a | eseguito (Python) |
| T36 | due lettori concordano a ogni altezza, reorg inclusa | — | digest uguali | digest uguali | Python (snarkjs) e Rust (arkworks) uguali su 34 altezze della catena di test (tutti i casi L01–L24 più reorg con stato) e su 17–19 altezze per corsa dello scenario con prove reali | L23, cross, scenario | eseguito |

Prova sufficiente per ogni test: hex della tx (`results/live/live-results.json` contiene esiti, block hash e reveal), log del lettore (`results/live/reader-log.jsonl`) e digest per altezza (`results/live/digests-*.txt`).


## Fase 11 (2026-12-20, spec 0.10, codice `e51aaeb`)

Rieseguiti tutti: T14, T15, T19, T21, T23, T27, T34 eseguiti; T09a non applicabile. Esiti e difetti in `acceptance/README.md` (Stato) e in `research/F-adversary/REVIEW-wave3.md`. Nuovi casi:
- L25 (input P2WSH);
- L26–L28 (batch per envelope);
- `cancel` (`results/extra/ext-self/cancel.json`);
- `accept_unpaid` (`ext-relayer/t14.json` caso h);
- PK sovvertita (`run_extra pkevil`);
- manifest limite (`tests/manifest_probe.py`).

## Verifica finale della wave 4 (2026-12-20, spec 0.11, codice `083c1c3`)

Rieseguiti: unitari, live, `run_cross`, scenario, `ext` (T14, T15, T21, budget unpaid), PK sovvertita (varianti a e c), manifest limite (25 casi), T19 su `pbit-ledger` completo con default e `--threads 1/2/4`. Esiti in `acceptance/README.md` e in `research/F-adversary/REVIEW-wave4.md`.
