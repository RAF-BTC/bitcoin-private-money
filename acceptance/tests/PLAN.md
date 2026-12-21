# Piano di test eseguibile T01–T36 (spec PBIT-v0 DRAFT 0.13, Halo 2) — F

Origine: `research/F-adversary/acceptance-plan.md` (T01–T29); T30–T36 coprono le regole Δ2. Questa versione sostituisce quella delle ondate Groth16, che resta nella cronologia (ultimo commit con Groth16: `109bc65`).

## Livelli e legenda

| Livello | Cosa si osserva |
|---|---|
| Core | `testmempoolaccept` (mempool) e inclusione con `generateblock` (consenso), Bitcoin Core 32.1 |
| Rust | `pbit-ledger` di B |
| Python | `acceptance/reader` di F |

Esiti: **A** = accetta / include; **R** = rifiuta; **I** = ignora. I codici sono quelli di `reader/ledger.py`.

Le prove dei casi L sono **vere**: le costruisce il wallet di test (`tools/wallet.py`) con il prover di D (`tools/f-circuit`), e il lettore le verifica con il proprio verificatore Python. Un record "con prova di un altro enunciato" porta una prova valida di D (`vectors/halo2/proofs.json`, `tx1_valid`): supera tutti i controlli economici e fallisce V7 solo all'equazione finale.

Stato:
- **eseguito** = casi L su regtest (`tests/run_live.py`, `results/live/live-results.json`) e in memoria (`tests/test_ledger.py`), oppure test unitario;
- **preliminare** = eseguito contro una copia del ledger di B ancora in lavorazione: va ripetuto sul codice consegnato;
- **in attesa** = richiede `pbit` (C) o `pbit-relayer` (A);
- **non applicabile** = fuori ambito per v0, o superato dal passaggio a Halo 2.

## Matrice

| T | Caso | Core | Python atteso e osservato | Id | Stato |
|---|---|---|---|---|---|
| T01 | prova alterata; prova valida di un altro record; primo punto all'infinito | A | `V7_PROOF_INVALID`; con un record onesto nello stesso envelope: `V7_ENVELOPE_VOID`, `V7_PROOF_INVALID` (la prova è opaca fino a V7, Δ12) | L03a, L03b, L24 | eseguito |
| T02 | firma dell'emittente errata | A | `V5_MINT_SIG` | L13 | eseguito |
| T03 | `anchor_height` = altezza di inclusione | A | `V3_ANCHOR_WINDOW` | L12 | eseguito |
| T04a | nullifier già speso (replay) | A | `V4_NF_SPENT` | L06 | eseguito |
| T04b | stesso nullifier in due record dello stesso envelope, o in due envelope della stessa tx | A | `ACCEPTED`, `V4_NF_SPENT` | L07, L27 | eseguito |
| T04c | `nf_0 = nf_1` | A | `V4_NF_EQUAL`; il prover rifiuta il testimone (C13) | L04, L31 | eseguito |
| T04d | `nf + p` | A | `V2_NONCANONICAL` | L05 | eseguito |
| T04e | due tx dello stesso blocco con lo stesso nullifier | A | `ACCEPTED`, `V4_NF_SPENT` | L09 | eseguito |
| T05 | valore creato dal nulla | A | il prover rifiuta (C10); lo stesso enunciato con la prova di un record onesto: `V7_PROOF_INVALID` | L31, L32 | eseguito; la solidità del circuito è materia di T27 |
| T06 | asset diverso | A | MINT provato per l'asset di un altro manifest: `V7_PROOF_INVALID` | L30 | eseguito |
| T07a | byte del leaf alterato dopo la firma | R per consenso | — | — | eseguito da A (`research/A-core/REPORT.md` §3) |
| T07b | ciphertext alterato dopo la prova | A | `V7_PROOF_INVALID` | L21 | eseguito |
| T07 | input P2WSH con template; input taproot con annex | R mempool, A in blocco | mai letti: nessun esito | L25, L25b | eseguito |
| T08 | byte in coda, kind ignoto, vk_index ignoto, troncato; payload con coda; push non minimale; record 0x00 | A | `V1_FORMAT`, `V1_UNKNOWN_KIND`, `V1_UNKNOWN_VK`, `V1_FORMAT`; `ENVELOPE_PAYLOAD`; `ENVELOPE`; `V1_UNKNOWN_VERSION` ×2 con il record valido accanto `ACCEPTED` | L17, L17b, L20, L17c | eseguito |
| T08b | push da 521 B | R mempool, R in blocco | — | L19 | eseguito (solo su nodo) |
| T09a | replay su un'altra rete | — | — | — | non applicabile: un solo magic |
| T09b | prova legata all'hash di blocco di un altro ramo; anchor spostato su un blocco con la stessa radice | A | `V7_PROOF_INVALID` | L22, L21d | eseguito |
| T10 | record copiato in un'altra tx | A | `V4_NF_SPENT` | L06 | eseguito |
| T11 | reorg di 2 blocchi con stato | segue la catena | follower = lettore nuovo a ogni altezza; record orfani rimossi; record del nuovo ramo accettato | L23, `run_cross` | eseguito (Python); preliminare (Rust: `rolled_back 2`, digest uguali) |
| T12 | riavvio a metà blocco | — | il lettore Python non ha stato persistente | — | in attesa (Rust) |
| T13 | ripristino del beneficiario da zero | — | — | scenario | in attesa |
| T14 | relayer indisponibile | — | un solo `ACCEPTED`, duplicati `V4_NF_SPENT` | `run_extra ext` | in attesa |
| T15 | privacy via fee | — | — | `run_extra ext` | in attesa |
| T16 | ciphertext illeggibile | A | A (limite dichiarato, E1) | — | in attesa (wallet C) |
| T17 | uscita (BURN) senza operatore | A | `ACCEPTED` con prova vera | L15b | eseguito |
| T18 | falsificatore con trapdoor | — | — | — | non applicabile: Halo 2 non ha setup. Al suo posto L32: senza testimone nessuna prova |
| T19 | spam di record invalidi | A | `V7_PROOF_INVALID`; 0,21 s per record (non rappresentativo) | `t19_cpubench`, `run_t19_t34`, `t19_worstcase` | preliminare, a macchina carica: da ripetere a macchina libera |
| T20 | manifest o VK nuovi non autorizzati | — | il lettore usa solo il manifest dato in configurazione, fissato dal suo SHA256 | — | eseguito per costruzione |
| T21 | ricostruzione dal solo id del manifest | — | 5 artefatti, pin tutti ok; 9 manifest o pin sbagliati rifiutati; chiave rigenerata dall'archivio del sorgente = `vk_sha256` | `run_t21`, `run_extra deploy` | eseguito |
| T22, T25 | Runes | — | — | — | non applicabile in v0 |
| T23 | nodo pruned | — | `HALT`, codice 3 | `run_extra t23`; in memoria: `test_ledger.TestHalt` | in attesa (CLI); eseguito in memoria |
| T24 | scenario 100 → 37/63 → 12/25 | — | digest uguali al Rust | scenario | in attesa. Il verificatore accetta le tre prove di D per questo scenario (`test_vectors`) |
| T26 | byte OP_SUCCESS fuori da una push | R mempool, A in blocco | I (`ENVELOPE: non-push opcode 0x50`) | L18 | eseguito |
| T27 | mutazione del circuito | — | — | suite di D | revisione in corso (`acceptance/review-wave5/`) |
| T28 | emissione non autorizzata; firma sull'intervallo del record 0x00 | A | `V5_MINT_SIG` | L13, L13b | eseguito |
| T29 | record a valore zero | — | il prover rifiuta (C14) | L31 | eseguito |
| T30 | tx portante sotto 1 sat/vB | A | `V-1_FEE_FLOOR`; lo stesso record a 1 sat/vB: `ACCEPTED` | L10, L10b | eseguito |
| T31 | tutto o niente per envelope | A | `V7_ENVELOPE_VOID`, `V7_PROOF_INVALID` nei due ordini; l'altro envelope della stessa tx resta `ACCEPTED` | L08, L08b, L26, L28 | eseguito |
| T32 | ogni byte di M lega la prova | A | 379/379 byte di M cambiano `ext_hash` (unitario); ciphertext, memo, `expiry_height`, anchor: `V7_PROOF_INVALID` | L21, L21b, L21c, L21d | eseguito |
| T33 | `expiry_height` | A | inclusione a `expiry + 1`: `V3_EXPIRED`; a `expiry`: `ACCEPTED` | L11, L11b | eseguito |
| T34 | finestra dell'anchor (W = 2016) | A | età 2016 `ACCEPTED`, 2017 `V3_ANCHOR_WINDOW` | `run_t19_t34` | preliminare (B concorde su 2.024 altezze) |
| T35 | supply cap e turnstile | A | `V5_SUPPLY_CAP`; BURN oltre S `V5_TURNSTILE`; BURN = S `ACCEPTED`; con S = 0 `V5_TURNSTILE` | L14, L15a, L15b, L16b, L16c | eseguito |
| T36 | due lettori concordi a ogni altezza | — | digest uguali | `run_cross`, scenario | preliminare: 2.081 altezze, 19 record accettati, 346 rifiutati, 0 differenze |

Casi nuovi della bozza 0.13, senza numero T:

| Regola | Caso | Id | Stato |
|---|---|---|---|
| Δ12, §6.2 | record 0x00 ignorato, nei due layout | L17c, `test_unit` | eseguito |
| Δ12, §6.5 | firma del MINT su `record[0..4703]` | L13b, `test_unit` | eseguito |
| Δ13, V7 | esattamente 10 input pubblici | `test_vectors.TestHalo2` | eseguito |
| Δ13, §8.2 | nessun limite sui record di un envelope: 101 record, uno valido e 100 copie | L29 | eseguito |
| Δ13, §9 | forma del manifest: 7 casi validi al limite, 54 da rifiutare | `test_unit`, `manifest_probe` | eseguito (Python); preliminare (Rust: 61 su 61 concordi) |
| §8.5.1 | primo MINT con anchor un blocco prima dell'attivazione | L01 | eseguito |
| §8.5.7 | prevout mancante, o blocco dell'anchor non registrato: arresto senza cambiare lo stato | `test_ledger.TestHalt` | eseguito |

## Cosa resta da eseguire

L'elenco con i comandi è in `acceptance/README.md`, sezione "Con i binari Rust".
