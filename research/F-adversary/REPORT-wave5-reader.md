<!-- Trascritto dal coordinatore il 2026-12-21 dal messaggio finale di F (lettore Python): l'harness non lascia scrivere i rapporti agli agenti. Testo non modificato, salvo gli orari locali tolti. -->

# REPORT

## Rapporto di F, quinta ondata, fase 3 preparata: lettore Python sulla spec DRAFT 0.13

Data: 2026-12-21. Spec: `spec/PBIT-v0.md` DRAFT 0.13 (SHA256 `da8be727…ca8b`). Ambiente: Apple M4, 10 core, Python 3.9.6, Bitcoin Core 32.1.0, ord 0.29.2. Etichette: [REPL] eseguito qui, [CODE] letto nel codice, [INF] dedotto.

### 0. Esito in breve

- Il lettore parla solo la spec 0.13: campo di Pallas, `H_tag` a spugna, record 0x01, manifest con `source_*`, V7 con il verificatore Python. Nessun codice Groth16 resta [REPL].
- Test senza nodo: 76 su 76. Casi L01–L32 con prove Halo 2 vere: 45 su 45 in memoria e 46 su 46 su regtest [REPL].
- T21 eseguito dal solo id del manifest: 17 su 17, compresa la chiave rigenerata dall'archivio del sorgente letto dalla catena [REPL].
- Confronto con il ledger di B: digest uguali a ogni altezza, ma su copie del suo albero di lavoro non ancora consegnato. Vale come prova preliminare [REPL].
- Nessun difetto bloccante. Sette voci nuove per `URGENT.md`, da 32 a 38.
- Non eseguiti: scenario a tre wallet, T14, T15, T23. Mancano `pbit` e `pbit-relayer`.

### 1. Cosa fa ora il lettore

| Parte | Regola della spec | File |
|---|---|---|
| Campo F, codifica canonica senza riduzione | §1 | `field.py`, `pasta.py` |
| `H_tag` a spugna P128Pow5T3, costanti rigenerate con il Grain LFSR | §2.1, §8.5.8 | `poseidon_pallas.py`, `grain.py` |
| Record 0x01, prova a 471..4695, lunghezze esatte, 0x00 ignorato | §6.2, V1, V2 | `record.py` |
| M ed `ext_hash` con `vk_id` = SHA256 del testo | §6.3 | `record.py` |
| Firma del MINT su `record[0..4703]` | §6.5 | `record.py` |
| Envelope, filtro degli input, payload senza limite di record | §7.1, §8.2 | `record.py` |
| V-1, V0–V8, stato per envelope, tutto o niente per envelope | §8.2 | `ledger.py` |
| V7 con esattamente 10 input, prova di 4.224 B | V7 | `verifier.py`, `halo2_verifier.py` |
| Manifest: forma canonica, campi esatti, una voce `vks` con `index` 0, `system`, parametri v0 | §9 | `manifest.py` |
| Pin all'avvio e artefatti dalla catena | §9, T21 | `ledger.py` (`Config`), `bootstrap.py`, `ordenv.py` |
| Digest, riga `<altezza> <digest>`, arresto sui dati mancanti, reorg | §8.3, §8.4, §8.5.5, §8.5.7 | `ledger.py`, `main.py` |

Scelte che la spec lascia al lettore:
- V1 controlla la versione prima della lunghezza. Un record 0x00 di 664 B risulta "versione ignota", non "troncato"; in entrambi i casi è ignorato [CODE].
- La verifica di un envelope si ferma alla prima prova invalida. Il verdetto è lo stesso di §8.2 regola 3, perché l'envelope è comunque nullo [CODE]. Il ledger di B fa lo stesso: 100 record invalidi in un envelope gli costano 0,04 s [REPL].
- `verifier.py` rifiuta una chiave che ha l'hash giusto ma non la forma di §5 (k = 11, 9 colonne advice, 22 fisse, 1 istanza, un lookup, grado 6). La chiave a una corsia è rifiutata anche se il manifest la fissa [REPL].
- Se manca l'hash del blocco dell'anchor, il lettore si ferma e ripristina lo stato del blocco. Non tratta il record come invalido [REPL `test_ledger.TestHalt`].
- `main.py` controlla che ogni blocco letto abbia come padre l'ultimo applicato. Se la catena cambia durante la lettura ricomincia dal punto di biforcazione [CODE].

Indipendenza: non ho letto `record.rs`, `manifest.rs`, `poseidon.rs` né `pbit-ledger/src/lib.rs`. Del codice Rust ho letto solo le firme di `pbit-circuit` e `pbit-core` usate dallo strumento di test (`prove`, `vk_pinned_text`, `MerklePath`, `fr_from_le_canonical`) e gli argomenti di `pbit-ledger` in `main.rs`, per l'harness [CODE].

### 2. T21 e la chiave di verifica: cosa prova e cosa no

Il lettore non ha il codice del circuito. Parte dall'id del manifest e dal suo SHA256 e legge dalla catena cinque artefatti: manifest (1.057 B), testo della chiave (55.992 B), parametri Poseidon (17.244 B), spec (37.103 B), archivio del sorgente (62.924 B). Ognuno è confrontato con il suo pin [REPL].

Cosa prova:
- gli artefatti sono quelli che il manifest nomina, byte per byte;
- la chiave usata in V7 e il `vk_id` dentro M sono quelli del manifest;
- le costanti Poseidon del file sono uguali a quelle che il lettore rigenera da sé.

Cosa non prova:
- che la chiave codifichi R_transfer. Ho iscritto un manifest che fissa la chiave del circuito senza controllo di intervallo sugli output (mutante C6): il lettore parte senza obiezioni [REPL `run_t21`]. È il limite di URGENT 30, invariato.

Cosa lo prova: rigenerare la chiave dal sorgente. `run_t21 --rebuild-vk` scompatta l'archivio letto dalla catena, lo compila e ricava `7bea8ccc…37dd`, uguale al pin del manifest onesto e diverso da quello del manifest con la chiave sbagliata. Tempo: 30 s [REPL]. Questo passo usa `cargo` e le dipendenze già nella cache locale: non è un controllo fatto dalla sola catena (voce 32).

Altri esiti di T21 [REPL]:
- nove manifest o pin sbagliati rifiutati: pin errato, id di un'altra inscription, id inesistente, `vk_sha256` diverso, `vk_inscription` che punta ai parametri, `source_sha256` diverso, `spec_inscription` che punta all'archivio, testo non canonico, forma 0.12;
- un server ord 0.29.2 restituisce gli stessi byte per ogni id;
- il wallet di ord iscrive testo della chiave, parametri, spec e manifest, ma rifiuta l'archivio `.xz` (voce 33). L'archivio l'ho iscritto con un envelope scritto dall'harness.

### 3. Test

Tutti [REPL], comandi nella sezione 1 del messaggio.

| Suite | Test | Cosa copre |
|---|---:|---|
| `test_unit` | 22 | record (dimensioni, offset, 0x00, intervallo di firma), M, 10 input, envelope, manifest (7 validi al limite, 54 rifiutati), pin all'avvio, Merkle, BIP340, BIP341 |
| `test_vectors` | 17 | vettori di D, B e A; i 26 casi Halo 2 attraverso `verifier.Verifier` |
| `test_halo2` | 29 | fase 1, invariato |
| `test_ledger` | 8 | L01–L32 in memoria, digest ricalcolato dai blocchi a ogni altezza, formato delle righe, undo, arresto |

Regole nuove e dove sono provate:

| Regola | Prova |
|---|---|
| Record 0x00 ignorato, nei due layout | `test_unit`; L17c: i due record ignorati, quello valido accanto accettato |
| Firma del MINT su `[0..4703]` | `test_unit` (15 byte dentro, 5 fuori); L13b: firma sull'intervallo vecchio rifiutata |
| Esattamente 10 input | `test_vectors`: con un undicesimo input a 0 la chiave accetta, il lettore no; 9 input rifiutati |
| Forma del manifest | `test_unit`, 61 casi |
| Tutto o niente per envelope | L08, L08b, L26, L28 |
| Nessun limite sui record di un envelope | L29: 101 record, uno accettato e 100 `V4_NF_SPENT` |
| Prova opaca fino a V7 | L24: un punto all'infinito annulla l'envelope |

Le prove dei casi L sono vere. Il wallet di test (`tools/wallet.py`, scritto dalla spec) calcola chiavi, note, cammini Merkle e testimoni; `tools/f-circuit` chiama il prover di D; il lettore verifica con il proprio codice. È la prima volta che la catena record → M → `ext_hash` → prova è provata per intero: i vettori di B hanno prove di riempimento e quelli di D un `ext_hash` di prova [CODE].

Su regtest Bitcoin Core si comporta come atteso [REPL]:
- L18 (byte OP_SUCCESS): rifiutata dal mempool, minata;
- L19 (push da 521 B): rifiutata anche in blocco;
- L29 (474 kB): fuori standard per dimensione, minata;
- L25 e L25b (P2WSH, annex): fuori standard, minate, mai lette.

Il prover di D rifiuta quattro testimoni fuori dalla relazione: valore creato (C10), record a valore zero (C14), stessa nota due volte (C13), nota fuori dall'albero (C4) [REPL L31]. È il suo controllo nativo, non una prova di solidità: quella spetta a T27.

### 4. Harness preparato

| File | Cosa è cambiato | Eseguito? |
|---|---|---|
| `tests/run_live.py` | prove vere al posto delle prove simulate; due catene (nodo, memoria) | sì |
| `tests/run_cross.py`, `manifest_probe.py` | niente `--vk`; stato di B in directory temporanea | sì, su copia di B |
| `tests/run_t19_t34.py`, `t19_worstcase.py`, `t19_breakdown.py` | record di spam con prova valida di un altro enunciato; 700 record per blocco invece di 1.000 | sì, su copia di B |
| `tests/t19_cpubench.py` | misura `pbit_circuit::verify` con `f-circuit bench` | sì |
| `scenario/run_scenario.py` | deployment senza chiavi su file; manifest 0.13; un solo lettore Python per corsa | no |
| `scenario/run_extra.py` | T21 con cinque artefatti; modalità `deploy` nuova; `pkevil` tolto | solo `deploy` |

Tutti gli script prendono `--rpcport` e `--datadir` (o `F_DATADIR`). Nodi, wallet e stati stanno in directory temporanee fuori dal repository.

Il blocco di spam è sceso a 700 record perché 1.000 record da 4.696 B non entrano in un blocco [INF dai 1.262 vB per record misurati].

### 5. Prove preliminari con il ledger di B

Binario compilato da me dall'albero di lavoro di B, senza toccarlo (`--locked`, target esterno). Due copie, entrambe del 21-12. Tutto [REPL].

| Prova | Esito |
|---|---|
| Digest F contro B | 0 differenze su 67 altezze (seconda copia) e su 2.081 altezze (prima copia) |
| Reorg di 2 blocchi | B torna indietro di 2 dal proprio stato; digest uguali |
| 61 manifest limite | B e F concordi, e conformi a §9 |
| T34 | età 2016 accettata, 2017 rifiutata; 2.024 altezze uguali |
| T19, un record per envelope, 700 record | 5,79 µs/vB con `--threads 1`; 6,59 di default; 7,00 con 4 thread |
| T19, 100 record per envelope | 0,21–0,53 µs/vB |

Carico medio durante T19: 3,5–4,6. La soglia è rispettata, ma la misura ufficiale va rifatta a macchina libera sul codice consegnato.

### 6. Velocità del lettore Python

Una verifica costa 0,214 s a macchina libera (mediana di 15) e 0,40–0,45 s con carico medio sopra 13 [REPL].

| Corsa | Verifiche | Tempo |
|---|---:|---|
| Casi L01–L32 | 99 (57 valide) | 23 s in memoria, 33 s su nodo [REPL] |
| Una sincronizzazione della catena dei casi L | 29 | 6 s [INF] |
| `run_cross` | circa 100 | 25 s [REPL] |
| T19 con 100 portanti da un record | 100 | 22 s [REPL] |
| T19 con 100 record in un envelope | 1 | 0,3 s [REPL] |
| T34 | 2, più 2.015 blocchi vuoti | pochi secondi [REPL] |
| Scenario, per modalità | circa 10 | 2–3 s [INF] |
| `run_extra ext`, modalità relayer | fino a 60 | 13 s [INF] |
| Catena di 2.143 altezze con 945 verifiche | 945 | 3 min 53 s, a macchina carica [REPL] |
| Blocco pieno, 842 record | 842 | circa 3 minuti [INF] |

Non serve cambiare nulla per l'accettazione. Due modifiche già fatte: l'arresto alla prima prova invalida di un envelope, e un solo lettore per corsa negli script di scenario. Prima ogni passo risincronizzava da zero: `run_extra` avrebbe fatto circa 500 verifiche [INF].

Il lettore Python non vale per T19: quel criterio misura il ledger Rust.

### 7. Limiti

1. Un solo autore per lettore, wallet di test e catena in memoria. Due lettori concordi mostrano determinismo, non correttezza.
2. Il confronto con B è su codice non consegnato.
3. `run_scenario.py` e le modalità `ext` e `t23` di `run_extra.py` sono adattati ma mai eseguiti. Gli argomenti di `pbit` e `pbit-relayer` sono ipotesi (sezione 4 del messaggio).
4. Il deposito `vectors/ledger/proofs.json` vale finché non cambiano i casi, il wallet di test o la catena in memoria. Se cambiano serve `f-circuit` per rigenerarlo; `test_ledger` lo segnala.
5. Il test differenziale su 2.251 prove usa prove del prototipo di D2. La chiave di produzione ha lo stesso `vk_id`, quindi il test vale per quella chiave [INF]. L'involucro `pbit_circuit::verify` è coperto dai 26 vettori di D e dal confronto con B.
6. Indirizzi e cifratura (`vectors/wallet`) non sono coperti: sono materia del wallet.
7. Restano nel repository file di esito e di log delle ondate Groth16.

---

# Allegato: messaggio di consegna

The Python reader now implements spec DRAFT 0.13 end to end and passes every test that can run today. The cross-reader comparison against B's ledger also passes, but only on snapshots of B's uncommitted working tree, so it is preliminary. The three-wallet scenario, T14, T15 and T23 were not run: they need `pbit` and `pbit-relayer`.

## 1. Commands and results (rerun from a clean state, 2026-12-21, load average 2–6)

Clean state means: my node stopped, `acceptance/reader/.cache` and every `__pycache__` of mine deleted, `f-circuit` cleaned and rebuilt, and a new regtest node in a new temporary directory outside the repository.

No node, no Rust binary:

| Command | Result |
|---|---|
| `python3 -I acceptance/tests/run_offline.py --full` | 76 tests, 0 failures, 0 errors, 0 skipped: `test_unit` 22, `test_vectors` 17, `test_halo2` 29, `test_ledger` 8. `regen_params_pallas` exit 0. `run_halo2` exit 0: 2,251 mutated proofs, 2,227 verdicts equal to Rust, 24 differences, all trailing bytes (Rust accepts, spec and reader refuse). Wall time 2 min 02 s |
| `python3 -I acceptance/tests/run_offline.py` | the same 76 tests without the differential run, about 67 s on one core |
| `python3 -m acceptance.tests.run_live --offline` | 45 / 45 cases in 23.3 s; 0 proofs made, all 35 proofs and 4 prover refusals read from `acceptance/vectors/ledger/proofs.json` |

Helper tool:

| Command | Result |
|---|---|
| `(cd acceptance/tools/f-circuit && CARGO_TARGET_DIR=../target cargo build --release --offline)` | builds in 5 s after `cargo clean -p f-circuit -p pbit-circuit -p pbit-core` |
| `acceptance/tools/target/release/f-circuit vk <dir>` | writes a text byte-identical to `vectors/halo2/vk-pinned.txt`; prints `7bea8ccc…37dd` |

Regtest node (Bitcoin Core 32.1.0), no PBIT binary:

```sh
export F_DATADIR=<temporary dir>/regtest-F
RPCPORT=18506 P2PPORT=18516 DATADIR=$F_DATADIR infra/regtest.sh start F
bitcoin-cli -regtest -datadir=$F_DATADIR -rpcport=18506 createwallet f
bitcoin-cli -regtest -datadir=$F_DATADIR -rpcport=18506 -rpcwallet=f -generate 110
```

| Command | Result |
|---|---|
| `python3 -m acceptance.tests.run_live --rpcport 18506` | 46 / 46 in 32.8 s, with real Halo 2 proofs |
| `python3 -m acceptance.tests.run_t21 --rpcport 18506 --rebuild-vk --ord-url http://127.0.0.1:18526` | 17 / 17 |
| `python3 -m acceptance.scenario.run_extra deploy --workdir <tmp>` | 7 / 7 (ord 0.29.2 wallet, own node on 18536) |
| `python3 -m acceptance.tests.t19_cpubench --reps 5` | 7.03–7.11 ms of CPU per rejected proof, 5.47–6.02 µs/vB, at load 2.7–3.6 |
| `python3 -I acceptance/run_reader.py sync … --manifest … --vk … --params …` | run the night before, not repeated: 2,143 heights in 3 min 53 s; digests equal to those of `run_live` at all 49 common heights |

Preliminary, against a snapshot of B's uncommitted working tree (`crates/pbit-ledger/src/lib.rs`, second snapshot of 21-12). I built it with `cargo build --release --offline --locked -p pbit-ledger` into a scratch target directory; binary SHA256 `e47cf65a…910b`. Load average was 3.5–6.8.

| Command (`PBIT_BIN_DIR=<scratch>/release`, `--rpcport 18506 --tag=-b-snapshot`) | Result |
|---|---|
| `python3 -m acceptance.tests.run_cross` | 67 heights, 17 records accepted, 154 refused, 0 digest differences; B rolled back 2 blocks on the reorg |
| `python3 -m acceptance.tests.manifest_probe` | 61 / 61: B, the reader and spec §9 agree (7 accepted, 54 refused) |
| `python3 -m acceptance.tests.run_t19_t34 --n 100 --reps 5` | T34 passes: age 2016 accepted, 2017 refused, 2,024 heights equal. T19: 6.84 µs/vB for 100 one-record carriers, 0.34 µs/vB for one envelope of 100 |
| `python3 -m acceptance.tests.t19_worstcase` | 700 records, one per envelope: 5.79 µs/vB (`--threads 1`), 5.91 (2), 7.00 (4), 6.59 (default). 100 records per envelope: 0.21–0.53 |
| `python3 -m acceptance.tests.t19_breakdown` | V7 costs 7.0 ms per carrier; V1, V2, V3 and framing cost 0.2 ms or less |

The night before, on the first snapshot (SHA256 `2a41911e…7885`), `run_cross` covered 2,081 heights with 19 accepted and 346 refused records and 0 differences.

## 2. Spec ambiguities and vector disagreements

Vectors against spec:
- **`vectors/records/manifest_example.json`** had the DRAFT 0.12 shape (no `source_inscription`, no `source_sha256`) when I started on 20-12, and my reader refused it. B regenerated it on 21-12 and the reader now accepts it.
- **No other disagreement.** The reader agrees with every vector in `vectors/crypto`, `vectors/records`, `vectors/halo2` (26 cases) and `transport/vectors`.

Spec (items with a number are new URGENT entries, full text at the end):
- **§9 source archive (32).** The minimal archive does not build from its own root, and the spec does not say how to derive the key.
- **§7.3 content types (33).** The ord 0.29.2 wallet cannot produce them.
- **§9 "its own Poseidon parameter export" (34).** An independent implementation cannot reproduce that file byte for byte.
- **§5 dummy inputs (35).** No rule for their randomness, yet their nullifiers enter the set.
- **§8.2 spam threshold (36).** It holds only on a free machine.
- **§9 manifest details (37).** Hex case, range of `activation_height`, integers above 2^53 under JCS.
- **§8.2 V2/V7 (38).** A malformed proof now voids the whole envelope.
- **§9 "finds on Bitcoin".** A reader holding only an inscription id needs a transaction index (`-txindex`) or a scan; the spec does not say which.
- **§8.4.** The digest is undefined below activation; the reader prints from `activation_height` on.
- **§8.2 rule 2.** The staged state used by V5 inside an envelope includes earlier records whose proofs are not yet checked. I followed the text as written.

## 3. Removed

- **Reader:** `bls.py`, `poseidon.py` (BLS), `regen_params.py`, `snarkjs_verify.cjs`, the snarkjs bridge in `verifier.py`, and the options `--nf-sort`, `--digest-version` and `--vk index=path`.
- **Parameters and fixtures:** `acceptance/params/poseidon-bls12-381-v0.F.json`, `results/poseidon-regen-report.json`, the two `logs/D-poseidon-*.from-pbit-core.json`, and `results/live/manifest.json`.
- **Tools:** `fakevk.py` (trapdoor key), `tools/ordenv.py` (shim), and the Rust tools `f-deploy`, `f-spam-bench`, `f-attack-w3` and `d-poseidon-export`.
- **Harness:** the `pkevil` mode of `run_extra.py` (there is no proving key any more) and the trapdoor cases L16a–c.
- **Untracked leftovers:** two `vk-test-trapdoor.bin`, `vk-f-deploy-seed46.bin`, one `b.state`.

Kept: `grain.py`, now defaulting to the Pallas field, with `mds_reference` used by the regeneration report.

Not removed: older result and log files of the Groth16 waves, and the git-ignored build copies `tools/ws07…ws11` and `tools/target-ws*`. They are history or local only; your call.

## 4. What remains to run, with commands

Build first:
```sh
cargo build --release --offline          # target/release/{pbit-ledger,pbit,pbit-relayer}
(cd acceptance/tools/f-circuit && CARGO_TARGET_DIR=../target cargo build --release --offline)
```

Once `pbit-ledger` is delivered (node F as in section 1; `PBIT_BIN_DIR` defaults to `target/release`):
```sh
python3 -m acceptance.tests.run_live --rpcport 18506
python3 -m acceptance.tests.run_cross --rpcport 18506             # T36, T11
python3 -m acceptance.tests.manifest_probe --rpcport 18506        # 61 manifests
python3 -m acceptance.tests.run_t19_t34 --rpcport 18506 --n 100 --reps 5   # T19, T34
python3 -m acceptance.tests.t19_worstcase --rpcport 18506         # T19, free machine only
python3 -m acceptance.tests.t19_breakdown --rpcport 18506
python3 -m acceptance.tests.t19_cpubench --reps 5                 # free machine only
```

Once `pbit` and `pbit-relayer` are delivered (each run starts and stops its own node):
```sh
python3 -m acceptance.scenario.run_scenario --mode both --rpcport 18536 --p2pport 18546   # T24, T13
python3 -m acceptance.scenario.run_extra ext --mode both      # T21, T14, T15
python3 -m acceptance.scenario.run_extra t23                  # pruned node
```

Check before running, because I adapted these scripts without the binaries:
- `pbit-ledger sync` takes `--rpc-url --cookie --state --manifest-sha256 [--manifest --manifest-id] [--threads] [--verbose]` and no `--vk`; `digest --state --all` prints `<height> <digest>`. This matches B's working tree today.
- `pbit init --deployment FILE`: I assume the file holds `network, manifest_path, manifest_id (72 hex), manifest_sha256, rpc_url, cookie_file, core_wallet, feerate_sat_vb` and no key paths.
- `pbit-relayer init`: I assume `--manifest --manifest-id --manifest-sha256 --min-fee [--accept-unpaid]` and no `--vk`.
- The other subcommands are assumed unchanged from wave 4.

T27 (the mutation suite) belongs to the other agent of my role.

## 5. Files

**Created**
- `acceptance/run_reader.py`
- `acceptance/reader/manifest.py`
- `acceptance/tests/`: `test_ledger.py`, `run_offline.py`, `run_t21.py`, `manifest_cases.py`
- `acceptance/tools/`: `wallet.py`, `chain.py`, `f-circuit/{Cargo.toml,Cargo.lock,src/main.rs}`
- `acceptance/vectors/ledger/proofs.json`
- `acceptance/results/`: `offline-summary.json`, `t21/t21.json`, `extra/deploy/t21.json`, `extra/status-deploy.json`, `extra/commands-deploy.log`, `T19/bench-halo2-cpu.json`, `manifest-probe-b-snapshot.json`
- `acceptance/results/live/`: `live-digests.txt`, `live-manifest.json`, `live-reader-log.jsonl`, `offline-results.json`, `offline-digests.txt`, `offline-manifest.json`, `offline-reader-log.jsonl`, `cross-results-b-snapshot.json`, `cross-log-b-snapshot.txt`
- `acceptance/results/T19-T34/`: `t19-t34-results-b-snapshot.json`, `t19-worstcase-b-snapshot.json`, `t19-breakdown-b-snapshot.json`
- `acceptance/logs/`: `offline-run-spec013.log`, `live-run15-spec013.log`, `t21-run2-spec013.log`, `extra-deploy-spec013.log`, `cross-run-b-snapshot.log`, `manifest-probe-b-snapshot.log`, `T19-T34-b-snapshot.log`, `T19-worstcase-b-snapshot.log`, `T19-breakdown-b-snapshot.log`

**Changed**
- `acceptance/README.md`, `acceptance/tests/PLAN.md`
- `acceptance/reader/`: `field.py`, `record.py`, `ledger.py`, `verifier.py`, `bootstrap.py`, `main.py`, `ordenv.py`, `poseidon_pallas.py`, `grain.py`, `regen_params_pallas.py`
- `acceptance/tests/`: `test_unit.py`, `test_vectors.py`, `run_live.py`, `run_cross.py`, `manifest_probe.py`, `run_t19_t34.py`, `t19_breakdown.py`, `t19_cpubench.py`, `t19_worstcase.py`
- `acceptance/scenario/`: `run_scenario.py`, `run_extra.py`
- `acceptance/tools/`: `btc.py`, `sanitize.py`
- `acceptance/results/`: `live/live-results.json`, `halo2/verifier-results.json`, `poseidon-pallas-regen-report.json`, `T19-T34/manifest.json`

**Deleted** (23 tracked files)
- `acceptance/reader/`: `bls.py`, `poseidon.py`, `regen_params.py`, `snarkjs_verify.cjs`
- `acceptance/tools/`: `fakevk.py`, `ordenv.py`, and `Cargo.toml`, `Cargo.lock`, `src/main.rs` of `d-poseidon-export`, `f-attack-w3`, `f-deploy`, `f-spam-bench`
- `acceptance/params/poseidon-bls12-381-v0.F.json`
- `acceptance/results/`: `poseidon-regen-report.json`, `live/manifest.json`
- `acceptance/logs/`: `D-poseidon-params.from-pbit-core.json`, `D-poseidon-vectors.from-pbit-core.json`

Nothing outside `acceptance/` was touched, and `acceptance/review-wave5/` was not touched. No commit. Both regtest nodes and both ord servers I started are stopped; I stopped nothing else. `sanitize.py --check` finds no machine path in `acceptance/`.
