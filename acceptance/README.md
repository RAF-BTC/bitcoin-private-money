# acceptance/ — secondo lettore indipendente, test T01–T36, scenario (F)

Owner: F (decisions/02-wave2-plan.md). Spec di riferimento: `spec/PBIT-v0.md` DRAFT 0.11 (lettore allineato al manifest 0.11: campi di §9, parametri v0 fissi, pin del manifest, bootstrap dalla catena). Tutto in **Python 3.9 stdlib**, più due eccezioni:
- **snarkjs 0.8.0 via Node** per verificare le prove (eccezione concessa dal coordinatore). Uso in sola lettura l'installazione di D: `research/D-crypto/bench/circom/node_modules/snarkjs`; si può cambiare con `SNARKJS_MAIN`.
- **Due strumenti Rust in `tools/`** che usano in sola lettura i crate di D. `f-d-poseidon-export` esporta parametri e vettori di D per il confronto. `f-deploy` genera le chiavi Groth16 insicure dello scenario. Nessuna nuova dipendenza: hanno un `[workspace]` proprio e sono compilati `--offline` con un target separato.

Il lettore è scritto dalla spec, non dal codice Rust. Verifica le prove con snarkjs, mai con arkworks.

## Quinta ondata, fase 1: verificatore Halo 2 (spec DRAFT 0.12)

Il secondo verificatore di `decisions/04-halo2-migration.md` (decisione 12) è scritto in Python puro, solo libreria standard, e non chiama codice Rust. Legge il circuito dal solo testo "pinned" della chiave di verifica (`vk_id` = SHA256 del testo). In questa fase i moduli sono aggiunti accanto al lettore Groth16: `ledger.py`, `record.py` e `verifier.py` non sono ancora collegati (fase 3). Rapporto: `research/F-adversary/REPORT-wave5-verifier.md`.

| Percorso | Contenuto |
|---|---|
| `reader/pasta.py` | campi di Pallas e Vesta, curva Vesta, decodifica canonica di punti e scalari, hash-to-curve (SWU semplificato più isogenia), MSM |
| `reader/halo2_params.py` | generatori IPA ricalcolati con hash-to-curve da "Halo2-Parameters"; cache in `reader/.cache/` (ignorata da git), usata solo se il suo SHA256 è quello fissato nel modulo |
| `reader/halo2_vk.py` | parser stretto del testo "pinned", controllo dell'hash, resa canonica, controlli di coerenza, grandezze derivate (grado, fattori di blinding, forma della prova) |
| `reader/halo2_verifier.py` | `Halo2.Verify`: transcript Blake2b, impegni dell'istanza, argomenti di annullamento, permutazione e lookup, apertura multipla, argomento del prodotto interno. `verify_transfer` applica V1/V7: 10 input pubblici, prova di 4.224 B esatti |
| `reader/poseidon_pallas.py` | `H_tag` con P128Pow5T3 sul campo base di Pallas (§2.1, §8.5.8) |
| `reader/grain.py`, `reader/regen_params_pallas.py` | rigenerazione delle costanti con il Grain LFSR, test MDS, confronto con `halo2_poseidon` 0.2.1 e con `params/poseidon-pallas-p128pow5t3-v0.json` |
| `tools/f-halo2-vectors/` | strumento Rust che **genera soltanto vettori** dal prototipo di D2 (usato in sola lettura): testo "pinned", prove dello scenario, verdetto del verificatore Rust su prove mutate, vettori Poseidon |
| `vectors/halo2/` | i vettori generati (le prove sono casuali: ogni generazione le cambia) |
| `tests/test_halo2.py`, `tests/run_halo2.py`, `tests/halo2_vectors.py` | test unitari; esecuzione di accettazione con test differenziale e tempi |
| `results/halo2/verifier-results.json`, `results/poseidon-pallas-regen-report.json` | esiti |

```sh
# Tutto: test unitari, gruppi negativi, test differenziale su 2.251 prove, tempi (circa 1,5 minuti su 10 core)
python3 -I acceptance/tests/run_halo2.py
# Solo i test unitari (circa 30 s)
python3 -m unittest acceptance.tests.test_halo2
# Costanti Poseidon: rigenerazione e confronti
python3 -m acceptance.reader.regen_params_pallas
# Rigenerare i vettori (solo se serve: riscrive le prove)
(cd acceptance/tools/f-halo2-vectors && ~/.cargo/bin/cargo build --release --offline)
acceptance/tools/f-halo2-vectors/target/release/f-halo2-vectors acceptance/vectors/halo2
```

Uso dal codice:

```python
from acceptance.reader import halo2_params, halo2_verifier, halo2_vk, pasta
vk = halo2_vk.load(testo_pinned_bytes, vk_sha256_del_manifest)   # rifiuta un testo con hash diverso
params = halo2_params.load(vk.k, 10)                              # generatori ricalcolati, mai importati
x = [pasta.decode_scalar(b) for b in dieci_input_da_32_byte]      # rifiuta codifiche non canoniche
ok = halo2_verifier.verify_transfer(vk, params, x, prova)
```

Stato dei test precedenti: `tests/test_unit.py` passa (13/13). `tests/test_vectors.py` confronta il lettore Groth16 con `vectors/crypto`, che D ha già riscritto sul campo di Pallas: fallisce finché il lettore non viene ricollegato in fase 3.

## Struttura

| Percorso | Contenuto |
|---|---|
| `reader/field.py` | campo scalare BLS12-381, codifica canonica |
| `reader/grain.py` | Grain LFSR, costanti, MDS, algoritmi 1–3 e numero di round dello script di riferimento (`params/generate_params_poseidon.reference.sage`, SHA256 `a451c8b8…8577`) |
| `reader/regen_params.py` | rigenerazione dei parametri e rapporto `results/poseidon-regen-report.json` |
| `reader/poseidon.py` | `H_tag` |
| `reader/bls.py` | decodifica BLS12-381: curva, sottogruppo, nessun punto all'infinito; conversione per snarkjs |
| `reader/secp.py` | secp256k1, BIP340 |
| `reader/record.py` | envelope §7.1 (0.7: solo input taproot script-path), payload, record §6.2, M ed `ext_hash` §6.3 |
| `reader/ledger.py` | V-1…V8, staging, batch tutto-o-niente **per envelope** (0.7), interi esatti, arresto sui dati mancanti (§8.5.7), undo per reorg, digest §8.4 |
| `reader/main.py` | CLI: `sync`; stampa `<altezza> <digest>` (§8.5.5); esce con codice 3 e `HALT` se manca un blocco |
| `reader/snarkjs_verify.cjs`, `reader/verifier.py` | ponte verso snarkjs |
| `tools/btc.py` | bech32m, taproot, sighash BIP341, commit/reveal per iniettare record (solo test) |
| `tools/fakevk.py` | VK **di test** con trapdoor nota e prove simulate (solo test: non provano nulla sul circuito) |
| `tools/ordenv.py` | parser indipendente degli envelope ord (T21) |
| `tools/f-spam-bench/` | T19: costo CPU di `verify` e `batch_verify` di D su prove invalide |
| `tools/ws07/`, `tools/ws08/`, `tools/ws10/`, `tools/ws11/` (ignorati da git) | copie del workspace compilate in target separati. `ws11` = commit `083c1c3` (wave 4); `ws10` = commit `e51aaeb` (fase 11), entrambi senza modifiche. `ws08` = codice del 19-12 alle 17:28. `ws07` = codice del 17-12 con una riga corretta da F |
| `reader/bootstrap.py`, `reader/ordenv.py` | spec 0.10: dal solo id e SHA256 del manifest, VK, parametri e spec letti dalle inscription e confrontati con i pin |
| `tools/f-attack-w3/` | fase 11: PK sovvertita che passa il pin e marchia le prove (REVIEW-wave3 §4.5) |
| `tools/sanitize.py` | toglie i percorsi della macchina dai file pubblicabili |
| `tests/t19_cpubench.py`, `tests/t19_breakdown.py`, `tests/t19_worstcase.py` | T19 a macchina libera: microbenchmark, scomposizione per regola, caso peggiore per numero di thread |
| `tests/manifest_probe.py` | 19 manifest limite dati a `pbit-ledger` e al lettore F |
| `tests/test_unit.py` | test unitari: vettori BIP340 e BIP341, BLS, record, envelope, Merkle, Poseidon contro D |
| `tests/test_vectors.py` | il lettore contro `vectors/crypto` (D) e `vectors/records` (B) |
| `tests/run_live.py` | 33 casi live su regtest F (L01–L28 più reorg) |
| `tests/run_t19_t34.py` | T19 (spam, CPU per vB) e T34 (anchor più vecchio di W) |
| `tests/run_cross.py` | lettore F contro `pbit-ledger` di B sulla stessa catena, reorg inclusa |
| `tests/PLAN.md` | matrice T01–T36 con esiti attesi e osservati per livello |
| `scenario/run_scenario.py` | scenario di accettazione a tre wallet |
| `scenario/run_extra.py` | `ext`: T21 (manifest inscritto con ord), T14, T15 con wallet Bitcoin separati; `t23`: nodo pruned |
| `results/` | rapporti, digest e log degli esiti |

## Comandi (dalla radice del repository)

```sh
# 1. Poseidon: rigenerazione indipendente, test MDS, confronto con il file pinnato di D
python3 -m acceptance.reader.regen_params --compare params/poseidon-bls12-381-v0.json

# 2. Test unitari e vettori di D e B (snarkjs via Node)
python3 -m unittest acceptance.tests.test_unit acceptance.tests.test_vectors

# 3. Test live (nodo F: rpc 18506, p2p 18516)
RPCPORT=18506 P2PPORT=18516 DATADIR=$PWD/acceptance/.regtest-F infra/regtest.sh start F
bitcoin-cli -regtest -datadir=$PWD/acceptance/.regtest-F -rpcport=18506 createwallet f   # or loadwallet f
bitcoin-cli -regtest -datadir=$PWD/acceptance/.regtest-F -rpcport=18506 -rpcwallet=f -generate 110
python3 -m acceptance.tests.run_live
python3 -m acceptance.tests.run_cross        # needs target/release/pbit-ledger
RPCPORT=18506 DATADIR=$PWD/acceptance/.regtest-F infra/regtest.sh stop F

# 4. Scenario and extra runs (need pbit, pbit-relayer, pbit-ledger, tools/f-deploy; ord 0.29.2 for ext)
(cd acceptance/tools/f-deploy && CARGO_TARGET_DIR=../target cargo build --release --offline)
export PBIT_BIN_DIR=$PWD/acceptance/tools/target-ws11/release PBIT_CONF=7   # default: target/release, CONF 4
python3 -m acceptance.scenario.run_scenario --mode both --rpcport 18536 --p2pport 18546
python3 -m acceptance.scenario.run_extra ext --mode both      # rpc 18536, p2p 18546, ord 18526
python3 -m acceptance.scenario.run_extra t23
python3 -m acceptance.scenario.run_extra pkevil --variant a   # and --variant c; needs tools/f-attack-w3
python3 -m acceptance.tests.run_t19_t34 --n 100 --reps 5      # node F on 18506

# Reader on any chain
python3 -m acceptance.reader.main sync --rpcport 18506 --datadir <datadir> --manifest <manifest.json> \
   --manifest-id <72 hex | txid-display>i<n> --vk 0=<vk.bin> --params params/poseidon-bls12-381-v0.json
```

## Stato (verifica finale della wave 4, 2026-12-20)

Binari sotto test: `ws11` (commit `083c1c3`, senza modifiche, `--locked`); spec DRAFT 0.11. Rapporti: `research/F-adversary/REVIEW-wave4.md` (questa verifica) e `REVIEW-wave3.md` (fase 11).

| Voce | Esito | Prova |
|---|---|---|
| Unitari e vettori (A, B, D) | **eseguito**: 20/20 | `tests/` |
| Live L01–L28 più reorg | **eseguito**: 33/33 | `logs/live-run12-spec011.log` |
| Lettore F contro `pbit-ledger` (nuovo ordine di verifica) | **eseguito**: 38/38 altezze uguali, reorg compresa | `results/live/cross-results-ws11.json` |
| Scenario completo, entrambe le modalità | **eseguito**: 22/22 | `results/scenario/scenario-status.json` |
| T21 | **eseguito**: 4/4 pin dal solo id del manifest | `results/extra/ext-*/t21.json` |
| T14 (+ ripubblicazione, `cancel`, budget unpaid) | **eseguito**: tutti i passi ok, 0 difetti | `results/extra/status-ext-*.json`, `ext-relayer/t14.json`, `ext-self/cancel.json` |
| T15 | **eseguito**: self 4 portanti, 0 collegamenti; relayer 10 portanti, 5 collegamenti | `results/extra/ext-*/t15.json` |
| T19 (`pbit-ledger` completo, macchina libera) | **eseguito**. Caso peggiore: 7,1 µs/vB con `--threads 1` (entro la soglia); 10,8–11,0 µs/vB con il default di 10 thread (appena fuori). Batch di 100: 4,8 / 6,9 | `results/T19-T34/t19-worstcase-ws11*.json` |
| PK sovvertita (varianti a, c, dal vivo) | **eseguito**: rifiutata al caricamento (a) o pagamento scartato (c); nessun record in catena | `results/extra/status-pkevil-*.json` |
| Manifest limite (25) | **eseguito**: B e F concordi; i parametri v0 sono fissi | `results/manifest-probe.json` |
| T23, T27, T34 | rieseguiti in fase 11 (codice `e51aaeb`) e invariati nella wave 4 | `REVIEW-wave3.md` |
| T09a | **non applicabile** | — |

Lo stato della wave 2 (17–19 dicembre) resta nella storia del repository e in `research/F-adversary/URGENT.md` (voci 15–22).

**Limiti:**
- Il lettore Python è lento: circa 20 ms per prova per decomprimere i punti, più l'avvio di Node (T19: 55 s per 100 portanti con un record ciascuna). Non è rappresentativo di un client.
- Il fatto che due lettori concordino dimostra determinismo, non correttezza (FC-FORGE-4).
- Le prove simulate di `tools/fakevk.py` mostrano che chi conosce la trapdoor del setup conia a piacere (T18). Il setup a una parte dello scenario ha la stessa proprietà per chi conosce il seed.
