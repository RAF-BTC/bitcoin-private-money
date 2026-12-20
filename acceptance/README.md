# acceptance/ — secondo lettore indipendente, test T01–T36, scenario (F)

Owner: F (decisions/02-wave2-plan.md). Spec di riferimento: `spec/PBIT-v0.md` DRAFT 0.10 (lettore allineato al manifest 0.10: campi di §9, pin del manifest, bootstrap dalla catena). Tutto in **Python 3.9 stdlib**, più due eccezioni:
- **snarkjs 0.8.0 via Node** per verificare le prove (eccezione concessa dal coordinatore). Uso in sola lettura l'installazione di D: `research/D-crypto/bench/circom/node_modules/snarkjs`; si può cambiare con `SNARKJS_MAIN`.
- **Due strumenti Rust in `tools/`** che usano in sola lettura i crate di D. `f-d-poseidon-export` esporta parametri e vettori di D per il confronto. `f-deploy` genera le chiavi Groth16 insicure dello scenario. Nessuna nuova dipendenza: hanno un `[workspace]` proprio e sono compilati `--offline` con un target separato.

Il lettore è scritto dalla spec, non dal codice Rust. Verifica le prove con snarkjs, mai con arkworks.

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
| `tools/ws07/`, `tools/ws08/`, `tools/ws10/` (ignorati da git) | copie del workspace compilate in target separati. `ws10` = commit `e51aaeb` senza modifiche (fase 11). `ws08` = codice del 19-12 alle 17:28. `ws07` = codice del 17-12 con una riga corretta da F |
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
export PBIT_BIN_DIR=$PWD/acceptance/tools/target-ws10/release PBIT_CONF=7   # default: target/release, CONF 4
python3 -m acceptance.scenario.run_scenario --mode both --rpcport 18536 --p2pport 18546
python3 -m acceptance.scenario.run_extra ext --mode both      # rpc 18536, p2p 18546, ord 18526
python3 -m acceptance.scenario.run_extra t23
python3 -m acceptance.scenario.run_extra pkevil   # needs tools/f-attack-w3
python3 -m acceptance.tests.run_t19_t34 --n 100 --reps 5      # node F on 18506

# Reader on any chain
python3 -m acceptance.reader.main sync --rpcport 18506 --datadir <datadir> --manifest <manifest.json> \
   --manifest-id <72 hex | txid-display>i<n> --vk 0=<vk.bin> --params params/poseidon-bls12-381-v0.json
```

## Stato (fase 11, 2026-12-20)

Binari sotto test: `ws10` (commit `e51aaeb`, compilato da F senza modifiche, `--locked`); spec DRAFT 0.10. Rapporto completo: `research/F-adversary/REVIEW-wave3.md`.

| Voce | Esito | Prova |
|---|---|---|
| Unitari e vettori (A, B, D) | **eseguito**: 20/20 | `tests/` |
| Live L01–L28 più reorg | **eseguito**: 33/33 | `results/live/live-results.json`, `logs/live-run11-spec010.log` |
| Lettore F contro `pbit-ledger` | **eseguito**: 38/38 altezze uguali, reorg compresa | `results/live/cross-results-ws10.json` |
| Scenario completo, entrambe le modalità | **eseguito**: 22/22 | `results/scenario/scenario-status.json` |
| **T21** (deployment con ord, dal solo id del manifest) | **eseguito**: 4/4 pin ok, in entrambe le esecuzioni | `results/extra/ext-*/t21.json` |
| **T14** (+ `accept_unpaid`, `cancel`, ripubblicazione) | **eseguito** con 1 difetto (URGENT 23): self 23/23 passi, relayer 32/33 | `results/extra/status-ext-*.json`, `ext-*/t14.json`, `ext-self/cancel.json` |
| **T15** | **eseguito**: self 4 portanti, 0 collegamenti; relayer 11 portanti, 6 collegamenti (2 via il wallet di Bob nei ripieghi) | `results/extra/ext-*/t15.json` |
| **T19** a macchina libera (carico 3,2–4,0) | **eseguito**. Caso peggiore 7,7 µs/vB a thread singolo, entro la soglia. Con il pool di thread di default 26,3 µs/vB: **fuori soglia** (URGENT 26) | `results/T19/bench-rust-cpu-free-machine.json`, `results/T19-T34/t19-worstcase.json`, `t19-breakdown.json` |
| **T23** nodo pruned | **eseguito, fallisce come atteso**; wallet, B e F lo dicono chiaramente | `results/extra/t23-pruned/t23.json` |
| **T27** | **eseguito**: 23/23 | `logs/T27-cargo-test-pbit-circuit-ws10.log` |
| **T34** | **eseguito**: età 2016 accettata, 2017 rifiutata; B concorda | `results/T19-T34/t19-t34-results-ws10-free.json` |
| PK sovvertita (dal vivo) | **difetto** (URGENT 24): il wallet pubblica prove invalide con lo stesso A | `results/extra/status-pkevil.json` |
| Manifest limite | 13 casi rifiutati da B e F; 6 accettati da entrambi ma fuori norma v0 (URGENT 27) | `results/manifest-probe.json` |
| T09a | **non applicabile**: un solo magic | — |

Lo stato della wave 2 (17–19 dicembre) resta nella storia del repository e in `research/F-adversary/URGENT.md` (voci 15–22).

**Limiti:**
- Il lettore Python è lento: circa 20 ms per prova per decomprimere i punti, più l'avvio di Node (T19: 55 s per 100 portanti con un record ciascuna). Non è rappresentativo di un client.
- Il fatto che due lettori concordino dimostra determinismo, non correttezza (FC-FORGE-4).
- Le prove simulate di `tools/fakevk.py` mostrano che chi conosce la trapdoor del setup conia a piacere (T18). Il setup a una parte dello scenario ha la stessa proprietà per chi conosce il seed.
