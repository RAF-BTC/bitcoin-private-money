# acceptance/ — secondo lettore indipendente, test T01–T36, scenario (F)

Owner: F. Spec di riferimento: `spec/PBIT-v0.md` DRAFT 0.15 (Halo 2, record 0x01). Decisione: `decisions/04-halo2-migration.md`.

Il lettore è scritto dalla spec, non dal codice Rust. È **Python 3.9, solo libreria standard**, e gira con `python3 -I`. Verifica le prove Halo 2 con un verificatore proprio: a tempo di verifica non usa Node, snarkjs né codice Rust.

Il lettore non ha il codice del circuito. Prende la chiave di verifica dal testo "pinned" iscritto e ne controlla lo SHA256 contro il manifest. Questo dimostra che la chiave è quella che il manifest nomina. **Non** dimostra che codifichi R_transfer: lo si stabilisce solo rigenerandola dall'archivio del sorgente (`tests/run_t21.py --rebuild-vk`; spec §8.5.4, F URGENT 30).

## Comandi (dalla radice del repository)

### Senza nodo e senza binari Rust

```sh
# Tutto ciò che non richiede un nodo: 76 test, circa 1,5 minuti su un core
python3 -I acceptance/tests/run_offline.py
# Lo stesso più il test differenziale su 2.251 prove mutate e la rigenerazione delle costanti Poseidon
python3 -I acceptance/tests/run_offline.py --full
# Una sola suite
python3 -m unittest acceptance.tests.test_unit        # anche test_vectors, test_halo2, test_ledger
```

`test_ledger` esegue i casi L01–L32 su una catena in memoria (`tools/chain.py`, `FakeChain`) con **prove vere**, generate una volta dal prover di D e conservate in `vectors/ledger/proofs.json`. Se cambia un enunciato (casi, wallet di test, catena finta) il deposito va rigenerato: serve `tools/f-circuit`.

```sh
(cd acceptance/tools/f-circuit && CARGO_TARGET_DIR=../target cargo build --release --offline)
python3 -m acceptance.tests.run_live --offline        # riscrive vectors/ledger/proofs.json se mancano prove
```

### Con un nodo regtest, senza binari PBIT

Il nodo va in una directory temporanea fuori dal repository. `F_DATADIR` evita di ripetere `--datadir`.

```sh
export F_DATADIR=$(mktemp -d)/regtest-F
RPCPORT=18506 P2PPORT=18516 DATADIR=$F_DATADIR infra/regtest.sh start F
bitcoin-cli -regtest -datadir=$F_DATADIR -rpcport=18506 createwallet f
bitcoin-cli -regtest -datadir=$F_DATADIR -rpcport=18506 -rpcwallet=f -generate 110

python3 -m acceptance.tests.run_live --rpcport 18506              # L01–L32 con Bitcoin Core: 46 casi
python3 -m acceptance.tests.run_t21 --rpcport 18506 --rebuild-vk  # T21 dal solo id del manifest; chiave rigenerata dal sorgente
python3 -m acceptance.tests.t19_cpubench                          # T19: CPU di pbit_circuit::verify su prove invalide (senza nodo)
python3 -m acceptance.scenario.run_extra deploy                   # deployment con il wallet di ord 0.29.2 e T21 (nodo proprio, porta 18536)

RPCPORT=18506 DATADIR=$F_DATADIR infra/regtest.sh stop F
```

`run_t21` accetta anche `--ord-url http://127.0.0.1:PORTA` per confrontare ogni artefatto con un server ord che indicizza lo stesso nodo.

### Con i binari Rust (`pbit-ledger`, poi `pbit` e `pbit-relayer`)

`PBIT_BIN_DIR` indica la directory dei binari sotto test (default `target/release`).

```sh
# Solo pbit-ledger (B). Dopo run_live, sullo stesso nodo:
python3 -m acceptance.tests.run_cross --rpcport 18506             # T36/T11: digest F = B a ogni altezza, reorg compresa
python3 -m acceptance.tests.manifest_probe --rpcport 18506        # 61 manifest limite: B, F e spec §9
python3 -m acceptance.tests.run_t19_t34 --rpcport 18506 --n 100 --reps 5   # T19 e T34
python3 -m acceptance.tests.t19_worstcase --rpcport 18506         # T19 caso peggiore, per numero di thread (macchina libera)
python3 -m acceptance.tests.t19_breakdown --rpcport 18506         # T19: costo per regola
# ogni comando accetta --tag=<suffisso> per il nome dei file di esito

# pbit-ledger, pbit (C) e pbit-relayer (A). Ogni corsa avvia e ferma il proprio nodo:
python3 -m acceptance.scenario.run_scenario --mode both --rpcport 18536 --p2pport 18546
python3 -m acceptance.scenario.run_extra ext --mode both          # T21 + T14 + T15, ord 0.29.2 sulla porta 18526
python3 -m acceptance.scenario.run_extra t23                      # nodo pruned
```

### Lettore su una catena qualunque

```sh
# Dalla catena: basta l'id del manifest e il suo SHA256 (il nodo deve avere -txindex)
python3 -m acceptance.reader.main sync --rpcport PORTA --datadir DIR \
   --manifest-id <txid>i<n> --manifest-sha256 <hex> --from-chain [--save-artifacts DIR]
# Da file locali
python3 -m acceptance.reader.main sync --rpcport PORTA --datadir DIR \
   --manifest-id <txid>i<n | 72 hex> --manifest-sha256 <hex> \
   --manifest manifest.json --vk vk-pinned.txt --params params/poseidon-pallas-p128pow5t3-v0.json
```

In modalità isolata `-m` non trova il pacchetto: usare `python3 -I acceptance/run_reader.py sync …` con gli stessi argomenti.

Stampa una riga per altezza: `<altezza> <digest in esadecimale minuscolo>` (spec §8.5.5). Se manca un blocco o un prevout si ferma con `HALT` e codice 3 (§8.5.7).

## Struttura

| Percorso | Contenuto |
|---|---|
| `reader/field.py`, `reader/pasta.py` | campo F (base di Pallas), codifica canonica; campi e curva Vesta, hash-to-curve, MSM |
| `reader/poseidon_pallas.py`, `reader/grain.py`, `reader/regen_params_pallas.py` | `H_tag` (spugna P128Pow5T3, §2.1); costanti rigenerate con il Grain LFSR; controllo del file di parametri contro il pin |
| `reader/record.py` | envelope §7.1, payload, record 0x01 (§6.2), M ed `ext_hash` (§6.3), firma del MINT su `record[0..4703]` |
| `reader/manifest.py` | manifest §9: forma canonica, campi esatti, parametri v0 fissi, una sola voce `vks` con `index` 0, stringa `system` |
| `reader/halo2_vk.py`, `reader/halo2_params.py`, `reader/halo2_verifier.py`, `reader/verifier.py` | lettura del testo "pinned", generatori IPA ricalcolati, `Halo2.Verify`; `verifier.py` è V7: 10 input pubblici, prova di 4.224 B, layout di §5 |
| `reader/ledger.py` | V-1, V0–V8, stato per envelope, tutto o niente per envelope, interi esatti, arresto sui dati mancanti, undo per reorg, digest §8.4 |
| `reader/bootstrap.py`, `reader/ordenv.py` | dal solo id e SHA256 del manifest: testo della chiave, parametri, spec e archivio del sorgente letti dalle inscription e confrontati con i pin |
| `reader/main.py`, `run_reader.py`, `reader/rpc.py`, `reader/secp.py` | CLI `sync` e il suo avvio con `python3 -I`; client RPC (solo regtest); secp256k1 e BIP340 |
| `tools/f-circuit/` | strumento Rust sopra `pbit-circuit` di D (sola lettura): `vk` scrive il testo "pinned", `prove` prova i testimoni del wallet di test, `bench` misura la CPU di `verify` (T19). `[workspace]` proprio, `--offline` |
| `tools/f-halo2-vectors/` | genera i vettori di `vectors/halo2/` dal prototipo di D2 (fase 1) |
| `tools/wallet.py` | wallet **di test**: chiavi, note, cammini Merkle, testimoni di R_transfer; costruisce record con prove vere |
| `tools/chain.py` | due catene per l'harness: nodo regtest (`NodeChain`) e catena in memoria (`FakeChain`) |
| `tools/btc.py` | bech32m, taproot, sighash BIP341, commit/reveal, inscription ord scritte a mano (solo test) |
| `tools/sanitize.py` | toglie i percorsi della macchina dai file pubblicabili |
| `vectors/halo2/` | vettori del verificatore (fase 1) |
| `vectors/ledger/proofs.json` | le 35 prove e i 4 rifiuti del prover usati dai casi L01–L32 sulla catena in memoria |
| `tests/test_unit.py`, `test_vectors.py`, `test_halo2.py`, `test_ledger.py`, `run_offline.py` | test senza nodo |
| `tests/manifest_cases.py` | 7 manifest validi al limite e 54 da rifiutare, usati da `test_unit` e da `manifest_probe` |
| `tests/run_live.py` | casi L01–L32, su nodo o in memoria |
| `tests/run_t21.py` | T21 con inscription scritte dall'harness, casi negativi, chiave rigenerata dal sorgente |
| `tests/run_cross.py`, `manifest_probe.py`, `run_t19_t34.py`, `t19_worstcase.py`, `t19_breakdown.py`, `t19_cpubench.py` | confronto con `pbit-ledger`, T19, T34 |
| `tests/run_halo2.py`, `halo2_vectors.py` | test differenziale del verificatore (fase 1) |
| `tests/PLAN.md` | matrice T01–T36 |
| `scenario/run_scenario.py`, `scenario/run_extra.py` | scenario a tre wallet; T21, T14, T15, T23 con i CLI veri |
| `vectors/bips/` | vettori ufficiali di BIP 340 e BIP 341, copiati da `bitcoin/bips` al commit `c383715` (licenze BSD; dal secondo sono tolti i campi con le chiavi private, che i test non usano) |
| `results/groth16/` | file prodotti dagli scenari della versione Groth16 |
| `results/`, `logs/` | esiti e log. I file con `ws`, `snapshot`, `rust` o `pkevil` nel nome, `T19-T34/t19-worstcase.json` e `t19-breakdown.json` sono di versioni precedenti |

## Stato (quinta ondata, fase 3; 2026-12-22)

Eseguito dal coordinatore sul codice consegnato di `pbit-ledger`, `pbit` e `pbit-relayer`.

| Voce | Esito | Prova |
|---|---|---|
| Test senza nodo | **eseguito**: 76/76 | `results/offline-summary.json` |
| Test differenziale del verificatore | **eseguito** il 21-12: 2.251 casi | `results/halo2/verifier-results.json` |
| L01–L32 su regtest (Bitcoin Core 32.1), prove vere | **eseguito**: 46/46 | `results/live/live-results.json` |
| T36, T11: lettore Python contro `pbit-ledger`, reorg compresa | **eseguito**: 53 altezze, nessuna differenza | `results/live/cross-results.json` |
| Manifest limite | **eseguito**: 61/61 | `results/manifest-probe.json` |
| T21 dal solo id del manifest, casi negativi, chiave rigenerata dal sorgente | **eseguito**: 16/16 | `results/t21/t21.json` |
| Confronto degli artefatti con un server ord | **eseguito** il 21-12: 17/17 | `logs/t21-run2-spec013.log` |
| Scenario 63/25/12, autopubblicazione e relayer | **eseguito**: 12/12 e 12/12 | `results/scenario/scenario-status.json` |
| T14, T15, T21 con i CLI veri e deployment scritto dal wallet di ord 0.29.2 | **eseguito** nelle due modalità | `results/extra/status-ext-*.json` |
| T23: ripristino da un nodo pruned | **eseguito**: fallisce e lo segnala, come atteso | `results/extra/status-t23.json` |
| T34: ancora di 2016 e 2017 blocchi | **eseguito**: 2016 accettata, 2017 rifiutata, i due lettori concordano | `results/T19-T34/t19-t34-results.json` |
| T19, due disposizioni, senza altri lavori pesanti in corso | **eseguito**: mediane 6,0 e 6,4 µs/vB con 4 thread, giro peggiore 6,9, soglia 10 | `results/T19/halo2-worst.json`, `halo2-dense.json` |

**Limiti:**
- Il lettore Python verifica una prova in 0,21 s a macchina libera (0,40–0,45 s con carico medio sopra 13). Basta per l'accettazione; non è un client e non vale per T19, che misura il ledger Rust.
- T19: `pbit_circuit::verify` costa 7,0–7,1 ms di CPU per prova invalida con carico medio 3 (5,5–6,0 µs/vB) e 11,4–11,9 ms con carico 10–19 (fino a 10,05 µs/vB). La soglia di 10 µs/vB vale solo a macchina libera.
- Due lettori concordi mostrano determinismo, non correttezza (FC-FORGE-4).
- Le prove dei casi L vengono dal prover di D: un suo rifiuto mostra il suo controllo nativo, non che una prova non esista (per quello c'è T27).
- Le directory `tools/ws07`…`ws11` e `tools/target-ws*` (ignorate da git) sono copie compilate delle ondate Groth16: non servono più.
