# benchmarks/ — misure di PrivateBIT v0 (ruolo E)

Solo regtest isolato. Python 3.9 con la sola libreria standard, `bitcoind` e `bitcoin-cli` v32.1.0. Le tabelle stanno in `results/`. Nella colonna `kind` ogni riga dichiara se il valore è **MEASURED**, cioè letto dal nodo o da un processo, oppure **MODEL**, cioè calcolato da valori misurati.

Le misure attuali sono di Halo 2 (record da 4.696 B, spec DRAFT 0.15), rifatte il 2026-12-22. Quelle della versione Groth16 (record da 664 B) sono in `results/groth16/`; gli script che le hanno prodotte sono nella cronologia, al commit `170102e`.

## Comandi (dalla radice del repository)

```sh
export DATADIR=$(mktemp -d)/regtest-bench RPCPORT=18505 P2PPORT=18515
infra/regtest.sh start E-bench                       # verifica chain == regtest
python3 -I benchmarks/bench_transport.py $DATADIR 18505 1
python3 -I benchmarks/scan_blocks.py $DATADIR 18505 "$(python3 -I -c "import json;print(json.load(open('benchmarks/results/transport_meta.json'))['first_height'])")"
python3 -I benchmarks/bench_fullblock.py $DATADIR 18505     # stampa l'altezza del blocco pieno
python3 -I benchmarks/bench_fetch.py $DATADIR 18505 <altezza_del_blocco_pieno>
infra/regtest.sh stop E-bench

cargo build --release --offline -p pbit-circuit --examples
(cd research/D-crypto/bench/scan && cargo build --release)
python3 -I benchmarks/bench_crypto.py                # a macchina libera
python3 -I benchmarks/model.py
```

## File

| Script | Cosa fa | Output |
|---|---|---|
| `pbit_tx.py` | Envelope §7.1, commit e reveal, firme BIP340/BIP341, peso dalla serializzazione. Solo stdlib. | — |
| `regtest_rpc.py` | Wrapper di `bitcoin-cli`, pubblicazione commit + reveal. | — |
| `bench_transport.py` | N = 1, 2, 8, 32, 84 pagamenti: N coppie in autopubblicazione e un batch da N record. Trasmette e mina, poi rilegge peso e vsize dal nodo. | `transport_txs.csv`, `transport_summary.csv` |
| `scan_blocks.py` | Lettore rigoroso via JSON-RPC `getblock` verbosity 3; conta i record trovati. | `scan_blocks.csv`, `scan_summary.json` |
| `bench_fullblock.py` | Un blocco quasi pieno (10 portanti da 84 record) e il tempo del lettore su quel blocco. | `fullblock.json` |
| `bench_fetch.py` | `getblock` con verbosity 0, 1, 2 e 3 su un blocco pieno. | `fetch_verbosity.json` |
| `bench_crypto.py` | Chiavi, prova, verifica e memoria del circuito vero (`pbit-circuit`, esempio `measure`); ECDH e decifratura per la scansione. | `crypto_samples.csv`, `crypto_summary.csv`, `crypto_meta.json` |
| `model.py` | Fee a 1–100 sat/vB, throughput allo 0,1%, 1% e 5% del peso dei blocchi, latenza, componenti, crescita dei dati, ripristino. | gli altri CSV |

`halo2_spam.csv` è la misura che ha deciso il passaggio a Halo 2 (D2, 20 dicembre). La misura sul lettore completo è T19, in `acceptance/results/T19/`.

## Limiti dichiarati

- I record contengono byte casuali della lunghezza esatta della spec: qui si misura il trasporto. Prove vere e verifiche sono misurate a parte.
- Le dimensioni coincidono al vB con quelle ottenute dal codice Rust del wallet e del relayer (`transport/large_records.csv`): due programmi scritti separatamente.
- Il commit occupa 154 vB con un input P2TR e due output. Con altre monete nel wallet cresce: 165 vB misurati nello scenario.
- Fee, throughput, crescita dei dati e ripristino sono modelli. Un blocco di mainnet ha una composizione diversa da quelli usati qui.
- Una sola macchina (10 core). Non è misurato un telefono.
