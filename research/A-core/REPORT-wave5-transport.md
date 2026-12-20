<!-- Trascritto dal coordinatore il 2026-12-20 dal messaggio finale di A: l'harness non lascia scrivere i rapporti agli agenti. Testo non modificato, salvo una frase sulla macchina tolta. -->

# REPORT — Ruolo A, quinta ondata: trasporto con record da 4.696 B

Data: 2026-12-20 (UTC). Software: Bitcoin Core v32.1.0, `crates/pbit-btc` del workspace. Base normativa: `spec/PBIT-v0.md` DRAFT 0.12 §7 e §8.2, `decisions/04-halo2-migration.md` decisione 11.

Etichette: `[REPL]` eseguito da me su regtest o con `cargo test`, `[CODE]` letto nel codice, `[INF]` dedotto. Dove non è indicato altro, la prova di un `[REPL]` è una riga di `transport/large_records.csv` o dei log in `research/A-core/logs/wave5/`.

## 0. Sintesi

- Un pagamento autopubblicato pesa **1.440 vB**: commit 154, reveal 1.286. Con il record Groth16 e la stessa reveal erano 426 vB [REPL].
- Ogni record in più nello stesso envelope pesa **1.181,53 vB**. Il modello di D2 dava 1.175,7 più circa 6 [REPL].
- Una portante standard contiene al massimo **84 record TRANSFER** (83 MINT). Con 85 il nodo risponde `tx-size` [REPL].
- Un blocco contiene **842 record** con il template di default e 843 se costruito a mano [REPL].
- Le portanti sono versione 2 e il limite TRUC di 1.000 vB non si applica. Al suo posto valgono i limiti di cluster (101.000 vB, 64 tx) e di package (404.000 WU, 25 tx) [REPL].
- `submitpackage` di Core v32.1 non è atomico: se rifiuta la reveal, il commit è già nel mempool. Ho corretto `submit_pair`, che ora chiede prima al nodo e in quel caso non trasmette nulla [REPL].
- `reveal_vsize` ha dato il vsize del nodo in 53 esperimenti su 53. La soglia di 1 sat/vB sulla portante è rispettata in tutti [REPL].
- La lettura è lineare nella dimensione: 0,3–0,5 ms per un blocco pieno di envelope [REPL].

## 1. Ambiente e metodo

| Voce | Valore |
|---|---|
| Nodo A | `bitcoind -regtest`, datadir temporaneo fuori dal repository (`mktemp -d`), rpc 18771, p2p 127.0.0.1:18772, `-acceptnonstdtxn=0`, `-txindex=1`, policy del mempool di default |
| Nodo B (propagazione) | come A, rpc 18773, `-connect=127.0.0.1:18772` |
| Avvio e arresto | `infra/regtest.sh` (controlla `chain == regtest`), chiamato da `transport/measure_large_records.sh` |
| Policy letta dal nodo | `minrelaytxfee` 0,1 sat/vB, `limitclustercount` 64, `limitclustersize` 101000, `maxdatacarriersize` 100000 [REPL, riga `NODE` dei log] |
| Controllo di standardness | ogni test invia a `testmempoolaccept` una tx versione 4 e prosegue solo se il nodo risponde `version` [REPL] |
| Wallet | `funder`: 130 blocchi minati su indirizzi bech32m, poi 150 monete confermate da 1 BTC |
| Record | stringhe opache pseudo-casuali da 4.696 B (TRANSFER) e 4.768 B (MINT); payload `varint(n) ‖ (varint(len) ‖ record)*` |
| Feerate | 1 sat/vB, cioè la soglia del manifest, dove non è indicato altro |

- **Da dove vengono le misure.** Peso, vsize e fee sono quelli che dà il nodo: `getmempoolentry` per le tx accettate, `getrawtransaction` con il blocco per quelle minate a mano. `fetch_block` confronta inoltre vsize e fee di ogni tx con `getblock` verbosità 3.
- **Controllo indipendente.** Il file di test contiene un modello del peso scritto da BIP141, senza codice in comune con `reveal_vsize`. Coincide con il peso del nodo in tutte le righe [REPL].
- **Tre livelli**, come nel rapporto della prima ondata:
  - M = accettato dal mempool del nodo A;
  - P = arrivato al mempool del nodo B;
  - C = valido per consenso, minato con `generateblock`.
- **Esecuzioni.** Due esecuzioni complete dello script, con dimensioni identiche: `logs/wave5/large_records_20261220T1905Z.log` e `…T1907Z.log`. Il CSV viene dalla seconda. I tempi sono stati presi mentre altri agenti compilavano sulla stessa macchina.
- **Scostamenti dichiarati.** Il nodo A ascolta su 127.0.0.1 per collegare il nodo B. I nodi sono stati fermati alla fine di ogni esecuzione.

## 2. Risposte alle sei domande

### 2.1 Autopubblicazione di un record

| Record | Commit WU / vB | Reveal WU / vB | Totale vB | `submitpackage` | In sequenza, commit non confermato |
|---|---|---|---|---|---|
| TRANSFER 4.696 B | 616 / 154 | 5.141 / 1.286 | **1.440** | accettato | accettato |
| MINT 4.768 B | 616 / 154 | 5.214 / 1.304 | 1.458 | accettato | accettato |
| controllo: 664 B | 616 / 154 | 1.086 / 272 | 426 | accettato | — |

- Commit e reveal sono versione 2 (verificato dal test) [REPL].
- Sono stati minati nel blocco seguente e riletti da `fetch_block` ed `extract_envelopes`: payload uguale byte per byte. Il commit non contiene envelope [REPL].
- Nel caso in sequenza `mempool_envelopes` legge la reveal dal mempool [REPL].
- Livello P: commit e reveal sono arrivati al nodo B in 4–17 s e sono stati riletti dal suo blocco (righe `relay_to_peer_1_*`) [REPL].
- Con il record da 664 B la reveal paga 330 sat, il minimo anti-dust del commit: 1,21 sat/vB [REPL].

### 2.2 Batch in un envelope

| N | Payload B | Reveal WU | Reveal vB | vB per record | Commit + reveal vB | Esito |
|---|---|---|---|---|---|---|
| 1 | 4.700 | 5.141 | 1.286 | 1.286,0 | 1.440 | M, C |
| 2 | 9.399 | 9.867 | 2.467 | 1.233,5 | 2.621 | M, C |
| 8 | 37.593 | 38.224 | 9.556 | 1.194,5 | 9.710 | M, C |
| 32 | 150.369 | 151.653 | 37.914 | 1.184,8 | 38.068 | M, C |
| 64 | 300.737 | 302.888 | 75.722 | 1.183,2 | 75.876 | M, C |
| 83 | 390.018 | 392.684 | 98.171 | 1.182,8 | 98.325 | M, C |
| **84** | 394.717 | 397.410 | 99.353 | 1.182,8 | 99.507 | M, P, C |
| 85 | 399.416 | 402.136 | 100.534 | — | — | rifiutata: `tx-size`; C |

- **Costo marginale:** 4.726,13 WU = **1.181,53 vB** per record, tra N = 1 e N = 84. Su tutti gli N sta tra 1.181,50 e 1.181,55 [REPL, righe `MARGINAL`].
- **Massimo standard: N = 84.** Con i record MINT: 83 (398.695 WU) [REPL].
- **N + 1 = 85** [REPL]:
  - `prepare_publish`, prima di toccare il wallet: "reveal would weigh about 402136 WU > 400000 (non-standard)";
  - `testmempoolaccept` e `sendrawtransaction`: `tx-size`;
  - `submitpackage`: "transaction failed: tx-size".
- **Confine esatto.** Un payload di 397.292 B dà una reveal da 400.000 WU, accettata. Con un byte in più (400.001 WU) il nodo risponde `tx-size` [REPL].
- **Package al massimo N.** Con N = 84 `submitpackage` risponde "success" con il commit non confermato. Passa anche in sequenza. Il cluster pesa 99.507 vB su 101.000 e il package 398.026 WU su 404.000 [REPL].
- **84 record MINT** pesano 403.493 WU: con il commit superano anche il limite di package, e `submitpackage` risponde "package-too-large" [REPL].
- **Consenso.** Le reveal rifiutate sono valide: minate con `generateblock` e rilette [REPL].
- **Margine del commit.** Con N = 84 il commit può pesare al massimo 1.647 vB perché la coppia entri nel cluster. Sono circa 27 input P2TR [INF dai limiti misurati].

### 2.3 Più envelope in una transazione, uno per input

Ogni envelope contiene un record TRANSFER.

| K | Reveal WU | Reveal vB | vB per record | Commit (K output) vB | Esito con il commit non confermato |
|---|---|---|---|---|---|
| 2 | 10.180 | 2.545 | 1.272,5 | 197 | package accettato |
| 8 | 40.414 | 10.104 | 1.263,0 | 455 | package accettato |
| 32 | 161.350 | 40.338 | 1.260,6 | 1.487 | package accettato |
| **77** | 388.105 | 97.027 | 1.260,1 | 3.422 | package accettato |
| 78 | 393.144 | 98.286 | 1.260,1 | 3.465 | `package-too-large` e `too-large-cluster`; accettata con il commit confermato |
| **79** | 398.183 | 99.546 | 1.260,1 | 3.508 | come 78 |
| 80 | 403.222 | 100.806 | — | 3.551 | `tx-size`; C |

- **Costo.** Un record in un envelope tutto suo pesa 1.260 vB, 78 in più che nello stesso envelope [REPL].
- **Limiti nuovi rispetto all'envelope unico** [REPL]:
  - 79 record per il peso standard, invece di 84;
  - 77 se il commit non è confermato: commit e reveal insieme superano 101.000 vB di cluster e 404.000 WU di package;
  - con commit separati non confermati, 24 in un package ("Array must contain between 1 and 25 transactions." con 25) e 63 in sequenza (`too-large-cluster` con 64, cioè 65 tx nel cluster).
- In tutti i casi la stessa reveal è stata accettata dopo la conferma dei commit, tranne quella da 80 input [REPL].
- Gli envelope sono riletti nell'ordine degli input [REPL].

### 2.4 Stimatori e soglia di fee

- **`reveal_vsize` è esatto.** Ha dato il vsize del nodo in tutte le 53 righe del CSV [REPL]. Casi di confine provati:
  - ultimo chunk da 75/76, 255/256, 519/520/521 B (intestazione della push da 1, 2 e 3 byte);
  - foglia da 252/253 B e da 65.535/65.536 B (CompactSize da 1, 3 e 5 byte);
  - payload da 65.535/65.536 B;
  - da 2 a 80 input;
  - 252/253 input, solo nei test unitari (CompactSize del numero di input).
- **`fee_for`** arrotonda per eccesso. Con feerate 1, 1,001, 1,5, 2, 3,333 e 10 sat/vB la reveal ha pagato almeno quanto chiesto [REPL]. Il test unitario copre ogni vsize da 1 a 100.000 con otto feerate: la fee è il valore esatto o un sat in più, mai meno [REPL].
- **Soglia di §8.2 (V-1).** In tutte le righe `reveal_fee_sat ≥ reveal_vsize`; il minimo osservato è 1,0000 sat/vB [REPL]. Il ledger confronta interi: `fee < min_carrier_feerate × vsize` (`pbit-ledger/src/lib.rs:562`) [CODE].
- **Payload piccoli.** Il minimo di 330 sat del commit alza la feerate: 3,17 sat/vB per 1 B [REPL].
- **Commit.** Non è una portante: non contiene envelope, quindi V-1 non lo riguarda [CODE]. La sua fee la sceglie il wallet di Core: 155 sat per 154 vB [REPL, sonda non salvata nei log; stesso valore in `benchmarks/results/transport_txs.csv`].
- **Nota.** Il messaggio di `prepare_publish` riporta vsize × 4: per una reveal da 400.001 WU scrive "about 400004 WU". Il confronto con 400.000 dà comunque il risultato giusto [REPL].

### 2.5 Lettura

| Misura | Valore | Fonte |
|---|---|---|
| `extract_envelopes`, blocco con 842 record in 11 envelope | 0,35–0,44 ms | righe `TIMING block_*` |
| `extract_envelopes`, un envelope da 840 record (foglia da 3,97 MB) | 0,31–0,37 ms nel processo; 0,47–0,54 ms dal blocco | righe `TIMING reader`, `TIMING one_envelope_*` |
| tempo per byte, foglia da 47 kB a 1,6 MB | 0,028–0,052 ns/B | righe `TIMING reader` |
| tempo per byte, foglia da 3,2 a 4,0 MB | 0,076–0,100 ns/B | righe `TIMING reader` |
| `fetch_block`, blocco pieno | 130–186 ms | righe `TIMING block_*` |
| risposta di `getblock` verbosità 3, blocco pieno | 15,9–16,0 MB di JSON | righe `TIMING block_*` |
| `mempool_envelopes` con una reveal da 84 record | 6,9–7,4 ms | riga `TIMING mempool_envelopes` |
| foglia ostile da 3,9 MB | 10,0–11,6 ms | righe `TIMING reader, hostile` |

- **Correttezza.** Envelope da 395 kB (84 record) e da 3,95 MB (840 record) sono riletti uguali byte per byte [REPL].
- **Nessun comportamento quadratico.** Su una foglia 84 volte più grande il tempo per byte cresce di 2–3 volte. La lettura è una copia del payload, e oltre 3 MB la copia esce dalla cache [REPL per i tempi, INF per la causa].
- **`fetch_block`.** Il tempo sta quasi tutto nel nodo e nel JSON: la risposta contiene ogni witness due volte, in `hex` e in `txinwitness` [REPL per i tempi, CODE per la forma].
- **Foglie ostili.** Un'intestazione valida seguita da 3,9 MB di chunk da un byte, di OP_NOP o di push vuote costa 10–12 ms. `tokenize` crea un token da 24 B per opcode: circa 94 MB per una foglia così [REPL per i tempi, CODE e INF per la memoria]. Solo un miner può metterla in un blocco. Non l'ho corretto: sarebbe una riscrittura del decoder (§9, rischio 4).

### 2.6 Altro in `pbit-btc` che presumeva record piccoli

- **Nessun 664 nel crate.** Sorgenti e test non contengono dimensioni di record [CODE]. L'unico numero legato al record era nella tabella di `transport/README.md` §5 (595 record per envelope).
- **Test.** Il payload più grande nei test esistenti era 50.000 B. Ne ho aggiunti con 4.696 e 4.768 B (§5).
- **RPC.** `into_json` di ureq 2.12.1 non ha limite di dimensione; il limite di 10 MB vale solo per `into_string` [CODE]. Risposte da 16 MB lette senza errori [REPL]. Il timeout è 600 s [CODE].
- **Copia del risultato RPC.** `Rpc::call` clona il valore JSON. Sostituire la copia con uno spostamento non ha cambiato il tempo di `fetch_block` su un blocco pieno, circa 124 ms prima e dopo: non l'ho tenuto [REPL, misura una tantum non nei log].
- **`submit_pair`.** Lasciava un commit senza reveal quando la reveal non entrava nel cluster. Corretto (§4, §5).
- **`recover_commit`.** Funziona su un commit rimasto solo di un envelope da 64 record: 111 vB, 75.611 sat tornati su 75.722 [REPL, riga `CHAIN … submitpackage alone`].
- **`mempool_envelopes`.** Decodifica due volte ogni foglia candidata e chiede il genitore una volta per input [CODE]. Con una reveal da 84 record: 7 ms [REPL].

## 3. Modello di costo misurato

Sostituisce il modello di `research/D2-halo2/REPORT.md` §4. File: `transport/large_records_cost_model.csv`.

| Voce | Groth16, `cost_model.csv` | Modello D2 §4 | **Misurato** [REPL] |
|---|---|---|---|
| commit | 154 vB | 154 vB | 154 vB (616 WU) |
| reveal con 1 record | 300 vB | 1.308 vB | **1.286 vB** (5.141 WU) |
| pubblicazione singola | 454 vB | 1.462 vB | **1.440 vB** (5.757 WU) |
| record marginale nello stesso envelope | 167,72 vB | 1.175,7 + circa 6 vB | **1.181,53 vB** (4.726,13 WU) |
| fisso per portante | 286,28 vB | 286,28 vB | **258,47 vB** (1.030,87 WU) |
| massimo di record per portante standard | 595 | circa 84 | **84** TRANSFER, 83 MINT |
| per record nella portante piena, commit incluso | 168,2 vB | 1.178,0 vB (K = 128) | **1.184,61 vB** |
| record per blocco | — | circa 840 | **842** (template di default), 843 (a mano) |

- **Perché il modello sbagliava di 22 vB.** `cost_model.csv` è stato misurato con la reveal che pagava a un output P2TR. Dal 2026-12-17 (C8) l'output è un OP_RETURN: 28 vB in meno. Il modello non contava inoltre 5,8 vB di intestazioni delle push. Con la reveal di oggi il record da 664 B costa 272 vB di reveal e 426 vB in tutto [REPL, riga `control_1_groth16_record_664`].
- **Fee a 10 sat/vB** [INF: vsize misurato × feerate]: 14.400 sat per un pagamento singolo; 995.070 sat per la portante piena, cioè 11.846 sat per record.
- **Blocco.** Il template di default riserva 8.000 WU (`-blockreservedweight`) [CODE, testo di `bitcoind -help`]:
  - 10 envelope da 84 e uno da 2 sono stati minati tutti: 842 record, blocco da 3.991.679 WU [REPL];
  - con uno da 3 al posto di quello da 2, il template ha lasciato quella reveal nel mempool [REPL];
  - a mano, il blocco con 10 × 84 + 3 = 843 record è valido (3.996.405 WU) e quello con 844 no: `bad-blk-weight` [REPL].
- **Spam.** Con il marginale misurato, 6,5–6,8 ms di verifica (`benchmarks/results/halo2_spam.csv`) sono 5,5–5,8 µs per vB di record [INF].

## 4. Limiti del mempool per commit e reveal

| Limite | Valore | Primo caso che lo supera | Risposta del nodo |
|---|---|---|---|
| peso standard della reveal | 400.000 WU | 85 record in un envelope; 80 envelope da un record | `tx-size` |
| dimensione del cluster | 101.000 vB | commit con 78 output più la sua reveal (101.751 vB); due envelope da 64 record con i commit legati dal resto non confermato | `too-large-cluster` |
| peso del package | 404.000 WU | lo stesso commit con 78 output; 84 record MINT | `package-too-large` |
| tx nel cluster | 64 | 64 commit separati non confermati più la reveal | `too-large-cluster` |
| tx nel package | 25 | 25 commit separati più la reveal | "Array must contain between 1 and 25 transactions." |
| catena del wallet Core | 25 discendenti | il 14º commit di seguito dalla stessa moneta | "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool" |

Tutte le righe sono [REPL].

- **Due envelope grandi nello stesso intervallo tra blocchi.** Se il secondo commit spende il resto non confermato del primo, le quattro tx stanno in un solo cluster. Con due envelope da 64 record la seconda reveal è rifiutata [REPL]. La soglia è 43 record per envelope: due coppie da 42 pesano 99.766 vB, due da 43 pesano 102.128 [INF dalle dimensioni misurate].
- **`submitpackage` non è atomico.** Dopo "transaction failed: too-large-cluster" o "transaction failed: tx-size" il commit è nel mempool senza la reveal [REPL]. L'output di commit vale tutta la fee della reveal: 75.722 sat per 64 record a 1 sat/vB.
- **`testmempoolaccept` sulla coppia** dà lo stesso verdetto senza trasmettere: `reject-reason` sulla reveal oppure `package-error` [REPL, sonde non salvate nei log; le righe `CHAIN` dei log mostrano l'effetto].
- **Limite del wallet.** 13 pubblicazioni di seguito dalla stessa moneta, poi `fundrawtransaction` rifiuta. Dipende dal numero di tx, non dalla dimensione: `-limitdescendantcount` vale 25 ed è usato solo dal wallet [REPL per il 13, CODE per il motivo, da `bitcoind -help`].

## 5. Modifiche in `pbit-btc`

**Codice** (`src/publish.rs`):
- nuova funzione privata `reveal_refusal`: esegue `testmempoolaccept` sulla coppia e restituisce il motivo se il nodo rifiuterebbe la reveal;
- `submit_pair` la chiama per prima, in entrambe le modalità. Se il nodo rifiuterebbe la reveal, restituisce l'errore "the node would refuse the reveal (…): nothing was broadcast" e non trasmette nulla. Se il nodo non dà un verdetto sulla reveal, per esempio perché il commit è già nel mempool, il comportamento è quello di prima.
- Misurato [REPL]: nel caso dei due envelope da 64 record l'errore arriva in entrambe le modalità, né commit né reveal sono nel mempool, e dopo un blocco la stessa coppia è accettata come package.

**Test unitari**, da 7 a 14:
- `envelope.rs`:
  - `a_4696_byte_record_is_nine_full_chunks_and_a_tail`;
  - `batches_of_4696_byte_records_round_trip` (fino a 840 record);
  - `a_damaged_large_leaf_is_no_envelope`.
- `publish.rs`:
  - `reveals_of_4696_byte_records_have_the_sizes_measured_on_regtest`, con i pesi misurati come costanti;
  - `reveal_vsize_is_exact_at_encoding_boundaries`;
  - `fee_for_pays_at_least_the_requested_rate`;
  - `prepare_publish_refuses_a_reveal_over_the_standard_weight` (84/85 TRANSFER, 83/84 MINT, senza nodo).

**Test di integrazione**, ignorati di default: `tests/large_records.rs`, 11 test (`e00`…`e10`). Sono gli esperimenti di questo rapporto e stampano le righe del CSV.

**Non modificati:** il decoder dell'envelope, `rpc.rs`, `block.rs`, `mempool.rs`, le firme pubbliche.

## 6. Comandi cargo

Log: `research/A-core/logs/wave5/cargo_pbit_btc.log`.

| Comando | Esito |
|---|---|
| `cargo build --offline --release -p pbit-btc --all-targets` | riuscito |
| `cargo test --offline --release -p pbit-btc` | 14 passati, 0 falliti; 18 di integrazione ignorati |
| `cargo fmt -p pbit-btc --check` | nessuna differenza |
| `cargo clippy --offline --release -p pbit-btc --all-targets` | nessun avviso su `pbit-btc` |

- I 18 test di integrazione sono passati su regtest in entrambe le esecuzioni: 11 di `large_records` e 7 di `regtest` [REPL, in fondo ai log `large_records_*.log`].
- Cargo stampa 7 avvisi sul manifest del workspace (dipendenze `ark-*` non usate). Vengono dal porting di D: non ho toccato `Cargo.toml` né `Cargo.lock`.

## 7. Rilievi sulla spec

Scritti in `research/A-core/URGENT.md` (U-A6…U-A10). Nessuno è bloccante.

1. **§7.2 Δ12, "about 1,176 vB":** misurato 1.181,53 vB. Proposta: "about 1,182 vB" [REPL].
2. **§7.2 Δ12, "about 84 records", "a block about 840":** confermati: 84 esatti, 842–843 [REPL].
3. **§7.2 Δ12, portanti versione 2 senza limite TRUC:** confermato [REPL]. La spec non nomina però i limiti che valgono al suo posto (§4). Proposta: una frase in §7.2 o §10 che obblighi chi pubblica a tenere commit, reveal e antenati non confermati dentro un cluster.
4. **Lettori:** un envelope può contenere più di 84 record, perché il limite di 400.000 WU è solo policy. Con la regola "tutto o niente per envelope" un envelope da 840 record chiede 840 verifiche, circa 5,5 s [REPL per l'envelope, INF per il tempo].
5. **`benchmarks/results/cost_model.csv` e D2 §4** sono misurati con la reveal precedente: 28 vB in più (§3).

## 8. Cosa cambia in `pbit-relayer` nella fase 2

Non ho modificato il crate. Tutte le voci sono [CODE], salvo dove indicato.

**Tipi e sistema di prova** (non compila senza):

| File e riga | Cosa |
|---|---|
| `src/lib.rs:60` | `ProofCheck = Box<dyn Fn(&[Fr; 10], &[u8; 192]) -> bool>`: la prova diventa 4.224 B |
| `src/lib.rs:63-73` | `verifiers_from_vk_bytes` usa `pbit_circuit::vk_from_bytes` e la closure con `&[u8; 192]`. Con Halo2 la VK si rigenera dal codice (decisione 5): la funzione va ridefinita sull'API di D |
| `src/lib.rs:331` | `verify(&public, &record.proof)`: segue il tipo di `Record.proof` |
| `src/main.rs:63-65, 118, 204-206, 218-222, 434-441, 451-453` | opzione `--vk`, `Config.vk_count`, file `vk/<i>.bin`, `vk_from_bytes`, `Ledger::try_new(m, mid, vk_objs)`: dipendono da come B e D espongono la VK. Se resta un file, è il testo "pinned" da 55.992 B, da confrontare con `vk_id` del manifest |
| `src/main.rs:422-442` | `init` deve rifiutare un manifest con un `system` non implementato (decisione 8), se non lo fa già `Manifest::from_canonical_json` |
| `src/lib.rs:304` | commento "proof (~1.4 ms)": ora 6,5–6,8 ms. L'ordine dei controlli (R-3) resta |

**Dimensione dei batch:**

| File e riga | Cosa |
|---|---|
| `src/lib.rs:383-396` | `plan_envelopes` usa `reveal_weight_for(…) > MAX_STANDARD_TX_WEIGHT`: il tetto diventa 84 record senza modifiche. Non c'è una costante 595 nel codice |
| `src/lib.rs:363-410` | il piano contiene un solo envelope condiviso. Con 84 record per envelope un relayer con più di 84 record in coda deve produrne più d'uno per `publish`. È una scelta nuova |
| `src/lib.rs:387-390` | ogni candidato dopo che l'envelope è pieno ricostruisce foglia e tx da 400 kB. Conviene fermarsi al primo che non entra |
| `src/lib.rs:443-451` | `reveal_weight_for` resta corretto: `reveal_vsize` è esatto con payload grandi [REPL]. Il commento dice "Exact reveal weight", ma il valore è vsize × 4 |
| `src/main.rs:89-91` | `--max-batch`: scrivere nell'aiuto il massimo di 84 (83 MINT) |
| `src/tests.rs:331-344` | test "664-byte records, at most 595 fit": 600 candidati e `assert!(plan[0].len() >= 595)`. Con record da 4.696 B: 100 candidati e 84 esatti |

**Costanti di fee e di budget:**

| File e riga | Cosa |
|---|---|
| `src/lib.rs:194-201` | `DEFAULT_UNPAID_BUDGET.max_sat_per_day = 5_000` e il suo commento ("about 1,050 sat … 340 sat … 5 to 15 unpaid records"). A 2 sat/vB un record non pagato da solo costa 3.072 sat e accanto a record pagati 2.362 [INF dalle dimensioni misurate]. Con 5.000 sat al giorno passano 1 o 2 record. Per tenere "da 5 a 15" servono da 15.000 a 35.000 sat. Decide il coordinatore |
| `src/lib.rs:209-211` | `COMMIT_VSIZE_FOR_BUDGET = 250`: resta, il commit non dipende dal record [REPL: 154 vB] |
| `tests/regtest_e2e.rs:1140, 1171, 1289` | `day_cap = 2_500` e la condizione `2 * cost <= day_cap && 3 * cost > day_cap`. Con `cost` = 3.072 serve un tetto tra 6.144 e 9.215, per esempio 7.500 |
| `src/main.rs:93-94, 105-106` | feerate di default 2,0: resta |

**Finanziamento e limiti del mempool** (nuovo con i record grandi):

| File e riga | Cosa |
|---|---|
| `src/main.rs:588-653` | ogni envelope ha un commit finanziato dal wallet Core. Se il commit spende un resto non confermato, due envelope da 43 record o più non entrano nel cluster [REPL con 64, INF per la soglia]. Servono monete confermate, una per envelope. `pbit_btc::fund_outputs` non ha oggi un'opzione per chiederle |
| `src/main.rs:619-638` | `pending/` e la spesa dei non pagati vengono scritti prima di `prepared.submit(…)?`. Con il nuovo errore di `submit_pair` non è stato trasmesso nulla: l'entry va tolta, la spesa non va addebitata e i record restano in coda |
| `src/main.rs:332-368` | `rebroadcast_pending` invia commit e reveal con due `sendrawtransaction`. Se la reveal non entra ancora nel cluster, il commit resta solo. Va usato `submit_pair` |
| `src/main.rs:384-396` | `pending_nullifiers` conta solo i batch con la reveal nel mempool. Un batch pendente e non trasmesso non blocca la ripianificazione degli stessi record: dopo il blocco potrebbero uscire due reveal con gli stessi record, e la seconda sarebbe pagata e nulla [INF] |
| `src/lib.rs:397-398`, `src/main.rs:595` | con `--shallow-alone` ogni record va in un envelope suo. Da una sola moneta il wallet ne finanzia 13 di seguito [REPL]; al 14º `prepare_publish(…)?` interrompe `publish` a metà |

**Test e documenti legati a Groth16:**

| File e riga | Cosa |
|---|---|
| `src/tests.rs:1-7, 51-55, 114, 123, 166, 200` | `setup_insecure_single_party`, `keys().pk`, `record_version: 0`, `proof: [0u8; 192]`, `vk_to_bytes` |
| `tests/regtest_e2e.rs:1, 18, 137-140, 182, 191, 237-238, 607-609, 722-723, 1125-1126` | stringa `system` "groth16-bls12-381/…", `pk_sha256`, `record_version: 0`, `proof: [0; 192]`, `pk_save` e `pk_path` nella configurazione del wallet |
| `src/lib.rs:1-18`, `src/main.rs:1-9` | commenti di modulo: `vk/<i>.bin`, `counter` |
| `transport/README.md` §7 | 595 record, costi dei non pagati, "14 unit tests with a real Groth16 proof" |

**Tempo:** `publish` riverifica tutta la coda (`src/main.rs:542-562`). Con 6,6 ms per prova, 84 record sono 0,55 s e 1.000 record 6,6 s [INF].

## 9. Rischi aperti

1. **Finanziamento del relayer** [REPL]. Senza una moneta confermata per envelope, il secondo envelope grande dello stesso intervallo è rifiutato. `submit_pair` ora non lascia più il commit da solo, ma il relayer deve riprovare dopo il blocco (§8).
2. **Il controllo preventivo non è una garanzia** [INF]. Tra `testmempoolaccept` e l'invio il mempool può cambiare: in quel caso vale il comportamento di prima, con il commit trasmesso e la reveal rifiutata. Resta `recover_commit`.
3. **Nessun aumento di fee per la reveal** [CODE, INF]. La reveal ha un solo output OP_RETURN e la sua fee è il valore del commit: niente CPFP, e niente RBF senza un nuovo commit. Una reveal piena a feerate troppo bassa blocca 84 record finché non viene minata. Ogni sat/vB in più vale circa 100.000 sat. Non misurato in questa ondata.
4. **Memoria del lettore su foglie ostili** [REPL, INF]. Circa 94 MB di token per una foglia da 3,9 MB di opcode da un byte, liberati dopo ogni input. Si evita con un decoder a scorrimento. Non l'ho fatto perché tocca codice critico per il consenso, confrontato con i lettori di B e F.
5. **Envelope sopra 400.000 WU** [REPL]. Sono validi per consenso e il lettore li accetta: un miner può mettere 840 record in un envelope. Il costo di verifica riguarda il ledger (B) e il lettore Python (F).
6. **Propagazione** [REPL, INF]. Misurata tra due nodi locali v32.1 con policy di default. Nodi con altre policy possono non inoltrare witness da 400 kB. Se il mempool è pieno e la sua feerate minima supera quella del commit, il commit a 1 sat/vB non si propaga da solo.
7. **Commit grandi** [INF]. Con N = 84 un commit sopra 1.647 vB (circa 27 input) porta la coppia oltre cluster e package: la reveal deve aspettare la conferma del commit. `submit_pair` in quel caso rifiuta e non trasmette; chi vuole procedere deve inviare prima il commit da sé.
8. **Tempi** [REPL]. Presi su una macchina occupata da altre compilazioni: valgono come ordine di grandezza. Le dimensioni non dipendono dal carico.
9. **Fase 3.** `benchmarks/results/*.csv` e i documenti che citano 454 vB, 167,72 vB o 595 record sono ancora quelli del record da 664 B.

## 10. File

Creati:
- `crates/pbit-btc/tests/large_records.rs`
- `transport/measure_large_records.sh`
- `transport/large_records_cost_model.py`
- `transport/large_records.csv`
- `transport/large_records_cost_model.csv`
- `research/A-core/logs/wave5/large_records_20261220T1905Z.log`
- `research/A-core/logs/wave5/large_records_20261220T1907Z.log`
- `research/A-core/logs/wave5/cargo_pbit_btc.log`

Modificati:
- `crates/pbit-btc/src/publish.rs` (`submit_pair`, `reveal_refusal`, test)
- `crates/pbit-btc/src/envelope.rs` (solo test)
- `transport/README.md` (intestazione, §5, nuovo §5.1, nota in §7, nuovo §8)
- `research/A-core/URGENT.md` (U-A6…U-A10)

Per riprodurre: `transport/measure_large_records.sh`. Avvia due nodi in una cartella temporanea, esegue i test, riscrive i due CSV, aggiunge un log e ferma i nodi. Dura circa 75 s.
