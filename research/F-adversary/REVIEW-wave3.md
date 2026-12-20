# REVIEW-wave3: validazione finale di sicurezza (fase 11, F)

Data: 2026-12-20. Spec di riferimento: `spec/PBIT-v0.md` DRAFT 0.10.

Codice sotto test: copia del workspace al commit `e51aaeb` (main), compilata da F senza modifiche, con `--locked`, in un target separato (`acceptance/tools/ws10`, ignorata da git).

Nodo: regtest isolato di F (rpc 18506), più nodi effimeri sulle porte 18536/18546; ord 0.29.2 avviato con `--address 127.0.0.1` sulla porta 18526.

Etichette di evidenza come da charter: [REPL] riprodotto qui, [CODE] letto nel codice, [INF] inferenza.

## 0. Sintesi

| Punto | Verdetto |
|---|---|
| Deployment da zero e T21 (dal solo id del manifest) | **regge** |
| Lettore Python allineato al manifest 0.10; piano rieseguito | **regge**: scenario 22/22; `ext` self 23/23; `ext` relayer 32/33, con 1 difetto (§3.2) |
| URGENT 15–21 | 15, 16, 17, 20 **chiusi**; 19 **chiuso con un rischio nuovo** (§4.3); 18 **aperto in parte** (§3.2); 21 **chiuso con riserva** (§2) |
| T19 a macchina libera | **regge solo a thread singolo**: 7,7 µs/vB nel caso peggiore. Con il pool di thread di default `pbit-ledger` spende 26,3 µs/vB di CPU, oltre la soglia di 10 |
| Outbox e `pbit cancel` | nessuna perdita di fondi; due limiti (§4.1) |
| Chiave di commit derivata dal payload | **regge**: nessun collegamento nuovo (§4.2) |
| Relayer `accept_unpaid` | **non regge così com'è**: lavoro gratuito illimitato per chiunque (§4.3) |
| `Manifest::validate` | **regge sulla forma**; lascia passare parametri v0 fuori norma (§4.4) |
| `pk_load_checked` | **regge contro terzi**, non contro chi pubblica il manifest: una PK sovvertita marchia ogni prova del wallet (§4.5) |

**Verdetto complessivo della fase 11.** Il protocollo è coerente fra implementazioni indipendenti: due lettori (Python con snarkjs e Rust con arkworks) danno digest uguali a ogni altezza, in ogni esecuzione. Le correzioni della wave 3 funzionano tutte, salvo una (§3.2). Restano quattro difetti nuovi, nessuno dei quali crea denaro o lo sottrae:
- costo della CPU in configurazione di default;
- lavoro gratuito con `accept_unpaid`;
- impronta da una PK sovvertita;
- ripubblicazione con `--id`.

Prima di qualsiasi uso con valore reale servono le condizioni del §6, a partire da un setup multi-parte.

## 1. Deployment da zero e T21

Su nodi nuovi (esecuzioni `ext`, modalità self e relayer) ho inscritto con `ord wallet inscribe`, in quest'ordine:
- VK: 872 B;
- parametri Poseidon: 137 279 B;
- spec 0.10: 30 577 B;
- manifest: 978 B, con `vk_inscription`, `poseidon_params_inscription`, `spec_inscription` e `pk_sha256` della PK compressa.

Il manifest è stato inscritto per ultimo, con gli id reali degli altri tre.

`acceptance/reader/bootstrap.py` parte solo da id e SHA256 del manifest e usa soltanto `getrawtransaction` più il mio parser di envelope ord (nessun codice di ord, nessun server ord).
- Raggiunge il manifest, poi la VK, i parametri e la spec.
- Controlla ogni pin: 4/4 ok, in entrambe le esecuzioni [REPL `acceptance/results/extra/ext-*/t21.json`].
- I byte riestratti coincidono con i file locali e con `/content` del server ord.

Wallet, relayer e i due lettori hanno poi lavorato solo con gli artefatti riestratti e con l'id reale (es. `1eab7dbb…763fi0`).

La PK resta fuori catena (6 266 736 B compressi). È fissata da `pk_sha256`, che ora è lo SHA256 del file [REPL].

## 2. T19 a macchina libera

Condizioni: 10 core; carico medio a 1 minuto 3,2–4,0 prima e durante le misure. Questo è il carico a riposo della macchina: nessun altro agente era attivo, solo app di sistema.

Microbenchmark di D, CPU a thread singolo, prove spazzatura fatte di punti validi (`acceptance/results/T19/bench-rust-cpu-free-machine.json`):

| Operazione | µs di CPU per prova |
|---|---|
| `verify` (VK preparata in cache) | 1 330–1 480 |
| `batch_verify`, batch da 128–512 | 430–470 |
| `batch_verify` con una prova sola | 1 640–1 700 |

`pbit-ledger` da capo a fondo (RPC, decodifica, controlli, verifica), CPU del processo meno quella di un blocco vuoto:

| Disposizione dello spam | vB per record | Thread | µs per record | µs/vB |
|---|---|---|---|---|
| 100 record in un envelope | 169 | default | 800 | 4,7 |
| 100 portanti da 1 record | 288 | default | 6 700 | 23,3 |
| **1000 record, 1 per envelope, 20 envelope per tx** (caso peggiore) | 248 | **1** | **1 920** | **7,7** |
| idem | 248 | 2 | 2 010 | 8,1 |
| idem | 248 | 4 | 2 670 | 10,8 |
| idem | 248 | default (10) | 6 530 | **26,3** |

Fonti: `results/T19-T34/t19-t34-results-ws10-free.json` e `t19-worstcase.json`.

Scomposizione per portante (default) [REPL `t19-breakdown.json`]:

| Il record si ferma in | µs per portante |
|---|---|
| framing | 100 |
| V2 | 100 |
| V3 (punti della prova già decodificati) | 500 |
| V7 | 6 700 |

Il tempo reale per record è 1,8–2,2 ms con qualunque numero di thread. Con il pool di default la CPU in più è quasi tutta tempo di sistema: 2,9 s su 6,5 s per 1000 record [REPL]. Sono i worker di rayon che girano a vuoto su lavori minuscoli, cioè un MSM e una pairing per una prova sola [INF].

**Verdetto T19.**
- Il lavoro necessario sta sotto la soglia anche nel caso peggiore: 7,7 µs/vB contro 10, con un margine del 23%.
- Un blocco pieno di spam nella disposizione peggiore costa circa 7,7 s di CPU a thread singolo (4 030 record per 1 MvB), entro i 15 s di FC-DOS-1.
- **Il binario consegnato, con il pool di default, fallisce il criterio:** 26,3 µs/vB.
- URGENT 21 è chiuso con riserva; la correzione è URGENT 26.

## 3. Piano di accettazione rieseguito (binari ws10, `PBIT_CONF=7`)

| Voce | Esito |
|---|---|
| Unitari e vettori (A, B, D) | 20/20. Le chiavi di commit derivate dal payload coincidono con i vettori di D. I `decoder_vectors` di A danno 19/19 |
| Live L01–L28 più reorg (VK di test) | 33/33 |
| Lettore F contro `pbit-ledger` | 38/38 altezze uguali, reorg di 2 blocchi compresa |
| Scenario completo, entrambe le modalità | 22/22 |
| T14 (relayer) | 32/33: vedi §3.2 |
| T15 | §3.3 |
| T21 | §1 |
| T23 | il nodo pruned fallisce come atteso, e ora tutti lo dicono chiaramente (§3.1) |
| T27 | suite di D 23/23, mutanti C2/C6/C9, C4, C11, C13, C14 rilevati |
| T34 | età 2016 `ACCEPTED`, 2017 `V3_ANCHOR_WINDOW`; B concorda su 2023 altezze |
| T09a | non applicabile (un solo magic) |

### 3.1 URGENT 15–21

| # | Stato | Evidenza |
|---|---|---|
| 15 (foglia senza chunk) | **chiuso** | Spec 0.10 §7.1. Il vettore di A ora vale `null`; F e A coincidono su 19/19 |
| 16 (pin della PK) | **chiuso** | `pk.bin` compresso da 6 266 736 B; SHA256 del file uguale al pin; il wallet usa `pk_load_checked` |
| 17 (artefatti raggiungibili) | **chiuso** | §1: bootstrap dal solo id, 4/4 pin |
| 18 (ripubblicazione di un record minato) | **aperto in parte** | §3.2 |
| 19 (ripiego sul secondo relayer) | **chiuso** | T14d: con `--accept-unpaid` il relayer 2 pubblica il record intestato al relayer 1 (63/20/17); con la politica di default lo rifiuta. Rischio nuovo in §4.3 |
| 20 (messaggi con nodo pruned, formato del digest) | **chiuso** | T23: il wallet dice "needs every block from height 111 … use a node that keeps them"; `pbit-ledger` stampa `halted` con il motivo `Block not available (pruned data)`; il lettore F fa `HALT` con codice 3; `digest --all` stampa `<h> <digest>` |
| 21 (spam) | **chiuso con riserva** | §2 |

### 3.2 Difetto residuo di URGENT 18 [REPL, CODE]

Nell'esecuzione `ext` relayer, caso T14g:
1. Bob esporta il pagamento W e il relayer 2 lo pubblica.
2. Dopo 1 conferma, `pbit publish --id <W>` firma e trasmette comunque una seconda portante.
3. La portante viene minata come `V4_NF_SPENT`.
4. Bob paga la fee e si espone come pagatore (T15: un collegamento in più via `bob-btc`).

Causa: in `crates/pbit-wallet/src/main.rs` `cmd_publish`, il filtro `!o.status.starts_with("in block")` si applica solo quando `--id` manca. `outbox::publish` controlla soltanto le autopubblicazioni precedenti e la scadenza.

Senza `--id` e dopo un'autopubblicazione il rifiuto funziona (T14f, self) [REPL].

### 3.3 T15 (wallet Bitcoin separati per utente)

- **Self:** 4 portanti, ognuna finanziata dal wallet di chi paga (emittente, Alice, Bob). Nessun collegamento fra portanti, perché la ripubblicazione ora è rifiutata e il `cancel` non produce portanti.
- **Relayer:** 11 portanti, 6 collegamenti visibili dal resto del commit.
  - 2 collegamenti passano per `bob-btc`: sono i ripieghi di Bob (T14b, T14e, T14g).
  - 4 passano per `relayer2-btc`, cioè la catena delle portanti del relayer.

Il destinatario non compare mai. La reveal ha solo un `OP_RETURN` da 0 sat.

## 4. Passaggio avversario sul codice dopo la wave 2

### 4.1 Outbox e `pbit cancel` (C)

[REPL `results/extra/ext-self/cancel.json`, CODE `crates/pbit-wallet/src/outbox.rs`]

- **Annullamento con la reveal nel mempool.** Rifiutato ("already revealed"). Corretto.
- **Annullamento dopo che il nodo ha perso il mempool** (riavvio con `-persistmempool=0`):
  - `pbit cancel` ritrasmette solo il commit e lo spende per key path;
  - la reveal vista da un terzo non entra più (`bad-txns-inputs-missingorspent`);
  - una nuova autopubblicazione dello stesso record è rifiutata.
- **Ma il pagamento non è annullato.** Il terzo che aveva visto la reveal estrae il record dal witness e lo pubblica in un envelope suo. Il ledger lo accetta e Carla riceve 5 (63/20/17).
  - Il wallet lo dichiara: "anyone who saw its reveal could still publish it".
  - Per l'utente però `cancel` significa "non pubblicare con il mio wallet", non "annulla il pagamento".
  - Fino a `expiry_height` (144 blocchi), chi ha visto la reveal può scegliere se e quando eseguire il pagamento.
- **Fondi bloccati.** Dopo il `cancel` tutta la nota in ingresso resta bloccata fino alla scadenza ("0 spendable, 25 locked"). È voluto, perché evita la doppia spesa. Un relayer che tace blocca allo stesso modo per circa un giorno, a meno di autopubblicare (che espone chi paga) o di trovare un relayer con `accept_unpaid`.
- **Perdite.**
  - Il commit vale quanto la fee della reveal (544 sat per un TRANSFER). La sua perdita, se `wallet.json` va perso, è il massimo esposto.
  - Nessun terzo può spendere il commit: la foglia richiede la firma della chiave di commit.
  - Non ho trovato un modo per bloccare le note altrui o farle perdere [INF].

### 4.2 Collegabilità della chiave di commit derivata dal payload (A, C, D)

[CODE spec §3.2 Δ9, `pbit_core::note::commit_key_for_payload`; REPL vettori di D]

`commit_key(P) = KDF_seed("commit/" ‖ SHA256(P))`.
- Senza il seme le chiavi di payload diversi sono indipendenti, quindi la chiave interna nel control block non collega pubblicazioni diverse.
- Lo stesso payload pubblicato due volte dallo stesso seme mostrerebbe la stessa chiave. Il wallet però rifiuta di ripubblicare un record annullato o già autopubblicato [REPL].
- Relayer diversi derivano chiavi diverse dallo stesso payload.
- L'annullamento per key path mostra solo la chiave di output modificata.

Il collegamento che resta è quello del resto del commit nel wallet Bitcoin (§3.3), che non dipende dalla chiave [INF].

### 4.3 Relayer con `accept_unpaid` (A)

[REPL `results/extra/ext-relayer/t14.json` caso h, CODE `crates/pbit-relayer/src/lib.rs`]

Alice paga se stessa 3 volte tramite il relayer 2, con la fee note intestata al proprio indirizzo. Per il relayer la nota è illeggibile, quindi il record è "unpaid", e la "fee" torna ad Alice.

| | Relayer 2 | Alice |
|---|---|---|
| BTC spesi | 2 562 sat | 0 |
| Saldo PBIT | — | 63 → 63 |

**Lavoro gratuito.**
- Il costo dello spammer è solo il tempo di prova; i record sono validi e indistinguibili da pagamenti onesti.
- Il controllo `DuplicateNullifier` costringe ad avere note distinte, ma le note si moltiplicano con trasferimenti a sé stessi pubblicati anch'essi gratis.
- Ogni record aumenta per sempre lo stato di ogni client: 3 foglie e 2 nullifier.

**Priorità.**
- `plan_envelopes` ordina i record pagati prima di quelli non pagati, quindi i non pagati non scalzano i pagati da un envelope condiviso.
- Un record non pagato non può invalidare quelli pagati: V4 scarta i record singolarmente, e la regola di profondità 6 copre la reorg dell'anchor.
- Però non c'è limite al numero di record non pagati per esecuzione, né al loro costo. Con `--shallow-alone` ognuno occupa una portante intera.

### 4.4 `Manifest::validate` (B)

[REPL `results/manifest-probe.json`, 19 varianti date a `pbit-ledger sync` e al lettore F]

Rifiutati da entrambi:
- forma non canonica;
- chiavi duplicate;
- campo in più;
- campo mancante;
- escape unicode;
- id di inscription non canonico (`i01`, maiuscole);
- `supply_cap` > 2^63;
- rete diversa da regtest;
- versione diversa da 0;
- indice di VK non denso;
- `issuer_xonly` fuori curva.

Il lettore F accettava "campo in più" e "issuer fuori curva": l'ho corretto e ora coincide con B.

**Passano ma non dovrebbero, per la v0:**

| Campo | Valori accettati | Valore della spec |
|---|---|---|
| `anchor_window` | 0, 2^32−1 | 2016 |
| `min_carrier_feerate` | 0 | 1; 0 spegne V-1 |
| `activation_height` | 0 | — |
| `asset.name` | caratteri di controllo (sequenze ANSI) | — |
| `decimals` | 255 | — |

Oggi nessun programma stampa `asset.name` [CODE]. Tutto questo vale solo per un manifest che l'utente ha scelto di fissare con il pin. È quindi un rischio di "emittente distratto o malevolo", non di terzi.

### 4.5 `pk_load_checked` e PK sovvertita (C, D)

[REPL `research/F-adversary/attack-w3/pk-fingerprint.json`, `results/extra/status-pkevil.json`; CODE `crates/pbit-circuit/src/lib.rs` `pk_load_checked`, `prove`; `crates/pbit-wallet/src/backend.rs`]

`pk_load_checked` fissa i byte del file, poi deserializza con `Validate::No`; il wallet controlla anche che `vk_id(pk.vk)` sia la VK fissata. Contro un terzo che altera il file questo regge. Contro chi pubblica il manifest (e quindi sceglie il pin) no.

`acceptance/tools/f-attack-w3` costruisce una PK con:
- `delta_g1` = 0;
- `a_query` = [−α, 0, …, G sul filo di `ask`, …].

Risultati:
- il file passa `pk_load_checked` e il controllo della VK;
- la prova non verifica;
- il suo elemento A vale `ask·G`: identico per due record dello stesso wallet, diverso fra wallet diversi.

**Dal vivo.** Con questa PK fissata nel manifest, il wallet di C ha coniato due volte (rc 0) e ha pubblicato due record. Entrambi sono stati rifiutati con `V7_BATCH_FAILED`, ma con lo stesso A (`92da3fdf823bf0df…`). Il wallet non verifica la propria prova prima di salvarla, esportarla o pubblicarla, e `prove` non la verifica.

- Con un relayer la prova viene rifiutata (verifica individuale), ma il relayer vede comunque A.
- Con l'autopubblicazione l'impronta finisce sulla catena.

Con il setup a una parte dichiarato, chi pubblica il manifest rompe già la soundness. La privacy rispetto a lui però è una proprietà diversa, e oggi manca [INF].

## 5. Rischi residui

1. **Setup Groth16 a una parte** (dichiarato): chi ha il seme conia a piacere (T18). Nessun valore reale finché resta così.
2. **PK sovvertita da chi pubblica il manifest** (§4.5): impronta del wallet su ogni prova pubblicata.
3. **CPU dello spam con la configurazione di default** (§2).
4. **`accept_unpaid`**: costo illimitato per il relayer e crescita dello stato pagata da lui (§4.3).
5. **`cancel` non annulla un pagamento** la cui reveal è stata vista; fondi bloccati fino alla scadenza (§4.1).
6. **Autopubblicazione e ripieghi espongono chi paga** (T15). Il collegamento passa per il resto del commit nel wallet Bitcoin.
7. **Ripristino solo da nodo con tutti i blocchi dalla nascita del wallet** (T23). È dichiarato, e ora è segnalato chiaramente da tutti i programmi.
8. **Parametri v0 non vincolati nel manifest** (§4.4).
9. **Non misurato:** correlazione temporale e di rete (IP), dimensione reale dell'insieme di anonimato.

## 6. Cosa deve succedere prima di qualsiasi uso con valore reale

1. Setup multi-parte con trascrizione verificabile.
2. Il wallet verifica ogni propria prova con la VK fissata prima di salvarla, esportarla o pubblicarla (URGENT 24). In più, controlli di coerenza della PK rispetto alla VK.
3. Verifica a thread singolo per envelope (o parallelismo fra envelope) in `pbit-ledger` e nel wallet, e una nuova misura di T19 con la configurazione di produzione (URGENT 26).
4. `accept_unpaid` con un budget (record per blocco, sat al giorno) e senza `--shallow-alone` per i record non pagati, oppure tolto (URGENT 25).
5. Correzione di `pbit publish --id` su un record già minato (URGENT 23).
6. Parametri v0 fissati in `validate()`, e `asset.name` limitato a ASCII stampabile (URGENT 27).
7. Una revisione indipendente esterna del circuito (14 vincoli, ne sono mutati 5) e del codice Rust; mainnet resta fuori dal mandato.
8. Una valutazione legale per giurisdizione (`research/F-adversary/logs/legal-evidence/`, REPORT wave 1), fuori da questa revisione.

## 7. Riproduzione (dalla radice del repository)

```sh
python3 -m unittest acceptance.tests.test_unit acceptance.tests.test_vectors
python3 -m acceptance.tests.run_live --rpcport 18506 --datadir acceptance/.regtest-F
export PBIT_BIN_DIR=acceptance/tools/target-ws10/release PBIT_CONF=7
python3 -m acceptance.tests.run_cross
python3 -m acceptance.tests.t19_cpubench acceptance/results/T19/vk-f-deploy-seed46.bin --reps 5
python3 -m acceptance.tests.run_t19_t34 --n 100 --reps 5
python3 -m acceptance.tests.t19_breakdown
python3 -m acceptance.tests.t19_worstcase
python3 -m acceptance.tests.manifest_probe
python3 -m acceptance.scenario.run_scenario --mode both --rpcport 18536 --p2pport 18546
python3 -m acceptance.scenario.run_extra ext --mode both
python3 -m acceptance.scenario.run_extra t23
python3 -m acceptance.scenario.run_extra pkevil
acceptance/tools/target/release/f-attack-w3 <scratchpad>/aw3
```
