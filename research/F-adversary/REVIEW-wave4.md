# REVIEW-wave4: verifica finale delle correzioni (F)

Data: 2026-12-20. Spec: `spec/PBIT-v0.md` DRAFT 0.11 (Δ11).

Codice: commit `083c1c3` (main), compilato da F senza modifiche, con `--locked`, in un target separato (`acceptance/tools/ws11`, ignorata da git).

Ambiente:
- nodo regtest di F sulla porta 18506 e nodi effimeri su 18536/18546;
- ord 0.29.2 con `--address 127.0.0.1` sulla porta 18526;
- macchina libera durante le misure: 10 core, carico medio a 1 minuto 2,7–4,1.

Etichette: [REPL] riprodotto qui, [CODE] letto nel codice, [INF] inferenza.

## 0. Verdetto

Le sei correzioni della wave 4 funzionano tutte contro i miei attacchi della wave 3: URGENT 23, 24, 25, 27 e 28 sono **chiusi**.

URGENT 26 è **chiuso per il difetto** (l'attesa attiva dei thread è sparita: il tempo di sistema scende da 2,9 s a 0,1 s per 1000 record), ma resta **aperto per il default di produzione**:

| Configurazione di `pbit-ledger` | CPU nel caso peggiore | Esito rispetto a 10 µs/vB |
|---|---|---|
| `--threads 1` | 7,1 µs/vB | entro la soglia |
| `--threads 4` | 7,8–8,4 µs/vB | entro la soglia |
| default (10 thread) | 10,8–11,0 µs/vB | fuori di circa il 9% |

Scenario, confronto fra lettori e piano di accettazione passano. Il protocollo è coerente e le difese della wave 3 reggono.

Per un uso con valore reale restano condizioni fuori dal codice (§5), a partire dal setup multi-parte.

## 1. URGENT 23–28

| # | Stato | Evidenza |
|---|---|---|
| 23 (C) ripubblicazione dopo un relayer | **chiuso** | T14g: `pbit publish --id W` dopo che il relayer 2 ha minato W viene rifiutato (rc 1, nessuna portante) [REPL `acceptance/results/extra/status-ext-relayer.json`]. Ora il rifiuto controlla sia il ledger sia il mempool [CODE `pbit-wallet/src/outbox.rs` `publish`]. T14f (dopo un'autopubblicazione) è rifiutato anche lui |
| 24 (C, D) PK sovvertita | **chiuso** | §2 |
| 25 (A) `accept_unpaid` | **chiuso** | §3 |
| 26 (B, D) CPU dello spam | **chiuso per il difetto, aperto per il default** | §4 |
| 27 (B) parametri v0 | **chiuso** | 25 manifest limite [REPL `acceptance/results/manifest-probe.json`]. Rifiutati: `anchor_window` 0 e 2^32−1; `min_carrier_feerate` 0; `decimals` 255; `supply_cap` 0 e 2^63+1; nome vuoto, di 33 caratteri, con escape ANSI o con 0x7f. Accettati: `supply_cap` = 2^63 e nome di 32 caratteri. `activation_height` 0 è accettato: è innocuo e la spec non lo vieta. Il lettore F è allineato e dà gli stessi esiti su tutti i 25 casi |
| 28 (C) limiti di `cancel` | **chiuso** | Il messaggio dice che chi ha visto la reveal può ancora pubblicare il pagamento e che le note restano riservate fino alla scadenza. `crates/pbit-wallet/README.md` (sezione "Self-published payments") lo spiega. L'esperimento si ripete uguale: un terzo pubblica il record annullato, che viene accettato (63/20/17) [REPL `acceptance/results/extra/ext-self/cancel.json`] |

## 2. PK sovvertita (URGENT 24)

`pk_load_verified` [CODE `pbit-circuit/src/lib.rs`] controlla:
- il pin sul file;
- che la VK incorporata sia quella fissata;
- `beta_g1` e `delta_g1` diversi dall'identità, con e(β₁, δ₂) = e(δ₁, β₂);
- la coerenza delle query B in G1 e G2;
- una prova di autotest.

Il wallet poi verifica ogni prova con `verify_prepared` prima di salvarla, esportarla o pubblicarla.

`acceptance/tools/f-attack-w3` prova tre varianti [REPL `research/F-adversary/attack-w3/pk-fingerprint-wave4.json`]:

| Variante | Esito al caricamento | Esito dal vivo (`run_extra pkevil`) |
|---|---|---|
| a: `delta_g1` = 0 più il filo di `ask` (l'attacco della wave 3) | rifiutata: "beta_g1 or delta_g1 is the identity" | il wallet rifiuta la PK (rc 1); nessun record in catena |
| b: `delta_g1` onesto, `a_query` di `ask` sostituita | rifiutata: l'autotest non verifica | — |
| c: `a_query` dell'input pubblico `v_pub_in` spostata di G (è zero nell'autotest, che è un trasferimento) | **accettata** | il wallet scarta il pagamento: "the proof it made does not verify … nothing was stored, exported or published" (rc 1); nessun record in catena |

Prima della correzione la stessa PK della variante a produceva due record con lo stesso A in catena (REVIEW-wave3 §4.5).

Perché ora l'impronta non può uscire [INF]:
- una prova Groth16 che verifica è determinata da (A, B);
- A e B contengono r·δ₁ e s·δ₂, con r e s presi dal generatore casuale del sistema e δ ≠ 0 controllato al caricamento;
- quindi ogni prova pubblicata ha la stessa distribuzione qualunque sia il resto della PK.

Una PK sovvertita può solo impedire di provare (variante c: il MINT diventa impossibile). È un blocco che chi pubblica il manifest fa a sé stesso, non una fuga di dati.

## 3. `accept_unpaid` oltre il budget (URGENT 25)

Il relayer 2 gira con `--accept-unpaid` e il budget di default: 1 record per blocco, 5 000 sat al giorno, 10 in coda.

Prova: Alice, Bob e Carla pagano se stessi con la fee note intestata a sé, in due giri da 3 record simultanei. Il relayer esegue `publish` una volta per blocco [REPL `acceptance/results/extra/ext-relayer/t14.json` caso h].

- **Primo giro:** 1 record non pagato per blocco (altezze 176, 177, 178), poi coda vuota.
- **Secondo giro:** 0 pubblicati in 4 blocchi, con 3 record in coda. Il budget del giorno è esaurito: `unpaid.jsonl` registra 4 × 1 044 sat = 4 176 sat, ne restano 824, meno del costo di un record.
- **Costi:** il relayer ha speso 2 562 sat reali per i 3 record di questa prova. Il budget conteggiato (1 044 a record) è prudente. Gli utenti hanno speso 0 BTC.
- **Lato utente:** i record oltre il budget restano in coda, e le note di chi li ha inviati restano riservate fino alla scadenza (saldo spendibile 2/2/16 invece di 63/16/21; nessuna perdita). Dopo 6 blocchi il wallet segnala il relayer silenzioso.

Il lavoro gratuito ora è limitato per relayer a circa 5 record al giorno. Dieci relayer con il default fanno circa 50 record al giorno a spese loro [INF].

## 4. T19 su `pbit-ledger` completo (URGENT 26)

1000 record spazzatura che superano V0–V6 e falliscono V7. CPU (user + sys) di `pbit-ledger sync` meno un blocco vuoto, mediana di 3 esecuzioni, due ripetizioni complete [REPL `acceptance/results/T19-T34/t19-worstcase-ws11.json`, `-ws11-r2.json`].

| Disposizione | vB per record | Thread | µs/vB di CPU | µs per record (reale) |
|---|---|---|---|---|
| caso peggiore: 1 record per envelope, 20 envelope per tx | 248 | **default (10)** | **10,84 / 10,96** | 530 |
| idem | 248 | `--threads 1` | **7,09 / 7,13** | 1 780–1 800 |
| idem | 248 | `--threads 2` | 7,17 / 7,17 | 1 030–1 040 |
| idem | 248 | `--threads 4` | 7,82 / 8,38 | 690–750 |
| batch di 100 in un envelope | 169 | default | 6,87 / 6,93 | 360 |
| idem | 169 | `--threads 1` | 4,80 / 4,85 | 860–870 |

Carico medio a 1 minuto: 2,65 / 3,56 prima; 2,7–4,1 durante.

**Verdetto T19.**
- A un thread per envelope (la configurazione che la spec §8.5.11 usa per il criterio) il caso peggiore costa 7,1 µs/vB, entro la soglia con il 29% di margine. Un blocco pieno di questo spam (circa 4 030 record) richiede circa 7,1 s di CPU, entro i 15 s di FC-DOS-1.
- Con il default di produzione (10 thread) il tempo reale scende a un terzo, ma la CPU sale a 10,8–11,0 µs/vB, appena fuori soglia.
- Il tempo di sistema è ormai trascurabile (0,1 s per 1000 record), quindi non è più attesa attiva. La causa probabile sono i 6 core di efficienza dell'M4, più lenti a parità di lavoro [INF].

**B:** usare per default il numero di core di prestazione (oppure 4), o dichiarare che il criterio si applica con `--threads 1`.

## 5. Piano di accettazione rieseguito

| Voce | Esito |
|---|---|
| Unitari e vettori | 20/20 |
| Live L01–L28 più reorg | 33/33 |
| Lettore F contro `pbit-ledger` dopo il nuovo ordine di verifica | 38/38 altezze uguali, reorg di 2 blocchi compresa [REPL `acceptance/results/live/cross-results-ws11.json`] |
| Scenario completo, entrambe le modalità | 22/22 |
| `ext` self | tutti i passi ok (T21, ripubblicazione rifiutata, `cancel`) |
| `ext` relayer | tutti i passi ok, con 0 difetti (T14a–g, budget unpaid, T15: 10 portanti e 5 collegamenti) |
| PK sovvertita dal vivo (varianti a e c) | ok |
| T21 | dal solo id del manifest, 4/4 pin |

Resta un difetto minore che non era fra gli URGENT. In T14e Bob pubblica per primo e il relayer 1 subito dopo: la portante del relayer viene minata come `V4_NF_SPENT`. Il relayer controlla solo le proprie portanti nel mempool [CODE `is_pending`], quindi spende una fee inutile. Bob invece non si espone più del dovuto. **A:** controllare nel mempool anche i nullifier delle portanti altrui (bassa).

## 6. Cosa deve succedere prima di qualsiasi uso reale

1. **Setup Groth16 multi-parte** con trascrizione verificabile. Oggi chi ha il seme conia a piacere.
2. **Default dei thread di `pbit-ledger`**, o criterio T19 dichiarato a un thread per envelope (§4).
3. **Revisione esterna indipendente** di circuito e codice Rust. Nella suite di D sono mutati 5 vincoli su 14.
4. **Privacy di rete e di tempo** (IP, correlazione temporale): non misurate. L'autopubblicazione espone chi paga (T15), e i ripieghi su relayer silenziosi la rendono più frequente.
5. **Ripristino:** serve un nodo con tutti i blocchi dalla nascita del wallet (T23). È dichiarato, e i programmi lo dicono.
6. **Valutazione legale per giurisdizione**, fuori da questa revisione.
7. **Mainnet resta fuori dal mandato.** Questa validazione vale solo per regtest.

## 7. Riproduzione

```sh
export PBIT_BIN_DIR=acceptance/tools/target-ws11/release PBIT_CONF=7
python3 -m unittest acceptance.tests.test_unit acceptance.tests.test_vectors
python3 -m acceptance.tests.run_live --rpcport 18506 --datadir acceptance/.regtest-F
python3 -m acceptance.tests.run_cross
python3 -m acceptance.tests.manifest_probe
python3 -m acceptance.tests.t19_worstcase --tag=-ws11
python3 -m acceptance.scenario.run_scenario --mode both --rpcport 18536 --p2pport 18546
python3 -m acceptance.scenario.run_extra ext --mode both
python3 -m acceptance.scenario.run_extra pkevil --variant a
python3 -m acceptance.scenario.run_extra pkevil --variant c
acceptance/tools/target/release/f-attack-w3 <scratchpad>/aw4
```
