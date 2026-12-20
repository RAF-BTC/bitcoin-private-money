# URGENT — ruolo A (Bitcoin Core e trasporto)

Ultimo aggiornamento: 2026-12-20 (UTC). Ogni voce: impatto, prova, chi è toccato.

1. **I dati applicativi devono stare DENTRO il tapleaf (envelope), non negli argomenti del witness.**
   In Core v32.1 un elemento dello stack witness tapscript (esclusi script e control block) > 80 B è non standard (`IsWitnessStandard`, `MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE{80}`, `src/policy/policy.cpp:321-341`; la costante esiste già in v22.0). L'annex è non standard. Le push dentro il tapleaf sono limitate a 520 B per consenso, anche nel ramo non eseguito.
   Prova [REPL]: `logs/30_policy_results.jsonl` (4×80 B accettata; 4×81 B e 2×520 B `bad-witness-nonstandard` ma minate con `generateblock`; 521 B invalida per consenso). Tocca: B (formato), C (wallet), D (dimensione prove).

2. **I dati negli argomenti del witness sono malleabili da terzi.** La firma BIP341/342 non copre gli elementi dello stack witness (copre tapleaf hash e annex). Un terzo ha sostituito 2×80 B di dati: stesso txid, wtxid diverso, entrambe le versioni accettate [REPL] (`logs/30_policy_results.jsonl`, test "stack-item data swapped"). Nell'envelope dentro il leaf invece cambiare 1 byte rompe l'impegno taproot ("Witness program hash mismatch") [REPL]. Conseguenza: identificare i record per txid/inscription ID e mettere tutto ciò che conta nel leaf. Tocca B, C, F.

3. **Dipendenza circolare dimostrata dal codice:** payload → tapleaf → chiave di output del commit → txid del commit → prevout e txid del reveal. Una prova nel leaf non può impegnare né il txid del commit né quello del reveal. Si può legare a ciò che è noto prima del commit (outpoint finanziatori del commit, chiave interna, altezza minima, nonce applicativo) [CODE]/[INF]. L'annex (firmato, fuori dal txid) risolverebbe ma è non standard. Tocca C, D.

4. **Fork BIP-110 (rete pubblica).** In `third_party/bips/bip-0110.mediawiki` (bips@c383715) BIP-110 risulta "Closed" con changelog "Mark as Closed, following a chain split with stalled mining" (2026-08-09). Le regole renderebbero invalidi i tapscript che eseguono OP_IF (cioè ogni envelope ord/Atomicals/generico), le push > 256 B e gli OP_RETURN > 83 B. Le fonti giornalistiche (non verificate on-chain da me) riportano lo split al blocco 961.632 dell'8 agosto 2026 e una catena minoritaria ferma dopo 2 blocchi. Tocca E (stato di attivazione) e il coordinatore (rischio di policy/consenso sul trasporto).

5. **La propagazione dipende dalla policy dei peer.** Con due nodi locali, un nodo con `-datacarriersize=83` (default pre-v30) non ha accettato un OP_RETURN da 1024 B ("datacarrier"), ma ha accettato l'inscription e il blocco che conteneva l'OP_RETURN [REPL] (`logs/90_propagation_datacarrier83.jsonl`). Questo vale solo per la rete locale, non per mainnet.

6. **ord indicizza i record invalidi.** Un'inscription con prova casuale e il replay di un record valido diventano inscription normali, senza charm [REPL] (`logs/60_discriminant.json`). Il validatore applicativo deve essere indipendente da ord. Tocca B, F.

7. **Un byte OP_SUCCESS fuori da una push nell'envelope rende il commit spendibile da chiunque senza firma.** È valido per consenso (minato) e non standard [REPL] (`policy_opsuccess_theft`). I builder devono codificare ogni byte di dati come push. Tocca C, B.

8. **Limiti di pacchetto e cluster che incidono sul batching:** cluster ≤ 64 tx e ≤ 101 kvB; reveal TRUC (v3) ≤ 1000 vB, quindi al massimo circa 3,4 KB di payload. Una catena di commit/reveal non confermata si ferma alla 65ª tx ("too-large-cluster"). Due reveal da circa 51,6 kvB che spendono lo stesso commit non confermato superano i 101 kvB [REPL] (`logs/40_packages.jsonl`, `logs/81_g5_400k_two_parts.json`).

9. **I filtri BIP158 non coprono né witness né OP_RETURN** (`BasicFilterElements`, `src/blockfilter.cpp:187`). Un nodo pruned perde i blocchi oltre la finestra (servizio NETWORK_LIMITED, 288 blocchi). Un client che ricostruisce note e prove ha bisogno di blocchi completi da un nodo archivio [REPL] (`logs/95_pruning.log`). Tocca C, F (G2).

10. **Un wallet dentro un'inscription non è sicuro sul server ord: tutte le pagine `/content/<id>` condividono la stessa origine browser.** Un'inscription diversa ha letto un valore di `localStorage` scritto da un'altra [REPL] (`logs/88_shared_origin_storage.txt`). Dalla content non si può trasmettere una tx: non esiste un endpoint, la CSP limita le richieste a `/content/` e `/r/` dello stesso server, e POST `/r/sendrawtransaction` risponde 404 (`logs/86_recursive_verifier_browser.txt`). Un verificatore di sola lettura invece funziona: ha letto `/r/block` e `/content` e ha verificato il toy proof. Tocca C (wallet) e la discussione G5.

---

# Seconda ondata (2026-12-17) — pbit-btc

W1. **`Cargo.lock` non è aggiornato rispetto ai manifest.** `crates/pbit-ledger/Cargo.toml` (B, modificato il 2026-12-17 alle 11:53) aggiunge dipendenze del workspace, quindi `cargo build --locked` fallisce per tutto il workspace ("cannot update the lock file"). Non ho toccato `Cargo.lock`. Ho compilato e testato pbit-btc in una copia isolata del workspace nello scratchpad: membri `pbit-core` e `pbit-btc`, il `Cargo.lock` della radice copiato, `--offline`, `CARGO_TARGET_DIR` = `target/` della radice. **Azione del coordinatore:** rigenerare il lock.

W2. **Regola di lettura: scelta e da congelare.** Nella spec §7.1 il blocco di codice mostra la foglia esatta, mentre §8.1 parla di "envelope order within the input", cioè di più envelope per input. Ho adottato la regola della **foglia esatta**: un envelope per input; la foglia deve coincidere token per token con `<key32> OP_CHECKSIG OP_0 OP_IF "PBIT" 0x00 <push canoniche> OP_ENDIF` e non può avere nulla dopo. È la regola del lettore provvisorio di B (`pbit-ledger/src/chain.rs`), che concorda su 29/29 vettori (`logs/wave2/xcheck_B_reader_vs_A_vectors.txt`). Vettori per F in `transport/vectors/envelope_v0.json`. **Proposta di modifica alla spec:** in §8.1 togliere "envelope order within the input", oppure dichiararlo sempre 0.

W3. **"Minimal push" nella spec va precisato.** La spec descrive push canoniche per lunghezza (`OP_PUSHBYTES_n` per 1–75 byte). Il "minimal" di BIP62/MINIMALDATA invece codificherebbe i byte singoli 0x00, 0x01–0x10 e 0x81 come `OP_0`, `OP_1`–`OP_16` e `OP_1NEGATE`. Encoder e decoder seguono la tabella per lunghezza: la versione è `OP_PUSHBYTES_1 0x00`. Le due letture non sono intercambiabili, quindi va scritto "canonical length-based push" e non "minimal".

W4. **Con chiave interna NUMS manca un percorso di annullamento.** Recuperare un commit senza reveal pubblica comunque l'envelope (late reveal), perché la foglia è l'unico percorso di spesa. Test `recover_commit_without_reveal` superato. Proposte, una a scelta:
- (a) chiave interna = `commit_key` (key path per annullare, come fa ord con la recovery key). Costo zero, ma rivela la chiave nel control block;
- (b) seconda foglia `<commit_key> OP_CHECKSIG` senza envelope. Costa +32 B nel control block, cioè +8 vB per reveal;
- (c) restare su NUMS e affidarsi a `expiry_height`: un record scaduto ripubblicato è innocuo.

Senza una di queste, un utente che cambia idea dopo il commit esegue comunque il pagamento, se il record è ancora valido.

W5. **Funzioni aggiunte, nessuna firma cambiata.** pbit-btc espone le firme congelate e in più: `Rpc::wallet`, `publish_with` + `SubmitMode` (package 1p1c oppure in sequenza), `recover_commit`, `CommitInfo`, `fund_outputs`, `build_signed_reveal`, `reveal_vsize`, `fee_for`, `parse_envelope_leaf`, `envelope_bytes`, `leaf_is_safe`, `is_op_success`, `nums_key`. **B può ora sostituire** `chain.rs` con `pbit_btc::{BlockData, CarrierTx, extract_envelopes, fetch_block}`.

W6. **Relayer: serve un'API dal ledger.** Le API congelate del ledger non permettono di controllare un singolo record candidato contro lo stato corrente. `Ledger` non è `Clone`, quindi non si può nemmeno simulare `apply_block` su una copia. Richiesta a B, previa approvazione del coordinatore: `Ledger::precheck(&self, record: &[u8], height: u32) -> Result<[Fr; 10], Reject>`, che esegua V0–V6 con lo stesso codice di `apply_block` e restituisca gli input pubblici. Il relayer poi chiama da solo `pbit_circuit::verify`. Senza questa funzione il relayer dovrebbe duplicare V3/V6, e una divergenza (per esempio sull'hash del blocco di ancoraggio) annullerebbe l'intero batch.

W7. **`fetch_block` richiede blocchi non potati.** Con verbosity 3 servono i dati di undo per i prevout; su blocchi potati fallisce con un errore esplicito. V-1 usa la vsize BIP141 = ceil(weight/4), non quella corretta per i sigops.

## Aggiornamento 2026-12-17, dopo le decisioni del coordinatore

- **W4 applicato.** La chiave interna del commit è ora la chiave di firma. `recover_commit` annulla il commit via key path: 111 vB, nessun envelope on-chain (test `recover_commit_without_reveal`).
- **Soglia di fee V-1.** `publish` e `publish_with` rifiutano una fee-rate sotto la soglia. `publish_with` riceve `min_carrier_feerate` come parametro nuovo; `publish` usa la costante v0 = 1 sat/vB. Le firme congelate non cambiano.
- **V-1 verificata su regtest.** Una reveal a 0,5 sat/vB con un record valido viene minata e il ledger la rifiuta (`Reject::FeeFloor`), con lo stato invariato.
- **W7, relayer.** Il seme è di 64 byte casuali, non un mnemonico BIP39. Le note di fee si spendono solo con un wallet che accetti un seed64. Per allinearlo a `pbit-wallet` (C) serve `bip39` tra le dipendenze di `pbit-relayer`: decisione del coordinatore, perché tocca `Cargo.lock`.
- **W8.** `crates/pbit-btc/Cargo.toml` elenca `pbit-core`, che non viene usato (avviso di cargo). Rimuoverlo cambia una dipendenza nel lock: lo lascio al coordinatore.

## 2026-12-17 — spec 0.7 §7.1 e §8.2.1 in pbit-btc (per B e F)

**U-A1 (B, bloccante):** `pbit_btc::extract_envelopes` ha ora la firma approvata `extract_envelopes(tx: &Transaction, prevouts: &[TxOut])`. Legge solo input taproot script-path:
- il prevout è witness v1 con programma da 32 byte;
- il witness ha almeno 2 elementi e nessun annex;
- l'ultimo elemento è un control block di 33+32k byte, con k ≤ 128 e primo byte & 0xfe == 0xc0;
- un input senza prevout non viene letto.

`crates/pbit-ledger/src/lib.rs:317` va cambiato in `extract_envelopes(&ctx.tx, &ctx.prevouts)`; in alternativa c'è il nuovo `ctx.envelopes()`. Finché non cambia, pbit-ledger (e quindi pbit-wallet e pbit-relayer) non compila.

**U-A2 (F, lettore Python):** i vettori `transport/vectors/envelope_v0.json` contengono `input_vectors`: 9 casi (prevout scriptPubKey + witness → payload atteso oppure `null`). Fra questi un input P2WSH con il template nel penultimo elemento, che va ignorato, e un P2WPKH che imita uno script path. Rigenerabili con `python3 -I transport/gen_vectors.py`.

**U-A3 (tutti):** forma delle portanti pubblicate da `publish` / `publish_with`, cioè autopubblicazione del wallet di C e relayer:
- firma solo SIGHASH_DEFAULT;
- la fee sta nella portante: il CPFP non conta per V-1;
- un solo output `OP_RETURN OP_PUSHBYTES_4 00000000` da 0 sat, quindi niente più output da 546 sat restituito al wallet (review C8: quegli output venivano poi spesi in nuovi commit e concatenavano le pubblicazioni);
- nLockTime anti-fee-sniping come Core su commit, reveal e annullamento;
- il valore del commit è uguale alla fee della reveal, con un minimo di 330 sat (dust P2TR): una reveal piccola paga quindi un po' più della fee-rate richiesta.

Misure (regtest):

| Payload | vB reveal | Fee |
|---|---|---|
| 1 B | 104 | 330 sat |
| 520 B | 234 | — |
| 50 KB | 12.676 | — |

Ogni reveal costa 28 vB in meno di prima.

**U-A4 (C):** revisione del wallet in `research/A-core/REVIEW-of-C-code.md`. Tre rilievi di gravità media:
- C1: manca il vincolo SHA256 sul manifest;
- C2: dopo un ripristino si riusa `commit_key_0` e le reveal diventano collegabili tramite il control block;
- C3: manca un comando di annullamento, e il record viene cancellato alla scadenza anche se il commit è ancora da spendere.

C2 e C3 richiedono anche una decisione sulla spec (§3.2).

**U-A5 (coordinatore):** ho tolto `thiserror` da `crates/pbit-btc/Cargo.toml`, dove non era usato. Il lock va aggiornato da te.

## 2026-12-19 — correzioni dalla revisione di C (R-1…R-5, A-1)

- **Fatto, nessuna firma congelata toccata:**
  - **R-1:** un record con anchor a meno di 6 blocchi non condivide mai l'envelope; aspetta, oppure viaggia da solo con `--shallow-alone`.
  - **R-2:** nessuna ripubblicazione mentre la reveal è nel mempool.
  - **R-3:** la nota di fee si controlla prima di precheck e prova.
  - **R-4:** lo stato del ledger illeggibile viene ricostruito dalla catena.
  - **R-5:** `pending/` scritto prima della trasmissione, più `recover`.
  - In pbit-btc: nuovo `prepare_publish` / `Prepared::submit`; `recover_commit` con ripiego OP_RETURN-only quando il resto sarebbe dust.
  - Test di regressione con la reorg: H applicato, M nullo da solo, 3 esecuzioni su 3 (`logs/wave2/relayer_e2e_R3_run*.log`).
- **A-1 tocca una firma congelata, non applicato:** `publish(rpc, wallet, key, payload, feerate)` non conosce il manifest. Propongo `publish(rpc, wallet, key, payload, feerate, min_carrier_feerate: f64)`. L'unico chiamante esterno è `pbit-wallet/src/backend.rs:181` (C), che passerebbe `manifest.min_carrier_feerate`. Attendo la decisione. Intanto il wallet di C controlla la soglia da sé (`plan::check_feerate`) e il relayer usa `publish_with`/`prepare_publish` con il valore del manifest.
- **Novità per C (wallet):** con nLockTime anti-fee-sniping (= tip), un reorg di 1 blocco rende non-finali le tx appena trasmesse, e Core le **toglie dal mempool**. Il relayer ora ritrasmette commit e reveal dai `pending/`. Il wallet di C conserva il record, ma non le tx grezze: dopo un reorg un'autopubblicazione resta fuori dal mempool, finché non scade o finché `pbit publish` non viene rieseguito (con un nuovo commit, quindi il vecchio va annullato). Proposta: conservare commit e reveal grezzi nell'outbox e ritrasmetterli a ogni `pbit sync`.

## 2026-12-19 — A-1 applicato; chiave di commit per payload (spec DRAFT 0.9 §3.2)

- **A-1 [CODE]:** la firma ora è `publish(rpc, wallet, key, payload, feerate, min_carrier_feerate: f64)`. Ho cambiato solo la riga 190 di `pbit-wallet/src/backend.rs` (eccezione coordinata). In quella riga la soglia del manifest non è disponibile: `BtcPublisher` contiene solo `rpc` e `core_wallet`, e il trait `Publisher` non riceve il manifest. Per questo passa `pbit_btc::V0_MIN_CARRIER_FEERATE` (1,0). La soglia del manifest resta controllata da `plan::check_feerate` di C. **Per C:** per passare `manifest.min_carrier_feerate` serve un campo in `BtcPublisher` o un parametro nel trait. Sono righe tue: non le ho toccate.
- **§3.2 [CODE]:**
  - il relayer usa `commit_key_for_payload(seed64, P)` al posto del contatore. `Pending.key_index` è stato rimosso: i file `pending/` vecchi si leggono ancora, perché il campo in più viene ignorato.
  - `recover` ricava la chiave da `pending/<txid>.payload`, dopo aver verificato `payload_sha256`. `pending/` resta e serve ancora alla ritrasmissione.
  - I test e2e usano `commit_key_for_payload`. Il test unitario confronta la chiave con `vectors/crypto/keys.json` seed_a.
- **[INF]:** con la chiave per payload, lo stesso payload pubblicato due volte finisce sullo stesso indirizzo di commit, e le due pubblicazioni diventano collegabili. Il relayer lo evita con R-2 e `pending/`. Il wallet di C dovrebbe evitarlo allo stesso modo: dopo un `recover`, non ripubblicare lo stesso payload identico.

## 2026-12-19 — terza ondata (spec DRAFT 0.10)

- **F URGENT 15 [CODE]:** `parse_envelope_leaf` rifiuta una foglia con zero chunk. Il vettore del decoder è stato rinominato in "valid header, zero chunks -> none" e ora si aspetta `null`, come F. `CommitInfo::for_payload` rifiuta un payload vuoto, quindi `publish` e `recover_commit` non possono più produrre quella foglia.
- **F URGENT 19 [CODE]:** `FeePolicy { min_fee, accept_unpaid }`, disattivata per default. Si attiva con `init --accept-unpaid` e resta salvata in `config.json`.
  - Una nota di fee che non si decifra viene accettata come lavoro non pagato (`unpaid: true`).
  - Una nota che si decifra ma è errata, o sotto `min_fee`, è ancora rifiutata. Precheck e prova non cambiano.
  - `plan_envelopes` mette i record pagati prima di quelli non pagati.
- **[INF] per C e F:** nel ripiego la nota di fee resta intestata al primo relayer. Lo paga comunque, quando il secondo relayer pubblica il record.
- **Percorsi dei test [CODE]:** i default di cookie e datadir derivano da `CARGO_MANIFEST_DIR`. Le directory temporanee dell'e2e usano `CARGO_TARGET_TMPDIR`: la versione sanificata usava la stringa letterale `<scratchpad>/…`, che creava una cartella con quel nome nella directory corrente. Il riavvio del nodo nell'e2e ora usa `-daemonwait` con nuovi tentativi, al posto di `pgrep` sul datadir.
- **Coordinatore, `.gitignore` [CODE]:** in fondo al file c'è un elenco che coincide con `ls research/A-core`: REPORT.md, URGENT.md, logs, scripts, sources.md, regtest… I pattern non sono ancorati, quindi escludono anche `URGENT.md`, `logs` e `scripts` in qualsiasi cartella del repository. Tra i file esclusi c'è `research/A-core/scripts/btclib.py`, che serve a `transport/gen_vectors.py`. Se non è voluto, va corretto: il file è tuo e non l'ho toccato.

## 2026-12-20 — quarta ondata (spec DRAFT 0.11, F URGENT 25)

- **Budget per i record non pagati [CODE]:** `UnpaidBudget { max_per_block, max_sat_per_day, max_queued }`. Si imposta con `init --unpaid-max-per-block/--unpaid-max-sat-per-day/--unpaid-max-queued` e resta salvato in `config.json`.
  - Default: **1 record per blocco, 5.000 sat ogni 24 ore, 10 in coda.**
  - Costo addebitato a un record non pagato: la fee di reveal che aggiunge ai record pagati. Senza record pagati nell'envelope: tutta la reveal più un commit stimato in 250 vB.
  - Valori misurati a 2 sat/vB: 1.044 sat per un record da solo, 670 sat per due record accanto a un pagato.
  - Le spese vanno in `unpaid.jsonl` prima della trasmissione.
- **Mai da soli [CODE]:** un record non pagato non va mai in un envelope tutto suo, nemmeno con `--shallow-alone`. Aspetta che l'anchor sia profondo almeno 6 blocchi.
  - I pagati hanno ancora la precedenza.
  - `submit` rifiuta un record non pagato quando la coda dei non pagati è piena (`UnpaidQueueFull`).
- **[INF]:** con il budget la spesa massima per i record non pagati è dichiarata e limitata. Restano possibili record di spam validi, che fanno crescere lo stato di tutti, ma solo dentro quel budget.
- **F URGENT 29 [CODE]:** prima di pianificare, `publish` legge le portanti nel mempool con `pbit_btc::mempool_envelopes`, che usa la stessa regola di lettura dei blocchi. I prevout si prendono dal genitore nel mempool, altrimenti da `gettxout`.
  - Un record con un nullifier già speso da una portante nel mempool resta in coda ma non viene pianificato. Compare in `in_mempool_carrier` insieme al txid della portante.
  - Se quella portante viene minata, il controllo successivo scarta il record (`NullifierSpent`). Se sparisce, il record viene pubblicato.
  - Se la lettura del mempool fallisce, non si pubblica nulla.
  - Nuovo metodo `Rpc::call_opt`: restituisce `None` per l'errore -5 ("non trovato").

## 2026-12-20 — quinta ondata (spec DRAFT 0.12, record da 4.696 B)

Misure su regtest con Core v32.1 e `-acceptnonstdtxn=0`: `transport/large_records.csv`, `research/A-core/logs/wave5/`, rapporto `REPORT-wave5-transport.md`. Nessuna voce è bloccante.

- **U-A6 (coordinatore; spec §7.2 Δ12, cifra imprecisa) [REPL]:** "A TRANSFER record adds about 1,176 vB to its carrier". Misurato: **1.181,53 vB** (4.726,13 WU) per ogni record aggiunto allo stesso envelope. I 1.176 vB non contano le intestazioni delle push: 3 B ogni 520 B di payload, cioè 5,8 vB sui 4.032 B in più della prova. Proposta: "about 1,182 vB". Il resto del paragrafo è confermato:
  - 84 record TRANSFER per portante standard, esatti (397.410 WU); con 85 il nodo risponde `tx-size`. I record MINT sono 83.
  - 842 record nel blocco prodotto dal template di default, 843 in un blocco costruito a mano.
  - Le portanti sono versione 2 e il limite TRUC di 1.000 vB non si applica: reveal da 1.286 vB e da 99.353 vB accettate con il commit non confermato, come package e in sequenza, e arrivate a un secondo nodo.
- **U-A7 (coordinatore, C, relayer in fase 2; la spec tace) [REPL]:** al posto del limite TRUC valgono i limiti di cluster (101.000 vB, 64 tx) e di package (404.000 WU, 25 tx) su commit, reveal e loro antenati non confermati.
  - Due envelope da 43 record o più non entrano nello stesso cluster. Succede quando il secondo commit spende il resto non confermato del primo: `too-large-cluster`.
  - `submitpackage` di Core v32.1 non è atomico: quando rifiuta la reveal ha già accettato il commit. L'output di commit, che vale tutta la fee della reveal, resta in attesa.
  - Proposta per §7.2 o §10: chi pubblica deve tenere commit, reveal e antenati non confermati dentro un cluster; in pratica una moneta confermata per ogni envelope grande.
- **U-A8 (C, wallet) [REPL][CODE]:** `pbit_btc::submit_pair`, e quindi `publish` e `Prepared::submit`, ora chiede prima al nodo con `testmempoolaccept`. Se il nodo rifiuterebbe la reveal, restituisce l'errore "the node would refuse the reveal (…): nothing was broadcast" e non trasmette nulla. Prima trasmetteva il commit e falliva sulla reveal. Chi teneva uno stato per il commit rimasto solo deve trattare questo errore come "non è successo nulla" e riprovare dopo il blocco seguente. Limite del wallet Core, indipendente dalla dimensione: 13 pubblicazioni di seguito dalla stessa moneta tra due blocchi; alla 14ª `fundrawtransaction` rifiuta.
- **U-A9 (B, F; lettori) [REPL]:** una reveal sopra 400.000 WU è valida per consenso. Un envelope con 840 record (3.970.351 WU) è stato minato con `generateblock` e riletto da `extract_envelopes`; il secondo nodo ha accettato il blocco. Un lettore non può assumere al massimo 84 record per envelope. Con la regola "tutto o niente per envelope" (§8.2.3) un solo envelope può chiedere 840 verifiche, circa 5,5 s a 6,6 ms l'una [INF].
- **U-A10 (coordinatore, fase 3) [REPL]:** `benchmarks/results/cost_model.csv` e il modello di `research/D2-halo2/REPORT.md` §4 usano la reveal con output P2TR, sostituita il 2026-12-17 (C8) da un output OP_RETURN: 28 vB in meno. Con la reveal di oggi un record da 664 B costa 272 vB di reveal e 426 vB in tutto, non 300 e 454. Con 4.696 B: 1.286 e 1.440 vB, non 1.308 e 1.462. Il costo fisso per portante è 258,47 vB, non 286,28. Valori misurati: `transport/large_records_cost_model.csv`.
