<!-- Trascritto dal coordinatore il 2026-12-22 dal messaggio finale di A, abbreviato: l'harness non lascia scrivere i rapporti agli agenti. L'ultima sezione è del coordinatore. -->

# REPORT — Ruolo A, quinta ondata, fase 2: `pbit-relayer` su Halo 2

Base: `spec/PBIT-v0.md` DRAFT 0.13, `REPORT-wave5-transport.md` §8. Etichette: [REPL] eseguito, [CODE] letto nel codice, [INF] dedotto.

## Cosa è cambiato

- **`pbit-btc/src/publish.rs`:** `SubmitError::{NothingBroadcast, RevealMissing}`; `Coins::{WalletDefault, Confirmed}` con `fund_outputs_from` e `prepare_publish_from`; `CannotFund`. `fund_outputs` e `prepare_publish` hanno la firma di prima.
- **`pbit-btc/src/rpc.rs`:** un nuovo tentativo su connessione nuova, solo se il corpo della richiesta non era ancora partito o se il metodo è di sola lettura. Negli altri casi l'errore dice che il nodo può avere eseguito la richiesta.
- **`pbit-relayer`:** solo `check_record` può costruire un `Checked` e `plan_envelopes` non accetta altro; `publish` ricontrolla ogni file della coda. Più envelope per `publish` (84 TRANSFER o 83 MINT ciascuno), ognuno con una moneta confermata. `config.json` ha un campo `format`; una directory di stato vecchia è rifiutata con un'istruzione. Budget dei non pagati: 20.000 sat al giorno.

## Prove [REPL]

- Unità: `pbit-btc` 17, `pbit-relayer` 18, riga di comando 2.
- Su nodo: 5 test end-to-end del relayer, 8 di `pbit-btc`, 10 di `large_records` (`e10` richiede un secondo nodo).
- 90 record in coda escono in un solo `publish` come 84 + 6 e il ledger vero li applica tutti; due file con una prova casuale e una alterata sono scartati come `BadProof`.
- Con una sola moneta confermata il secondo envelope aspetta un blocco.
- Reveal rifiutata, commit senza reveal, nessuna risposta (proxy): nessun record è pagato due volte. Quattro di queste regole rotte di proposito: il test fallisce ogni volta.

L'errore di B ("Connection reset by peer") non si è riprodotto su un nodo vero: Core v32.1 chiude con un FIN, che `ureq` gestisce. Un ascoltatore locale che manda un reset lo riproduce, e il test fallisce senza il nuovo tentativo.

## Attese dei test cambiate

- `unpaid_budget_per_day`: "due accanto costano meno di uno da solo" valeva solo per record da 664 B. Ora 4.726 sat contro 3.072.
- Tetto giornaliero nell'e2e da 2.500 a 7.500 sat: un record costa 3.072.
- `RelayError::UnknownVk` non esiste più: il test usa il ledger vero.

## Per la fase 3 (F)

- `acceptance/scenario/run_extra.py` presume ancora 5.000 sat al giorno e meno di 6 record pubblicati: con 20.000 il controllo può fallire [INF]. Impostare il tetto in modo esplicito.
- I wallet dei relayer hanno bisogno di una moneta confermata per envelope e per blocco.

## Verifica e correzione del coordinatore (2026-12-22)

- **Difetto trovato rileggendo il codice:** la voce `pending/` era cancellata alla prima conferma della reveal. Dopo una riorganizzazione di un blocco con mempool perso, il relayer non aveva più né la coppia da rimandare né il payload che serve a derivare la chiave del commit: la fee della reveal era perduta.
- **Correzione:** le voci restano fino a 6 conferme. I nullifier si liberano invece appena il commit è speso in un blocco: una prima versione li teneva bloccati, e il test della riorganizzazione ha mostrato che un utente con il pagamento annullato non avrebbe potuto rifarlo.
- **Test nuovo:** nell'e2e dei 90 record, il blocco con i due envelope è invalidato e il nodo riparte senza mempool; il relayer rimanda entrambi e i 90 record sono applicati [REPL].
- **Rieseguiti sul codice finale:** unità 18 + 2, end-to-end 5/5, `pbit-btc` 8/8, `large_records` 11/11 con il secondo nodo (`e10` compreso), scenario 63/25/12 con autopubblicazione e con relayer, 12 passi su 12 in entrambi [REPL].
