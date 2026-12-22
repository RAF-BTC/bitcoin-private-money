<!-- Trascritto dal coordinatore il 2026-12-22 dal messaggio finale di C, abbreviato: l'harness non lascia scrivere i rapporti agli agenti. -->

# REPORT — Ruolo C, quinta ondata, fase 2: `pbit-wallet` su Halo 2

Base: `spec/PBIT-v0.md` DRAFT 0.13, `decisions/04-halo2-migration.md`. Etichette: [REPL] eseguito, [CODE] letto nel codice, [INF] dedotto.

## Comandi [REPL]

Tutti con `--offline --release -p pbit-core -p pbit-wallet`.

| Comando | Esito |
|---|---|
| `build --all-targets`, `clippy --all-targets`, `fmt --check` | exit 0, nessun avviso |
| `test` | `pbit-core` 44/44, `pbit-wallet` 36/36, con prove Halo 2 vere negli scenari |
| `run_scenario --mode self` | exit 0, 12 passi su 12; i due lettori concordano a ogni altezza |

## Cosa è cambiato

- **Chiavi:** un solo `Arc<ProverContext>` per comando che parla con il nodo. Nessun file di chiavi nel deployment.
- **Ledger:** si apre con `try_new_pinned` / `load_pinned`. Un `ledger.json` inutilizzabile produce una riga di avviso e una rilettura dalla catena; `cache.json` è cancellato subito, `wallet.json` non è toccato.
- **Versione diversa:** un manifest per un altro circuito dà "This wallet version does not match the deployment".
- **Input fittizi:** erano già casuali. Un test fallisce se la casualità diventa costante.
- **`examples/regtest_deployment.rs`:** scrive solo il manifest, uguale byte per byte a quello dello scenario di F.
- `address.rs` e `encryption.rs` non richiedevano modifiche.

## Esiti della pubblicazione [REPL, su regtest]

| Caso | Come è stato provocato | Risultato |
|---|---|---|
| Il nodo rifiuterebbe la reveal | `-datacarrier=0`, `-limitclustersize=1` | mempool vuoto, pagamento ancora in attesa, motivo e comando successivo mostrati |
| Commit partito, reveal rifiutata | proxy che nasconde `testmempoolaccept` e `submitpackage` | "half sent"; `sync` manda solo la reveal, `cancel` funziona |
| Invio eseguito senza risposta | proxy che perde la risposta | la coppia è conservata e `sync` la completa |

## Test tolti o sostituiti

- `proving_key_pin_is_checked_before_proving`: tolto, non esiste più un file di chiave.
- `a_subverted_proving_key_never_yields_a_record`: ora `an_invalid_proof_never_yields_a_record`; resta la metà sulla prova alterata.

## Scelte confermate dal coordinatore

1. I record 0x00 in attesa non si pubblicano e non si esportano; le loro note sono libere subito. Uno già autopubblicato resta finché il suo commit non è speso (`pbit cancel`). Ora in spec §10 Δ15.
2. Quando il nodo rifiuta la coppia prima dell'invio, la coppia firmata è dimenticata. Una pubblicazione successiva riusa lo stesso indirizzo di commit: l'ha visto solo il nodo dell'utente.

## Rilievi sulla spec

- §10 non diceva cosa fare dei record di una versione precedente: aggiunto.
- §7.2 dava 154 vB per il commit; misurati 165, probabilmente per il tipo di moneta che lo finanzia [INF]: aggiunto.

## Non verificato

- Una directory vera dell'epoca Groth16: usati un file di ledger con l'etichetta cambiata e un record 0x00 sintetico.
- `burn` su nodo.
