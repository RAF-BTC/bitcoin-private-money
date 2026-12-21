# URGENT — agente B (Ordinals/Runes)

Data: 2026-12-16 UTC. Tutte le prove su regtest isolato (rpc 18502), ord 0.29.2 (`5df8612`), bitcoind v32.1.0.
Log completi: `logs/runes-exp/state.json`, `logs/runes-exp/summary.txt`, transazioni grezze `logs/runes-exp/*.rawtx.hex`.

## U1. Dati applicativi messi *dentro* il runestone bruciano le Rune in ingresso [REPL] [CODE]

Rune di test `PRIVATE•BIT•RUNE` (id 128:1). Ogni riga: input = 100 unità; Bitcoin Core v32.1 `testmempoolaccept` = allowed per **tutte** (Core non protegge: le regole Runes non sono consenso).

| Scenario | Cosa si è aggiunto | Verdetto ord | Esito saldi |
|---|---|---|---|
| S04 | commitment a 32 byte sotto tag **pari** sconosciuto (32) | cenotaph `unrecognized-even-tag` | 100 bruciate |
| S05 | commitment come interi dopo gli edict (body) | cenotaph `trailing-integers` | 100 bruciate |
| S06 | ciphertext 64 byte come push aggiuntivo nello stesso OP_RETURN OP_13 | cenotaph `edict-output` (i push vengono concatenati e letti come varint/edict) | 100 bruciate |
| S07 | opcode non-push (OP_1 "versione") dopo il payload | cenotaph `opcode` | 100 bruciate |
| S08b | due OP_RETURN OP_13, il **primo** invalido | cenotaph (conta solo il primo) | 100 bruciate |
| S09 | edict che manda 37 all'OP_RETURN con la nota | runestone valido | 37 bruciate |
| S10 | `pointer` che punta all'OP_RETURN con la nota | runestone valido | 63 bruciate |
| S12 | nessun runestone, solo output OP_RETURN | nessun artifact | 100 bruciate |
| S13b | mint + tag pari | cenotaph | mint conteggiato nel cap, 100 bruciate |

Sicuri (nessuna perdita, ord standard non vede i dati): OP_RETURN separato **senza** OP_13 in qualsiasi posizione (S02), tag **dispari** sconosciuto (S03), secondo runestone dopo uno valido (S08a), inscription nello stesso reveal (S11a/b).

Codice: `crates/ordinals/src/runestone.rs::Runestone::decipher` (flaw → `Artifact::Cenotaph`), `src/index/updater/rune_updater.rs::index_runes` (cenotaph → tutto `unallocated` in `burned`; output OP_RETURN → `burned`).

**Conseguenza per A/C/D/E/F**: un formato che vuole convivere con Runes deve mettere note/prove **fuori** dal runestone (inscription o OP_RETURN senza OP_13) e il wallet deve validare il runestone con un decoder identico a ord *prima* di firmare. Nessun livello di Bitcoin rifiuta la tx.

## U2. Default implicito: senza `pointer` il resto va al primo output non-OP_RETURN [REPL]

S01b: edict 37→Bob senza `pointer`: Bob riceve **100** (37 + 63 di resto implicito). `ord wallet send` dell'intero saldo non mette nessun runestone e si affida a questa regola (log `logs/send-to-K1.json`, tx `1d6800fc…8531`).

## U3. ord 0.29.2 wallet + bitcoind v32.1: serve `-deprecatedrpc=bip125` [REPL]

Senza il flag, `ord wallet batch` fallisce dopo aver trasmesso il commit (`missing field bip125-replaceable`); si recupera con `ord wallet resume`. Fonte: `third_party/bitcoin-v32.1/doc/release-notes.md` (righe 125–131, 268–271). Rilevante per chi usa ord wallet su v32.1 (A, E, prototipo).

## U4. Pool a chiave singola: ord segue l'UTXO, non la nota [REPL]

S14a/S14b: deposito di 100 a una chiave "pool" K3 con OP_RETURN di nota; poi K3 da sola sposta l'UTXO a K2 senza alcuna prova. Core e ord accettano; ord mostra K3 e poi K2 come titolari pubblici. Nessun indexer di progetto può impedirlo, può solo dichiarare il proprio stato divergente.

## U5. Alkanes/Protorunes: in alkanes-rs@ea38c87 (main) il protoburn Rune→protorune è compilato solo nei test [CODE]

`crates/protorune/src/lib.rs` (righe ~1406-1415): `// TODO: Enable this at a future block when protoburns have been fully tested. For now only enabled in tests` seguito da `#[cfg(test)] { protostones.process_burns(...) }`; l'header del crate dice che il wasm canonico "ignores runes and protoburns at the application layer". Un protoburn manda le Rune all'output OP_RETURN del runestone: per ord sono **bruciate** (stesso meccanismo di S09), e l'indexer Alkanes di produzione non le accredita. Quindi oggi non esiste un percorso "Rune esistente → Alkanes" (rilevante per l'opzione 4 del mandato e per E/F). Non verificato su mainnet: nessuna tx osservata.

## U6. Precedente più vicino verificato: Tacit, pool schermato nativo Bitcoin [CHAIN] [REPL]

tx mainnet `2556426c6dd2a320794e57824954ca399d512ab894937e38e0567d6fc0c9cfe3` (blocco 969148): envelope `OP_FALSE OP_IF "TACIT" 0x01 …` in tapscript (non "ord": ord 0.29.2 non vede né inscription né runestone), opcode 0x6C `T_BTC_SHIELD`, prova Halo2-KZG 2080 byte. Verificata in locale con i crate del progetto (`z0r0z/tacit@8c3647f`) e la vk pinnata: valida; byte della prova o del body alterati → invalida. Log: `logs/tacit-shield-check-2556426c….log`. Dettagli in REPORT §5.

## U7. BN254 e i precedenti più vicini (aggiunto dopo la richiesta del coordinatore, 2026-12-16)

- Il post EF del 2026-12-06 esiste (copia in `logs/web/ef-bn254-warning.html`). Dice: "BN254 should now be treated as insecure, including against classical, non-quantum attackers". **Non** indica attacco, livello di sicurezza o primitive colpite. Fonti secondarie: ~60 bit secondo Buterin (contestato); un attacco proposto richiederebbe 2^97,1 byte di memoria. [TEAM-EF] + secondarie.
- **Tacit, pool Bitcoin.** Halo2-KZG su BN254 (`pin.json`: `halo2-kzg-bn254`; `srs.rs`: `halo2curves::bn256`). SRS: Hermez `powersOfTau28_hez_final_18.ptau` (BLAKE2b pinnato, CID IPFS in `docs/CEREMONY.md`). La knowledge soundness è assunta sotto q-DLOG in AGM su BN254 (security A3a) → **il precedente eredita il rischio**. È a rischio la soundness (contraffazione di note), non la privacy: la ZK deriva dal blinding (A3a); le note sono cifrate con ECDH secp256k1 + AEAD keccak; BabyJubJub è un'assunzione separata (A5a) [CODE] [INF].
- **[INF] Una contraffazione nel pool Tacit non sarebbe rilevabile on-chain.** Gli importi sono nascosti anche ai confini shield/exit e le note trasparenti sono commitment Pedersen. Non esiste un "turnstile" pubblico per asset come in Zcash. Note contraffatte uscirebbero come note Tacit trasparenti indistinguibili.
- Altri in BN254: SHORD (Groth16 `bn128`, già a contributo singolo), mixer legacy e AMM batch di Tacit (Groth16), lato Ethereum di Tacit (wrap SP1 Groth16). Nel repo Tacit è in corso una cerimonia **BLS12-381** (`ceremony-phase1`, `ceremony-bls-phase2`) per le prossime chiavi SP1 e il pool EVM v2. Nessun documento la collega al pool Bitcoin 0x6C/0x6D [CODE].
- Per il prototipo: BRC2.0 ha anche precompile BLS12-381 (0x0b–0x11 da PRAGUE, mainnet h 923.369) [CODE]. Evitare BN254 nelle scelte del ruolo D.

## U8. Privacy reale di Tacit osservata on-chain [CHAIN]

L'indirizzo `bc1qcatf4qjqmyxr54phznwsr7r79l47uxena4yt20`:
- finanzia lo shield `d5faeb81…` (blocco 979887);
- finanzia il commit della spend `2b45f19a…` (blocco 980180);
- riceve l'exit di quella spend (`dest_spk_hash` verificato).

Shield ed exit sono collegati dall'indirizzo che paga le fee e dall'indirizzo di uscita. I carrier del relayer sono concatenati dall'UTXO `bind` (`8f02fc18…:0` → `755ff85e…`). Log: `logs/tacit-chain-linkage.txt`. Quando l'utente pubblica da sé, chi paga le fee è visibile.

## U9. Regole di formato (incluse le osservazioni di A)

1. **Validità.** ord indicizza come inscription normali anche record con prova casuale e i replay (A). L'inscription ID o il numero non sono mai l'identità di una nota: deduplicare per nullifier o commitment.
2. **OP_13.** Un OP_RETURN che inizia con OP_13 è un runestone (A). Ord legge solo il primo (S08b). Un OP_RETURN applicativo con OP_13 messo prima del runestone vero lo sostituisce e produce un cenotaph: brucia anche le Rune di un input runico usato per sbaglio come fee.
3. **Input runici come fee.** Se non c'è runestone, le Rune di quell'input vanno al primo output non-OP_RETURN (S01b/S11b): può essere quello del relayer [INF].
4. **OP_SUCCESS nell'envelope** (A).
   - Core: la pre-scansione in `interpreter.cpp:1847-1861` fa riuscire la leaf senza condizioni. `policy.h:130` (DISCOURAGE_OP_SUCCESS) la rende non standard ma valida per consenso: un miner può prendersi il commit appena vede lo script. [CODE]
   - ord: `envelope.rs` (`Some(_) => return Ok((false, None))`) abbandona l'envelope, quindi nessuna inscription. [CODE]
   - Regola: l'encoder usa solo push canoniche e verifica che la leaf non contenga OP_SUCCESS prima di finanziare il commit.

## U10. Seconda ondata, ledger: carrier sotto 1 sat/vB passano il mempool di Core ma il ledger li ignora [REPL] [CODE]

`third_party/bitcoin-v32.1/src/policy/policy.h:70`: `DEFAULT_MIN_RELAY_TX_FEE{100}` (0,1 sat/vB); `getmempoolinfo` su regtest mostra `minrelaytxfee 0.00000100`.
- Smoke test (`logs/ledger-smoke/`): envelope PBIT a 0,333 sat/vB (`58354fef…`, blocco 4603). `testmempoolaccept` = allowed e la tx è minata, ma `pbit-ledger sync` riporta `FeeFloor` (V-1, manifest `min_carrier_feerate = 1`).
- Lo stesso record a 10 sat/vB (`feeb8dac…`) viene letto e decodificato, poi rifiutato con `UnknownVk` (manifest senza VK, voluto).
- **Per A (relayer) e C (wallet):** pagare almeno `min_carrier_feerate` sulla vsize BIP141 calcolata da `fetch_block`; altrimenti il record si perde in silenzio pur essendo on-chain.

## U11. Digest di stato §8.4: ordine dei nullifier

Implementato come ordinamento per byte delle codifiche LE a 32 byte (`BTreeSet<[u8;32]>`). Il lettore di F (`acceptance/reader/ledger.py`, `nf_sort="bytes"` di default) fa lo stesso. La spec §8.4 dice solo "sorted nullifiers": va scritto esplicitamente (coordinatore).

## U12. Ledger: aggiunte all'interfaccia (nessuna firma congelata cambiata)

- `try_new` (errore se `vk_sha256` del manifest ≠ `pbit_circuit::vk_id`) e `try_apply_block`. `apply_block` va in panico se il blocco non si collega: usare `try_apply_block` o `sync`.
- `sync_from(ChainSource)`, `rollback_to`, `reset`, `digest_at`, `digests`, `load_with_verifier`.
- `with_verifier` serve solo ai test di regola; `Ledger::new` e `load` usano sempre `pbit_circuit::batch_verify`.
- `precheck` (approvata) usa lo stesso `check_cheap` di `apply_block`.
- Il ledger traccia i blocchi da `activation_height − 1`, così un record nel blocco di attivazione può ancorarsi alla radice vuota del blocco precedente.

## U13. Spec 0.7: `VkEntry` acquisisce `pk_sha256` — per C, A, F (2026-12-17)

- `pbit_core::manifest::VkEntry` ha il nuovo campo obbligatorio `pk_sha256: String`: SHA256 della proving key compressa canonica (§8.5.10). Cambio di firma approvato dal coordinatore.
- In JCS la chiave va fra `index` e `system`: `{"index":0,"pk_sha256":"…","system":"…","vk_inscription":"…","vk_sha256":"…"}`. Esempio canonico con SHA256 in `vectors/records/manifest_example.json`.
- I manifest JSON senza `pk_sha256` non si deserializzano più.
- **Da adeguare (file non miei):**
  - C: `crates/pbit-wallet/examples/regtest_deployment.rs:34`;
  - A: `crates/pbit-relayer/tests/regtest_e2e.rs:105`.
  - Finché non sono adeguati, `cargo test --locked --release --workspace` non compila (E0063).
- **F:** il lettore Python deve accettare e propagare il campo. Il JCS resta ordinato per byte.

## U14. Ledger allineato alla spec 0.7 — per F (secondo lettore) e A (relayer)

- **Batch per envelope** (§8.2.3): se fallisce il batch di un input, si annullano solo i suoi record. Gli envelope successivi della stessa tx vedono i record già impegnati degli envelope precedenti. I pesi deterministici restano legati al txid della tx portante.
- **Aritmetica esatta** (§8.5.6): somme in u128; all'avvio il ledger rifiuta `supply_cap > 2^63`.
- **Dati mancanti** (§8.5.7):
  - un blocco i cui prevout non coprono ogni input non-coinbase è rifiutato con `MissingData`, senza toccare lo stato;
  - `sync_from` si ferma all'altezza precedente e lo segnala in `SyncReport.halted = Some((h, motivo))`; la CLI esce con errore;
  - una sync successiva riprende dal punto di arresto.

## U15. Manifest 0.10 (F URGENT 17), per C, A, F (2026-12-19)

- `Manifest` ha due campi nuovi obbligatori, `poseidon_params_inscription` e `spec_inscription`. Il formato è ord `<txid>i<index>`: 64 hex minuscole, `i`, indice decimale u32 senza zeri iniziali.
- I campi delle struct sono dichiarati nell'ordine canonico; in `VkEntry` l'ordine è `index, pk_sha256, system, vk_inscription, vk_sha256`.
- `Manifest::validate()` controlla: testo ASCII, pin a 32 byte in hex minuscolo, id di inscription validi (inclusi i `vk_inscription`). La chiamano `from_canonical_json` e tutti i costruttori del ledger: valori come `"none"` o `"test"` ora sono rifiutati.
- Nuova `pbit_core::manifest::parse_inscription_id`, che restituisce i 36 byte `txid (ordine interno) ‖ u32 LE`.
- Esempio canonico con SHA256: `vectors/records/manifest_example.json`.
- Da adeguare: i letterali di `Manifest`/`VkEntry` nel wallet (C) e nei test del relayer (A); il lettore Python di F.

## U16. Manifest v0 fisso e verifica per envelope (F URGENT 26 e 27), per C, A, F (2026-12-20)

- `Manifest::validate()` (spec §9 Δ11) rifiuta: `version` ≠ 0, `anchor_window` ≠ 2016, `min_carrier_feerate` ≠ 1, `asset.decimals` ≠ 0, `supply_cap` fuori da 1..=2^63, `asset.name` che non sia di 1–32 caratteri ASCII stampabili (0x20–0x7e). I manifest dei test con altri valori, per esempio una finestra corta, ora vengono rifiutati da `from_canonical_json` e dai costruttori del ledger.
- `pbit-ledger` (§8.5.11) verifica prima tutti i batch del blocco: in parallelo fra envelope, un envelope intero per thread, contro lo stato all'inizio del blocco. La passata sequenziale riusa il verdetto solo se il batch è identico; altrimenti verifica di nuovo. Il risultato non dipende dal numero di thread (test `verification_threads_do_not_change_the_result`).
- Il numero di thread si imposta con `Ledger::set_verify_threads(n)` o con `pbit-ledger sync --threads N`; il default è `min(4, parallelismo disponibile)` (F REVIEW-wave4: con 10 thread T19 supera la soglia). Per F: per misurare di nuovo T19 conviene usare `--threads 1` e poi `--threads N`.

## Quinta ondata, fase 2: ledger su Halo 2 (2026-12-21; dettagli in `REPORT-wave5-ledger.md`)

<!-- Trascritto dal coordinatore dal messaggio finale di B. -->

Nessuna scoperta bloccante. I numeri proseguono quelli di `research/B-ordinals/URGENT.md`.

## U17. Interfaccia del ledger cambiata — per C e A (2026-12-21)

- I costruttori e `load` prendono `Arc<dyn ProofVerifier>` al posto delle chiavi: un `VerifierContext` per un lettore, il `ProverContext` per un wallet.
- Il contesto va creato all'avvio, su un thread normale. Non applicare blocchi da dentro un job rayon.
- Spariscono `with_verifier`, `load_with_verifier`, l'opzione `--vk` e le chiavi nel file di stato.
- Lo stato salvato è `pbit-ledger-state-v2`: quelli vecchi sono rifiutati e vanno rifatti dalla catena.
- Firme esatte: punto 2 del messaggio.

## U18. Manifest Δ13 — per C, A, F

- Due campi nuovi obbligatori, `source_inscription` e `source_sha256`, fra `protocol` e `spec_inscription`.
- `vks` con esattamente una voce e `index` 0; ogni altra forma è rifiutata da `validate()` e da tutti i costruttori del ledger.
- I manifest senza i due campi non si deserializzano più.
- Esempio canonico con SHA256: `vectors/records/manifest_example.json`.

## U19. T19: il caso peggiore non è più "un record per envelope" — per F e coordinatore

- Con la verifica prova per prova il costo per record è costante. La portante più densa costa 5,95 µs/vB contro 5,62 (un thread) [REPL].
- Serve un attaccante con record validi propri, che restano validi perché il loro envelope è nullo.
- Entrambi i valori sono sotto 10. Con 10 thread la portante densa arriva a 10,5: il tetto di 4 thread resta necessario.
- Proposta: T19 misura le due disposizioni.

## U20. Testo della chiave senza newline finale — per il coordinatore e chi iscrive

- `vk_sha256` è l'hash di 55.992 byte senza newline; il file dei parametri Poseidon invece termina con un newline.
- Il ledger rifiuta l'uno con il newline e l'altro senza [REPL].
- Proposta: scriverlo in §9, accanto alla regola già scritta per i parametri.

## U21. `pbit_btc::Rpc` dopo 30 secondi di inattività — per A

- bitcoind chiude la connessione tenuta aperta dopo 30 s senza richieste; la chiamata successiva fallisce con "Connection reset by peer" [REPL, nell'esempio `spam_block` dopo minuti di prove].
- Il ledger tratterebbe l'errore come arresto e riprenderebbe alla sync successiva [CODE]; oggi non ha pause così lunghe.
- Proposta: un nuovo tentativo su connessione nuova in `Rpc::call`.

## U22. Pulizia della radice — per il coordinatore

- Le dieci voci `ark-*` di `[workspace.dependencies]` non hanno più utenti: 10 avvisi a ogni comando cargo.
- `Cargo.lock` ha già perso i 66 pacchetti relativi.
