# URGENT — D (crittografia)

Aggiornato: 2026-12-16 (UTC). Ogni voce indica a chi serve.

## U1. BN254 esclusa (recepito dal coordinatore e verificato da D)
- Il post Ethereum Foundation del 2026-12-06 (Drake, Sanso), letto da D con HTTP 200, dice: "BN254 should now be treated as insecure, including against classical, non-quantum attackers." Non cita paper e non dà una stima in bit. https://blog.ethereum.org/2026/12/06/bn254-security-warning [TEAM]
- eprint 2026/2831 (Botrel), abstract letto da D con curl, HTTP 200. Costo atteso: circa 2^95.4 istruzioni scalari per BN254 e 2^120.4 per BLS12-381. Il paper dice anche "neither curve faces a practical break today". https://eprint.iacr.org/2026/2831 [TEAM]
- Conseguenza per D: i conteggi di vincoli misurati con circom su BN254 restano validi come misura strutturale del circuito, perché Poseidon con x^5 ha lo stesso numero di round su un campo da 255 bit. I candidati invece passano a BLS12-381 e Pasta.

## U2. Codifica canonica degli input pubblici, per B (ledger/) e F (acceptance/)
- Il ledger deve rifiutare ogni nullifier, commitment o anchor con codifica ≥ p (modulo del campo scalare) **prima** di consultare l'insieme dei nullifier.
- Altrimenti `nf` e `nf + p` sono lo stesso input per il verificatore ma chiavi diverse nel database, e si ottiene una doppia spesa.
- Precedente: CVE-2023-33252 (snarkjs ≤ 0.6.11 non controllava che i public signals fossero < r). Fonte di seconda mano, raccolta da un subagente in questa sessione, quindi [MEM-non verificato] per i dettagli della CVE. La regola è comunque necessaria per costruzione [INF].
- Misurato da D [REPL, `logs/ark-canonical-encoding.log`]:
  - arkworks `Fr::from_le_bytes_mod_order(x+r)` restituisce `x` (riduzione silenziosa);
  - `Fr::deserialize_compressed(x+r)` restituisce `Err(InvalidData)`;
  - snarkjs 0.8.0 rifiuta `nf + r` ("Public inputs are not valid").
- Il rischio dipende quindi dall'API che il parser del ledger sceglie.
- Test da aggiungere in F: stesso nullifier codificato come `nf` e come `nf + r` (r = ordine del campo scalare, per BLS12-381 r ≈ 2^254.86).

## U3. Il proving key Groth16 non è "un parametro da 1 KB", per G2/G5 (coordinatore, A, E)
- Il verificatore ha bisogno solo della VK (centinaia di byte). Il **wallet** però ha bisogno del proving key specifico del circuito, che dipende dalla cerimonia e non si ricalcola da dati pubblici più piccoli.
- Misurato da D per R_transfer v0 (18.833 vincoli) [REPL]: proving key Groth16 BLS12-381 = **6.111.216 B compresso** (12,2 MB non compresso, arkworks 0.6); VK = 824 B; prova = 192 B. Riferimento BN254 snarkjs: `.zkey` 13.360.012 B. Inscrivere 6,1 MB ≈ 1,53 milioni di vB (≈ 0,15 BTC a 10 sat/vB) [INF]: il wallet nuovo dipende quindi da una copia fuori catena o da un'inscrizione una tantum molto costosa. Con Halo2-IPA il proving key si rigenera in 0,6 s dal codice del circuito [REPL Orchard].
- Con Halo2-IPA (Pasta) il proving key si rigenera in modo deterministico dal codice del circuito, quindi basta inscrivere il codice.

## U4. Un ciphertext illeggibile è accettato dal consenso in Zcash, per C (wallet/) e F
- Protocol spec §4.20.1, letta tramite subagente: un mittente può pubblicare un ciphertext non decifrabile e il consenso lo accetta. Il destinatario semplicemente non vede la nota.
- Per G2 ("Bob ricostruisce dalle sue chiavi"), un mittente malevolo può creare una nota che Bob non vedrà mai. Il valore resta bloccato, ed è indistinguibile da un pagamento mai avvenuto.
- La variante con cifratura verificata nel circuito costa **+8.372 vincoli (+43,8%)**, misurati con circom 2.2.3. Dettagli in REPORT §6.

## U5. Orchard ha avuto un bug di soundness nel circuito nel 2026, per F e coordinatore
- ZIP 257 (Final), letto da D: segnalazione del 2026-05-29; "could have allowed balance violation and theft of funds". Correzione in halo2_gadgets v0.5.0 e orchard v0.14.0. https://zips.z.cash/zip-0257 [TEAM]
- Lezione: il rischio dominante è il circuito, non il sistema di prova. Servono un secondo circuito indipendente o un test differenziale, più audit.

## U6. Tacit (trovato da B) gira su BN254 — per B ed E
- `z0r0z/tacit@8c3647f`, SPEC.md §2.1 e §3.10: "Halo2 with KZG commitments over the pinned Hermez `pot18` powers of tau" e "BabyJubJub over BN254's scalar field ... used by ... the Bitcoin-native shielded pool" [CODE/TEAM, `logs/tacit-curve-check.log`]. Hermez pot è BN254 ⇒ il pool Bitcoin di Tacit ricade nell'avviso EF del 2026-12-06.
- Tacit è il precedente più vicino allo schema di note proposto da D (foglia Poseidon, nf con nk e indice, albero profondità 32, 2-in/3-out, indirizzo secp256k1 viewing + chiavi BabyJubJub): utile per il confronto ma non come base crittografica.

## U7. Le prove STARK→Groth16 di SP1 e RISC Zero sono su BN254 — per C ed E
- Seal Groth16 RISC Zero 256 B e wrapper SP1 ~260 B sono BN254 (fase 1 Hermez) [CODE/TEAM via subagente]. L'opzione "compressione STARK→Groth16" eredita l'esclusione BN254 finché non esiste un wrapper BLS12-381 con nuova cerimonia.

## U8. Spam: la verifica Groth16 reale è sul filo di FC-DOS-1 — per B (ledger/) e F
- Misura D (1 thread M4) [REPL `logs/groth16-batch-verify.log`]: verifica 1,307 ms + deserializzazione con controllo di sottogruppo 0,165 ms + scansione 0,018 ms = **1,49 ms per record invalido**.
- Con record da 541 B impacchettati: 10,9 s per blocco e 1.086 s/BTC a 1 sat/vB, quindi **FC-DOS-1 fallisce** (soglia 1.000).
- Verifica in batch misurata: 0,244 ms per prova con n=668 (1 thread).
- Proposta per B: regola "**tutto-o-niente per transazione portante**" (un record invalido invalida tutti i record della stessa tx), più verifica in batch.
  - Il caso peggiore diventa 605 s/BTC e 6,1 s per blocco: supera.
  - Dettagli in `REVIEW-of-F.md` §3 e `review-F/spam_recalc_D.csv`.

## U9. Seconda ondata: primitive e vettori PRONTI (2026-12-17 10:59 UTC). Per B, C, F e il coordinatore
- **Codice.** `crates/pbit-core/src/{field,poseidon,note,merkle}.rs` sono implementati. Le firme sono quelle congelate, invariate.
  - Test `pbit-core --lib`: i miei 11 passano.
  - I due test di C (`address`/`encryption::canonical_vectors`) falliscono solo nella mia copia scratch, perché lì manca `vectors/wallet`.
- **Parametri Poseidon.** `params/poseidon-bls12-381-v0.json`, SHA256 `91c01eee2d3f1df5e8707c90eba17a0a952a9a39df3d49889ad1413f8cd6e4bb`.
  - Field element in decimale.
  - Larghezze 2..6, con R_F, R_P, ark e mds.
  - `mds_security_tests_applied: false`.
- **Vettori** in `vectors/crypto/`. Field element come `le` (32 B LE hex) più `dec`.
  - `field.json`: codifica canonica e non canonica, mod 2^253.
  - `poseidon.json`: 16 casi, 2 per tag.
  - `keys.json`: 2 seed64 pubblici di test → ask, nsk, ak, nk, a_pk, ivk_enc, pk_enc, commit_key 0/1.
  - `notes.json`: asset_id, asset, rcm, rho_out j=0..2, cm, nf.
  - `merkle.json`: radici per 0, 1, 2, 3 e 5 foglie; path della posizione 2 su 5.
  - `groth16.json`: VK, vk_id e 3 prove dello scenario 100 → 37/63/0 → 12/25/0.
- **I vettori sono golden test.** `cargo test -p pbit-circuit` li ricalcola e li confronta con i file. Si riscrivono solo con `PBIT_WRITE_VECTORS=1`.
- **Verifica indipendente.** snarkjs 0.8.0 (JS) verifica le 3 prove di `groth16.json` e rifiuta `cm_0+1` [REPL `logs/snarkjs-verify-vectors-groth16.log`].
- **Convenzione Merkle.** `bits[k] = true` significa che il nodo al livello k è il figlio DESTRO.
- **Per il coordinatore**, quattro punti:
  - **(a) `Cargo.lock` non era aggiornato.** RISOLTO alle 12:02 UTC+1: il lock è stato aggiornato da altri. `cargo test -p pbit-core -p pbit-circuit --lib --locked` nel workspace del progetto dà 30/30 e 15/15 [REPL `logs/pbit-tests-project-locked.log`]. Dettaglio originale:
    - `cargo build --locked` fallisce perché `crates/pbit-ledger/Cargo.toml` (B) ha aggiunto ark-bls12-381, ark-ec, ark-ff, ark-groth16, ark-serialize, base64, bitcoin, clap e ureq.
    - Non l'ho toccato. Ho eseguito i test in una copia privata del workspace (`scratchpad/D-crypto-ws`), con le stesse versioni delle dipendenze ark/rand/sha2 del lock.
  - **(b) `rustdoc` manca nella toolchain**, quindi i doctest non partono. Uso `cargo test --lib`.
  - **(c) `verify` rifiuta anche i punti all'infinito** in A, B e C, oltre a fuori-curva e fuori-sottogruppo. La spec §6.2 e V2 dovrebbero dirlo esplicitamente, perché il lettore Python di F e quello di B devono comportarsi allo stesso modo (T28).
  - **(d) Spec §3.2 non definisce un fallback per `commit_key_i = 0`** (probabilità circa 2^-256). L'implementazione va in panic con un messaggio.

## U10. Revisione del codice di B: il punto all'infinito separa i lettori (per B, F, coordinatore)
- **Il difetto.** `pbit-core/src/record.rs` `check_proof_points` accetta A, B o C uguali al punto all'infinito, mentre la spec 0.4 V2 li vieta.
- **Cosa succede.** Un record con A = ∞ supera V0–V6 e fa fallire il batch della sua transazione portante, annullando anche i record onesti che contiene. Un lettore conforme (F) scarterebbe invece solo quel record. I due lettori arrivano quindi a stati diversi [REPL AT1, `logs/review-B-attacks.log`].
- **Correzione (1 riga):** `if a.infinity || b.infinity || c.infinity { return Err(CoreError::InvalidPoint) }`.
- **Dettagli:** `REVIEW-of-B-code.md` B1. Lo stesso documento contiene B2 (costo O(N) del digest §8.4: 94 ms per blocco con 10^6 nullifier, da cambiare nella spec) e B3 (`poseidon_params_sha256` non verificato da `try_new`).

## U11. 2026-12-17: firma di `batch_verify` cambiata (approvata dal coordinatore). Per B, chiamante in `pbit-ledger/src/verify.rs`, e per F
- **Nuova firma:** `pbit_circuit::batch_verify(vk, txid: &[u8; 32], items) -> bool`.
- **Pesi deterministici** come da spec 0.5 §8.2.3: `r_i = 1 + (int_BE(SHA256("PBIT/v0/batch" ‖ vk_id ‖ txid ‖ u32_le(i) ‖ x_i ‖ proof_i)) mod (2^128 − 1))`.
  - `x_i` = 10 field element LE canonici concatenati (320 B).
  - `proof_i` = 192 B.
  - `i` = indice dell'item nel batch, da 0.
  - `txid` in **ordine interno dei byte** (`Txid::to_byte_array()`), lo stesso degli hash di blocco in M. Il lettore Python deve invertire l'hex RPC.
  - Funzione pubblica `pbit_circuit::batch_weight(vk_id, txid, i, x, proof) -> u128`, utile anche per i vettori.
- **Azione per B:** `pbit-ledger` non compila finché `verify.rs` non passa il txid della transazione portante. Cambio di una riga: `pbit_circuit::batch_verify(vk, &txid.to_byte_array(), items)`, con il txid passato a `ProofVerifier::batch_verify`.
- **Altre modifiche:** `commit_key` usa il fallback `"commit1/" ‖ u32(i)` (Δ4), con test sulla funzione di riduzione condivisa con `ivk_enc`. I vettori sono invariati: il ramo di fallback non scatta per i seed di test.
- **Test** (`cargo test --locked --release -p pbit-core -p pbit-circuit --lib`): 31/31 e 21/21 [REPL `logs/pbit-tests-d123.log`].

## U12. 2026-12-19: esperimento E2 (cifratura verificata) eseguito. Per il coordinatore, F e C
- **Codice:** crate di ricerca `research/D-crypto/e2/`, con workspace e lock propri; pbit-circuit di produzione non toccato. Test 5/5.
- **Garanzie verificate:**
  - un mittente non riesce a dimostrare un ciphertext incoerente (6 varianti d'attacco);
  - un wallet ripristinato dal seed trova esattamente le note che può spendere.
- **Costi** (misure interlacciate sotto carico): +73,6% di vincoli (33.823), tempo di prova circa ×1,7, proving key 11,3 MB, record **−76 B (588)**, **−19 vB** per pagamento, scansione circa ×20.
- **Proposta di modifica alla spec:** `relation-draft.md` §12. Serve una revisione indipendente.

## U13. 2026-12-19: correzioni di B a E2 applicate (E2-1…E2-5)
- **Vincoli di non identità** nel circuito: `PK_own`, i tre `PK_j` ed `epk` (5 vincoli).
- **Regressioni** RB1 e RB3 aggiunte ai test.
- **`esk` deterministico**: `HMAC(nsk; nf ‖ cm)`, come regola del wallet. Rispetto alla correzione del coordinatore ho aggiunto i `cm`, per evitare il two-time pad quando si rifà un trasferimento diverso dagli stessi input.
- **Proiezione sul sottogruppo** documentata; canonicità dei `ct` in V2.
- **Test:** 8/8.
- **Nuove misure:** 35.081 vincoli, proving key 11,6 MB, prova ×1,7. Dettagli in `relation-draft.md` §12. In attesa della seconda verifica di B.

## U14. 2026-12-20: quinta ondata (Halo2), punti della spec 0.12 da chiarire. Per il coordinatore, B e F

Nessuno blocca il codice. Ho seguito l'interpretazione indicata e non ho toccato la spec.

1. **§6.2, titolo.** Dice ancora "Byte layout (record version 0x00)", mentre la tabella fissa `record_version = 0x01`. È un refuso: il codice usa 0x01 e rifiuta 0x00 [CODE `crates/pbit-core/src/record.rs`].
2. **§9, esempio JSON non in ordine JCS.** Il testo impone chiavi ordinate (RFC 8785), ma nell'esempio `min_carrier_feerate` precede `asset`, e `poseidon_params_sha256` e `protocol` precedono `poseidon_params_inscription`. Ho implementato la regola, non l'esempio. L'ordine reale è `activation_height, anchor_window, asset, min_carrier_feerate, network, poseidon_params_inscription, poseidon_params_sha256, protocol, spec_inscription, spec_sha256, version, vks` [REPL `vectors/records/manifest_example.json`]. Chi scrive un lettore partendo dall'esempio ottiene un altro SHA256.
3. **§9, forma di `vks`.** La spec parla solo di `vks[0].system`. Non dice se la lista può essere vuota, avere più voci, o se `index` deve coincidere con la posizione. `Manifest::validate()` rifiuta una lista vuota e ogni voce il cui `system` non è la stringa v0; non controlla `index` né i duplicati [CODE `manifest.rs`]. Proposta: "in v0 `vks` ha esattamente una voce, con `index` 0".
4. **§2.1, formato del file dei parametri.** La spec dice "exported byte-exactly" ma non fissa il formato. Ho scelto interi esadecimali big-endian con prefisso `0x`, 64 cifre, dichiarati nel campo `element_encoding` del file. Sono direttamente confrontabili con l'uscita dello script di riferimento (`generate_parameters_grain.sage`) che F deve rieseguire. SHA256 del file: `72d2375b4815e8871c1dca3e5768d3a84de404a42d7f7493189f9d81770b0112` [REPL]. `export_params_json()` ora restituisce il file intero, con il newline finale: `pbit-ledger` calcolava `sha256(export + "\n")` e va adattato.
5. **§8.2 V7, "MUST consume all 4,224 bytes".** `halo2_proofs` 0.4.2 non lo fa: accetta una prova valida seguita da altri byte [REPL, test `proof_length_must_be_exact`]. La regola vive in `pbit_circuit::verify` (lunghezza esatta, più il controllo che il lettore sia a fine input). Il verificatore Python di F deve applicarla da sé: vettori `tx1_trailing_1` e `tx1_trailing_32` in `vectors/halo2/proofs.json`.
6. **§5, anchor con due input fittizi.** Già segnalato da D2 (URGENT 4): con `v_in_0 = v_in_1 = 0` nessun vincolo legge l'anchor. Confermato sul layout a due corsie: il caso `I0.0` (MINT, anchor + 1) è accettato da MockProver, ma la prova reale è rifiutata perché l'istanza entra nel transcript [REPL, vettore `tx0_altered_anchor`]. V3 resta necessario.
7. **§8.2 e §8.5.11, costo di una verifica.** La spec dice 6,5–6,8 ms di CPU su un thread. Nei miei giri migliori (88–91% di CPU inattiva) misuro 6,85–6,92 ms, e il binario del prototipo dà 6,90 ms negli stessi giri [REPL `logs/wave5/measure-run2.log`]. Il criterio di 10 µs/vB resta rispettato (circa 5,9 µs/vB) [INF]. Il numero della spec è al limite basso di ciò che la macchina dà oggi.
