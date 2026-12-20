<!-- Trascritto dal coordinatore il 2026-12-20 dal messaggio finale di D: l'harness non lascia scrivere i rapporti agli agenti. Testo non modificato, salvo un dettaglio sulla macchina tolto. -->

# D — Quinta ondata, fase 1: `pbit-core` e `pbit-circuit` su Pallas e Halo2

- **Autore:** agente D. **Data:** 2026-12-20.
- **Base:** `spec/PBIT-v0.md` DRAFT 0.12, `decisions/04-halo2-migration.md`, prototipo `research/D2-halo2/r-transfer-halo2/` (non modificato).
- **Macchina:** Apple M4, 10 core, condivisa con altri agenti durante le misure.
- **Toolchain:** rustc 1.100.1, cargo 1.100.1, build `--offline`.
- **Etichette:** `[REPL]` eseguito da me, con log in `logs/wave5/`; `[CODE]` letto nel codice; `[INF]` dedotto.

### 0. Sintesi

I due crate di base implementano la spec 0.12:
- il campo `F` è il campo base di Pallas;
- l'hash è Poseidon `P128Pow5T3` a spugna, con il tag nella capacità;
- R_transfer v0.1 (C1–C14) è provata con `halo2_proofs` 0.4.2, IPA su Vesta, k = 11, solo layout a due corsie;
- la prova è lunga esattamente 4.224 byte.

Il `vk_id` è quello calcolato dal coordinatore: `7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd` [REPL]. Il circuito portato è quindi identico a quello del prototipo.

I quattro comandi richiesti terminano con codice 0. Restano 7 avvisi di cargo che non vengono dai miei crate: le voci `ark-*` di `[workspace.dependencies]` che nessun membro usa più. Le ho lasciate perché così era chiesto.

La suite di mutazione gira per intero sul layout a due corsie: 12 mutanti su 13 sono uccisi, e il mutante 11 (C12) sopravvive come previsto.

### 1. Cosa è cambiato

**`pbit-core`**

| File | Cambio |
|---|---|
| `lib.rs` | `pub type Fr = pasta_curves::pallas::Base`. Il nome resta `Fr`; un commento spiega perché [CODE] |
| `field.rs` | Stesse funzioni `fr_*`, con `p` al posto di `r`. `fr_from_le_canonical` rifiuta ogni intero ≥ p. `fr_from_le_bytes_mod_order` riduce per qualunque lunghezza. Nuova costante `FR_MODULUS_LE` [CODE] |
| `poseidon.rs` | `hash(tag, inputs)` con la stessa firma: spugna nativa su `P128Pow5T3::try_permute` di `halo2_poseidon` 0.2.1, stato iniziale `(0, 0, tag)`, input a coppie, uscita `state[0]`, come in `hash.rs` del prototipo. `export_params_json()` restituisce il testo intero del file dei parametri, newline finale compreso [CODE] |
| `merkle.rs`, `note.rs` | Solo il tipo del campo; firme invariate [CODE] |
| `record.rs` | `RECORD_VERSION = 0x01`, `PROOF_LEN = 4224`, `FIXED_LEN = 4695`, `MINT_SIG_OFFSET = 4703`. `check_proof_points` è rimossa: la prova è opaca fino a V7. `decode` controlla la versione prima delle lunghezze, quindi un record 0x00 dà `Unsupported` anche se è lungo 664 byte [CODE] |
| `manifest.rs` | `VkEntry` senza `pk_sha256`; `Manifest::pk_sha256()` rimossa. Nuova costante `SYSTEM_V0`. `validate()` rifiuta un manifest senza `vks[0]` e ogni voce con un `system` diverso [CODE] |
| `address.rs`, `encryption.rs` | Solo i test, che usano `FR_MODULUS_LE` [CODE] |

I vettori di `vectors/records` ora li scrive il test `record::tests::canonical_vectors` di `pbit-core` (`PBIT_WRITE_VECTORS=1`). Prima li scriveva `pbit-record-vectors` in `pbit-ledger`, che in questa fase non compila. Il test controlla anche che nella cartella non restino file vecchi [CODE].

**`pbit-circuit`** (firme in `crates/pbit-circuit/README.md`)

- `VerifierContext` tiene parametri e chiave di verifica, senza chiave per le prove. Sostituisce `PreparedVk` [CODE].
- `verify` restituisce `false` per ogni lunghezza diversa da 4.224 byte, e dopo la verifica controlla che il lettore sia a fine input [CODE]. Senza questa regola `halo2_proofs` accetta una prova valida seguita da 1, 7, 32 o 4.224 byte [REPL, test `proof_length_must_be_exact`].
- `verify` gira su un solo thread: un pool rayon da un thread, locale al thread chiamante, come nel codice Groth16 [CODE]. Misura in §4.
- `prove` controlla prima tutta la relazione in modo nativo e nomina il vincolo violato; poi verifica la prova che ha prodotto [CODE]. Con un witness non valido halo2 da solo produce comunque 4.224 byte, che non verificano [REPL].
- Il circuito (`src/circuit.rs`) è quello del prototipo con `LANES` fissato a 2. I mutanti esistono solo nella build di test [CODE]. La build normale dà lo stesso `vk_id` [REPL, esempio `measure`].
- Rimossi: tutto ciò che riguardava setup, file della chiave per le prove, `PreparedVk`, batch ed export snarkjs; il file `gadget.rs` e l'esempio `verify_compare.rs` [CODE].

**Parametri e vettori**

| File | Stato |
|---|---|
| `params/poseidon-pallas-p128pow5t3-v0.json` | nuovo, 17.244 B, SHA256 `72d2375b4815e8871c1dca3e5768d3a84de404a42d7f7493189f9d81770b0112` [REPL]. 64×3 costanti di round e MDS 3×3, come interi esadecimali big-endian con prefisso `0x` (campo `element_encoding`). Il test `params_file_is_the_export` lo confronta byte per byte con `export_params_json()` |
| `params/poseidon-bls12-381-v0.json` | lasciato dov'è |
| `vectors/crypto/{field,poseidon,keys,notes,merkle}.json` | rigenerati, stessa struttura |
| `vectors/crypto/groth16.json` | eliminato |
| `vectors/halo2/` | nuovo: `vk-pinned.txt` (55.992 B, senza newline finale), `proofs.json` (26 casi: 3 validi, 23 da rifiutare), `README.md` |
| `vectors/records/*.json` | rigenerati (record 0x01). Eliminati `neg_nf0_plus_r`, `neg_proof_point_infinity`, `neg_proof_point_invalid`. Nuovi `neg_nf0_plus_p`, `neg_version_00`, `neg_version_00_groth16_layout` |
| `vectors/wallet/{address,encryption}.json` | rigenerati |

Controlli indipendenti dal codice Rust:
- `research/D-crypto/wave5/check_vectors.py` è un Poseidon in Python puro che legge solo il file dei parametri. Riproduce tutti i vettori di `vectors/crypto` [REPL `06-python-vectors-check.log`].
- Il test `library_constants_match_the_library_generator` rigenera costanti e MDS con il generatore Grain di `halo2_poseidon` e ottiene le tabelle della libreria [REPL]. Non è la rigenerazione indipendente chiesta a F: generatore e tabelle vengono dallo stesso crate.

**Dipendenze**

Aggiunte a `[workspace.dependencies]`, senza togliere nulla: `halo2_proofs =0.4.2`, `halo2_gadgets =0.6.0`, `halo2_poseidon =0.2.1`, `pasta_curves =0.6.4`, `ff =0.14.0`, `group =0.14.0`, `rand010` (= `rand =0.10.5`, feature `std` e `sys_rng`), `libc =0.2.191`.

- `rand010` serve al prover: halo2 0.4.2 vuole un RNG di `rand_core` 0.10. Il resto del workspace resta su `rand` 0.8 [CODE].
- `libc` e `group` sono dipendenze di sviluppo di `pbit-circuit` [CODE].
- In `Cargo.lock` le versioni dello stack halo2 sono quelle del lock del prototipo. Spariscono i crate usati solo da `ark-groth16` e `ark-crypto-primitives`. Nessun'altra versione cambia [REPL, confronto dei lock].

### 2. I quattro comandi

| Comando | Esito | Log |
|---|---|---|
| `cargo build --offline --release -p pbit-core -p pbit-circuit --all-targets` | codice 0 | `01-build.log` |
| `cargo test --offline --release -p pbit-core -p pbit-circuit` | codice 0: `pbit-core` 43/43, `pbit-circuit` 19/19 | `02-test.log` |
| `cargo fmt -p pbit-core -p pbit-circuit --check` | codice 0 | `03-fmt.log` |
| `cargo clippy --offline --release -p pbit-core -p pbit-circuit --all-targets` | codice 0, nessun avviso sui due crate | `04-clippy.log` |

Tutti [REPL]. Ogni comando stampa 7 avvisi `unused workspace dependency` per `ark-crypto-primitives`, `ark-ec`, `ark-groth16`, `ark-r1cs-std`, `ark-relations`, `ark-snark`, `ark-std`.

Test di `pbit-circuit` (19):
- chiave: vk_id, 55.992 B, 9/22/1 colonne, grado 6, una lookup, due derivazioni uguali;
- prove reali: scenario 100 → 37/63 → 12/25, 30 input pubblici alterati, prova di un'altra transazione, lunghezza esatta, 152 bit invertiti, codifiche non canoniche e punto all'infinito, 64 stringhe casuali, un thread per verifica, cambio di un campo di M, rifiuto di `prove` per ciascun vincolo;
- MockProver: 46 casi sul circuito onesto, con confronto tra controllo nativo e circuito;
- mutazione: 13 mutanti, più le prove reali per i witness non validi;
- vettori: 4 test.

### 3. Chiave di verifica e prova

| Grandezza | Valore | Etichetta |
|---|---|---|
| `vk_id` | `7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd` | [REPL] |
| testo pinned | 55.992 B, uguale tra due derivazioni e tra build di test e build normale | [REPL] |
| prova | 4.224 B | [REPL] |
| righe | 2^11 | [CODE] |
| colonne advice / fixed / instance | 9 / 22 / 1 | [REPL, dal testo pinned] |
| lookup / grado | 1 / 6 | [REPL] |
| record TRANSFER / MINT | 4.696 B / 4.768 B | [REPL] |

Il `vk_id` coincide con quello del coordinatore: non c'è nessuna differenza da spiegare.

### 4. Misure

Metodo: `research/D-crypto/wave5/measure.sh`. Ogni giro alterna gli esempi di `pbit-circuit` e il binario del prototipo D2, così i numeri di un giro vedono lo stesso carico. Tempo reale e CPU di processo (user + system, tutti i thread, `getrusage`) sono presi attorno al solo ciclo misurato.

Valori da `measure-run2.log`, giro 3: 91% di CPU inattiva all'inizio, binari finali. Il giro 2 (88%) e il giro 1 di `measure-run1.log` (73%) concordano. Il giro 1 del run 2 è escluso: un altro processo ha occupato la macchina.

| Misura | Tutti i core | 1 thread (`RAYON_NUM_THREADS=1`) |
|---|---|---|
| `VerifierContext::new()` (Params + vk + testo + SHA256) | 171 ms reali, 1,05 s CPU | 684 ms |
| `ProverContext::new()` (Params + vk + pk) | 231 ms reali, 1,29 s CPU | 784 ms |
| `prove`, mediana di 10 (5 a un thread) | 207,5 ms reali (p95 209,9), 1,04 s CPU | 600,8 ms (p95 602,7) |
| `verify`, prova valida, mediana di 100 | 6,90 ms reali (p95 6,96), 6,90 ms CPU | 6,88 ms (p95 6,97) |
| RAM di picco, processo che prova | 81,8 MB | 79,7 MB |
| RAM di picco, verificatore da zero | 11,6 MB | 10,9 MB |

Tutti [REPL]. `prove` comprende controllo nativo, `create_proof` e verifica della propria prova.

**Un thread per verifica.** Stesso giro, rayon al valore predefinito (10 thread):

| Programma | CPU per verifica | Tempo reale per verifica | CPU / reale |
|---|---|---|---|
| `pbit_circuit::verify`, 300 verifiche, un chiamante | 6,89 ms | 6,90 ms | 1,00 |
| `pbit_circuit::verify`, prova non valida (cm_0 + 1) | 6,86 ms | 6,86 ms | 1,00 |
| `pbit_circuit::verify`, 4 chiamanti × 200 | 7,40 ms | 1,86 ms | 3,99 |
| prototipo D2, verificatore halo2 su 10 thread | 12,21 ms | 1,83 ms | 6,7 |
| prototipo D2, `RAYON_NUM_THREADS=1` | 6,90 ms | 6,90 ms | 1,00 |

Tutti [REPL].
- Con rayon a 10 thread `pbit_circuit::verify` consuma la CPU di un thread solo: 6,9 ms contro i 12,2 ms del verificatore lasciato libero.
- Quattro chiamanti verificano in parallelo, ciascuno su un thread: è il modello "un thread per envelope" di §8.5.11.
- Causa del raddoppio [CODE `halo2_proofs` `arithmetic.rs`]: con più di un thread `best_multiexp` usa un algoritmo parallelo che aggiunge raddoppi per ogni finestra; con un thread usa quello seriale.
- I valori assoluti (6,85–6,92 ms) sono poco sopra i 6,5–6,8 ms della spec. Il binario del prototipo dà 6,90 ms negli stessi giri: dipende dallo stato della macchina, non dal porting [REPL].
- Con il marginale di 1.175,7 vB per record (D2), 6,9 ms fanno 5,9 µs/vB [INF].

### 5. Mutazioni sul layout a due corsie

Il prototipo aveva eseguito la suite solo sul layout a una corsia. Qui gira tutta sul layout di produzione (`05-mutation-two-lanes.log`).

Casi: 46 sotto MockProver. P0–P3 sono accettati; N1–N12 mirano ciascuno a un vincolo; 30 casi sono "input pubblico + 1". Sul circuito onesto 46 su 46 hanno l'esito atteso, e ogni caso negativo fallisce nel vincolo a cui mira [REPL].

Un mutante è ucciso se almeno un caso cambia esito rispetto al circuito onesto. Per ogni mutante ucciso c'è anche una prova reale: il witness che il circuito onesto rifiuta è dimostrabile con la chiave del mutante, e quella prova non verifica con la chiave del protocollo.

| # | Vincolo tolto | Esito | Ucciso da | Prova reale: chiave mutante / chiave protocollo |
|---|---|---|---|---|
| 1 | C6 range su `v_out` | ucciso | N1 (wrap p − 100) | vera / falsa |
| 2 | C2 range su `v_in` | ucciso | N3 (nota da 2^64 + 5) | vera / falsa |
| 3 | C9 range sui valori pubblici | ucciso | N4 (`v_pub_out` = p − 37) | vera / falsa |
| 4 | C13 `nf_0 ≠ nf_1` | ucciso | N5 (stessa nota due volte) | vera / falsa |
| 5 | C14 non vacuità | ucciso | N6 (due input fittizi) | vera / falsa |
| 6 | C10 conservazione | ucciso | N7, I0.6, I0.7 | vera / falsa |
| 7 | C11 asset | ucciso | N8, I0.8 | vera / falsa |
| 8 | C4 radice = anchor | ucciso | N9, N11, I1.0, I2.0 | vera / falsa |
| 9 | C5 `nf` legato all'istanza | ucciso | I0.1, I0.2, I1.1, I1.2, I2.1, I2.2 | vera / falsa |
| 10 | C8 `cm` legato all'istanza | ucciso | N12, I0.3–I0.5, I1.3–I1.5, I2.3–I2.5 | vera / falsa |
| 11 | C12 uso di `ext_hash` | **sopravvive** | nessun caso MockProver | vedi sotto |
| 12 | C1/C3 proprietario dell'input libero | ucciso | N10 (Bob spende la nota di Alice) | vera / falsa |
| 13 | C7 `rho` dell'output libero | ucciso | N12 (output 1 con `rho_0`) | vera / falsa |

Tutti [REPL]. Per i mutanti 1–12 gli insiemi coincidono con quelli del prototipo a una corsia.

- **Mutante 11.** Senza C12 il circuito accetta e rifiuta gli stessi witness: è un mutante equivalente. Con prove reali, la prova onesta verifica e con `ext_hash + 1` non verifica [REPL, test `mutant_without_c12_still_binds_ext_hash`]. Gli input pubblici entrano nel transcript: è l'ipotesi di legame dichiarata in §5 della spec.
- **Mutante 13, aggiunto da me.** La suite del prototipo non aveva né un mutante né un caso negativo per C7. Ho aggiunto il caso N12 e il mutante che lascia libero `rho`.
- **Witness non validi sul circuito onesto, con prove reali.** Per N1, N5, N6 e N7 il prover produce 4.224 byte e `verify` restituisce `false` [REPL, test `invalid_witnesses_yield_no_valid_proof`].

Vincoli senza mutante proprio [INF]:
- C3 è coperto solo insieme a C1 (mutante 12);
- la booleanità dei bit del percorso è dentro `CondSwapChip` di `halo2_gadgets`, che non ho modificato;
- i vincoli interni di Poseidon e della lookup sono quelli della libreria.

### 6. Differenze

**Dalla spec.** Nessuna differenza di comportamento nota. I punti in cui ho dovuto interpretare sono in U14.

**Dal prototipo**

| Punto | Prototipo | Produzione |
|---|---|---|
| layout | `LANES` 1 o 2 | solo due corsie, k = 11 |
| mutanti | sempre compilati, 12 | solo in `cfg(test)`, 13 |
| valori nel witness pubblico | elementi di campo | `u64`; elementi di campo solo nel witness interno dei test |
| `prove` | chiama solo halo2 | controllo nativo, poi halo2, poi verifica della propria prova |
| `verify` | chiama solo halo2 | lunghezza esatta, fine input, un thread |
| chiavi e note | seed sintetico | `pbit-core` (`SpendingKey`, `Note`, `Tree`) |
| `Domain::name()` | `"PBIT-v0.1-pasta tag=…"` | `"PBIT-v0 tag=…"` (non entra nella chiave) |
| padding della spugna | `repeat().take()` | `repeat_n()` (stessi valori) |

Nessuna di queste differenze tocca la chiave di verifica: il `vk_id` è lo stesso [REPL].

### 7. Rischi aperti

| # | Rischio | Nota |
|---|---|---|
| R1 | circuito e codice non auditati | invariato rispetto a D2 |
| R2 | `halo2_proofs` 0.4.1–0.4.2 cambia MSM e batch del verificatore dopo l'ultimo audit | invariato (D2 R3) |
| R3 | il testo pinned è l'uscita `Debug` del crate | versione e `Cargo.lock` sono fissati; il test `verifying_key_is_the_pinned_one` fallisce se il testo cambia |
| R4 | un solo verificatore finché quello Python di F non legge `vectors/halo2` | i vettori ci sono |
| R5 | stallo se un contesto viene creato pigramente dentro un job rayon | mi è successo nei test: i worker aspettavano l'inizializzazione e il thread che inizializzava aspettava i worker. Corretto nei test e scritto nel README: creare il contesto all'avvio, su un thread normale |
| R6 | ogni thread che chiama `verify` crea un thread in più (il suo pool) | costo: un thread dormiente per chiamante |
| R7 | `verify` non intercetta i panic | nessun panic su 64 stringhe casuali, 152 bit invertiti, troncamenti e codifiche non canoniche [REPL]; non è una prova di assenza |
| R8 | 7 avvisi di cargo per le voci `ark-*` inutilizzate | si tolgono quando il coordinatore pulisce `[workspace.dependencies]` |
| R9 | valori assoluti delle misure legati al carico della macchina | il confronto con il prototipo nello stesso giro è valido |
| R10 | i vettori JSON dipendono dall'ordine delle chiavi di `serde_json` | oggi ordinate; se un membro attivasse `preserve_order`, i test dei vettori fallirebbero. Il file dei parametri non ne dipende |
| R11 | nessuna verifica in batch | la spec la rende facoltativa; l'API non la offre |
| R12 | `Fr` di Pasta non ha `Display` decimale né `Hash` | chi li usava deve passare da `fr_to_le` |
| R13 | rigenerazione indipendente delle costanti Poseidon | obbligo di F, ancora aperto |

### 8. Cosa devono adattare gli altri

- **B (`pbit-ledger`).**
  - `VerifierContext::new()` all'avvio, poi `vk_id(&ctx) == manifest.vk_sha256(0)?`.
  - `verify(&ctx, &public, &record.proof)` per ogni record; un envelope vale se tutte le prove verificano.
  - `poseidon_params_sha256()` diventa `SHA256(export_params_json())`, senza aggiungere il newline.
  - `VkEntry` non ha più `pk_sha256`; `system` è `SYSTEM_V0`.
  - Il binario `pbit-record-vectors` è superato dal test di `pbit-core`.
- **C (`pbit-wallet`).**
  - `ProverContext::new()` al posto del file della chiave; `prove(&ctx, …)`; `verify(ctx.verifier(), …)`.
  - `Record.proof` è `[u8; 4224]`.
- **A (`pbit-relayer`).** `verify(&ctx, public, &proof)` al posto di `verify(&vk, …)` e di `vk_from_bytes`.
- **F.**
  - `vectors/halo2/` per il verificatore Python.
  - `vectors/crypto/groth16.json` non esiste più.
  - `vectors/records` ha tre file in meno e tre nuovi.

### 9. Comandi

```sh
C=~/.cargo/bin/cargo
$C build  --offline --release -p pbit-core -p pbit-circuit --all-targets
$C test   --offline --release -p pbit-core -p pbit-circuit
$C fmt    -p pbit-core -p pbit-circuit --check
$C clippy --offline --release -p pbit-core -p pbit-circuit --all-targets
$C test   --offline --release -p pbit-circuit -- --nocapture --test-threads=1 witness_cases invalid_witnesses every_mutant mutant_without_c12
python3 -I research/D-crypto/wave5/check_vectors.py .
sh research/D-crypto/wave5/measure.sh 80 <tag> 3
PBIT_WRITE_VECTORS=1 $C test --offline --release -p pbit-core -p pbit-circuit   # riscrive i vettori
```
