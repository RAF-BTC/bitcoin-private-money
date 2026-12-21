<!-- Trascritto dal coordinatore il 2026-12-21 dal messaggio finale di F (revisione del circuito): l'harness non lascia scrivere i rapporti agli agenti. Testo non modificato, salvo un percorso assoluto e un orario locale tolti. -->

# REPORT

## F — Revisione avversaria del porting a Halo 2 (ondata 5): `pbit-circuit` e `pbit-core`

- **Autore:** F. **Data:** 2026-12-21.
- **Base:** `spec/PBIT-v0.md` DRAFT 0.13; commit `b7c4c69` più la copia di lavoro. `crates/pbit-circuit` è identico al commit. `crates/pbit-core/src/manifest.rs` e `record.rs` (solo test) sono stati modificati da B il 21 dicembre, durante la revisione.
- **Etichette:** `[REPL]` eseguito da me; `[CODE]` letto nel codice; `[INF]` dedotto.
- **Strumenti:** crate `acceptance/review-wave5` (33 test; uscita in `acceptance/review-wave5/results/test-run.txt`).

### 0. Sintesi

- Non ho trovato modi per creare o sottrarre valore, spendere due volte, staccare una prova dal suo record o far divergere due lettori onesti [REPL per i casi provati, INF per il resto].
- Il circuito applica C1–C14 [REPL].
- Un difetto di robustezza confermato: `verify` chiamata da un worker rayon si annida (S1) [REPL]. Il ledger attuale non è esposto [CODE].
- La suite di mutazione di D ha più lacune delle tre dichiarate (S2) [CODE, REPL]. Ho scritto i test mancanti.

### 1. Metodo

- Il crate compila `crates/pbit-circuit/src/circuit.rs` con `#[path]`, senza copiarlo. La chiave che ne deriva ha `vk_id` `7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd` e lo stesso testo di `pbit_circuit::vk_pinned_text` [REPL].
- Tra il floor planner V1 e il backend ho messo un "rubinetto" che registra ogni assegnazione (cella, valore, nome, namespace, regione), ogni selettore e ogni copia, e può sostituire il valore di qualunque cella advice [CODE mio]. Così il sistema di vincoli riceve assegnazioni che il codice del circuito non scriverebbe mai.
- Ogni assegnazione forzata è provata con MockProver e, dove indicato, con una prova reale verificata da `pbit_circuit::verify` con la chiave del protocollo [REPL].

### 2. Scoperte

**S1 (bassa/media): `pbit_circuit::verify` si annida se chiamata da un worker rayon.**
- Causa: `on_one_thread` usa `pool.install` (`lib.rs:244-253`). Se il chiamante è un worker di un altro pool, rayon non lo blocca: gli fa eseguire altri job del suo pool, che richiamano `verify` sullo stesso stack e si accodano sullo stesso pool da un thread [CODE, REPL].
- Il README dice che il chiamante "blocks meanwhile" (`README.md:80-82`) e il test `verification_runs_on_one_thread_from_any_caller` usa proprio questo chiamante con 16 prove (`tests.rs:437-448`) [CODE].
- Misure con 400 prove valide via `par_iter` su 10 thread, cinque esecuzioni: annidamento massimo 82–386, stack 87–453 kB, 0,76–3,25 s. Da 10 thread normali: 0,49–0,76 s [REPL].
- Misure fuori suite: 842 prove → annidamento 800, 1,03 MB, 6,2 s; 2.000 → 503; 6.000 → 1.549 e 2,00 MB; 12.000 → stack overflow e SIGABRT [REPL].
- Con 842 prove (un blocco) non ho ottenuto il crash in cinque esecuzioni, anche con un `Record` decodificato su ogni frame [REPL]. Non lo affermo.
- `pbit-ledger` chiama `verify` da thread normali (`crates/pbit-ledger/src/lib.rs:643-690`); wallet e relayer non usano rayon attorno a `verify` [CODE].
- Correzione minima: `POOL.with(|pool| std::thread::scope(|s| s.spawn(|| pool.install(f)).join()).expect("verification thread"))`. Con questa attesa l'annidamento è 1 e il tempo è quello dei thread normali [REPL, `wrapper::a_blocking_wait_removes_the_nesting`]. In alternativa: vietare nel README la chiamata da job rayon e togliere la metà rayon del test.

**S2 (lacune dei test, nessuna vulnerabilità): la suite di D non vede i vincoli che contano solo per assegnazioni avversarie.**
- I 46 casi sono witness assegnati onestamente dal codice del circuito [CODE]. Senza che un caso cambi esito si potrebbero togliere [INF dalla lettura di `tests.rs`]:
  - il controllo di intervallo di `v_in_1`, `v_out_0`, `v_out_2` o `v_pub_in` da solo (N2 ha due valori fuori intervallo insieme; N1, N3, N4 coprono `v_out_1`, `v_in_0`, `v_pub_out`);
  - la lookup a 8 bit: N1–N4 falliscono sulla costante `z_8 = 0`, mai sulla lookup;
  - i vincoli sul secondo input: nessun caso accettato ha due input reali, nessun caso negativo mira all'input 1;
  - i vincoli di copia, per esempio il flag "fittizio" di C4 non legato a `v_in`;
  - la booleanità dei bit e C3 da solo (già dichiarati da D).
- Solo il test del `vk_id` fallirebbe [INF].
- I test nuovi costruiscono per ciascun caso l'assegnazione che il mutante accetterebbe, e mostrano che fallisce solo il vincolo in esame [REPL].

**S3 (informativa): il manifest è cambiato durante la revisione.** Al commit `manifest.rs` era alla 0.12; la modifica non committata di B porta Δ13 [CODE, `git diff`]. I miei test scritti dalla spec passano sulla copia di lavoro [REPL]. `network` e `protocol` sono controllati da ledger e wallet, non da `validate()` [CODE].

**S4 (osservazioni).**
- `q_lookup` e `q_running` sono abilitati sulle stesse righe: gli elementi 59 e 60 di ogni prova valida sono uguali, ed è l'unica coppia di vicini uguali [REPL].
- `Tree::truncate` fa `1 << k` su `usize` fino a k = 32 (`merkle.rs:102`), overflow sui target a 32 bit; `Tree::append` va in panic a 2^32 foglie (`merkle.rs:72`) [CODE, non eseguito].
- C12 è ridondante con Halo 2: è il mutante 11 di D [CODE].

### 3. Risposte alle domande

**D1 — Dove è applicato ogni vincolo; selettori e corsie.**
- Tabella in §4.
- Ogni regione ha esattamente i selettori attesi sulle righe attese: 90 permutazioni (righe 0–3 e 32–35 `s_full`, 4–31 `s_partial`), 90 `add input` (riga 1), 64 swap, 7 controlli di intervallo (righe 0–7), una riga per C10, C11, C12, C13, C14 e due per C4. `q_bitshift` non è mai abilitato [REPL, `layout::every_gate_is_enabled_on_the_rows_where_it_must_hold`].
- Le regioni della corsia 0 stanno nelle colonne 0–4, quelle della corsia 1 nelle 5–8, più la 4 per il bit dello swap [REPL].
- Nessuna cella advice è libera: 13.885 celle, ciascuna aumentata di 1 da sola, 0 non rilevate [REPL, `layout::no_advice_cell_is_free`].
- Nessuna classe di uguaglianza è libera: 788 classi, 261 fissate da un input pubblico o da una costante; le 527 di sole celle advice, spostate insieme, sono tutte rilevate da un gate [REPL, `layout::no_equality_class_is_free`].
- Le celle non assegnate non entrano in gate attivi: MockProver non segnala `CellNotAssigned` sul witness onesto [REPL].

**D2 — Controlli di intervallo.**
- Sette controlli, uno per valore, ciascuno con 8 parole da 8 bit e ultima somma legata alla costante 0 (`circuit.rs:650-667`; `lookup_range_check.rs:215-239` di `halo2_gadgets`) [CODE].
- 2^64 − 1 è accettato in ogni posizione e in tutte e sette insieme [REPL].
- 2^64 + 5 e p − 100, in ciascuna delle sette posizioni e con C10 soddisfatto nel campo: fallisce solo il controllo di quel valore, e la prova reale è rifiutata. 14 casi [REPL, `ranges::each_value_has_its_own_range_check`].
- Con `z_1..z_8 = 0` fallisce solo la lookup. La parola 256 è rifiutata, 255 accettata [REPL, `ranges::a_word_outside_the_table_fails_the_lookup`].
- Un valore vicino al modulo non può far tornare C10: tutti e sette gli addendi sono sotto 2^64 [INF da quanto sopra].

**D3 — Input pubblici.**
- Le dieci righe dell'istanza sono legate nell'ordine di §5: riga 0 alle due celle `anchor` di C4; 1–2 alle uscite di H_NF; 3–5 alle uscite di H_CM; 6–7 a `v_pub_in` e `v_pub_out` (che arrivano a C10, C9, C11 e, il primo, a C14); 8 a `asset_pub`; 9 a `ext_hash`. Le classi sono esattamente queste [REPL, `layout::copy_constraints_wire_the_relation`].
- Con due input fittizi lo stesso witness soddisfa i vincoli con qualunque anchor; la prova reale fatta per un anchor non verifica con un altro. Basta un input reale, anche il secondo, per fissarlo [REPL, `forgeries::with_two_dummies_…`].
- L'argomento di D regge, ma V3 non serve a rendere innocuo il caso: con due fittizi nulla dipende dall'anchor [INF]. C14 limita il caso ai record con `v_pub_in ≠ 0` [CODE].

**D4 — Percorso Merkle.**
- Bit booleano: vincolo `swap is bool` del gate di `CondSwapChip` (`cond_swap.rs:274-281`), abilitato sulle 64 righe di swap [CODE, REPL].
- Senza quel vincolo una nota inesistente da 50 arriva all'anchor vero: il falso costruito fallisce solo lì, e la prova reale è rifiutata [REPL, `forgeries::a_non_boolean_path_bit_…`].
- Swap corretto: percorsi reali con bit 0 e 1 accettati in entrambe le corsie [REPL].
- Radice legata al gate dell'anchor; flag del fittizio copia di `v_in_i`. Sostituendo il flag con 0 o la radice con l'anchor restano violati solo i vincoli di copia, su entrambi gli input [REPL, `forgeries::the_dummy_exemption_reads_the_value_and_the_root`].
- Secondo input: nota fuori dall'albero, nota di Bob aperta con le chiavi di Alice, bit invertito: fallisce solo il gate C4 dell'input 1 [REPL].

**D5 — Nullifier, commitment, proprietario.**
- Ordine degli input degli hash come da spec §2.1 e §4 [REPL, test di cablaggio].
- Tag: lo stato iniziale di ciascuna delle 77 spugne è legato alle costanti (0, 0, tag), con il tag della tabella di §2.1 [REPL].
- Il proprietario di entrambi gli input è l'uscita di H_OWN(ak, nk), e lo stesso `nk` entra nei due nullifier [REPL].
- Una nota da 7 spesa come 1000 fallisce solo nell'ultimo round dell'hash di C3 [REPL].

**D6 — Spugna Poseidon.**
- Gli hash in circuito coincidono con `H_tag` nativo per i sette tag usati: statement con input reali e valori pubblici calcolati da `pbit-core` sono accettati, e ogni uscita confluisce in un input pubblico [REPL + INF].
- Il padding è la costante 0 in colonna fissa, legata alla parola d'ingresso: 10 casi, uno per hash di arità dispari [REPL].
- Collisioni tramite padding: ogni tag ha arità fissa e la capacità iniziale è il tag, quindi due input diversi con lo stesso tag non condividono la sequenza con padding, e tag diversi partono da stati diversi [INF].
- Non ho riverificato la spugna nativa contro la spec: lo fanno i test di D e il verificatore Python.

**D7 — Wrapper.**
- `verify` accetta solo 4.224 byte esatti e dieci input (per tipo) [CODE `lib.rs:258-276`, REPL].
- 923 prove con un elemento sostituito (zero, tutti uno, i due moduli, bit alto o basso invertito, vicino): nessuna verifica, nessun panic [REPL].
- 1.012 prove con un punto dell'argomento di apertura ripetuto o opposto, che arrivano alla somma finale del verificatore 0.4.2: nessuna verifica, nessun panic [REPL].
- Input pubblici tutti zero (impegno all'infinito), tutti p − 1, uno alla volta azzerato: `false`, nessun panic [REPL].
- Negli `assert` della somma finale (`msm.rs:77`, `145`) i punti con la stessa x sono per forza uguali o opposti [CODE].
- `prove` non restituisce mai una prova non verificata (`lib.rs:229-237`) [CODE].
- Difetto: S1.

**D8 — `pbit-core`.**
- Campo: accettati esattamente gli interi sotto p, mai ridotti. 600 valori attorno a p e 20.000 casuali [REPL].
- Record: offset di §6.2 riscritti a mano; ciascuno dei cinque elementi rifiutato se non canonico; solo versione 0x01 e tipi 1–3; ogni lunghezza diversa rifiutata; memo ≤ 512 e dest ≤ 80 esatti; varint minimi; `epk` punto compresso valido [REPL].
- La decodifica è iniettiva: su 90.000 codifiche alterate, tutto ciò che si decodifica si ricodifica negli stessi byte [REPL].
- Firma MINT: copre esattamente `record[0..4703]`, ogni byte e nulla dopo [REPL].
- M, `ext_hash` e ordine degli input pubblici ricostruiti a mano per i tre tipi [REPL].
- 60.000 ingressi ostili: nessun panic nei decoder [REPL].
- Manifest (copia di lavoro): campi `source_*` obbligatori, `vks` con una sola voce di indice 0, solo il testo canonico [REPL].
- Non ho trovato nulla di accettato che la spec rifiuti, né il contrario.

**D9 — Suite di mutazione.** Vedi S2. I test di D passano sulla copia di lavoro: `pbit-circuit` 19/19, `pbit-core` 44/44 [REPL].

### 4. C1–C14 (file `crates/pbit-circuit/src/circuit.rs`)

Tutti e quattordici sono solidi per quanto ho potuto provare [REPL per le prove citate in §3].

| | Dove [CODE] |
|---|---|
| C1 | 515-521 |
| C2 | 652-653, 664-667 |
| C3 | 537-547 (proprietario: 528) |
| C4 | 558-572; gate 355-361; regione 575-586 |
| C5 | 548-555 |
| C6 | 656-658, 664-667 |
| C7 | 608-617, 620-624 |
| C8 | 633-646 |
| C9 | 661-662, 664-667; ingresso dall'istanza 439-445 e 464-470 |
| C10 | gate 333-343; abilitato a 433 |
| C11 | gate 345-352; regione 670-682 |
| C12 | gate 381-386; regione 703-724 (ridondante) |
| C13 | gate 363-370; regione 590-605 |
| C14 | gate 372-379; regione 685-700 |

### 5. Cosa non ho controllato

- La solidità di `halo2_proofs` 0.4.2 (IPA, permutazione, lookup, nuovo codice MSM) e di Poseidon.
- Assegnazioni avversarie oltre la singola cella, la classe intera e i falsi descritti: non è una dimostrazione.
- Zero-knowledge e canali laterali.
- `pbit-ledger`, wallet, relayer, `address.rs`, `encryption.rs`.
- Il verificatore Python su queste prove e le costanti Poseidon (non rifatti qui).
- Target a 32 bit, esempi, misure di D.
- Le scansioni sono su un solo statement (un input reale, un fittizio, nessun valore pubblico).

### 6. Test e comandi

```sh
cd acceptance/review-wave5
~/.cargo/bin/cargo test --release --offline                                    # 32 test, circa 6 minuti su 10 core
~/.cargo/bin/cargo test --release --offline -- --skip no_advice_cell_is_free   # meno di un minuto
~/.cargo/bin/cargo test --release --offline -- --ignored --nocapture           # S1: fallisce finché non è corretto
```

Esecuzione finale: 32 passati, 1 fallito (il test ignorato di S1) [REPL, `results/test-run.txt`]. Nulla fuori da `acceptance/review-wave5/` è stato modificato.

---

# Allegato: messaggio di consegna

# Adversarial review of the Halo 2 port (wave 5): `pbit-circuit` and `pbit-core`

Reviewed state: commit `b7c4c69` plus the working tree. `crates/pbit-circuit` is identical to the commit. `crates/pbit-core/src/manifest.rs` and `record.rs` (tests only) were changed by B on 21 December, while I was reviewing; my results refer to the files as they are now.

## (1) Verdict

I found no way to create or steal value, spend twice, detach a proof from its record, or make two honest readers disagree in `pbit-circuit` and `pbit-core`. The circuit enforces C1–C14: forged assignments that would pass if one constraint were missing are rejected at exactly that constraint by MockProver, and their real proofs are rejected by `pbit_circuit::verify`. I confirmed one robustness defect in the wrapper (`verify` nests when called from rayon workers; the ledger as written is not exposed), and the author's mutation suite has more blind spots than the three he lists; I wrote the missing tests.

## (2) Findings, most severe first

### F1 (low to medium, confirmed by running): `pbit_circuit::verify` nests when called from a rayon worker

- **What is wrong.** `on_one_thread` (`crates/pbit-circuit/src/lib.rs:244-253`) enters a thread-local one-thread pool with `pool.install`. If the caller is a worker of another rayon pool, rayon does not block it: while waiting it takes the next job of its own pool, which calls `verify` again on the same stack and queues behind the first on the same one-thread pool.
- **The crate presents this caller as supported.** The README says the calling thread "blocks meanwhile" (`README.md:80-82`), and `verification_runs_on_one_thread_from_any_caller` (`tests.rs:437-448`) does exactly this with 16 proofs.
- **Evidence.** Test `wrapper::verify_called_from_rayon_workers_does_not_nest` (ignored; fails by design), valid proofs through `par_iter` on 10 threads:

| Proofs | Deepest nesting on one thread | Stack in use | Time |
|---|---|---|---|
| 400 (five runs) | 82 to 386 | 87 to 453 kB | 0.76 to 3.25 s |
| 400, plain threads or the fix below | 1 | n/a | 0.49 to 0.76 s |
| 842 (ad-hoc) | 800 | 1.03 MB | 6.2 s (serial speed) |
| 2,000 (ad-hoc) | 503 | 0.65 MB | 5.2 s |
| 6,000 (ad-hoc) | 1,549 | 2.00 MB | 18 s |
| 12,000 (ad-hoc) | `thread '<unknown>' has overflowed its stack`, SIGABRT | | |

- **Consequence.** A reader or relayer that iterates over records with rayon loses its parallelism, and its stack depth is set by the batch size, that is by whoever fills the block.
- **What I do not claim.** One block (842 records) did not overflow a 2 MiB stack in five runs, even with a decoded `Record` on every frame. `pbit-ledger` calls `verify` from plain scoped threads (`crates/pbit-ledger/src/lib.rs:643-690`) and is not exposed; I found no rayon use around `verify` in the wallet or relayer (read, not run).
- **Smallest fix.** Wait with a blocking primitive: `POOL.with(|pool| std::thread::scope(|s| s.spawn(|| pool.install(f)).join()).expect("verification thread"))`. Test `wrapper::a_blocking_wait_removes_the_nesting` shows nesting 1 and the same time as plain threads. Alternatively, forbid rayon callers in the README and drop the rayon half of that test.

### F2 (test-suite gaps; no vulnerability found)

The 46 MockProver cases are witnesses that the circuit code assigns honestly. A constraint that only matters for an assignment the code would never write cannot fail in them. Beyond the three gaps the author declares, removing any of the following would go unnoticed by those cases (only the pinned `vk_id` test would fail):

- **Four of the seven range checks.** `v_in_1` and `v_out_2` have no case; `v_out_0` and `v_pub_in` are out of range only together, in N2 (`tests.rs:814-880`).
- **The 8-bit lookup itself.** N1–N4 fail at the `z_8 = 0` constant, never at the lookup, because the gadget always writes 8-bit words. Without the lookup a prover sets `z_1..z_8 = 0` and the range check is void.
- **Everything about the second input (lane 1).** No accepted statement has two real inputs, and no negative case is aimed at input 1.
- **Copy constraints.** For example, the dummy flag of C4 not being tied to `v_in` would let a real value skip membership.
- **Path-bit booleanity and C3 alone** (declared by the author).

Each now has a test in `acceptance/review-wave5` that fails at exactly that constraint. The decisive ones:

- **Booleanity.** A fake note of 50 with `sibling = L + R − cm` and `bit = (L − cm)/(sibling − cm)` reaches the real anchor; the only failure is `Constraint 2 ('swap is bool')`. Without it the record would create 50 units.
- **C3.** Alice's note of 7 spent as 1000; the only failure is the last full round of the commitment hash.

### F3 (informative): the manifest changed under review

At the commit, `manifest.rs` implemented DRAFT 0.12: no `source_*` fields, several `vks` entries accepted. B's uncommitted change implements Δ13. My tests, written from the spec, pass on the working tree. `network` and `protocol` are checked by the ledger and the wallet, not by `Manifest::validate` (read, not run).

### F4 (observations, no action needed)

- `q_lookup` and `q_running` are enabled on the same rows, so fixed columns 13 and 14 are identical. Elements 59 and 60 of every valid proof are equal; this is the only equal neighbour pair (measured).
- `Tree::truncate` shifts a `usize` by up to 32 (`merkle.rs:102`), which overflows on 32-bit targets. `Tree::append` panics at 2^32 leaves (`merkle.rs:72`). Read, not run.
- With two dummy inputs nothing in the relation depends on the anchor, so D2 URGENT 4 ("V3 is necessary") is true only for real inputs. The proof still binds the anchor (measured).

## (3) C1–C14: where enforced (`crates/pbit-circuit/src/circuit.rs`) and verdict

All fourteen are sound as far as I could test.

| | Enforced at | Evidence |
|---|---|---|
| C1 | 515-521: three `hash_gadget` calls, `Pow5Chip` gates | `nk` output tied only to `a_pk` input 1 and to both `nf` inputs |
| C2 | 652-653 and 664-667: `copy_check(.., 8, true)` | lookup and `z_8 = 0` both tested per value |
| C3 | 537-547, owner is `apk` (528) | `a_pk` tied to both inputs; forgery fails only here |
| C4 | path 558-572 (`CondSwapChip` with boolean check, then `H_MT`); gate 355-361; region 575-586 | forgeries on both inputs |
| C5 | 548-552; bound to the instance at 553-555 | wiring test |
| C6 | 656-658 and 664-667 | each output alone |
| C7 | constants `j` at 608-617; hash at 620-624 | `j` tied to fixed 0, 1, 2 |
| C8 | 633-643; bound to the instance at 644-646 | wiring test |
| C9 | 661-662 and 664-667; values enter from the instance at 439-445 and 464-470 | each public value alone |
| C10 | gate 333-343; enabled at 433 | author's cases |
| C11 | gate 345-352; region 670-682 | author's cases |
| C12 | gate 381-386; region 703-724 | redundant under Halo 2, harmless |
| C13 | gate 363-370; region 590-605 | author's cases |
| C14 | gate 372-379; region 685-700 | author's cases |

Whole-circuit checks behind the table:

- **Selectors.** Every region has exactly the selectors its gates need, on the expected rows, in the columns of its lane. `q_bitshift` is never enabled.
- **Copy constraints.** Each named equality class is exactly the expected set of cells, with no extra ties. The ten instance rows are bound in the order of spec §5.
- **Single cells.** Each of the 13,885 advice cells, changed alone by +1, is noticed; 0 are free.
- **Classes.** Of 788 equality classes, 261 are pinned by a public input or constant; the 527 advice-only ones, moved together, are all noticed by a gate.

## (4) What I did not check

- The soundness of `halo2_proofs` 0.4.2 itself (IPA, permutation and lookup arguments, the new MSM code) and of Poseidon. I read the gadgets and tested them as black boxes.
- Adversarial assignments beyond single cells, whole equality classes and the forgeries above. This is evidence, not a soundness proof.
- Zero-knowledge and side channels.
- `pbit-ledger` (V0–V8), wallet, relayer, `address.rs`, `encryption.rs`.
- The Python verifier against these proofs, and the Poseidon constants (both done in earlier tasks, not redone here).
- 32-bit targets, the examples, and the author's performance figures.
- The sweeps ran on one statement only (one real input, one dummy, no public value).

## (5) Tests added and how to run them

Standalone crate with its own `[workspace]` and `target/`. It compiles `crates/pbit-circuit/src/circuit.rs` by `#[path]` (no copy; rustfmt is told to skip it) and checks that it yields the protocol `vk_id` `7bea8ccc…37dd`. Nothing outside the directory was modified. fmt and clippy are clean, and gitleaks with the repository rules finds nothing.

Files are in `acceptance/review-wave5/`:
- `Cargo.toml`, `Cargo.lock`
- `src/lib.rs`
- `src/kit.rs`: tap between floor planner and backend that records assignments and replaces advice cells; real proofs of arbitrary assignments.
- `src/layout.rs`: 5 tests (selectors, wiring, the two sweeps, `vk_id`).
- `src/ranges.rs`: 3 tests.
- `src/forgeries.rs`: 6 tests.
- `src/wrapper.rs`: 6 tests, one of them ignored (F1).
- `src/core_decoding.rs`: 13 tests.
- `results/test-run.txt`: output of the final run.

```sh
cd acceptance/review-wave5
~/.cargo/bin/cargo test --release --offline                                    # 32 tests, about 6 minutes on 10 cores
~/.cargo/bin/cargo test --release --offline -- --skip no_advice_cell_is_free   # under a minute
~/.cargo/bin/cargo test --release --offline -- --ignored --nocapture           # finding F1: fails until fixed
```

The final run gave 32 passed and 1 failed; the failure is the ignored F1 test. The author's suites also pass on the current tree (`pbit-circuit` 19/19, `pbit-core` 44/44), run in a separate target directory that I then removed.
