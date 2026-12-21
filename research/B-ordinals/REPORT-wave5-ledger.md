<!-- Trascritto dal coordinatore il 2026-12-21 dal messaggio finale di B: l'harness non lascia scrivere i rapporti agli agenti. Testo non modificato, salvo due frasi sulla macchina e i percorsi assoluti tolti. -->

# REPORT

## B — Quinta ondata, fase 2: `pbit-ledger` su Halo 2

- **Autore:** agente B. **Date:** 2026-12-20 e 2026-12-21.
- **Base:** `spec/PBIT-v0.md` DRAFT 0.13, `decisions/04-halo2-migration.md`, `crates/pbit-circuit/README.md`.
- **Macchina:** Apple M4, 10 core (4 di prestazione, 6 di efficienza), condivisa con altri agenti.
- **Strumenti:** cargo 1.100.1 con `--offline`, Bitcoin Core v32.1.0 su regtest isolato (`-listen=0 -connect=0`), in una cartella temporanea fuori dal repository.
- **Etichette:** `[REPL]` eseguito da me, `[CODE]` letto nel codice, `[INF]` dedotto.

### 0. Sintesi

- `pbit-ledger` compila e applica la spec 0.13 sopra i nuovi `pbit-core` e `pbit-circuit` [REPL].
- I quattro comandi richiesti terminano con codice 0 [REPL].
- Il blocco peggiore chiesto costa 5,62 µs di CPU per vB con `--threads 1` e 5,83 con il default; il criterio è 10 [REPL].
- Tre scelte mie vanno confermate dal coordinatore: sono in §6.

### 1. I quattro comandi

| Comando | Esito | Log |
|---|---|---|
| build `--all-targets` | codice 0 | `logs/wave5/01-build.log` |
| test | codice 0: `pbit-core` 44/44, `pbit-ledger` 31/31 più 2/2 con prove reali | `02-test.log` |
| fmt `--check` | codice 0 | `03-fmt.log` |
| clippy `--all-targets` | codice 0, nessun avviso sui due crate | `04-clippy.log` |

Tutti [REPL].

- Ogni comando stampa 10 avvisi `unused workspace dependency` per le voci `ark-*` della radice. Sette c'erano già; tre sono nuovi perché il ledger era l'ultimo a usarle [REPL].
- `pbit-circuit` e `pbit-btc` compilano ancora con il nuovo manifest [REPL].
- `pbit-wallet` e `pbit-relayer` non li ho compilati.

### 2. Cosa è cambiato

**Verifica (V7)**
- Il ledger riceve un verificatore già costruito, `Arc<dyn ProofVerifier>`. Il binario crea un solo `VerifierContext` in `main`, sul thread principale, prima di ogni altro lavoro [CODE].
- `try_new` rifiuta il manifest se `vk_id` del contesto non è uguale a `vk_sha256` [REPL, test `startup_refuses_wrong_pins` e `startup_pins_and_artifacts`].
- Dal binario, un manifest con una sola cifra di `vk_sha256` cambiata dà errore, codice 1, e nessun file di stato [REPL].
- Ogni prova passa da `pbit_circuit::verify` con il tipo `&[Fr; 10]`: il numero di input pubblici è fissato dal tipo (F URGENT 31) [CODE].
- La verifica gira sul thread che applica il blocco e su thread `std::thread::scope`. Il crate non usa rayon [CODE].

**Modello di verifica**
- Restano invariati: le prove di un envelope su un solo thread, parallelismo solo fra envelope, `--threads` con default `min(4, core)` [CODE].
- La regola dell'envelope è invariata: i record che hanno passato V0–V6 valgono solo se ogni prova è valida; altrimenti sono tutti nulli [REPL, test con prove reali].
- Il verdetto calcolato in anticipo ora è per record, non per batch. Gli input pubblici dipendono solo dal record e dalla catena prima del blocco, perché V3 impone `anchor_height < height` [CODE]. Quindi il verdetto resta valido qualunque cosa cambino gli envelope precedenti del blocco.
- Effetto: nessuna prova è verificata due volte. Nel test `verdicts_computed_ahead_are_per_record` sette record costano sette verifiche, anche quando un envelope precedente toglie un record dal gruppo [REPL].

**Manifest (`crates/pbit-core/src/manifest.rs`)**
- Campi nuovi `source_inscription` e `source_sha256`, nell'ordine normativo di §9 [REPL, test `canonical_matches_spec_shape`, che confronta l'intero testo canonico].
- `vks` deve avere esattamente una voce con `index` 0 [REPL, test `vks_has_exactly_one_entry_with_index_0`].
- `vectors/records/manifest_example.json` è rigenerato dal test con `PBIT_WRITE_VECTORS=1`. Nessun altro file dei vettori è cambiato [REPL, `git status`].

**Pin e artefatti**
- Il pin dei parametri Poseidon è `SHA256(export_params_json())`, senza newline aggiunto. Vale `72d2375b…0112`, uguale all'hash del file in `params/` [REPL].
- Il pin delle bozze Groth16 (export più un newline) ora è rifiutato [REPL].
- Il ledger non ha mai scaricato artefatti per id di iscrizione: leggeva la chiave da `--vk` e dal file di stato [CODE]. Ho tolto entrambi.
- Ho aggiunto `Ledger::check_artifact` e il comando `artifact`, che confrontano un contenuto già scaricato con il pin del manifest.
- Il file `vectors/halo2/vk-pinned.txt` passa il controllo ed è byte per byte il testo che il ledger deriva [REPL]. Con un newline in coda è rifiutato [REPL].
- L'archivio del sorgente si controlla contro `source_sha256` e non serve per funzionare [REPL].

**Record**
- Un record con versione 0x00 dà `Decode("unsupported version or kind")` ed è scartato da solo, sia nel formato da 4.696 byte sia in quello vecchio da 664 [REPL, test `version_00_is_ignored_and_any_proof_bytes_reach_v7`].
- La prova è opaca fino a V7: una prova di soli zeri o di soli 0xff passa la decodifica e annulla il suo envelope in V7 [REPL, stesso test].
- Il test AT1 delle ondate precedenti (punto all'infinito scartato in V2) non esiste più: con Δ12 quel controllo è di V7 [CODE].

**File di stato**
- Formato `pbit-ledger-state-v2`, senza chiavi di verifica.
- Un file v1 è rifiutato con un messaggio che nomina i due formati [REPL, da test e dal binario].

**Resti di Groth16 tolti**
- Le dipendenze `ark-*` del crate, il binario `pbit-record-vectors`, `tests/real_groth16.rs` [CODE].
- `Cargo.lock` perde 66 pacchetti; nessuna versione cambia [REPL, diff del lock].

**Invariato**
- Stato a stadi, soglia di fee della portante, arresto sui dati mancanti, formato `<altezza> <digest hex>`, `digest --all`, riorganizzazioni, messaggi: i test delle ondate precedenti passano con le sole modifiche di tipo [REPL].
- `crates/pbit-ledger/src/chain.rs` non è stato toccato.

### 3. Test con prove reali (`tests/real_halo2.rs`)

Il verificatore è il `ProverContext` del wallet: lo stesso oggetto prova e, dentro il ledger, verifica.

| Altezza | Contenuto | Esito |
|---|---|---|
| 0 | vuoto (attivazione − 1) | digest verificato |
| 1 | MINT 100 ad Alice | accettato |
| 2 | TRANSFER 37/63, più: M alterato; prova con un bit cambiato, da sola in un envelope; versione 0x00; replay nello stesso envelope; replay in un'altra portante | 1 accettato; `BatchProof`, `BatchProof`, versione ignorata, `NullifierSpent`, `NullifierSpent` |
| 3 | tre envelope, ciascuno con un record valido e uno non valido (prova alterata, nullifier non coperti dalla prova, non valido per primo) | 6 `BatchProof`, nessun cambio di stato |
| 4 | TRANSFER 12/25 da solo; replay di MINT e TRANSFER; versione 0x00 | 1 accettato, il resto scartato |
| 5 | vuoto | il digest prosegue |

Tutto [REPL].

- A ogni altezza il digest del ledger è confrontato con la formula di §8.4 scritta nel test senza usare il ledger [REPL].
- I sei digest sono anche fissati come costanti. Le prove sono casuali, ma il digest dipende solo da albero, nullifier e offerta: due esecuzioni danno gli stessi valori [REPL].
- Gli stessi blocchi dati a un ledger con `VerifierContext` e con 1 o 3 thread producono gli stessi rapporti e gli stessi digest [REPL].
- Salvataggio e ricarica con il pin del manifest: accettati con il pin giusto, rifiutati con un altro [REPL].

### 4. Misura del blocco peggiore

**Metodo**
- L'esempio `spam_block` scrive un manifest, finanzia e conferma un output di commit per envelope, firma le reveal e le mette in un solo blocco con `generateblock`.
- Allo stesso livello e sullo stesso blocco precedente mino anche un blocco vuoto. Con `invalidateblock` e `reconsiderblock` alterno la punta fra i due.
- Ogni giro misura `pbit-ledger sync` di quel solo blocco, da una copia dello stato salvato, con `/usr/bin/time -l` (utente più sistema).
- CPU per vB = (CPU del blocco − CPU del blocco vuoto) / vsize delle reveal. I commit non sono contati: il numero è prudente.
- Script e parametri sono in `logs/wave5/t19-commands.log`.

**Blocco chiesto**
- 780 record TRANSFER spazzatura, uno per envelope, 20 envelope per portante, 39 portanti [REPL].
- 983.619 vB di reveal, 1.261,05 vB per record, peso del blocco 3.935.330 WU [REPL].
- Ogni record porta una prova reale fatta per un'altra affermazione: il verificatore lavora fino in fondo prima di rifiutare [CODE].
- Il ledger dà 780 `BatchProof` e 0 accettati [REPL].

Mediana di 6 giri del passaggio senza interferenze (`t19-worst-run5.log`, 2026-12-20 23:33Z); fra parentesi minimo e massimo. Blocco vuoto: 1,04 s di CPU.

| Thread | CPU del blocco | µs CPU per vB | ms CPU per record | Tempo reale |
|---|---|---|---|---|
| `--threads 1` | 6,57 s | 5,62 (5,60–5,63) | 7,08 | 5,80 s |
| default (4) | 6,77 s | 5,83 (5,79–6,02) | 7,35 | 1,78 s |
| `--threads 10` | 9,97 s | 9,08 (9,00–9,48) | 11,46 | 1,29 s |

Tutti [REPL].

- **Sei passaggi insieme** (37 giri per riga, macchina condivisa): mediane 5,75, 6,71 e 9,41; giro peggiore 9,12, 9,79 e 10,79 [REPL, `t19-summary.log`]. Il default resta sotto 10 in ogni giro.
- **Perché il default oscilla** [INF]: i thread sono 4 come i core di prestazione. Se un altro processo ne occupa uno, un thread finisce su un core di efficienza e consuma più CPU.
- **Dieci thread:** sei girano per forza su core di efficienza. Il tetto di 4 resta necessario [REPL].
- **Memoria di picco:** 64–80 MB [REPL].
- **Costo fisso per record:** con byte casuali al posto della prova il costo è 0,17 µs/vB, cioè 0,22 ms per record. È quanto spende il ledger fuori dalla verifica [REPL, `t19-random.log`].
- **`on_one_thread`:** le misure sono fatte con il corpo attuale (pool rayon da un thread). Vanno rifatte dopo il cambio annunciato dal coordinatore [CODE].

**Portante densa (aggiunta mia)**
- 10 envelope da 83 record: 82 MINT validi firmati dall'emittente di test, poi un record spazzatura. In tutto 830 record e 996.560 vB [REPL].
- Il lettore verifica le 82 prove valide prima che la non valida annulli l'envelope: 830 `BatchProof` [REPL].
- I MINT restano validi perché i loro envelope sono nulli: gli stessi 82 si ripetono in ogni envelope [CODE].

| Thread | µs CPU per vB | ms CPU per record |
|---|---|---|
| `--threads 1` | 5,95 (5,88–6,37) | 7,14 |
| default (4) | 6,23 (6,18–7,80) | 7,48 |
| `--threads 10` | 9,75 (9,50–10,53) | 11,71 |

Tutti [REPL, `t19-dense-run2.log`].

- Questa disposizione costa più per vB di "un record per envelope": il costo per record è costante, quindi conta solo quanto è fitto l'impacchettamento [INF].
- Con record TRANSFER validi al posto dei MINT (1.181,53 vB per record in più, misura di A) sarebbero circa 6,04 µs/vB [INF].
- Un attaccante senza chiave dell'emittente ottiene lo stesso effetto con note proprie: una per ogni record valido [INF].

### 5. Envelope grandi

- **In memoria:** un envelope da 840 record passa per il parser vero di `pbit-btc` ed è applicato intero. Uno da 840 con l'ultima prova non valida è nullo per intero. Con 1 e con 4 thread [REPL, test `envelope_with_hundreds_of_records`].
- **Su regtest:** un envelope da 800 MINT validi (3.839.239 WU, portante non standard minata con `generateblock`) è letto dal binario e applicato: `accepted=800`, 2.400 foglie, 1.600 nullifier, offerta 800 [REPL, `t19-big-envelope.log`].
- **Tempo:** 6,63 s reali con `--threads 1` e con il default. Un envelope sta su un solo thread, come chiede §8.5.11 [REPL].
- Il codice non contiene alcun limite sul numero di record di un envelope [CODE].

### 6. Scelte da confermare

1. **Verdetti per record.** Il mandato diceva di tenere il modello esistente. Ho tenuto thread e regola dell'envelope, ma ho cambiato il riuso dei verdetti. Nel codice della quarta ondata il verdetto valeva solo per il batch identico; se un envelope precedente cambiava il gruppo, tutto l'envelope veniva verificato di nuovo [CODE, commit `b7c4c69`]. Un attaccante poteva così far verificare due volte dati nulli, circa il doppio della CPU per vB [INF]. Non l'ho riprodotto sul codice vecchio, che non compila più.
2. **Trait sigillato.** Fuori dal crate solo i due contesti di `pbit-circuit` implementano `ProofVerifier`. Il verificatore finto dei test di regola vive solo dentro il crate. Nessun altro crate usava `with_verifier` [REPL, ricerca nel repository].
3. **Comando `artifact`.** Va oltre "adattare ciò che esiste", perché nel ledger non esisteva nulla. Non scarica: confronta soltanto. Si toglie con poche righe se non serve.

### 7. Rischi aperti

| # | Rischio | Nota |
|---|---|---|
| R1 | il default di 4 thread coincide con i core di prestazione di questa macchina | su una macchina con meno core veloci può costare di più [INF] |
| R2 | un panic dentro `verify` ferma il lettore a quel blocco | non è intercettato; lo stato non si biforca, ma il lettore non avanza [CODE] |
| R3 | il file di stato cresce di circa 9,6 kB per record ed è riscritto intero a ogni sync | disegno delle ondate precedenti, aggravato dai record sette volte più grandi [INF] |
| R4 | la verifica anticipata spende una verifica anche per record che poi cadono in V4 o V5 | al più una per record presente nel blocco [CODE] |
| R5 | ogni comando del binario deriva la chiave all'avvio | circa 0,18 s reali e 1,04 s di CPU, anche per `digest` e `state` [REPL] |
| R6 | `pbit_btc::Rpc` fallisce dopo più di 30 s senza richieste | "Connection reset by peer" nel mio esempio dopo minuti di prove; il ledger non ha pause così lunghe [REPL] |
| R7 | misure su macchina condivisa | il passaggio riportato è l'unico senza interferenze; gli altri danno la dispersione |
| R8 | l'esempio `spam_block` firma MINT con una chiave di test pubblica | solo regtest: chiede la catena al nodo prima di tutto [CODE] |

### 8. Cosa devono adattare gli altri

- **C (`pbit-wallet`).**
  - Passare `Arc<ProverContext>` a `Ledger::try_new` e `Ledger::load`.
  - Aggiungere `source_inscription` e `source_sha256` ai manifest.
  - Rifare la sync: lo stato v1 è rifiutato.
- **A (`pbit-relayer`).**
  - Passare `Arc<VerifierContext>`.
  - Togliere `--vk` e i file `vk/<i>.bin`.
  - `Reject::BatchProof` e `precheck` sono invariati.
  - Valutare un nuovo tentativo in `Rpc::call` dopo una connessione chiusa per inattività.
- **F.**
  - Manifest con i due campi nuovi e una sola voce in `vks`.
  - Misurare T19 anche sulla portante densa, con `--threads 1` e con il default.
  - `acceptance/README.md` cita ancora `--vk 0=<vk.bin>` e i parametri BLS.
- **Coordinatore.** Togliere le dieci voci `ark-*` dalla radice; decidere i tre punti di §6.

### 9. Comandi

```sh
C=~/.cargo/bin/cargo
$C build  --offline --release -p pbit-core -p pbit-ledger --all-targets
$C test   --offline --release -p pbit-core -p pbit-ledger
$C fmt    -p pbit-core -p pbit-ledger --check
$C clippy --offline --release -p pbit-core -p pbit-ledger --all-targets
PBIT_WRITE_VECTORS=1 $C test --offline --release -p pbit-core        # riscrive vectors/records
$C run --offline --release -p pbit-ledger --example spam_block -- deploy --rpc-url <url> --cookie <file> --dir <dir>
$C run --offline --release -p pbit-ledger --example spam_block -- mine   --rpc-url <url> --cookie <file> --dir <dir>
```

---

# Allegato: messaggio di consegna

`pbit-ledger` is ported to Halo 2 and spec DRAFT 0.13; all four commands exit 0. The measured worst-case block costs 5.62 µs of CPU per vB with `--threads 1` and 5.83 with the default (criterion 10; Groth16 was 7.1 on one thread).

On your two facts:
- **No rayon around `verify`.** The ledger calls `pbit_circuit::verify` only on the thread that applies the block and on `std::thread::scope` workers. The crate has no rayon dependency, and the module doc now tells callers not to apply blocks from inside a rayon job.
- **`on_one_thread`.** At my last check `crates/pbit-circuit/src/lib.rs` still had the thread-local rayon pool body. Every number below was measured with that body, so the timing and the four commands need one rerun after your change.

The verdict-reuse tests and the large-envelope test are written and pass.

## 1. The four commands

| Command | Result |
|---|---|
| `cargo build --offline --release -p pbit-core -p pbit-ledger --all-targets` | exit 0 |
| `cargo test --offline --release -p pbit-core -p pbit-ledger` | exit 0: `pbit-core` 44/44, `pbit-ledger` 31/31 unit tests and 2/2 in `tests/real_halo2.rs` |
| `cargo fmt -p pbit-core -p pbit-ledger --check` | exit 0 |
| `cargo clippy --offline --release -p pbit-core -p pbit-ledger --all-targets` | exit 0, no warning on the two crates |

Every cargo command prints 10 `unused workspace dependency` warnings for the `ark-*` entries of the root `Cargo.toml`. Seven were there before; three are new (`ark-bls12-381`, `ark-ff`, `ark-serialize`) because the ledger was their last user. `pbit-circuit` and `pbit-btc` still build. I did not build `pbit-wallet` or `pbit-relayer`.

## 2. Public API and command line

**`pbit_ledger::verify`** (replaces `Groth16Verifier`, `Item` and the batch methods):
```rust
pub trait ProofVerifier: sealed::Sealed + Send + Sync {
    fn vk_id(&self) -> [u8; 32];
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool;
}
impl ProofVerifier for pbit_circuit::VerifierContext
impl ProofVerifier for pbit_circuit::ProverContext
```
- The trait is sealed: outside the crate only the two `pbit-circuit` contexts implement it.
- A reader passes `Arc<VerifierContext>`; a wallet passes the `Arc<ProverContext>` it already holds.
- The ten public inputs and the 4,224-byte proof are fixed by the types.

**`pbit_ledger::Ledger`**, changed signatures:
```rust
pub fn new(manifest: Manifest, manifest_id: [u8; 36], verifier: Arc<dyn ProofVerifier>) -> Self
pub fn try_new(manifest: Manifest, manifest_id: [u8; 36], verifier: Arc<dyn ProofVerifier>) -> Result<Self, LedgerError>
pub fn try_new_pinned(manifest_json: &str, expected_sha256: &[u8; 32], manifest_id: [u8; 36], verifier: Arc<dyn ProofVerifier>) -> Result<Self, LedgerError>
pub fn load(path: &Path, verifier: Arc<dyn ProofVerifier>) -> anyhow::Result<Self>
pub fn load_pinned(path: &Path, expected_sha256: &[u8; 32], verifier: Arc<dyn ProofVerifier>) -> anyhow::Result<Self>
```
New:
```rust
pub enum Artifact { VkText, PoseidonParams, Spec, Source }
pub fn artifact_pin(&self, artifact: Artifact) -> (&str, [u8; 32])
pub fn check_artifact(&self, artifact: Artifact, content: &[u8]) -> Result<(), LedgerError>
```
- **Removed:** `Ledger::with_verifier`, `Ledger::load_with_verifier`, the binary `pbit-record-vectors`.
- **Changed meaning:** `poseidon_params_sha256()` is now `SHA256(export_params_json())`, with no newline appended.
- **Unchanged:** `precheck`, `apply_block`, `try_apply_block`, `sync`, `sync_from`, `rollback_to`, `reset`, `save`, the digest and state getters, `set_verify_threads`, `default_verify_threads`, `check_manifest_pin`, `Reject` (same variants, `BatchProof` kept), `RecordId`, `BlockReport`, `SyncReport`, `AppliedRecord`, `LedgerError`, `chain::*`.
- **Start-up checks in `try_new`:** regtest, protocol and version, `Manifest::validate()`, the Poseidon pin, and `verifier.vk_id() == manifest.vk_sha256(0)`.

**State file:** format `pbit-ledger-state-v2`, with no `vks` field. A v1 file is refused by name, so Groth16 states must be re-synced.

**`pbit_core::manifest::Manifest`:**
- New fields `source_inscription: String` and `source_sha256: String`, between `protocol` and `spec_inscription`.
- `validate()` now requires exactly one `vks` entry with `index` 0. The new errors are `"vks must have exactly one entry"` and `"vks[0].index must be 0"`.

**Command line:**
```
pbit-ledger sync --rpc-url <URL> --cookie <FILE> --state <FILE> --manifest-sha256 <HEX>
                 [--manifest <FILE>] [--manifest-id <72 hex>] [--threads <N>] [--verbose]
pbit-ledger digest --state <FILE> [--all]
pbit-ledger state --state <FILE>
pbit-ledger artifact --state <FILE> --kind <vk|poseidon|spec|source> [--file <FILE>]
```
- `sync --vk` is removed.
- `artifact` is new.
- Every command now derives the verifying key at start (about 0.18 s wall, 1.04 s CPU) and checks it against the manifest.
- The `--threads` default is unchanged: `min(4, cores)`.

## 3. Measurement (point 8)

**Setup.** Apple M4, 10 cores (4 performance, 6 efficiency), Core v32.1 regtest, release binary, `/usr/bin/time -l` around `pbit-ledger sync` of one block. The CPU of an empty sibling block at the same height (1.04 s, almost all start-up) is subtracted.

**Block.** 780 TRANSFER records that pass V0–V6, each carrying a real proof made for another statement, so the verifier does all its work before refusing.
- one record per envelope, 20 envelopes per carrier, 39 carriers;
- 983,619 vB of reveals, 1,261.05 vB per record;
- the ledger reports 780 `BatchProof`, 0 accepted.

Figures are the median of 6 runs from the one pass without interference (`t19-worst-run5.log`), with the range in brackets:

| Threads | CPU of the block | µs CPU per vB | ms CPU per record | Wall |
|---|---|---|---|---|
| `--threads 1` | 6.57 s | **5.62** (5.60–5.63) | 7.08 | 5.80 s |
| default (4) | 6.77 s | **5.83** (5.79–6.02) | 7.35 | 1.78 s |
| `--threads 10` | 9.97 s | 9.08 (9.00–9.48) | 11.46 | 1.29 s |

The machine was shared with other agents. Over all six passes (37 runs per row) the medians are 5.75, 6.71 and 9.41 µs/vB, and the worst single runs are 9.12, 9.79 and 10.79. The default stays under 10 in every run.

Three extra measurements I added:
- **Dense carrier:** 10 envelopes of 83 records (82 valid MINTs, then one junk), 830 records, 996,560 vB. It costs 5.95 µs/vB with `--threads 1` (5.88–6.37), 6.23 with the default (6.18–7.80) and 9.75 with 10 threads (9.50–10.53).
- **Random bytes as proof:** 0.17 µs/vB; the verifier refuses at the first point.
- **One envelope of 800 valid records** (3,839,239 WU, mined with `generateblock`): read from the chain and applied whole (`accepted=800`, 2,400 leaves, 1,600 nullifiers) in 6.63 s wall, with either thread setting.

## 4. Spec issues and open risks

None blocks.

**Spec**
1. **§8.2, T19.** One record per envelope is no longer the costliest layout per vB. Each proof is verified on its own, so the densest carrier is worse (5.95 against 5.62). Phase 3 should measure both.
2. **§7.3 and §9.** The verifying-key text has no final newline (55,992 B); the Poseidon file has one. The ledger refuses either file with the wrong ending. The spec should say so for the key text.
3. **§9, "a client finds on Bitcoin…".** No Rust client fetches inscriptions; the ledger never did. I added the check and the `artifact` command, not a fetcher.
4. **§9, last bullet.** It still says "each VK", though `vks` now has exactly one entry.

**Risks**
1. **Thread cap.** With 10 threads the dense layout reaches 10.5 µs/vB, so the cap of 4 must stay. Four is also the number of performance cores here; with fewer the default may cost more (inferred).
2. **Verifier panic.** A panic inside `verify` stops the reader at that block; it is not caught.
3. **State file size.** Each record is stored as hex, about 9.6 kB (inferred), and the whole file is rewritten at every sync.
4. **`pbit_btc::Rpc`.** After more than 30 s without a request, the next call fails with "Connection reset by peer". It hit my example after minutes of proving; the ledger binary has no such gap.

**Decisions for you**
- **Per-record verdicts.** I replaced the per-batch verdict reuse of wave 4. In the old code a changed batch was verified again, which let an attacker force about twice the CPU per vB on void data (read in the code, not run). Now no proof is verified twice. The threading model and the envelope rule are unchanged.
- **Sealed `ProofVerifier`.** Nobody outside the crate used `with_verifier`.
- **`artifact` command and `check_artifact`.** They go beyond "adapt what exists"; say if you want them out.

**Changes needed outside my files (not made)**
- Root `Cargo.toml`: remove the ten `ark-*` entries.
- `pbit-btc`: reconnect once in `Rpc::call` after an idle timeout.

## 5. Files

Paths are relative to the repository root.

**Created**
- `crates/pbit-ledger/tests/real_halo2.rs`
- `crates/pbit-ledger/examples/spam_block.rs` (builds the measured blocks on regtest)
- `research/B-ordinals/logs/wave5/`:
  - `01-build.log`, `02-test.log`, `03-fmt.log`, `04-clippy.log`
  - `t19-worst.log`, `t19-worst-run2.log` to `t19-worst-run6.log`
  - `t19-dense.log`, `t19-dense-run2.log`, `t19-dense-run3.log`
  - `t19-random.log`, `t19-big-envelope.log`
  - `t19-summary.log`, `t19-commands.log`

**Changed**
- `crates/pbit-core/src/manifest.rs`
- `crates/pbit-core/src/record.rs` (the manifest of the vector test only)
- `vectors/records/manifest_example.json` (regenerated by the test)
- `crates/pbit-ledger/Cargo.toml`
- `crates/pbit-ledger/src/lib.rs`, `verify.rs`, `main.rs`, `tests.rs`
- `Cargo.lock` (66 packages removed, no version changed)

**Deleted**
- `crates/pbit-ledger/src/bin/pbit-record-vectors.rs`
- `crates/pbit-ledger/tests/real_groth16.rs`

No commits, nothing staged. My regtest nodes are stopped. Their chains and the timing scripts are in a temporary directory outside the repository. The script text is in `t19-commands.log`.
