<!-- Trascritto dal coordinatore il 2026-12-20 dal messaggio finale di F: l'harness non lascia scrivere i rapporti agli agenti. Testo non modificato. -->

# REPORT-wave5-verifier: secondo verificatore Halo 2 in Python (F)

Data: 2026-12-20. Spec: `spec/PBIT-v0.md` DRAFT 0.12 (Δ12). Decisione: `decisions/04-halo2-migration.md`, punto 12, fase 1.

Circuito sotto test: layout a due corsie del prototipo di D2 (`research/D2-halo2/r-transfer-halo2`, `TransferCircuit::<0, 2>`, k = 11), usato in sola lettura. `vk_id` = `7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd`, testo di 55.992 byte: uguale alla misura del coordinatore e al file che D ha pubblicato in `vectors/halo2/` durante il mio lavoro [REPL].

Ambiente: Apple M4, 10 core, Python 3.9.6 (solo libreria standard), `cargo --offline` per lo strumento dei vettori. Gli altri agenti compilavano nello stesso momento: carico medio fra 2 e 24.

Etichette: [REPL] eseguito qui, [CODE] letto nel codice, [INF] dedotto.

## 0. Esito in breve

- Il verificatore accetta le prove valide e rifiuta tutte le altre: 13 accettate su 13, 2.238 rifiutate su 2.238 [REPL].
- Test differenziale contro il verificatore Rust: 2.251 casi, 2.227 verdetti uguali. Le 24 differenze sono tutte prove valide con byte in coda: Rust le accetta, la spec (V1/V7) e il mio verificatore no [REPL].
- Le costanti Poseidon rigenerate con il Grain LFSR sono uguali a quelle di `halo2_poseidon` 0.2.1 e al file `params/poseidon-pallas-p128pow5t3-v0.json` di D: l'obbligo aperto di §2.1 è chiuso [REPL].
- Tempo: 0,21 s per verifica su un thread [REPL].
- Nessun difetto bloccante. Due dubbi sulla spec, in `URGENT.md` 30 e 31: il testo "pinned" non permette di riconoscere una chiave sbagliata, e il numero di input pubblici non sta nella chiave.

## 1. Progetto

Cinque moduli in `acceptance/reader/`, più l'estensione di `grain.py`.

| Modulo | Compito |
|---|---|
| `pasta.py` | i due campi, la curva Vesta, decodifica di punti e scalari, hash-to-curve, MSM |
| `halo2_params.py` | generatori dell'argomento del prodotto interno |
| `halo2_vk.py` | lettura del testo "pinned" e grandezze derivate |
| `halo2_verifier.py` | `Halo2.Verify` |
| `poseidon_pallas.py` | `H_tag` di §2.1 |

### 1.1 Da dove viene ogni dato

| Dato | Origine |
|---|---|
| Moduli dei campi, dominio (k, ω), gate, query, colonne di permutazione, lookup, impegni fissi e di permutazione | testo "pinned" |
| Grado del sistema (6), fattori di blinding (5), pezzi del quoziente (5), insiemi di permutazione (4), insiemi di punti dell'apertura (5), forma e lunghezza della prova (46 punti e 86 scalari, 4.224 B) | calcolati dal testo, con le regole di `halo2_proofs` [CODE] |
| Rappresentante della chiave nel transcript | Blake2b-512 del testo, come fa `halo2_proofs` |
| Generatori G_0…G_2047, W, U e i 10 generatori di Lagrange | ricalcolati con hash-to-curve da "Halo2-Parameters" |
| Numero di input pubblici (10) | spec §5: non è nel testo (§8, F2) |
| Radice dell'unità, δ, ω | calcolati dal generatore moltiplicativo 5 |
| Parametri di iso-Vesta, Z = −13, 13 coefficienti dell'isogenia | costanti pubbliche (specifica di Zcash §5.4.9.8), trascritte |

Il verificatore non riceve altro: nessun file della chiave, nessun punto esportato da Rust.

### 1.2 Lettura del testo "pinned"

`halo2_vk.load(testo, sha256_atteso)` fa quattro cose, in quest'ordine:
1. confronta SHA256(testo) con il pin e rifiuta se è diverso, prima di leggere altro;
2. legge il testo con una grammatica stretta: ogni spazio, virgola e parentesi deve stare dove lo mette `Debug` di Rust; gli interi non hanno zeri iniziali; gli elementi di campo sono 64 cifre esadecimali minuscole e minori del modulo;
3. riscrive la chiave letta e pretende gli stessi byte del testo d'ingresso;
4. controlla la coerenza: moduli di Vesta, ω uguale alla radice 2^k-esima calcolata, `extended_k` coerente con il grado, ogni foglia di espressione uguale alla query che cita, nessuna query doppia, colonne nei limiti, numero di impegni giusto, impegni sulla curva.

Le espressioni restano alberi di tuple valutati da una funzione ricorsiva. Nulla del testo viene eseguito.

### 1.3 Verifica

`verify_transfer(vk, params, x, prova)` segue `verify_proof` di `halo2_proofs` 0.4.2 passo per passo:
1. lunghezza: esattamente quella implicata dalla chiave (4.224 B) e 10 input;
2. impegno dell'istanza: Σ x_i·L_i + W;
3. transcript Blake2b ("Halo2-Transcript"): chiave, impegno dell'istanza, poi ogni punto e scalare letto dalla prova; sfide θ, β, γ, y, x;
4. identità di annullamento: i 33 polinomi dei gate, i 9 termini della permutazione e i 5 del lookup, combinati con y e divisi per x^n − 1;
5. apertura multipla: query raggruppate per insieme di punti come fa `construct_intermediate_sets`, sfide x_1…x_4;
6. argomento del prodotto interno: 11 round, poi un'unica MSM su 2.048 generatori più 87 altri punti. La prova vale se il risultato è il punto all'infinito.

Il verificatore rifiuta: lunghezza diversa, byte in coda, punto con x ≥ q, x fuori dalla curva, punto all'infinito, scalare ≥ p, input pubblico fuori da [0, p).

Tre casi che in Rust finiscono in un `panic` (§8, F4) qui sono un rifiuto: x nel dominio, x_3 uguale a un punto interrogato, punti interrogati ripetuti.

### 1.4 Generatori e cache

`halo2_params.derive(11, 10)` calcola i 2.050 punti e i 10 generatori di Lagrange in 2,75 s [REPL]. Il risultato va in `acceptance/reader/.cache/` (ignorata da git). La cache è usata solo se il suo SHA256 è `e8176146…8d82`, fissato nel modulo: è l'hash di ciò che il modulo stesso calcola, e un test lo ricalcola da zero. Una cache alterata viene scartata e riscritta [REPL `test_tampered_cache_is_not_used`].

Confronto con Rust, come solo test: l'hash dei 2.048 G_i compressi, W, U e i 10 generatori di Lagrange sono uguali a quelli di `Params::new(11)` [REPL]. Il file di confronto (`params-check.json`) non è mai letto dal verificatore.

## 2. Cosa ho letto del codice di riferimento

Nel registro locale di cargo. Ho letto per capire algoritmo e codifiche; il codice Python è scritto da me.

| Crate | File letti |
|---|---|
| `halo2_proofs` 0.4.2 | `plonk/verifier.rs`, `plonk.rs`, `transcript.rs`, `plonk/permutation.rs`, `plonk/permutation/verifier.rs`, `plonk/lookup.rs`, `plonk/lookup/verifier.rs`, `plonk/vanishing/verifier.rs`, `poly/multiopen.rs`, `poly/multiopen/verifier.rs`, `poly/commitment.rs`, `poly/commitment/verifier.rs`, `poly/commitment/msm.rs`, `poly/domain.rs`, parti di `plonk/circuit.rs` (`Debug` delle espressioni, `PinnedConstraintSystem`, `degree`, `blinding_factors`, `compress_selectors`) e di `plonk/keygen.rs`, `CHANGELOG.md` |
| `pasta_curves` 0.6.4 | `hashtocurve.rs`, parti di `curves.rs` (`from_bytes`, `to_bytes`, `hash_to_curve`, costanti dell'isogenia), costanti e `from_uniform_bytes` in `fields/fp.rs` e `fields/fq.rs`, i vettori di test in `vesta.rs`, `batch_invert_vartime` in `arithmetic/fields.rs` |
| `halo2_poseidon` 0.2.1 | `grain.rs`, `mds.rs`, `generate_constants` in `lib.rs`, `constants()` in `p128pow5t3.rs` |

Non ho letto il prover, il verificatore in batch, le MSM di Rust (`arithmetic.rs`, `glv*`) né `plonk/fingerprint/`.

Trascritto come dato: i due moduli, A e B di iso-Vesta, Z, i 13 coefficienti dell'isogenia, le stringhe di dominio, un vettore di test di hash-to-curve. Il resto è calcolato.

## 3. Vettori

`acceptance/tools/f-halo2-vectors` è uno strumento Rust con `[workspace]` proprio. Dipende solo dal crate di D2 e dalle stesse versioni dei suoi crate; il suo `Cargo.lock` aggiunge un solo pacchetto, lo strumento stesso [REPL]. Genera vettori e nient'altro:

| File in `acceptance/vectors/halo2/` | Contenuto |
|---|---|
| `vk-pinned.txt` | testo "pinned" del circuito a due corsie |
| `proofs.json` | le tre prove dello scenario 100 → 37/63 → 12/25 con i 10 input pubblici |
| `mutants.json` | 2.251 casi: descrizione della modifica, SHA256 dei byte risultanti, verdetto di Rust |
| `alt.json`, `vk-pinned-k12-lanes1.txt`, `vk-pinned-k11-lanes2-mutant-c6.txt` | due altre chiavi con le loro prove; istanza di 11 elementi |
| `poseidon.json` | costanti di `halo2_poseidon`, 6 permutazioni, 32 hash |
| `params-check.json` | hash e campioni dei generatori di Rust |

Il programma Python riapplica ogni modifica e controlla che lo SHA256 dei byte sia quello visto da Rust.

Le prove sono casuali: una nuova generazione riscrive `proofs.json` e `mutants.json`.

## 4. Risultati dei test

Comando: `python3 -I acceptance/tests/run_halo2.py`. Esito: `acceptance/results/halo2/verifier-results.json`, log in `acceptance/logs/halo2-run.log`. Tutto [REPL].

### 4.1 Prove accettate

| Gruppo | Casi | Accettate |
|---|---:|---:|
| Le tre prove dello scenario | 3 | 3 |
| Altre prove degli stessi enunciati (nuova casualità del prover) | 9 | 9 |
| Un altro enunciato vero (MINT di 2^64 − 1, caso P3 di D2) | 1 | 1 |
| Prova del layout a una corsia (k = 12, 3.232 B) letta dal suo testo | 1 | 1 |
| Prova del circuito mutante letta dal suo testo | 1 | 1 |
| Prove valide dei vettori di D (`vectors/halo2/proofs.json`) | 3 | 3 |

Le righe 4 e 5 mostrano che il lettore prende il circuito dal testo: stesso codice Python, tre chiavi diverse, due valori di k.

### 4.2 Prove rifiutate

| Gruppo | Casi | Rifiutate | Motivo riportato |
|---|---:|---:|---|
| Un input pubblico + 1 (10 input × 3 prove) | 30 | 30 | controllo finale |
| Un input pubblico sostituito con 0, p − 1 o il vicino | 27 | 27 | controllo finale |
| Prova con gli input pubblici di un'altra transazione | 6 | 6 | controllo finale |
| Enunciati falsi provati dal prover vero (casi N1–N11 di D2) | 11 | 11 | controllo finale |
| Un bit invertito: 4 posizioni in ognuno dei 132 elementi | 528 | 528 | vari |
| Da 2 a 8 bit invertiti | 100 | 100 | vari |
| Un byte sostituito | 300 | 300 | vari |
| Giunzione di due prove valide | 200 | 200 | vari |
| Prova troncata (0, 1, 31, 32, 33, 2.112, 4.192, 4.223 B) | 24 | 24 | lunghezza |
| Byte in coda a una prova valida (1, 7, 32, 33 B) | 24 | 24 | lunghezza |
| Byte in coda a una prova invalida | 3 | 3 | lunghezza |
| Scalare sostituito con scalare + p | 86 | 86 | scalare non canonico |
| Scalare sostituito con scalare + q | 86 | 86 | scalare non canonico |
| Punto con x sostituito da x + q | 46 | 46 | x non canonico |
| Punto con x sostituito da x + p | 46 | 46 | punto non valido |
| Punto sostituito con la codifica del punto all'infinito | 46 | 46 | punto all'infinito |
| Scalare sostituito con zero | 86 | 86 | controllo finale |
| Elemento sostituito con un altro della stessa prova | 132 | 132 | vari |
| Elemento sostituito con lo stesso di un'altra prova | 132 | 132 | vari |
| Elemento sostituito con una codifica limite (q, q − 1, p, p − 1, 2^255, 2^255 − 1, 2^256 − 1, 1, x = 0 con il bit di segno) | 190 | 190 | vari |
| Elemento sostituito con un generatore (G_0, W, U) | 132 | 132 | vari |
| Prova fatta di un solo byte ripetuto (0x00, 0x01, 0xff) | 3 | 3 | decodifica |

Motivi del rifiuto sui 2.238 casi: 1.312 controllo finale, 466 scalare non canonico, 240 x fuori dalla curva, 122 x non canonico, 51 lunghezza, 47 punto all'infinito. Ogni elemento della prova è quindi legato all'esito: nessuno dei 132 può cambiare senza far cadere la prova.

### 4.3 Test unitari

`python3 -m unittest acceptance.tests.test_halo2`: 29 test, 0 fallimenti [REPL]. Oltre ai casi sopra:

| Test | Esito |
|---|---|
| Testo con hash sbagliato: 2 pin errati e 4 testi cambiati | 6 su 6 rifiutati |
| Testi malformati che passano il proprio hash: 29 varianti (spazi, zeri iniziali, esadecimale maiuscolo, `Selector`, `Infinity`, impegno fuori curva, coordinata non canonica, ω o k sbagliati, moduli scambiati, query incoerenti o doppie, colonne mancanti) | 29 su 29 rifiutati |
| 398 modifiche casuali di un carattere | 386 rifiutate; 12 lette come chiave diversa, con hash e rappresentante diversi |
| 6 varianti ben formate della chiave (campo inutilizzato `num_selectors`, impegno negato, due impegni scambiati, costante di un gate, gate in più, colonna delle costanti) | nessuna accetta la prova vera |
| Ogni elemento della prova tx2 con + p (scalari) o + q (punti); ogni punto messo all'infinito | 132 + 46 rifiutati con il motivo atteso |
| Prova del mutante sotto la chiave vera e prova vera sotto la chiave del mutante | rifiutate, come in Rust |
| MSM contro logaritmi noti (fino a 500 termini) e con punti uguali, opposti o somma di altri (300 prove) | risultati giusti |
| Vettori di D per `pbit-core` su Pallas: 16 hash, 5 radici Merkle e un cammino, 5 decodifiche | uguali |
| 26 casi di D in `vectors/halo2/proofs.json` | 26 verdetti uguali a `expect` |

## 5. Test differenziale

Ogni caso di `mutants.json` porta il verdetto di `verify_proof` di Rust. Il programma giudica gli stessi byte e confronta.

| | Casi |
|---|---:|
| Totale | 2.251 |
| Verdetti uguali | 2.227 |
| Rust accetta, Python rifiuta | 24 |
| Rust rifiuta, Python accetta | 0 |
| Panic di Rust | 0 |

Le 24 differenze sono un solo fenomeno: una prova valida seguita da 1, 7, 32 o 33 byte, a zero o casuali, per ognuna delle tre prove. `verify_proof` non controlla di aver letto tutto l'input [CODE `transcript.rs`: `Blake2bRead` legge da un `Read` e nessuno ne verifica la fine]. Ha ragione il lato Python, perché V1 fissa la lunghezza e V7 chiede di consumare tutti i 4.224 byte. È il punto 1 di `research/D2-halo2/URGENT.md`; i vettori di D lo prevedono già (`tx1_trailing_*`, `expect: false`).

Sui 13 casi che Rust accetta senza byte in coda, Python accetta.

Limite del metodo: una prova mutata è quasi sempre invalida per entrambi. Il test misura bene l'accordo sui rifiuti e sulle codifiche; l'accordo sulle accettazioni poggia su 13 prove valide, più 3 di D e 2 di altre chiavi.

## 6. Prestazioni

| Misura | Valore |
|---|---|
| Verifica di una prova valida, un thread, mediana di 21 | 0,211 s (minimo 0,208, massimo 0,213) con carico medio 7,5 |
| La stessa durante le esecuzioni complete, carico medio 14–24 | 0,23 s |
| Verifica di una prova invalida che arriva al controllo finale | 0,22 s: come una valida |
| Lettura e controllo del testo "pinned" | 3,4 ms |
| Generatori: primo calcolo / dalla cache | 2,75 s / 0,5 ms |
| Esecuzione completa (29 test unitari e 2.251 casi, 10 processi) | 1,5–2 minuti |

Dove va il tempo [REPL, profilo]: 0,19 s nella MSM finale, 7 ms nella decompressione dei 46 punti, il resto è trascurabile.

La MSM usa il metodo dei secchi con cifre con segno a 8 bit; le somme nei secchi sono addizioni affini con una sola inversione per passata. Ho provato una riscrittura con meno lavoro dell'interprete: nessun guadagno misurabile, perché il costo è l'aritmetica a 255 bit. Tabelle a base fissa per i generatori darebbero circa 0,14 s [INF]: non le ho fatte, il codice resta più semplice da controllare.

Con 0,21 s per prova il lettore Python verifica un blocco pieno di record (circa 840) in tre minuti su un thread [INF]. Non è un client di produzione e non rispetta il criterio di 10 µs/vB: quel criterio riguarda il ledger Rust.

## 7. Costanti Poseidon (obbligo di §2.1)

Comando: `python3 -m acceptance.reader.regen_params_pallas`. Esito: `acceptance/results/poseidon-pallas-regen-report.json`. Tutto [REPL].

| Controllo | Esito |
|---|---|
| 192 costanti di round rigenerate (Grain LFSR con campo = 1, sbox = 0, n = 255, t = 3, R_F = 8, R_P = 56; campionamento con rigetto) | uguali a `halo2_poseidon` 0.2.1 |
| Matrice MDS 3×3 (prima matrice di Cauchy dai sei valori successivi, ridotti mod p) | uguale |
| Stesse costanti in `params/poseidon-pallas-p128pow5t3-v0.json` di D (SHA256 del file `72d2375b…0112`) | uguali; uguali anche modulo, forma e tag |
| Algoritmi 1, 2 e 3 dello script di riferimento sulla matrice | superati |
| Numero di round dello script di riferimento con margine | (8, 56): uguale alla spec |
| `H_tag` in Python contro Rust: 6 permutazioni, 32 hash (4 per ogni tag), 1 spugna a lunghezza fissa della libreria | 39 su 39 uguali |
| `H_tag` contro i vettori di D per `pbit-core` | 16 su 16 uguali |

SHA256 delle 201 costanti in forma canonica (32 byte little-endian, costanti di round e poi MDS): `a9a13cf0…8812`, uguale per le tre fonti.

Lo script di riferimento è quello già archiviato in `acceptance/params/` (SHA256 `a451c8b8…8577`). `grain.py` non è cambiato nella parte che genera: ho aggiunto solo la funzione per questa istanza.

## 8. Attacchi al mio lavoro e al disegno

### F1. Il testo "pinned" non dice se la chiave è quella giusta [REPL] (URGENT 30)

Ho generato la chiave del circuito a cui D2 ha tolto il controllo di intervallo sugli output (mutante C6). Il suo testo:
- è lungo 55.992 byte, come quello vero;
- è identico a quello vero per i primi 50.682 byte: moduli, dominio, tutti i gate, le query, le colonne di permutazione, il lookup;
- differisce in 7 impegni su 38: colonne fisse 13 e 14, impegni di permutazione 0, 1, 3, 4 e 6.

Con quella chiave la prova di D2 che trasforma 100 in 200 + (p − 100) è accettata, da Rust e dal mio verificatore; con la chiave vera è rifiutata da entrambi.

Conseguenza: chi parte dalla sola catena verifica le prove contro la chiave iscritta, ma non può controllare che quella chiave sia R_transfer. Né un lettore automatico né una persona che legge il testo vedono la differenza: sta in valori opachi. Il significato della chiave si stabilisce solo rigenerandola dal sorgente del circuito, che non è né iscritto né fissato da un hash.

Non è un peggioramento rispetto a Groth16, dove la chiave era altrettanto opaca. Però la spec oggi dice di più di quanto sia vero: §8.5.4 ("a reader that does not share the circuit code can verify from the chain alone") e §9 ("No artifact stays off-chain"). D2 lo aveva già segnalato (R6: iscrivere sorgente e `Cargo.lock`).

### F2. Il numero di input pubblici non sta nella chiave [REPL] (URGENT 31)

halo2 impegna la colonna dell'istanza come polinomio: aggiungere zeri non cambia l'impegno. La prova di tx1 con 11 input, l'undicesimo a 0, è accettata da `verify_proof` di Rust e dalla mia funzione generica; con l'undicesimo a 1 è rifiutata. Il testo non contiene il numero 10.

`verify_transfer` rifiuta ogni lista che non abbia esattamente 10 elementi. Il ledger Rust deve fare lo stesso: se un chiamante passasse 9 valori, una prova con `ext_hash` = 0 varrebbe [INF].

### F3. Byte in coda [REPL]

Vedi §5. Nessuna novità rispetto a D2: la regola sta in V1.

### F4. Panic del verificatore Rust [CODE] [REPL]

`verify_proof` può andare in panic in tre punti: `assert!` sui denominatori in `multiopen/verifier.rs`, `unwrap` dell'inverso di x^n − 1 in `vanishing/verifier.rs`. Tutti richiedono che una sfida Fiat–Shamir coincida con un valore dato: probabilità intorno a 2^−254 per tentativo [INF]. Su 2.251 prove mutate: 0 panic [REPL]. Non ho trovato un input che faccia cadere il ledger.

### F5. Punto all'infinito [CODE] [REPL]

`pasta_curves` decodifica 32 byte a zero come punto all'infinito senza errore. Rust lo rifiuta dopo, perché il transcript non accetta l'identità. L'esito è quello che V7 chiede: 46 casi su 46 rifiutati da entrambi.

### F6. Il testo basta al verificatore [CODE]

Ho controllato che ogni valore usato da `verify_proof` sia nel testo o si ricavi da esso. Due valori non sono scritti: il grado del quoziente e i fattori di blinding. Il primo si ricava dal grado dei gate; `extended_k` da solo non basta, perché vale 14 per ogni grado da 6 a 9. Il secondo si ricava dal numero di query per colonna advice. La conferma sperimentale è che prove di due circuiti di forma diversa (k = 11 e k = 12) sono accettate [REPL].

Gli impegni fissi e di permutazione contengono sempre il termine W (blinding 1) [CODE `keygen.rs`]: una chiave onesta non ha impegni all'infinito, quindi il parser rifiuta `Infinity`.

### F7. Altre ricerche senza esito

- Codifiche alternative dello stesso punto o scalare: nessuna accettata (§4.2).
- Prova modificabile da un terzo senza cambiare l'enunciato: non ne ho trovate. Gli ultimi due scalari (c, f) non alimentano altre sfide, ma l'equazione finale li determina [INF]. Resta l'assunzione dichiarata in §5 della spec.
- Punti della prova uguali a generatori, uguali fra loro o opposti: la MSM li tratta nel caso generale; test dedicati in §4.3.

## 9. Limiti

1. Un solo autore, nessuna revisione. Due verificatori concordi mostrano determinismo, non correttezza (FC-FORGE-4).
2. I verdetti di Rust vengono dal prototipo di D2. Sulla crate di produzione ho solo i 26 casi di D, tutti concordi; il test differenziale va rifatto su `pbit-circuit` in fase 3.
3. Le prove mutate derivano da tre prove base di un solo circuito.
4. I moduli non sono collegati a `ledger.py`, `record.py` e `verifier.py`: è lavoro della fase 3.
5. `acceptance/tests/test_vectors.py` (lettore Groth16) fallisce da quando D ha riscritto `vectors/crypto` sul campo di Pallas; `test_unit.py` passa, 13 su 13 [REPL]. Non l'ho toccato.
6. Provato solo con Python 3.9.6. Serve almeno 3.8 (`pow(x, -1, m)`).
7. I tempi sono presi con altri agenti al lavoro sulla stessa macchina.
8. I 13 coefficienti dell'isogenia sono trascritti. Li convalidano l'uguaglianza di tutti i 2.050 generatori con Rust e un test di omomorfismo [REPL].
9. I file di D (`params/…pallas…json`, `vectors/halo2/`, `vectors/crypto/`) erano ancora in lavorazione: gli hash riportati sono quelli visti il 20-12 intorno alle 20:10.

## 10. Comandi

```sh
# dalla radice del repository
python3 -I acceptance/tests/run_halo2.py                 # tutto: 29 test unitari, 2.251 casi, tempi
python3 -m unittest acceptance.tests.test_halo2          # solo i test unitari
python3 -m acceptance.reader.regen_params_pallas         # costanti Poseidon e confronti

# rigenerare i vettori (riscrive le prove)
(cd acceptance/tools/f-halo2-vectors && ~/.cargo/bin/cargo build --release --offline)
acceptance/tools/f-halo2-vectors/target/release/f-halo2-vectors acceptance/vectors/halo2
```

## 11. File

Nuovi:
- `acceptance/reader/pasta.py`, `halo2_params.py`, `halo2_vk.py`, `halo2_verifier.py`, `poseidon_pallas.py`, `regen_params_pallas.py`;
- `acceptance/tests/test_halo2.py`, `run_halo2.py`, `halo2_vectors.py`;
- `acceptance/tools/f-halo2-vectors/` (`Cargo.toml`, `Cargo.lock`, `src/main.rs`);
- `acceptance/vectors/halo2/` (8 file);
- `acceptance/params/poseidon-pallas-p128pow5t3-v0.F.json`;
- `acceptance/results/halo2/verifier-results.json`, `acceptance/results/poseidon-pallas-regen-report.json`;
- `acceptance/logs/halo2-run.log`, `acceptance/logs/halo2-vectors-gen.log`.

Modificati:
- `acceptance/reader/grain.py`: funzione `p128pow5t3_pallas`;
- `acceptance/README.md`: sezione sulla quinta ondata;
- `acceptance/.gitignore`: `reader/.cache/`.

Questo rapporto e le voci 30 e 31 di `URGENT.md` sono trascritti dal coordinatore dal messaggio finale di F: l'harness ha rifiutato la scrittura.
