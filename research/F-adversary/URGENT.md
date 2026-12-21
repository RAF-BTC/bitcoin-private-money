# URGENT — F (2026-12-16 UTC)

Scoperte che cambiano il lavoro di altri ruoli. Ognuna con fonte ed etichetta.

1. **I filtri compatti BIP 158 non vedono le note in witness né in `OP_RETURN`.** Il filtro base contiene solo gli script degli output (esclusi gli `OP_RETURN`) e gli script spesi dagli input `[CODE]` (bips@c383715, `bip-0158.mediawiki` righe 267-282). Un client leggero non trova le proprie note tramite BIP 158: deve scaricare tutti i blocchi dalla genesi del protocollo o interrogare un indexer, che allora vede le sue query. **Per C (wallet), A (trasporto), E**: dichiarare il metodo di scansione, i byte scaricati e chi vede le query; un output con script derivato dal destinatario (stile BIP 352) aiuta solo se il destinatario può calcolarlo senza dati extra, e BIP 352 stesso dichiara il supporto ai client leggeri "area of open research" `[CODE]` (`bip-0352.mediawiki` riga 36).

2. **Chi paga la fee BTC si identifica.** Nel simulatore (dati sintetici), se le uscite sono pagate con UTXO propri, i round trip (stesso utente entra ed esce) sono collegati nel 97-100% dei casi a ogni N da 100 a 10 000; con relayer al 100% scendono al 35-70% (N = 1000-10 000), per via di importi, ritardi e collegamento dell'indirizzo `[REPL]` (`sim/results/summary.md`, Tabelle 1-2). **Per C e coordinatore**: nessuna affermazione "pagatore nascosto" senza relayer; il wallet deve avvisare l'utente quando autopubblica.

3. **Lo spam costa poco con la policy attuale.** Bitcoin Core v32.1: `DEFAULT_MIN_RELAY_TX_FEE{100}` sat/kvB = 0,1 sat/vB `[CODE]` (`src/policy/policy.h` riga 70). Riempire ogni blocco di record invalidi da ~688 B costa ≥ 0,144 BTC/giorno a 0,1 sat/vB (mempool vuoto) e impone a ogni client validante 0,24 / 1,16 / 11,5 ore CPU al giorno con verifica da 1 / 5 / 50 ms per prova `[INF]` (aritmetica dei pesi + microbenchmark, `sim/results/econ_spam.csv`). **Per D**: riportare il tempo di verifica per prova e in batch sull'M4. **Per B**: controlli economici prima della prova (radice, nullifier, limiti di formato) e limite di lavoro per record. Il ripristino da zero (G2) ripaga tutto lo spam storico.

4. **"Due ricostruzioni concordano" non dimostra correttezza** (A-FORGE, su segnalazione del coordinatore, fonti verificate da F). Su Bitcoin nessuno script verifica la prova: con un sistema di prova non solido entrambi i lettori accettano lo stesso conio falso. **Per B e D**: serve un turnstile pubblico per asset (Σ ingressi − Σ uscite calcolato dai record di bordo) e niente BN254 come unico strato di solidità; ePrint 2026/2831 stima ≈ 2^95,4 istruzioni per BN254 `[TEAM]`. Test T18 in `acceptance-plan.md`.

5. **Credito riscattabile con custode UE: conflitto diretto dal 10 luglio 2027.** AMLR, Reg. (UE) 2024/1624, Art. 79(1): i CASP non possono tenere conti che consentano "anonymisation or increased obfuscation of transactions, including through anonymity-enhancing coins"; applicazione dal 10 luglio 2027 (Art. 90) `[TEAM]` (testo OJ letto da F). **Per E**: un custode autorizzato in UE di una riserva che alimenta un pool schermato è esposto a questo divieto; un custode non autorizzato che offre custodia/trasferimento a clienti UE viola MiCA Art. 59 (in Italia reato: D.Lgs. 129/2024 art. 30, letto dal sotto-agente da copia secondaria).

6. **USA, relayer citato nel caso Storm.** Il retrial di Roman Storm sui capi di riciclaggio e IEEPA è fissato al 26 aprile 2027 (Dkt 300, 2026-08-25), la mozione di assoluzione Rule 29 sul capo § 1960 è ancora pendente al 2026-12-05 `[TEAM]` (documenti del tribunale letti da F). Nel frattempo FinCEN ha ritirato la proposta Section 311 sul "CVC mixing" (91 FR 63513, 2026-10-06). **Per C**: il ruolo di relayer non è neutro sul piano legale; tenerlo separabile dal software.

7. **I tagli fissi non bastano contro i tempi.** Nel simulatore (N = 1000, relayer 100%, ritardo 10 min) i tagli fissi 1e5/1e6/1e7 con trasferimento di note intere fanno salire il collegamento corretto dal 37,2% al 51,8% `[REPL]`: il flusso diventa 1:1 e il tempo lo tradisce. È un risultato del modello, non universale. Ritardi lunghi o batch del relayer ogni 144 blocchi lo portano al 19,6%.

8. **(2026-12-16, revisione di D) Il circuito R_transfer v0 permette di spendere la stessa nota due volte nello stesso record e di emettere qualunque asset: solo il validatore lo impedisce.** Attacchi eseguiti su una copia del prototipo di D (`attack-D/logs/04-attack.log`) `[REPL]`:
   - A1: input = due volte la stessa nota da 63, uscite 100 + 26; la prova Groth16 **verifica**. Un validatore che controlla i nullifier contro lo stato prima di inserirli la accetta (63 → 126).
   - A1b: due record nello stesso blocco spendono la stessa nota; entrambe le prove verificano.
   - A2d: `v_pub_in = 2^64−1` per un asset inventato, prova valida.
   **Per B (ledger/)**: V4 deve rifiutare `nf_0 = nf_1` e controllare i nullifier anche contro i record precedenti dello stesso blocco; V5 deve legare ogni emissione a una firma dell'emittente o a un deposito impegnato in M. **Per D**: aggiungere `nf_0 ≠ nf_1` nel circuito (1 vincolo) e implementare M in `ext_hash` (oggi copre solo nf e cm).

## Seconda ondata — acceptance/ (2026-12-17, spec DRAFT 0.5)

9. **Ancore prima dell'attivazione: lettori e wallet divergono sulla prassi, non sul consenso.**
   - Il lettore F e `pbit-ledger` di B trattano `root(h)` per `h < activation_height` come la radice dell'albero vuoto. Un record ancorato a `activation − 1` viene accettato da entrambi: caso L01, digest uguali [REPL].
   - Il wallet di C rifiuta di costruirlo: "Anchor block not found in the ledger". Per questo lo scenario aspetta 1 + 3 blocchi dopo l'attivazione.
   - **Coordinatore:** scrivere la regola in §4/§8.2. Se la si vieta, F e B devono cambiare insieme.
10. **Errori di framing del payload** (byte in coda, varbytes troncato): F ignora l'intero envelope, B lo rifiuta come `Framing`; i digest coincidono (L17b). La regola non è scritta in §7.1: aggiungere "errore di framing ⇒ envelope ignorato per intero".
11. **MINT con `v_pub_in = 0` e BURN con `v_pub_out = 0`.**
    - La tabella §6.1 dice "> 0", V5 no.
    - F li rifiuta in V5; su B non l'ho testato.
    - C14 rende impossibile la prova del MINT nullo, ma un BURN nullo è dimostrabile.
    - **Coordinatore:** spostare la regola in V5. **B:** aggiungere un test.
12. **Controlli sulla VK:** D e F rifiutano all'avvio punti all'infinito e `gamma == delta`; la spec non lo dice (§9, controllo dei pin). Va aggiunto.
13. **Formato di stampa del digest:** B stampa `<h> <hash> <digest>`, F stampa `h=… hash=… digest=…`. Proposta non normativa: una riga `h hash digest` per il confronto automatico. Non è un problema di consenso.
14. **Esiti verificati** [REPL]:
    - la rigenerazione Grain di Poseidon coincide byte per byte con `params/poseidon-bls12-381-v0.json`;
    - gli algoritmi MDS 1–3 sono superati;
    - gli R_P della spec sono ≥ di quelli dello script di riferimento attuale;
    - lettore Python (snarkjs) e lettore Rust (arkworks) danno lo stesso digest 0.5 a ogni altezza, anche in una reorg con stato e con il caso AT1;
    - lo scenario 63/25/12 passa con prove reali in entrambe le modalità.

## Test residui su regtest (2026-12-19, spec DRAFT 0.8; binari `ws08`, cioè il workspace del 19-12 17:28 compilato da F)

15. **Foglia PBIT senza chunk** [REPL, vettori A]. Per `decoder_vectors` "valid leaf, zero chunks", A restituisce un payload vuoto, mentre F rifiuta la foglia. Lo stato non cambia, perché un payload vuoto fallisce il framing §7.1 e l'envelope viene ignorato. Gli altri 18 vettori coincidono. **Coordinatore:** dire in §7.1 se servono ≥ 1 chunk.
16. **`pk_sha256` non è l'hash del file distribuito** [CODE `pbit-circuit/src/lib.rs` `pk_sha256` contro `pk_save`]. Il pin è SHA256 della PK **compressa**, mentre `pk.bin` è salvata **non compressa** (12,5 MB, contro i ~6,3 MB della spec).
    - Conseguenza: un wallet non può controllare i byte scaricati prima di leggerli. Deve deserializzare il file (con `Validate::No`) e poi ricomprimerlo.
    - Il mio primo deployment con SHA256 del file è stato rifiutato dal wallet di C.
    - **D/coordinatore:** salvare la PK compressa, oppure fissare in §8.5.10 l'hash del file.
17. **T21: dal manifest non si raggiungono parametri e spec** [REPL `results/extra/ext-*/t21.json`]. Ho inscritto con ord 0.29.2 VK, parametri, spec e manifest, poi ho riestratto tutto con un parser mio: byte identici, pin corretti, scenario eseguito con l'id reale. Però §9 dà solo `vk_inscription`. Chi parte dal solo id del manifest trova la VK, non i parametri Poseidon né la spec (FC-G5-1 soddisfatto solo in parte). **Coordinatore/B:** aggiungere `poseidon_params_inscription` e `spec_inscription`, oppure dichiarare che i parametri sono compilati nel client.
18. **Il wallet di C ripubblica un record già minato** [REPL T14f, entrambe le modalità].
    - `pbit publish --id N` dopo 1 conferma pubblica una seconda portante, che i lettori marcano `V4_NF_SPENT`.
    - I saldi non cambiano. Bob però paga la fee e lega di nuovo il proprio wallet Bitcoin (T15).
    - **C:** rifiutare `publish` quando i nullifier del record sono già on-chain (stato "in block …").
19. **Ripiego su un secondo relayer impossibile** [REPL T14d]. `pbit-relayer submit` rifiuta un record la cui fee note è intestata a un altro relayer (`FeeNoteUnreadable`), anche con fee 0.
    - Rifare il record per il secondo relayer non si può finché le note restano riservate nell'outbox, cioè fino a `expiry_height` (144 blocchi).
    - Se il relayer tace, resta solo l'autopubblicazione, che espone chi paga (T15).
    - **A/C:** accettare record con fee 0 non leggibile, oppure permettere al wallet di annullare e rifare.
20. **Messaggi fuorvianti con dati mancanti** [REPL T23].
    - `pbit-ledger sync`, se l'arresto avviene al primo blocco, termina con `chain below the start height`. Il motivo `halted` non viene stampato: `l.tip()` è `None` prima del JSON (`main.rs:81`).
    - Il wallet dice `the ledger has no blocks yet (chain below the activation height?)`.
    - Il nodo invece risponde `Block not available (pruned data)`.
    - Inoltre `pbit-ledger digest --all` stampa ancora `<h> <hash> <digest>`, non il formato §8.5.5 (`<h> <digest>`): i miei script accettano entrambi. **B, C.**
21. **T19, costo dello spam** [REPL, misure con carico medio 13–30 su 10 core].
    - Con il batch per envelope chi fa spam mette 1 record per envelope, quindi conta la verifica individuale.
    - `pbit-ledger`: 8,2–11,3 ms di CPU per record con 1 record per portante (288 vB), cioè 28–39 µs/vB contro una soglia di 10. In batch da 100: 4,7–5,3 µs/vB.
    - Microbenchmark di `verify` di D: 5,5 ms di CPU (contro 1,39 ms misurati da D).
    - `check()` esegue 4 Miller loop senza VK preparata: niente e(α,β) precalcolato, niente linee precalcolate per γ e δ.
    - **D:** cache della VK preparata. **Coordinatore:** ripetere la misura a macchina scarica prima del verdetto.
22. **Il filtro degli input 0.7 non cambia lo stato con i record v0** [REPL L25]. Segwit v0 limita per consenso gli elementi del witness a 520 B (`Push value size limit exceeded`), meno dei 664 B di un record minimo. Il filtro resta una difesa giusta, ma oggi non separa i lettori.

## Fase 11, validazione finale (2026-12-20, spec DRAFT 0.10, codice `e51aaeb`; dettagli in `REVIEW-wave3.md`)

Stato delle voci 15–21:
- 15, 16, 17, 20: **chiuse**.
- 19: **chiusa**, ma con il rischio nuovo della voce 25.
- 18: **aperta in parte** (voce 23).
- 21: **chiusa con riserva** (voce 26).

23. **C: `pbit publish --id N` ripubblica un record già minato da un relayer** [REPL T14g, CODE `pbit-wallet/src/main.rs` `cmd_publish`].
    - Il filtro "in block" si applica solo senza `--id`; `outbox::publish` controlla solo le autopubblicazioni precedenti e la scadenza.
    - Effetto: seconda portante `V4_NF_SPENT`, fee pagata e pagatore esposto.
    - Correzione: rifiutare in `outbox::publish` quando il ledger ha già il record.
24. **C (e D): il wallet pubblica prove senza verificarle; una PK sovvertita le trasforma in un'impronta del wallet** [REPL `attack-w3/pk-fingerprint.json`, `acceptance/results/extra/status-pkevil.json`].
    - Una PK con `delta_g1 = 0` e `a_query` modificata passa `pk_load_checked`, perché il pin è sul suo stesso file, e passa il controllo `vk_id(pk.vk)`. La prova risultante ha A = `ask·G`.
    - Dal vivo il wallet ha coniato e pubblicato due record con lo stesso A (`92da3fdf…`), entrambi `V7_BATCH_FAILED`.
    - Correzione C: `pbit_circuit::verify` con la VK fissata prima di salvare, esportare o pubblicare (≈1,4 ms).
    - D: controlli di coerenza della PK in `pk_load_checked` (per esempio e(δ₁, G₂) = e(G₁, δ₂)).
    - Per valore reale: setup multi-parte e controllo del CRS.
25. **A (operatori, coordinatore per la spec): `accept_unpaid` è lavoro gratuito illimitato** [REPL t14 caso h].
    - Alice paga se stessa 3 volte con la fee note intestata a sé: il relayer spende 2 562 sat, Alice 0 BTC e 0 PBIT.
    - Ogni record valido aumenta lo stato di tutti.
    - Correzione: budget per blocco e per giorno, niente `--shallow-alone` per i record non pagati, oppure in spec §10 "MAY solo con un budget dichiarato".
26. **B (e D): T19 con il pool di thread di default** [REPL `acceptance/results/T19-T34/t19-worstcase.json`].
    - Caso peggiore (1 record per envelope, 248 vB): 7,7 µs/vB a thread singolo, ma 26,3 µs/vB con il pool di default di rayon.
    - Il tempo reale è lo stesso; la CPU in più è attesa attiva dei worker.
    - Correzione: verifica a thread singolo per envelope, oppure parallelismo fra envelope; poi nuova misura di T19.
27. **B (coordinatore per la spec): `validate()` accetta parametri v0 fuori norma** [REPL `acceptance/results/manifest-probe.json`].
    - Valori accettati: `anchor_window` 0 o 2^32−1, `min_carrier_feerate` 0 (spegne V-1), `activation_height` 0, caratteri di controllo in `asset.name`, `decimals` 255.
    - Correzione: fissare i valori v0 e limitare `name` a ASCII stampabile.
28. **C (documentazione utente): `pbit cancel` non annulla un pagamento la cui reveal è stata vista** [REPL `acceptance/results/extra/ext-self/cancel.json`].
    - Un terzo ha estratto il record dalla reveal e lo ha pubblicato: pagamento eseguito (63/20/17).
    - La nota in ingresso resta bloccata fino alla scadenza (144 blocchi).
    - Il wallet lo dice nel messaggio; va detto anche nel manuale. Nessuna perdita di fondi.

## Verifica finale della wave 4 (2026-12-20, spec DRAFT 0.11, codice `083c1c3`; dettagli in `REVIEW-wave4.md`)

- **23 chiuso.** T14g e T14f: ripubblicazione rifiutata, nessuna portante.
- **24 chiuso.** PK con `delta_g1` = 0 rifiutata al caricamento. PK che passa `pk_load_verified` ma produce prove invalide: il wallet scarta il pagamento. Nessun record in catena nelle due prove dal vivo.
- **25 chiuso.** Al più 1 record non pagato per blocco; la spesa si ferma al budget di 5 000 sat al giorno; 3 record su 6 restano in coda.
- **26 chiuso per l'attesa attiva, aperto per il default (B).** Caso peggiore: 7,1 µs/vB con `--threads 1`, 10,8–11,0 µs/vB con il default di 10 thread. Proposta: default = core di prestazione (o 4), oppure criterio dichiarato con `--threads 1`.
- **27 chiuso.** 25 manifest limite: B e F concordano.
- **28 chiuso.** Messaggio e `crates/pbit-wallet/README.md`.

29. **A (bassa): il relayer non controlla nel mempool i nullifier delle portanti altrui** [REPL T14e]. Bob pubblica Z e subito dopo il relayer 1 pubblica lo stesso record: la portante del relayer diventa `V4_NF_SPENT`, con una fee pagata per nulla. Il wallet di C fa già questo controllo (`mempool_carrier`).

## Quinta ondata, fase 1: verificatore Halo 2 (2026-12-20, spec DRAFT 0.12; dettagli in `REPORT-wave5-verifier.md`)

Nessuna scoperta bloccante. Due dubbi sulla spec.

30. **Coordinatore (spec §8.5.4 e §9), D: il testo "pinned" non permette di riconoscere una chiave sbagliata** [REPL `acceptance/vectors/halo2/alt.json`, test `test_other_circuits_are_read_from_their_text`].
    - La chiave del circuito senza il controllo di intervallo sugli output (mutante C6 di D2) ha un testo identico a quello vero per i primi 50.682 byte su 55.992: moduli, dominio, gate, query, permutazione, lookup. Differisce in 7 impegni su 38 (colonne fisse 13 e 14; permutazione 0, 1, 3, 4, 6).
    - Con quella chiave la prova che trasforma 100 in 200 + (p − 100) è accettata, da Rust e dal verificatore Python; con la chiave vera è rifiutata da entrambi.
    - Chi parte dalla sola catena verifica le prove, ma non può controllare che la chiave sia R_transfer: serve il sorgente del circuito, che non è né iscritto né fissato da un hash. Non è un peggioramento rispetto a Groth16.
    - **Proposta:** precisare §8.5.4 e §9 ("No artifact stays off-chain"); fissare nel manifest l'hash del sorgente del circuito e del `Cargo.lock`, o iscriverli (già D2 R6).
31. **B, coordinatore (spec V7): il numero di input pubblici non sta nella chiave** [REPL `alt.json` `instance_length`, test `test_number_of_public_inputs_is_not_in_the_key`].
    - halo2 impegna la colonna dell'istanza come polinomio: la prova di tx1 con 11 input, l'undicesimo a 0, è accettata da `verify_proof`; con l'undicesimo a 1 è rifiutata.
    - Il lettore Python rifiuta ogni lista che non abbia esattamente 10 elementi (`verify_transfer`).
    - **B:** chiamare il verificatore sempre con 10 input. **Coordinatore:** scriverlo in V7.

Esiti verificati [REPL]:
- le costanti Poseidon rigenerate con il Grain LFSR sono uguali a quelle di `halo2_poseidon` 0.2.1 e a `params/poseidon-pallas-p128pow5t3-v0.json`: l'obbligo di §2.1 è chiuso;
- test differenziale contro il verificatore Rust: 2.251 casi, 2.227 verdetti uguali; le 24 differenze sono i byte in coda (D2 URGENT 1);
- i 26 casi di D in `vectors/halo2/proofs.json` danno i verdetti attesi.

## Quinta ondata, fase 2: lettore Python sulla spec 0.13 (2026-12-21; dettagli in `REPORT-wave5-reader.md`)

<!-- Trascritto dal coordinatore dal messaggio finale di F (lettore Python). -->

32. **Coordinatore (spec §9), D: l'archivio del sorgente minimo non si compila da solo, e la spec non dice come ricavare la chiave** [REPL `run_t21 --rebuild-vk`].
    - Un archivio con `pbit-core`, `pbit-circuit`, il manifest del workspace e `Cargo.lock` (commit `b7c4c69`, 62.924 B) non si compila dalla sua radice: `cargo build -p pbit-circuit` fallisce con "failed to read crates/pbit-btc/Cargo.toml", perché il manifest elenca sei membri.
    - Nei due crate nessun comando stampa il testo "pinned". Ci sono riuscito solo con un crate esterno (`acceptance/tools/f-circuit`): la chiave ricavata è `7bea8ccc…37dd`, uguale al pin.
    - `Cargo.lock` fissa gli hash delle dipendenze ma non le contiene: `halo2_proofs` e le altre vengono da crates.io. "No artifact stays off-chain" non vale per loro.
    - **Proposta:** archiviare tutti i membri del workspace oppure un manifest ridotto ai crate archiviati; indicare nella spec il comando che stampa il testo o il suo SHA256; dire che le dipendenze sono fuori catena e fissate dal lock, oppure includerle.
33. **Coordinatore (spec §7.3): i content-type scritti nella spec non si ottengono con il wallet di ord 0.29.2** [REPL `run_extra deploy`].
    - `ord wallet inscribe --file x.tar.xz` risponde "unsupported file extension `.xz`". Con `.bin` il tipo diventa `application/octet-stream`.
    - Per `.txt` e `.md` ord scrive `text/plain;charset=utf-8` e `text/markdown;charset=utf-8`, non `text/plain` e `text/markdown`.
    - Un envelope scritto a mano con `application/x-xz` è indicizzato e servito da ord senza problemi.
    - Il lettore non controlla il content-type: l'artefatto è fissato dallo SHA256. Nessun effetto sul consenso.
    - **Proposta:** dichiarare il content-type informativo, oppure adeguare l'elenco a ciò che ord produce e dire come si iscrive l'archivio.
34. **Coordinatore (spec §9): "its own Poseidon parameter export" non è riproducibile da un'implementazione indipendente** [CODE].
    - Il file contiene campi descrittivi liberi (`name`, `permutation`, `sponge`, `source`). Δ13 fissa solo la codifica degli elementi.
    - Il lettore Python fa ciò che è possibile: SHA256 del file ricevuto uguale al pin, e costanti del file uguali a quelle che rigenera.
    - **Proposta:** scrivere la regola così, oppure definire il file per intero.
35. **C, coordinatore (spec §5): gli input fittizi non hanno una regola di casualità, e i loro nullifier entrano nell'insieme** [REPL].
    - V8 inserisce `nf_0` e `nf_1` anche quando l'input è fittizio. Un MINT ne ha due.
    - Il mio wallet di test derivava `rho` e `rcm` degli input fittizi da un contatore che riparte a ogni avvio. Alla seconda esecuzione sulla stessa catena il primo MINT è stato rifiutato con `V4_NF_SPENT`.
    - Un wallet che li deriva dal seed e da un contatore avrebbe lo stesso difetto dopo un ripristino dalle parole.
    - **C:** controllare come il wallet sceglie le note fittizie. **Coordinatore:** scrivere in §5 che `rho` e `rcm` degli input fittizi sono casuali e nuovi per ogni record, come `esk` in §8.5.9.
36. **B, coordinatore (spec §8.2, T19): la soglia di 10 µs/vB regge solo a macchina libera** [REPL `t19_cpubench`, `t19_worstcase`].
    - `pbit_circuit::verify` su prove invalide che arrivano all'equazione finale: 7,0–7,1 ms con carico medio 3 (5,5–6,0 µs/vB); 7,8 ms con carico 8; 11,4–11,9 ms con carico 10–19 (8,9–10,05 µs/vB).
    - Ledger completo, un record per envelope: 5,79–7,00 µs/vB con carico 4; la notte prima, con carico sopra 20, 12,6 ms per record, cioè 9,7 µs/vB.
    - Il margine è circa 1,5 volte. Una macchina carica o più lenta lo consuma.
    - **Proposta:** scrivere in §8.2 che il criterio si misura a macchina libera sulla macchina di riferimento; ripetere T19 così sul ledger consegnato.
37. **Coordinatore (spec §9): tre dettagli del manifest non sono fissati** [REPL `manifest_probe`: B e F concordano].
    - Maiuscole negli esadecimali: entrambi i lettori le rifiutano; la spec scrive solo `<hex>`.
    - Intervallo di `activation_height`: entrambi rifiutano valori negativi e da 2^32 in su; la spec non lo dice.
    - Interi oltre 2^53: JCS (RFC 8785) li scriverebbe come numeri in virgola mobile; entrambi i lettori accettano `supply_cap` = 2^63 in decimale semplice.
    - **Proposta:** tre righe in §9.
38. **Coordinatore, A (spec §8.2, Δ12): una prova malformata ora annulla tutto l'envelope** [REPL L24].
    - Con Groth16 un punto invalido nella prova era scartato da solo in V2 (caso AT1). Con "the proof is opaque until V7" lo stesso record annulla gli altri record dell'envelope, anche con 4.224 byte a caso.
    - La difesa è l'obbligo del relayer di verificare ogni prova prima di includerla (§8.2 regola 3).
    - **Proposta:** confermare che è voluto; **A:** controllare che il relayer verifichi sempre prima di mettere un record in un batch.

## Quinta ondata, fase 2: revisione del circuito Halo 2 (2026-12-21; dettagli in `REVIEW-wave5-circuit.md`)

<!-- Trascritto dal coordinatore dal messaggio finale di F (revisione del circuito). -->

40. **D (`pbit-circuit`: `on_one_thread`, README, test); A, B, C come chiamanti: `verify` chiamata da un worker rayon si annida** [REPL `acceptance/review-wave5`, test `wrapper::verify_called_from_rayon_workers_does_not_nest`].
    - 400 prove via `par_iter`: fino a 386 chiamate annidate su un thread, fino a 453 kB di stack, fino a 3,25 s contro 0,49–0,76 s da thread normali. 12.000 prove: stack overflow e abort.
    - Il ledger attuale usa thread normali e non è esposto [CODE]. Con 842 prove non ho ottenuto il crash.
    - **Correzione:** attesa bloccante al posto di `install` dal chiamante (`std::thread::scope(|s| s.spawn(|| pool.install(f)).join())`), provata nel test `wrapper::a_blocking_wait_removes_the_nesting`. In alternativa: vietare nel README la chiamata da job rayon e togliere la metà rayon di `verification_runs_on_one_thread_from_any_caller`.
41. **D: la suite di mutazione non vede i vincoli che contano solo per assegnazioni avversarie** [CODE `crates/pbit-circuit/src/tests.rs`; REPL per i test nuovi].
    - Senza che un caso cambi esito si potrebbero togliere: il controllo di intervallo di `v_in_1`, `v_out_0`, `v_out_2` o `v_pub_in` da solo; la lookup a 8 bit; i vincoli sul secondo input; i vincoli di copia (per esempio il flag del fittizio in C4); la booleanità dei bit; C3 da solo.
    - Nessuna vulnerabilità trovata: i test in `acceptance/review-wave5` coprono ciascun punto.
    - **Proposta:** portare questi casi nella suite del crate, oppure eseguire `acceptance/review-wave5` a ogni modifica del circuito.
42. **Coordinatore (testo, nessuna regola nuova):**
    - D2 URGENT 4: con due input fittizi nulla dipende dall'anchor; "V3 è necessario" vale per gli input reali. La prova lega comunque l'anchor [REPL].
    - Spec §8.5.11 o README di `pbit-circuit`: finché il punto 40 è aperto, "un thread per envelope" va inteso "da thread normali, non da job rayon".
    - La modifica di B a `manifest.rs` (Δ13) non era ancora committata durante la revisione; i miei test di conformità passano sulla copia di lavoro [REPL].
