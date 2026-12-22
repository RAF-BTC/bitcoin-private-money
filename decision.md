# decision.md — Verdetti, confronto delle architetture e scelta per il prototipo

Programma: Bitcoin Private Money. Fasi 3–7 del mandato. Data: 2026-12-16 (UTC). Autore: coordinatore.

Il documento si basa su:
- i REPORT dei sei agenti;
- le quattro revisioni incrociate già concluse (A↔C, B↔E);
- la revisione di F sulle affermazioni di A, B, C, E (`research/F-adversary/REVIEW-wave1.md`).

Revisione 1 (stesso giorno), dopo:
- le revisioni di questo documento da parte di E (`research/E-custody/REVIEW-of-decision.md`) e di C (`research/C-gloam/REVIEW-of-decision.md`);
- la revisione D→F (`research/D-crypto/REVIEW-of-F.md`).

Le correzioni accolte sono segnate **[R1]**. La revisione F→D, che include il controllo indipendente della relazione matematica, è **in corso**; la sezione 9 dice cosa potrebbe cambiare.

**Revisione 2 (2026-12-22).** Il prototipo è passato da P1 (Groth16) a P2 (Halo2): le condizioni di §5.5 sono soddisfatte. Le parti cambiate sono segnate **[R2]**; il resto del testo descrive lo stato e le misure di Groth16 al 16 dicembre.

**Etichette di evidenza.** Le stesse della carta: `[TEAM]` `[CODE]` `[CHAIN]` `[REPL]` `[INF]`. Ogni affermazione rimanda al file che la documenta.

**Verdetti.** Uno di quattro valori:
- **DIMOSTRATO**: c'è una prova eseguita o osservata;
- **PLAUSIBILE DA PROVARE**: nessun ostacolo noto, ma manca la prova;
- **INCOMPATIBILE CON I VINCOLI**: un controesempio concreto lo esclude;
- **EVIDENZA INSUFFICIENTE**.

**Natura del limite.** A ogni verdetto negativo è associato il tipo di limite:
- **principio**: le regole attuali di Bitcoin non lo consentono;
- **versione**: cambierebbe con un soft fork o con una versione di un software;
- **ingegneria**: il problema è di implementazione o di costo.

---

## 0. In breve, per chi non conosce le prove a conoscenza zero

1. **Bitcoin oggi può fare tre cose per un sistema di pagamenti privati.**
   - Pubblicare i dati in modo che nessuno li possa modificare.
   - Metterli in ordine.
   - Conservarli sui nodi che tengono la storia completa.

   **Non può controllare che un pagamento privato sia corretto.** Una transazione con una "prova" falsa viene accettata e minata come qualsiasi altra. A lo ha mostrato su regtest, C lo ha riprodotto con codice suo.

   La correttezza la controlla il software di ogni utente. Tutti applicano le stesse regole, quindi arrivano allo stesso saldo. È lo stesso modello di Runes, BRC-20 e degli altri token su Bitcoin.
2. **I bitcoin veri (sats) non si possono tenere in un pool che ne nasconda gli importi e da cui ciascuno esca da solo.** Con le regole attuali (Bitcoin Core v32.1) serve sempre qualcuno che firmi l'uscita: un custode, una federazione o un operatore. Lo stesso vale per Rune e inscription già esistenti. [R1] Precisazioni:
   - **Ark e Spark** permettono oggi un'uscita unilaterale dei sats, ma l'operatore vede tutto e l'uscita ha scadenze e costi (E §3.8–3.9);
   - per i **BRC-20** la risposta resta aperta: un modulo BRC2.0 eseguito dagli indexer potrebbe farlo, ma non è stato provato (§1.1);
   - nessuna modifica di Bitcoin che permetterebbe un pool di sats senza operatore (CCV, OP_CAT) è attiva o in attivazione (E). È un limite della **versione attuale** del consenso, non una legge di natura.
   - Il 6 settembre 2026 Liquid ha pagato circa 3.996 BTC contro token non coperti, per un errore nel software che verificava importi nascosti (E).
3. **Un asset nuovo, privato, con tutti i dati su Bitcoin e senza custode è plausibile già oggi: il prototipo deve dimostrarlo** [R1]. Il precedente più vicino è Tacit, attivo su mainnet (B). Tacit però ha tre problemi:
   - usa una curva (BN254) che l'Ethereum Foundation dal 6 dicembre 2026 considera insicura;
   - mostra pubblicamente quale asset si muove;
   - su mainnet si vedono ingressi e uscite collegati dallo stesso indirizzo (B, E).
4. **La privacy non è un interruttore.**
   - Dentro il pool importi, mittenti e destinatari sono nascosti. Ai bordi (entrata, uscita, chi paga la fee Bitcoin) restano visibili.
   - Nel simulatore di F, con 1.000 utenti e le regole di progetto giuste, un osservatore indovina il collegamento corretto nel 5–11% dei casi; senza quelle regole nel 37–100%.
   - Con meno di circa 100 utenti nessuna regola protegge bene.
5. **Costo di un pagamento.** [R1] Il record v0.1 pesa 660 B con la prova Groth16 da 192 B (2 input, 3 output, spec §6). Con il modello di peso misurato da A costa:
   - circa **450 vB** se pubblicato da solo, cioè circa 3 volte una normale transazione Bitcoin (154 vB). A 10 sat/vB sono circa 4.500 sat;
   - circa **175 vB** in un gruppo da 32, circa 1,1 volte una transazione normale. A 10 sat/vB sono circa 1.750 sat.

   La stima di D (246–296 vB) sottovalutava l'overhead commit+reveal (F `REVIEW-of-D.md`).

   **[R2]** Con Halo2 il record è di 4.696 B: **1.440 vB** da solo, **1.190 vB** in un gruppo da 32, **1.185 vB** in uno pieno da 84 [REPL] `benchmarks/results/transport_summary.csv`. È circa 9 volte una transazione normale da solo e 8 volte in gruppo.
6. **Decisione.** Costruiamo il prototipo di un registro di note private per un asset sintetico nuovo, su regtest:
   - dati nel witness;
   - nessun server obbligatorio;
   - recupero dal seed (per *spendere* serve anche un file di parametri, §1.3);
   - formato indipendente dal sistema di prova.

   [R1] **Con i criteri di punteggio dichiarati vince Halo2** (nessun setup fidato, nessun file da scaricare), non Groth16. Il prototipo parte comunque con Groth16 su BLS12-381, **in deroga motivata per prontezza**: la relazione è già scritta e provata, e due verificatori indipendenti la controllano. In parallelo D implementa la stessa relazione in Halo2. Se il record completo misurato rispetta le soglie di §5.5, il prototipo passa a Halo2. Ogni differenza dall'ideale del mandato è dichiarata (§7).

   **[R2]** Il passaggio è avvenuto: vedi §5.5.

---

## 1. Verdetti per bene e garanzia

Riferimenti brevi:
- **A** = `research/A-core/REPORT.md`
- **B** = `research/B-ordinals/REPORT.md`
- **C** = `research/C-gloam/REPORT.md`
- **D** = `research/D-crypto/REPORT.md`
- **E** = `research/E-custody/REPORT.md`
- **F** = `research/F-adversary/REPORT.md`, `REVIEW-wave1.md`

### 1.1 Matrice

| Bene | G1 dati su Bitcoin | G2 ricostruzione | G3 consenso impedisce transizioni invalide | G4 recupero senza operatore | G5 regole inscrivibili |
|---|---|---|---|---|---|
| **Satoshi nativi in pool privato** | PLAUSIBILE (i dati sì; il pool no, vedi G3/G4) | PLAUSIBILE | **INCOMPATIBILE**, principio: nessun BIP propone la verifica di prove nel consenso | **INCOMPATIBILE con v32.1**; limite di **versione** [R1]: con CCV (BIP 443, Draft) o OP_CAT+CSFS un'uscita senza operatore sarebbe progettabile, ma richiede almeno un sorvegliante onesto entro la finestra di sfida. Nessuna attivazione prima del 2027 | PLAUSIBILE |
| **Satoshi in UTXO condiviso con uscita pre-firmata (Ark, Spark)** [R1] | n/a: i dati stanno presso l'operatore | NO: servono i dati dell'operatore (Spark: "seed-only recovery is not possible once they are offline", E U6) | **INCOMPATIBILE**, principio | **CONDIZIONATO** [CODE][TEAM] E §3.8–3.9: uscita unilaterale solo prima della scadenza (Arkade: 7 giorni, CSV 24 h) e a un costo (Spark: 78.573 sat per uscire da 100k) | n/a |
| **Rune esistente in riserva** | DIMOSTRATO: dati fuori dal runestone (B S02, S11) | PLAUSIBILE | **INCOMPATIBILE**, principio | **INCOMPATIBILE con v32.1** (B S14b); limite di **versione** come per i sats: un covenant che fissa gli output, runestone compreso, vincolerebbe anche la riserva [R1] | PLAUSIBILE |
| **Inscription per ID in riserva** | DIMOSTRATO | PLAUSIBILE | **INCOMPATIBILE**, principio | **INCOMPATIBILE con v32.1**; limite di **versione** [R1] | PLAUSIBILE |
| **BRC-20 esistente** | DIMOSTRATO: inscription | PLAUSIBILE | **INCOMPATIBILE**, principio | **EVIDENZA INSUFFICIENTE**: possibile solo come modulo BRC2.0. Non c'è una chiave di riserva; l'"operatore" sono gli indexer che devono eseguire il modulo [R1]. Non misurato. Esperimento: `brc20_prog` in locale con deposito e ritiro, controllo con OPI | PLAUSIBILE |
| **Nuovo asset fungibile** | DIMOSTRATO per il nostro formato di trasporto (A §7) [R1]. Tacit dimostra solo i dati del pool on-chain, perché dipende da record ospitati (A9) | PLAUSIBILE DA PROVARE: dipendenze in 1.3 | **INCOMPATIBILE**, principio. Sostituita da "validità imposta dai client", da dimostrare | PLAUSIBILE DA PROVARE: nessun operatore per costruzione, con due condizioni [R1]. (a) Economica: una nota che vale meno del costo di pubblicazione resta di fatto congelata (246–434 vB; a 100 sat/vB 24.600–43.400 sat). (b) Trasporto: l'envelope deve restare minabile (§7, rischio BIP-110) | PLAUSIBILE: costi in 1.3 |
| **Credito riscattabile contro riserva** | DIMOSTRATO per i dati | PLAUSIBILE | **INCOMPATIBILE**, principio | **INCOMPATIBILE con v32.1**: federazione o operatore BitVM2 (E §6); con CCV, limite di versione | PLAUSIBILE |

### 1.2 Perché G3 e G4 falliscono, con il controesempio

- **G3, per qualunque bene applicativo.** Sul blocco regtest 257 Core ha accettato e minato record con prova casuale (D2, D3, D6), un replay (D5) e un tag pari sconosciuto (D4). ord li indicizza come inscription valide; solo il validatore applicativo li rifiuta. [REPL] A §7, riprodotto da C con codice indipendente (`research/C-gloam/REVIEW-of-A.md`).
  - Causa: il consenso non esegue i dati dell'envelope (`OP_FALSE OP_IF … OP_ENDIF`) e nessun opcode attivo verifica una prova [CODE] A §2.1.
  - Limite di **principio** con le regole attuali. Diventerebbe di **versione** solo con un opcode di verifica, che nessun BIP propone (E §6d).
- **G4, Rune in riserva.** La chiave K3, da sola, sposta l'UTXO che contiene 100 unità di una Rune "in pool" verso Bob senza alcuna prova. Core e ord accettano; ord mostra come titolare pubblico prima K3, poi Bob. [REPL] B S14a/b.
  - Vale per qualunque riserva su UTXO: chi controlla la chiave sposta il bene.
- **G4, sats con federazione.** Liquid, 2026-09-06: le funzionarie 11-di-15 hanno firmato il rilascio di circa 3.996 BTC contro L-BTC non coperti, per un bug nella verifica delle range proof [TEAM] E U1.
  - Botanix ha chiuso e la federazione ha spazzato i fondi residui [TEAM] E §2.
- **G4, sats con bridge BitVM2.** Clementine (in produzione):
  - il vault ha una foglia `security council` che "can also spend every vault directly" [CODE] E U2;
  - l'uscita richiede che un operatore anticipi il pagamento [CODE] E §6b;
  - verifica Groth16 su BN254.
- **G4, inscription: un dilemma** [R1].
  - Se l'UTXO che porta il sat ha una chiave, chi la detiene è un custode (B S14b).
  - Se non ha chiave (NUMS), il ritorno è impossibile. SHORD ne è l'esempio: 3.327 output NUMS [CHAIN] E `REVIEW-of-B.md` (d).
  - La terza via richiede un covenant.
- **G4, BitVM2, dipendenza in più** [R1]: le tx Assert e Disprove superano 400 kWU, quindi la contestazione richiede che un pool di mining le includa direttamente (E, paper USENIX'26 §8).
- **Perché il limite è "v32.1".** Uno script Bitcoin v32.1:
  - non può vincolare gli output della transazione che lo spende;
  - non può portare stato da un output al successivo;
  - non può verificare una prova [CODE] E §6.

  L'unico deployment versionbits in v32.1 è TESTDUMMY; il client CTV non è segnalato (0/210 blocchi) [CODE][CHAIN] E §1, B `REVIEW-of-E.md` (d). Con CCV o OP_CAT l'uscita senza operatore diventerebbe possibile in linea di principio (E §6d): è un limite di **versione** del consenso.

### 1.3 Dipendenze del nuovo asset (G2, G4, G5)

**G2: cosa serve per ricostruire.**
- Blocchi completi, witness compreso, dall'altezza di genesi del protocollo.
- Un nodo pruned non basta: dopo il pruning "Block not available (pruned data)" [REPL] A §9.
- I filtri BIP158 escludono witness e OP_RETURN, quindi un client leggero non trova le proprie note [CODE] A §9, F §3.
- Dipendenze aggiuntive:
  1. un peer archivio (servizio `NETWORK`);
  2. con la cifratura E0/E1, mittenti onesti: un mittente può pubblicare un ciphertext illeggibile [TEAM] D §6.4; con E2 la dipendenza sparisce;
  3. per Groth16, il proving key da 6,1 MB per *spendere*. Per *vedere* bastano seed e blocchi [REPL] D U3.
- Disponibilità storica: Core v32.1 conserva tutti i blocchi se non è pruned. Nessun meccanismo del protocollo obbliga qualcuno a farlo [INF].

**G4: nessun operatore per costruzione.**
- Chi possiede una nota la spende con il seed e una transazione propria.
- Il relayer è facoltativo: se rifiuta, l'utente pubblica da sé, perdendo la privacy sul pagatore della fee (FC-FEE-1) [REPL] A §3.4, C `REVIEW-of-A.md`.

**G5: costi una tantum (A §8, D §4.1).**

| Artefatto | Dimensione | Costo |
|---|---|---|
| Specifica | ~10 KB di testo | 2.867 vB |
| Verificatore JS | 100 KB | 26.038 vB |
| VK | 824 B | ~250 vB |
| Proving key Groth16 | 6,1 MB | ~1,53 M vB, ~0,15 BTC a 10 sat/vB |

- Il proving key Groth16 non si ricostruisce da dati più piccoli.
- Con Halo2-IPA il proving key si rigenera dal codice in 0,6 s [REPL] D.
- Software necessario per interpretare gli artefatti: un nodo archivio più il lettore del protocollo. Il lettore può essere un'inscription HTML in sola lettura servita da un ord qualunque: A l'ha fatto leggere `/r/block` e `/content` [REPL] A §8. Non può custodire chiavi: tutte le inscription condividono l'origine del browser [REPL] A §8.

---

## 2. Privacy per combinazione

Legenda: **N** = nascosto all'osservatore della chain; **V** = visibile; **C** = condizionato (la condizione è in nota).

| Dimensione | Sats con tecniche parziali (SP, PayJoin, CoinJoin) | Nuovo asset nel pool (architettura scelta) | Rune / inscription / BRC-20 / credito in riserva |
|---|---|---|---|
| Importo | V | N nei trasferimenti; **V ai bordi** (mint/burn pubblici, scelta voluta, vedi §6) | come il nuovo asset dentro il pool; V al deposito e al ritiro |
| Pagatore | C (PayJoin rompe l'euristica dell'input comune; CoinJoin dipende dal coordinatore) | C: N con relayer; **V con autopubblicazione**, perché l'input della fee è del pagatore (FC-FEE-1) | come a sinistra |
| Destinatario | C (Silent Payments: indirizzi non collegabili fra loro) | N | N nel pool; il titolare della riserva è V su ord (B S14) |
| Saldo | V per UTXO | N | N nel pool |
| Asset | n/a | **N solo se il pool ha un solo asset**; con asset pubblico i pagamenti collegati salgono dal 30,9% al 58,3% (F, simulatore v2) | V |
| Collegamento tra pagamenti | V salvo CoinJoin | C: dipende da volume, ritardi e relayer. Collegamento corretto: 5,0–11,4% con le regole di §6 e N=1000; 37–100% senza (F §4, REVIEW-wave1 §3) | C |
| Commissioni BTC | V | V, ma pagate dal relayer se usato; la fee interna al relayer è una nota N | V |
| Ingressi e uscite | V | V con importo; collegabili per importo uguale (rapporto di verosimiglianza 20–87, F) | V |

**Baseline pubblica.** Gli stessi pagamenti in BTC trasparente: precisione = richiamo = 1 (F §4.1, B0).

**[R1] Ark e Spark.** Importi e controparti sono nascosti alla chain fino all'uscita, ma tutto è visibile all'operatore (E §3.8).

**[R1] Margine dei numeri.** Le percentuali di collegamento di F sono un limite inferiore. Con l'avversario corretto da D (calibrazione del fingerprint, prior dichiarato, 20 seed), R6 passa:
- a 10 min, da 11,6% a **13,3% ± 0,4**;
- a 6 h, da 5,2% a **6,1%**;
- per i round trip, da 20,5% a 25,3% (`research/D-crypto/REVIEW-of-F.md`).

**[R1] Avversario quantistico.** È assente dal modello di F (D→F). Con il logaritmo discreto rotto, le note cifrate pubblicate su Bitcoin permettono di ricostruire a posteriori mittente → destinatario con gli importi ("harvest now, decrypt later"). L'indirizzo pubblicato on-chain aggrava il caso.

---

## 3. Le sette architetture e la domanda discriminante

*Domanda: un blocco contiene una transazione BTC valida con una prova applicativa falsa. Che cosa rifiutano Bitcoin Core, ord, il client e il custode? Il bene si può spostare comunque?*

| # | Architettura | Core | ord | Client | Custode | Il bene si sposta? | Garanzie rilassate | Esito |
|---|---|---|---|---|---|---|---|---|
| 1 | BTC nativo, solo regole attive (SP, PayJoin, CoinJoin) | — (nessuna prova) | — | — | — | è BTC: si sposta con la firma | nessuna; privacy degli importi assente | baseline |
| 1b [R1] | UTXO condiviso con uscita pre-firmata (Ark, Spark) | — | — | — | l'operatore co-firma; in Spark, se gli operatori colludono, il furto è possibile (E §3.9) | sì, con le pre-firme; uscita unilaterale entro la scadenza (Arkade 7 giorni) e a un costo | G1 (dati presso l'operatore), G2 (Spark: niente recupero dal solo seed), privacy verso l'operatore | in produzione; fuori dal requisito forte |
| 2 | **Nuovo registro di note (prove, nullifier, note cifrate nel witness)** | accetta | accetta se il formato è ord, altrimenti non vede | **rifiuta** | non esiste | no: la nota è un dato applicativo, il record invalido non cambia lo stato | G3 sostituita da validità dei client | **scelta** |
| 3 | Rune o inscription in riserva con diritti privati | accetta | accetta; segue l'UTXO, non la nota | rifiuta | se onesto rifiuta, ma può spendere fuori protocollo | **sì**: la chiave della riserva lo sposta (B S14b) | G3, G4 | incompatibile |
| 4 | Metaprotocollo (Alkanes, BRC2.0) | accetta | tag dispari ignorato | dipende dal runtime replicato da ogni indexer; versioni disallineate divergono (B §5.5) | — | in Alkanes il protoburn Rune→protorune esiste solo nei test; per ord le Rune inviate così sono bruciate (B U5) | G3; replica del runtime | evidenza insufficiente (nessun pool privato esistente; ZKane è uno stub, B §5.4) |
| 5 | Validazione lato client con soli commitment (zkCoins, Shielded CSV) | accetta | non vede (envelope non-ord) | rifiuta | — | no, ma la moneta esiste solo se si ha la prova fuori catena: "Losing your coin data means losing the coins" [TEAM] E U5 | **G1** (server o Nostr per la consegna) | incompatibile con G1 |
| 6 | Batch con prove aggregate e sequencer sostituibile | accetta | — | rifiuta | — | no | dipendenza di vivacità dal sequencer; uscita forzata pubblicando la propria prova | compatibile come **estensione** della 2 (relayer in batch); l'aggregazione hash-based conviene solo con N ≳ 1024 per prova (D §7) |
| 7a | Federazione | accetta | — | rifiuta | rifiuta se il verificatore è corretto, **paga se è bacato** (Liquid) | sì, con la firma della federazione | G3, G4 | incompatibile con il requisito forte |
| 7b | Bridge BitVM2 | accetta (Assert, Disprove) | — | — | operatore e council; un Disprove brucia il collaterale | sì: council; con BN254 forgiabile il Disprove non si costruisce (E U2) | G3, G4 (1-di-n operatori, un comitato e un pool di mining che includa Assert/Disprove fuori standard [R1]) | incompatibile con il requisito forte |
| 7c-CCV [R1] | Soft fork CCV (o OP_CAT+CSFS) con verifica ottimistica stile MATT | accetta l'asserzione falsa | — | rifiuta | nessuno | solo se nessuno sfida entro la finestra; uno sfidante onesto la confuta | G3 (resta ottimistica); serve un sorvegliante onesto | non attivo (BIP 443 Draft); limite di versione |
| 7c-ZK [R1] | Opcode di verifica ZK nel consenso | rifiuterebbe | — | — | — | no | nessuna | nessun BIP; fuori portata |

---

## 4. Revisioni incrociate: divergenze ed evidenza decisiva

| Coppia | Divergenza | Evidenza decisiva | Stato | Esperimento che potrebbe cambiare la conclusione |
|---|---|---|---|---|
| A↔C | "Disponibilità garantita dal consenso" (C) contro "solo pubblicazione" (A) | pruning: witness perso [REPL] A §9 | **risolta** a favore di A | ricostruzione del beneficiario da soli peer pruned (atteso: fallisce) |
| A↔C | Fee del relayer: CPFP e anchor "non bastano" (C) | SINGLE\|ACP e 1p1c con P2A funzionano [REPL] A §3.4, riprodotti da C | **risolta**: C ha corretto | — |
| A↔C | La prova deve impegnare l'hash del payload (C) | il payload contiene la prova: circolare [CODE] A §3.6 | **risolta**: C ha corretto | — |
| A↔C | Limite TRUC di 1.000 vB | vale solo con commit non confermato [REPL] C `REVIEW-of-A.md` | **precisata** | — |
| A↔C | Identità del record: txid (A) o nullifier (C) | il txid lo decide chi pubblica; le copie sono possibili | **risolta** a favore di C per il wallet; il ledger ordina per (altezza, tx, input, record) | due copie dello stesso record, due lettori che convergono (test F T04e) |
| B↔E | Precedente più vicino: Tacit (B) o zkCoins (E) | zkCoins fallisce G1 [TEAM][CODE] E U5 | **risolta**: Tacit per l'opzione 2, zkCoins per la 5 | — |
| B↔E | Privacy di Tacit: "importo, mittente, destinatario" (B) | asset pubblico in 10/10 tx; riuso shield↔exit [CHAIN] E `REVIEW-of-B.md`, B U8 | **risolta** a favore di E | scansione completa delle 412 tx di Tacit |
| B↔E | Lineage di seal per la coordinata (E) | una sola spesa ha creato due figli validi [REPL] B `REVIEW-of-E.md` (e) | **corretta**: serve la regola "un record per spesa" | due indexer indipendenti applicano la regola |
| B↔E | Envelope e OP_SUCCESS | un byte 0x50 fuori push dentro `OP_FALSE OP_IF "ord"` rende il commit spendibile da chiunque [REPL] B | **corretta**: serve un encoder canonico, non basta la forma | test T26 |
| D→F [R1] | Spam: "insufficiente se la verifica ≥ 5 ms" (F) | misurati 1,49 ms per record invalido (verifica 1,307 + sottogruppo 0,165) e verifica in batch a 0,244 ms per prova con n=668 [REPL] D `logs/groth16-batch-verify.log` | **corretta**: con verifica individuale FC-DOS-1 fallisce di poco (1.086 s/BTC); con batch più la regola "tutto o niente per transazione portante" regge (605 s/BTC) | T19 su regtest con le due strategie |
| D→F [R1] | Numeri del simulatore come stima centrale | due errori di calibrazione dell'avversario; con la correzione il collegamento sale di 1–2 punti | **accolta**: i numeri di F sono un limite inferiore | 20 seed con l'avversario corretto (eseguito da D) |
| D→F [R1] | Avversario quantistico assente | ZIP 2005; cifratura ECDH delle note | **accolta** (§2, §7) | misurare il costo di ML-KEM per output |
| F→D | relazione R_transfer (soundness) | — | **in corso** | §9 |
| F→tutti | "Il relayer toglie ogni impronta BTC" | il deposito spende comunque un UTXO dell'utente; con SINGLE\|ACP l'utente firma nVersion e nLockTime (impronta del wallet) | **accolta** | test P6 |
| F→tutti | "Due lettori concordano, quindi lo stato è corretto" | concordanza = determinismo, non solidità (FC-FORGE-4) | **accolta** | T18: verificatore volutamente non solido |

---

## 5. Punteggi fra i candidati compatibili

### 5.1 Filtro dei requisiti inderogabili

Requisiti: G1 con dati su Bitcoin, nessun custode del bene, importi nascosti nei trasferimenti.

| Candidato | Esito del filtro |
|---|---|
| Opzione 1 | importi visibili; la teniamo solo come baseline |
| Opzione 1b (Ark, Spark) | esclusa: G1, G2 e privacy verso l'operatore |
| Opzioni 3, 7a, 7b | escluse: G4 |
| Opzione 5 | esclusa: G1 |
| Opzione 4 | esclusa: evidenza insufficiente, nessuna implementazione privata esistente |
| Opzione 2 e opzione 6 come sua estensione | **ammesse**, con tre varianti di sistema di prova (sotto) |

Tutto ciò che usa BN254 è escluso. Fonti:
- avviso EF del 2026-12-06, verificato dal coordinatore (HTTP 200);
- eprint 2026/2831: ≈2^95.4 su BN254, ≈2^120.4 su BLS12-381, "neither curve faces a practical break today".

### 5.2 Criteri (0–5) e pesi iniziali

| Criterio | Peso | 5 significa | 0 significa |
|---|---|---|---|
| Sicurezza del valore | 30% | assunzioni standard di lunga data, nessun setup fidato, implementazione auditata | assunzioni deboli o rotte, oppure fiducia in un terzo |
| Privacy | 25% | collegamento ≤ baseline del pool ideale in F | come BTC trasparente |
| Recuperabilità | 20% | seed + blocchi, nessun file esterno | dati fuori catena indispensabili |
| Costo | 15% | ≤ 154 vB per pagamento (una tx BTC) | ≥ 10.000 vB |
| Usabilità | 10% | prova < 1 s su un portatile, nulla da scaricare | minuti, oppure un servizio obbligatorio |

### 5.3 Punteggi

| Candidato | Sicurezza | Privacy | Recupero | Costo | Usabilità | **Totale** |
|---|---|---|---|---|---|---|
**[R1] Come si convertono le ancore in punteggi.** La prima versione assegnava costo e usabilità senza seguire le ancore del §5.2 (E `REVIEW-of-decision.md` punti 11–12). Ora:
- **costo**: interpolazione logaritmica fra 154 vB (5) e 10.000 vB (0), `s = 5·(1 − ln(x/154)/ln(10000/154))`. Valori: 296 vB → 4,22; 434 → 3,76; 489 → 3,62; 900 → 2,88; 2.000 → 1,93;
- **usabilità**: si applica alla lettera l'ancora "prova < 1 s, nulla da scaricare".

| Candidato | Sicurezza | Privacy | Recupero | Costo | Usabilità | **Totale** |
|---|---|---|---|---|---|---|
| **P1: Groth16 BLS12-381, prova per record** | 3: accoppiamento ~120 bit, setup per circuito, arkworks non auditato, verifica misurata | 3 | 3: proving key da 6,1 MB fuori catena, necessario per spendere | 4: 296–434 vB in pubblicazione singola (3,8–4,2) [REPL] D, A | 4: 0,29 s, ma 6,1 MB da scaricare | **3,25** |
| **P2: Halo2-IPA (Pasta), prova per record** | 4: nessun setup, nessun accoppiamento; audit, ma bug di soundness nel 2026 (ZIP 257) | 3 | 4: proving key rigenerato dal codice | 1,93: ~2.000 vB con il circuito Orchard come proxy | 5: 0,7 s, nulla da scaricare | **3,54** |
| **P3: hash-based con aggregatore (opzione 6)** | 3: post-quantistico, ma prover nuovi non auditati (Gloam) e vivacità dell'aggregatore | 3 | 3: uscita forzata da 38–50k vB | 3,62: 489 vB con N=128 (ipotesi) | 2: prover non misurato, attesa dell'aggregatore | **2,99** |
| Baseline: opzione 1 | 5 | 1 | 5 | 5 | 5 | 4,00 (fuori filtro: importi visibili) |

Il punteggio di privacy è uguale per P1–P3: il modello di nota e i bordi sono gli stessi, e decidono le regole d'uso (§6), non il sistema di prova. Totali calcolati con uno script, non a mano.

### 5.4 Sensibilità e incertezza

| Pesi (sicurezza/privacy/recupero/costo/usabilità) | P1 | P2 | P3 | Primo |
|---|---|---|---|---|
| Iniziali 30/25/20/15/10 | 3,25 | **3,54** | 2,99 | P2 |
| 40/25/20/10/5 | 3,15 | **3,59** | 3,01 | P2 |
| 20/25/20/25/10 | **3,35** | 3,33 | 3,06 | pari |
| 15/25/20/30/10 | **3,40** | 3,23 | 3,09 | P1 |

- **P2 vince** finché la sicurezza pesa più del costo. **P1 vince** solo se il costo pesa almeno quanto la sicurezza.
- **Incertezza principale.** Il costo di P2 viene dal circuito Orchard come proxy: per la nostra relazione D stima 3–6 KB [INF]. Se fosse ~900 vB, P2 salirebbe a 3,68.
- **Non assegno zero a nessun valore sconosciuto.**
- **Il peso relativo di sicurezza e costo è una scelta del committente**, non tecnica. È segnalata nel report finale.

### 5.5 Decisione [R1]

**Esito del punteggio: P2 (Halo2-IPA) è primo ai pesi dichiarati.**

**Il prototipo parte con P1 (Groth16 BLS12-381) in deroga motivata per prontezza.** Motivi:
1. La relazione R_transfer esiste già per P1 ed è provata sullo scenario 100 → 37/63 → 12/25 [REPL] D §5.
2. Ha già due verificatori indipendenti: arkworks in Rust e snarkjs in JS, che rifiuta anche `nf + r` [REPL] D.
3. Il resto del sistema non dipende dal sistema di prova:
   - formato dei record, ledger, wallet, trasporto e test;
   - ogni record dichiara `vk_index`, e il manifest versionato decide quali sistemi sono ammessi.

Quindi il lavoro fatto su P1 si riusa quasi tutto con P2.

**Condizioni della deroga:**
- D implementa la stessa relazione in halo2 (Pasta) in parallelo al prototipo.
- Il prototipo passa a P2 se l'implementazione halo2:
  - (a) supera gli stessi test di accettazione;
  - (b) rispetta la soglia di spam nella forma proposta da D, ≤ 10 µs di CPU per vB di record invalido;
  - (c) ha un costo misurato sul **record intero** (prova più dati), non sulla sola prova.
- Lo stato di revisione del codice va dichiarato: Gloam ha messo in produzione in due giorni un sistema senza setup e senza revisione dei verificatori (C).
- Se le condizioni non sono soddisfatte, si resta su P1 e lo si dichiara.

**[R2] Esito (2026-12-22): il prototipo usa P2.** Piano e motivi in `decisions/04-halo2-migration.md`.
- (a) Gli stessi test di accettazione sono superati sul codice finale: scenario 63/25/12 nelle due modalità, casi L01–L32, T11, T14, T15, T21, T23, T34, T36 [REPL] `acceptance/results/`.
- (b) Spam, senza altri lavori pesanti in corso, sulle due disposizioni di spec §8.2: mediane 6,0 e 6,4 µs/vB con i 4 thread predefiniti, giro peggiore 6,9, soglia 10 [REPL] `acceptance/results/T19/halo2-worst.json`, `halo2-dense.json`. Su una macchina occupata la soglia si può superare.
- (c) Il costo è misurato sul record intero: 1.440 vB da solo, 1.181,53 vB per ogni record in più nello stesso envelope.
- **Revisione del codice:** nessuna esterna. F ha rifatto un verificatore indipendente e i collaudi, non una revisione completa della versione nuova.

**Nota (C `REVIEW-of-A.md`).** Con il commit confermato, un reveal TRUC arriva a 10.000 vB: anche una prova da 3–8 KB entra in TRUC.

---

## 6. Architettura scelta: "registro di note private", nome di lavoro PrivateBIT v0

Le regole vengono dalle prove citate. Le differenze rispetto all'ideale del mandato sono in §7.

### Bene e stato
1. **Bene.** Asset sintetico nuovo, unico nel pool (pool mono-asset: l'asset non compare nei record, requisito 4 di F).
2. **Emissione.** Esplicita e limitata da record `MINT` con importo pubblico, autorizzati da una firma BIP340 della chiave dell'emittente dichiarata nel genesis. Il genesis è un manifest inscritto. Tetto di offerta pubblico.
   - [R1] La regola va **implementata nel validatore (V5)**: senza, una prova valida conia 2^64−1 unità (F `REVIEW-of-D.md` A2d).
   - [R1] La chiave dell'emittente è una **parte fidata per l'offerta**: se viene rubata, conia fino al tetto; se va persa, l'emissione si blocca. In v0 non c'è rotazione (§7).
3. **Distruzione.** Record `BURN` con importo pubblico.
4. **Turnstile.** Offerta verificabile = Σ mint − Σ burn. Ogni lettore la ricalcola.
   - [R1] È un **allarme ai bordi, non una prevenzione** (C): non vede un conio con prova falsa che resta nel pool. Segnala l'anomalia solo quando chi ha coniato tenta di uscire per più di quanto è entrato.
5. **Nota.** `(owner, v, asset, rho, rcm)` con `owner = a_pk` del destinatario: niente note al portatore (C U3, A `REVIEW-of-C.md`).
   - `cm = Poseidon(...)`, `nf = Poseidon(nk, cm)`. Schema D §6.1, rivisto da F (`REVIEW-of-D.md`).
6. **Valori.** u64 con range check nel circuito. [R1] Forma **2 input, 3 output**: il terzo output paga la commissione al relayer come nota privata, ed è un output a valore zero quando non c'è relayer. Conservazione: `Σin + v_pub_in = Σout + v_pub_out`. Con la forma 2×2, pagare la fee tramite `v_pub_out` rivelerebbe asset e importo (F A-analisi, D→F).
   - [R1] Vincoli aggiunti al circuito dopo la revisione F→D:
     - **`nf_0 ≠ nf_1`**: con la stessa nota come doppio input 63 diventa 126, la prova verifica e solo il validatore la ferma (F A1);
     - **non vacuità**: il primo input è reale oppure c'è un ingresso pubblico, contro i record a valore zero usati come spam (F A2e).
7. **Stato.** Albero di commitment profondità 32, insieme dei nullifier, radici ammesse.
   - Ogni radice è identificata da (altezza, hash del blocco), e l'hash del blocco di ancoraggio entra nel messaggio legato alla prova. Distingue i rami di uno split **solo per le prove ancorate dopo lo split** (C).
   - [R1] Finestra di anchor **W = 2016 blocchi (~2 settimane)**, non 144. Una finestra corta costringe l'utente che rispetta il ritardo casuale (punto 19) a rifare la prova restando online (C). Costo: l'età della radice rivela un intervallo in cui la prova è stata fatta.
   - [R1] **Scadenza scelta dall'utente** (`expiry_height`) dentro il messaggio legato alla prova: limita quanto a lungo un relayer può trattenere un record (C).
   - Il wallet sceglie un'anchor con almeno 3 conferme.
   - V4 controlla i nullifier anche contro i record precedenti **dello stesso blocco** (F A1b).
   - [R1] Il legame con il messaggio M (rete, versione, `vk_id`, anchor, ciphertext, scadenza, destinazione) **non è ancora nel codice di D**, che calcola `ext_hash` solo su `nf‖cm` (F C12): va implementato.
8. **Codifica canonica.** Ogni field element ≥ r viene rifiutato **prima** di consultare i nullifier (D U2).

### Trasporto
9. **Record.** Envelope tapscript **generico**, non ord, con push canoniche ≤ 520 B; nessun byte di dati fuori da una push (B, E U4, A U7).
   - Un envelope per transazione, con più record e framing interno (A §6: 73,8 vB per record da 256 B in batch).
   - Perché non l'envelope ord [R1, motivo corretto da C]:
     - ord e gli explorer attribuiscono ogni record all'indirizzo che riceve l'output del reveal; con l'autopubblicazione quell'indirizzo è dell'utente, quindi l'envelope ord etichetterebbe l'utente come autore del record;
     - costa +7 vB per tx;
     - il fatto che ord indicizzi anche i record invalidi da solo non decide nulla.
   - Il verificatore inscritto legge comunque i blocchi via `/r/block` (A §8).
10. **Artefatti G5.** Specifica, VK, manifest e verificatore in sola lettura come inscription ord: servono `/content` e la recursion.
11. **OP_RETURN.** Solo per record ≤ ~200 B, per esempio la rotazione della coordinata (A §12). Mai con OP_13 (B U9).

### Pubblicazione
12. **Due modi, nessuno obbligatorio** [R1, la modalità `SINGLE|ANYONECANPAY` è rimossa]:
    1. *autopubblicazione*: commit e reveal con UTXO propri, con la chiave del commit derivata dal seed (recuperabile). Il wallet avvisa che il pagatore diventa visibile;
    2. *relayer* (**predefinito**): il relayer inserisce il record nel **proprio** reveal, da solo o in batch, e paga tutte le fee BTC.

    La modalità in cui l'utente firma il reveal con `SINGLE|ANYONECANPAY` è stata tolta (C, F P6):
    - se l'utente sparisce prima di firmare, i BTC del relayer restano bloccati;
    - l'utente firma `nVersion`/`nLockTime`, che sono un'impronta del suo wallet;
    - l'integrità del record viene già dalla prova e dall'impegno taproot del leaf.
    - Canale verso il relayer: anonimo (Tor/OHTTP) **raccomandato**, perché il relayer vede IP, orario e record (C). Nel prototipo è un file locale.
    - Se un relayer rifiuta o ritarda, lo stesso record si ripubblica con un altro relayer o da sé: il nullifier rende la ripubblicazione idempotente.
13. **Commissione del relayer.** Fissa, pagata come nota privata nel terzo output, vincolata nella prova (C `REVIEW-of-A.md` §2).
    - Il numero di output è **sempre 3**, così il conteggio non rivela la modalità di pubblicazione (C).
    - Una copia del record pubblicata da terzi ha lo stesso effetto per l'utente; il nullifier ne impedisce il riuso (A §3.5).
    - Identità di un record = i suoi nullifier, non i byte della prova: Groth16 si può ri-randomizzare (F A6).
    - [R1] L'economia del relayer **non è dimostrata**: incassa un asset sintetico senza prezzo e paga in BTC (§7).
14. **Legame della prova.** La prova vincola dominio, rete, versione, output, hash dei ciphertext e nota di fee (`ext_hash`). Non vincola il payload né i txid: sarebbe circolare (A §3.6).

### Ricezione e wallet
15. **Indirizzo.** `(a_pk, PK_enc)`. La chiave di cifratura su secp256k1 è condivisibile con la chiave di scan BIP-352 (D §6.5).
16. **Cifratura.** ECDH su secp256k1 con ChaCha20-Poly1305; il ciphertext è dentro `ext_hash` (E1).
    - Cifratura verificata nel circuito (E2): esperimento prioritario.
17. **Scansione.** Completa, senza query mirate a server (C `REVIEW-of-A.md` §2.5, F).
18. **Backup.** Seed più altezza di nascita.
19. **Regole d'uso del wallet** (dal simulatore di F; ciascuna con il guadagno misurato nel modello):
    - ritardo casuale ad alta varianza prima di un prelievo;
    - relayer di default;
    - prelievi verso indirizzi nuovi, mai quello del deposito;
    - avviso se l'importo in uscita è uguale a quello in entrata;
    - avviso di "budget di privacy" stimato (F Opportunità 1).

### Difesa dallo spam
20. Controlli economici prima della prova: formato, codifica canonica, nullifier già spesi, anchor nota. [R1] Numeri e regole dopo le revisioni D→F e F→D:
    - **Costo misurato.** Un record invalido costa al client 1,44–1,49 ms (verifica più deserializzazione con controllo di sottogruppo); una prova spazzatura viene rifiutata in 1,41 ms [REPL] D, F. FC-DOS-1 passa o fallisce di poco secondo la dimensione del record (984–1.086 s/BTC).
    - **Regole adottate:**
      1. i record di una transazione portante la cui fee-rate è sotto `min_carrier_feerate` (manifest; v0: 1 sat/vB) vengono ignorati **prima** di verificare la prova. La regola è deterministica: usa solo dati del blocco e prevout (F);
      2. verifica in batch con regola "tutto o niente per transazione portante": 0,244 ms per prova con n=668 [REPL] D. In una transazione portante con anche un solo record invalido, il client ignora tutti i record di quella transazione. Il relayer quindi deve validare prima di includere;
      3. criterio riformulato in µs di CPU per vB, indipendente dalla commissione: soglia ≤ 10 µs/vB (D).
21. **Autorità sul manifest** [R1, E]. Il client **non adotta in automatico** nuovi manifest o verificatori: cambia versione solo per scelta esplicita dell'utente. Altrimenti chi pubblica il manifest avrebbe il potere di ammettere un verificatore che conia, come il council di Clementine o il multisig 2-di-5 di Tacit.
22. **Recupero dal seed: condizioni** [R1, C]. Sono soddisfatte dal formato:
    - `rho` deriva dai nullifier pubblici;
    - `rcm` deriva da un `rseed` cifrato al destinatario;
    - il resto è cifrato verso sé stessi;
    - le chiavi del commit derivano dal seed.

    View tag non adottato: la scansione è dominata dall'ECDH per record (16 µs) e non dall'AEAD (0,33 µs per output) [REPL] D §6.3; F concorda.

---

## 7. Differenze dall'ideale del mandato (dichiarate)

| Requisito ideale | Cosa otteniamo | Natura del limite |
|---|---|---|
| G3: il consenso impedisce transizioni invalide | i client deterministici rifiutano, Core no | principio (regole attuali) |
| Bene di valore (sats, Rune, BRC-20) | asset nuovo sintetico; nessun legame trustless con BTC | principio, per sats/Rune/inscription; evidenza insufficiente per BRC2.0 |
| Ricostruzione dal solo seed | seed + blocchi completi (nodo archivio); mittenti onesti finché E2 non è pronta | ingegneria (E2) e disponibilità dei nodi archivio |
| Privacy completa | bordi visibili; il pagatore è visibile se autopubblica; privacy dipendente dal volume | principio (bordi pubblici) e uso |
| Setup sicuro | **[R2]** risolto: Halo2 non ha setup. Con Groth16 il setup era a una sola parte, quindi insicuro | — |
| Sicurezza post-quantistica | nessuna per soundness e cifratura. Le note cifrate e gli indirizzi pubblicati on-chain permettono di ricostruire a posteriori (harvest now, decrypt later). I commitment reggono | versione e ingegneria (traccia hash-based, ML-KEM ≈ +1.088 B per output) |
| Emissione senza parte fidata [R1] | una chiave dell'emittente, senza rotazione | ingegneria (rotazione o revoca nel manifest, emissione per regola) |
| Pubblicazione privata senza servizi [R1] | la privacy del pagatore richiede un relayer; nessun relayer di produzione esiste e la sua economia non è provata; il relayer vede IP, orario e record | ingegneria ed economia |
| Definitività [R1] | definitivo solo dopo N conferme; oltre la finestra W la prova va rifatta | principio (finalità probabilistica) |
| Trasporto stabile [R1] | una regola come BIP-110 (catena minoritaria il 2026-08-08), o un filtro dei pool, bloccherebbe i nuovi record e le note resterebbero ferme | versione (policy e consenso) |
| Regole immutabili [R1] | il manifest può cambiare solo per scelta esplicita dell'utente; versioni diverse fra utenti dividono lo stato | ingegneria e governance |
| Spesa dal solo seed + blocchi | **[R2]** risolto: il wallet ricava la chiave dal proprio codice. Con Groth16 serviva un file da 6,1 MB | — |

---

## 8. Contributo originale: cosa proviamo e cosa no

Lo diciamo chiaramente: **le primitive esistono già**. Note e nullifier vengono da Zcash, le prove da Groth16, il pool su Bitcoin da Tacit. Il contributo possibile sta in una combinazione che corregge difetti misurati, ed è da dimostrare con il prototipo:

[R1] Le rivendicazioni sono ridimensionate dopo la revisione di C (`research/C-gloam/REVIEW-of-decision.md`). Su EVM molte idee esistono già. Su Bitcoin L1 non le abbiamo trovate, entro i limiti della ricerca dichiarati dagli agenti.

| Contributo | Novità rispetto a cosa | Come si dimostra |
|---|---|---|
| Pool di note su Bitcoin L1 senza BN254, con formato agnostico rispetto al sistema di prova e migrazione dichiarata in un manifest inscritto | Tacit e SHORD su BN254 (D U6, B Addendum). Su EVM esiste già (Gloam: router di migrazione e guard; RAILGUN: `VkeySetter`) | record con `vk_index`, manifest v0, test di rifiuto di un sistema non ammesso; migrazione P1→P2 se l'esperimento la giustifica |
| Stima **quantitativa** del rischio di collegamento nel wallet, calibrata su un modello pubblico | Gloam avvisa già in modo qualitativo (importo entro l'1%, deposito recente); nessuna stima numerica trovata | simulatore F applicato alla policy del wallet |
| Recupero "spendibile ⇒ decifrabile" anche contro mittenti ostili (E2), **su Bitcoin L1** | Aztec documenta una consegna delle note "constrained" (da verificare sul codice); Zcash e Tacit non la offrono | ciphertext falso non dimostrabile (esperimento D, v0.2) |
| Verificatore in sola lettura inscritto, che ricostruisce lo stato servito da qualunque server ord | nessun precedente visto su Bitcoin (A, C) | inscription del verificatore su regtest |
| Regole anti-spam specifiche per un ledger lato client su Bitcoin: fee-rate minima della transazione portante, batch "tutto o niente" | nessun precedente trovato; ricavate dalle misure D e F | test T19 |

**Non rivendichiamo:**
- un relayer pagato con una nota (esiste: RAILGUN, Tacit);
- gli scambi nota↔BTC (esistono in Tacit, B `REVIEW-of-E.md`);
- un ancoraggio trustless a BTC (impossibile con v32.1);
- un pool mono-asset con bordi pubblici e turnstile (Privacy Pools, Tornado, Zcash; è nuovo solo rispetto a Tacit);
- due verificatori indipendenti (Gloam ha Rust, wasm e Solidity).

**In sintesi:** il prototipo è una combinazione ingegneristica, corretta rispetto ai difetti misurati nei precedenti su Bitcoin. Non introduce una primitiva nuova. L'originalità da dimostrare è limitata alle tre righe centrali della tabella.

---

## 9. Cosa potrebbe cambiare questa decisione

| Esperimento | Se il risultato è… | …allora |
|---|---|---|
| R_transfer in halo2 funzionante, che supera l'accettazione e la soglia di spam, con il costo del record intero misurato (D) | sì | si passa a P2 (§5.5) |
| Revisione F→D della relazione (**conclusa** [R1]) | ha trovato `nf_0 = nf_1` ammesso, M non legato nel codice, V5 assente | relazione corretta in spec v0.1 (vincoli aggiunti); la scelta del sistema resta |
| Verifica su hardware lento (telefono ARM) | supera ~10 µs/vB | si alza la fee-rate minima della transazione portante oppure si passa a P2 |
| Un soft fork o una policy diffusa che limita i dati nel witness (stile BIP-110) | sì | il trasporto va riprogettato; le note esistenti restano bloccate fino ad allora |
| Un attacco pubblico su BLS12-381 | sì | P1 diventa inaccettabile; P2 o hash-based |
| Attivazione di CCV o OP_CAT | sì | G4 per i sats diventa progettabile (limite di versione) |
| Volume < 100 utenti attivi | sì | la privacy reale è debole qualunque sia la scelta (F): il prodotto deve dirlo all'utente |

---

## 10. Ipotesi a priori del coordinatore e prove

Le ipotesi sono in `decisions/00-coordinator-priors.md`.

**Confermate:**
- G3 e G4 per sats, Rune, inscription e credito;
- G3 "no in principio" per il nuovo asset;
- perdita di privacy dal pagatore della fee;
- fee del relayer vincolata nella prova che rende inutile il front-running;
- coordinata autenticata tramite parent/child, con la correzione "un record per spesa".

**Smentite o corrette:**
- "Groth16 su BN254 minimizza i byte": BN254 è esclusa, e il candidato diventa BLS12-381 (192 B).
- "~128 B di prova": sono 192.
- "Soglia witness/OP_RETURN ~300 B": è 218 B misurati.
- "BRC-20 dipende dall'adozione degli indexer": confermata, ma tramite BRC2.0 resta **evidenza insufficiente**, non una possibilità dimostrata.
- "Note compatte da ~40–50 B per output": D propone 89 B per output; nel record misurato la cifratura vale 2×(73+16) B più 32 B di `epk`.

**Non previste:**
- l'avviso su BN254;
- l'esistenza di Tacit;
- il bug di soundness di Orchard nel 2026;
- l'incidente Liquid;
- il proving key da 6,1 MB come problema di G5.
