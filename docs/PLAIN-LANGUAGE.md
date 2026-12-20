# PrivateBIT, in parole semplici

**2026-12-20.** Contiene il verdetto finale del revisore indipendente. Tutto quello che segue vale per un prototipo su **regtest**: una rete Bitcoin locale, con un asset sintetico e nessun valore reale.

## In una frase

Si può avere un asset nuovo e privato i cui dati stanno tutti su Bitcoin, senza custode e senza server obbligatori. I bitcoin veri invece non si possono rendere privati così con le regole di oggi: serve sempre qualcuno che firmi l'uscita.

## Cosa si possiede davvero

- Delle **note** di un asset nuovo (PBIT-TEST). Una nota è un valore cifrato, scritto su Bitcoin dentro una transazione normale.
- **Non** si possiedono bitcoin, Rune o inscription. Le note non si cambiano in BTC per regola: valgono solo perché tutti i programmi applicano le stesse regole, come succede per Runes e BRC-20.

## Chi può spenderlo

- Solo chi ha le **12 parole** (il seed) del proprietario.
- Nessun operatore, relayer o emittente può spostare le note di un altro. L'emittente può solo coniarne di nuove, entro un tetto fissato e con la sua firma.
- Un relayer può solo **non pubblicare**. In quel caso il wallet propone un altro relayer o la pubblicazione in proprio.
- Per spendere serve anche un file di circa 6 MB, la chiave per generare le prove, verificato con la sua impronta.

## Cosa vede un osservatore

- **Vede:**
  - che una transazione Bitcoin contiene un record PrivateBIT;
  - che ogni pagamento consuma 2 note e ne crea 3;
  - le emissioni e le uscite, con il loro importo;
  - chi paga la fee Bitcoin, se il record viene pubblicato in proprio;
  - quando avviene ogni pagamento.
- **Non vede**, dentro il pool:
  - gli importi;
  - chi paga e chi riceve.
- **La privacy non è un interruttore.** Nel simulatore di F, con 1.000 utenti, un osservatore indovina il collegamento giusto nel 5–11% dei casi se si seguono le regole del wallet. Senza quelle regole lo indovina nel 37–100% dei casi. Con meno di circa 100 utenti la protezione è debole.

## Chi verifica

- **Non Bitcoin.** Bitcoin pubblica i dati, li mette in ordine e li conserva, ma non controlla se una prova è vera: su regtest ha minato anche record con prove false.
- **Il programma di ogni utente.** Due lettori scritti in modo indipendente, uno in Rust e uno in Python, arrivano allo stesso stato blocco per blocco, anche dopo una riorganizzazione della catena. Un record falso non cambia nessun saldo.

## Quanto costa un pagamento

Misure su regtest. Una transazione Bitcoin normale occupa circa 154 vB.

| Come viene pubblicato | Spazio | A 10 sat/vB |
|---|---|---|
| Da solo | circa 454 vB | circa 4.540 sat |
| In un gruppo di 32 | circa 177 vB ciascuno | circa 1.770 sat ciascuno |

Se si usa un relayer, si aggiunge la sua commissione, pagata con una nota. L'alternativa Halo2 non richiede la cerimonia, ma occupa da 3 a 7 volte più spazio.

## Cosa succede se il team sparisce

- Le regole, la chiave di verifica e i parametri sono **iscritti su Bitcoin** e si ritrovano partendo dal solo manifest. Il codice è open source (MIT).
- Chiunque abbia un nodo Bitcoin completo ricostruisce lo stato, e ogni wallet si ripristina dalle 12 parole leggendo la catena.
- Restano due dipendenze:
  1. il file di circa 6 MB per generare le prove, che chiunque può conservare e ridistribuire, perché si verifica con l'impronta;
  2. **la cerimonia.** Oggi le chiavi delle prove vengono da un setup di sviluppo, fatto da una sola parte. Chi ha fatto quel setup potrebbe creare note dal nulla senza che nessuno se ne accorga. Per questo il sistema non va usato con valore reale prima di una cerimonia con molte parti indipendenti, oppure del passaggio a Halo2, che non ne ha bisogno.

## Verdetto di sicurezza (Fasi 11 e finale)

F, il revisore indipendente, ha rifatto tutto da zero su una rete di prova nuova e poi ha ricontrollato le correzioni: `research/F-adversary/REVIEW-wave3.md` e `REVIEW-wave4.md`.

- **Cosa regge.**
  - Nessun difetto trovato crea denaro o lo sottrae.
  - I due lettori indipendenti danno lo stesso stato a ogni blocco, in ogni prova, anche dopo una riorganizzazione.
  - Lo scenario completo passa, 22 controlli su 22, con e senza relayer.
  - Partendo dal solo manifest, si ritrovano su Bitcoin le regole, la chiave di verifica e i parametri, e ognuno corrisponde alla sua impronta.
- **Difetti trovati e corretti** (verificati da F con gli stessi attacchi):
  - una chiave per le prove manomessa da chi pubblica il manifest marchiava le prove del wallet. Ora il wallet controlla la chiave quando la carica e verifica ogni sua prova prima di farla uscire;
  - un relayer che accetta lavoro non pagato poteva essere sfruttato senza limiti. Ora ha un budget: 1 record per blocco e 5.000 sat al giorno;
  - il wallet ripubblicava un record che un relayer aveva già messo in un blocco;
  - il manifest accettava parametri fuori norma;
  - `pbit cancel` non può annullare un pagamento che qualcuno ha già visto. I fondi non si perdono, ma restano bloccati fino alla scadenza. Non si può correggere, quindi adesso il wallet lo spiega.
- **Costo dello spam**, misurato a macchina libera, nel caso peggiore:
  - 7,1 µs/vB con un thread per envelope e 7,8–8,4 con 4 thread, sotto la soglia di 10;
  - con 10 thread, il valore predefinito di prima, si arrivava a 10,9.

  Il valore predefinito sta passando a 4 thread.
- **Prima di un uso con valore reale servono:**
  - una cerimonia con più parti, oppure il passaggio a Halo2;
  - una revisione esterna del circuito, dove finora sono stati alterati per prova solo 5 vincoli su 14, e del codice;
  - una misura della privacy di rete e dei tempi, mai fatta;
  - una valutazione legale.

## Quale esperimento cambierebbe il verdetto

- Halo2 completo, che supera tutti i test di accettazione: si passerebbe a Halo2. Il prototipo del solo circuito rispetta già la soglia sullo spam: circa 5,8–5,9 µs/vB contro 10, misura ripetuta il 20 dicembre a macchina libera. Vale solo nel layout a due corsie e con la verifica su un thread. Mancano wallet, ledger e un secondo verificatore indipendente.
- Verifica troppo lenta su un telefono: si alzerebbe la fee minima delle transazioni oppure si passerebbe a Halo2.
- Una regola di Bitcoin che limita i dati nel witness: il trasporto andrebbe riprogettato.
- Un attacco pubblico alla curva BLS12-381: Groth16 su questa curva diventerebbe inaccettabile.
- L'attivazione di CCV o OP_CAT: un pool di bitcoin veri senza operatore diventerebbe progettabile.

## Precedenti e contributo ancora da dimostrare

- **Il più vicino è Tacit**, attivo su mainnet. Usa la curva BN254, che l'Ethereum Foundation considera insicura dal 6 dicembre 2026, mostra quale asset si muove, e sulla catena si vedono entrate e uscite collegate. Per i pezzi unici esiste SHORD (Shielded Ordinals).
- **Le primitive non sono nuove:** note e nullifier vengono da Zcash, le prove da Groth16.
- **Già mostrato su regtest:**
  - un pool senza BN254, con le regole iscritte e un formato indipendente dal sistema di prova;
  - regole contro lo spam pensate per un registro verificato dai client.
- **Ancora da dimostrare:**
  - una stima numerica del rischio di collegamento mostrata dal wallet;
  - la garanzia che una nota spendibile sia sempre anche leggibile dal destinatario (E2, prevista per la v0.2);
  - un verificatore in sola lettura iscritto su Bitcoin.

## Conclusioni separate

| Bene | Si può rendere privato senza custode, con le regole di Bitcoin di oggi? |
|---|---|
| **BTC** | No. Serve sempre qualcuno che firmi l'uscita (custode, federazione o operatore). Ark e Spark permettono di uscire da soli, ma l'operatore vede tutto. |
| **Runes esistenti** | No. Chi tiene la chiave della riserva può spostarla: è un custode. |
| **Ordinals esistenti** | No. Servono un custode oppure una distruzione senza ritorno. |
| **Asset nuovo** | Sì, su regtest: è questo prototipo, con i limiti scritti sopra. |

## Cosa manca per "facile per tutti"

Oggi il wallet è un programma a riga di comando: funziona, ma non è per tutti. Prima di qualunque uso reale servono un'interfaccia semplice, la cerimonia o il passaggio a Halo2, un audit indipendente e un parere legale.
