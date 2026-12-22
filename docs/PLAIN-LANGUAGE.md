# PrivateBIT, in parole semplici

**2026-12-22.** Il prototipo usa ora le prove Halo2, che non richiedono una cerimonia iniziale. Il verdetto del revisore indipendente riguarda la versione precedente, con Groth16; sulla versione nuova sono stati rifatti gli stessi collaudi. Tutto quello che segue vale per un prototipo su **regtest**: una rete Bitcoin locale, con un asset sintetico e nessun valore reale.

## In una frase

Si può avere un asset nuovo e privato i cui dati stanno tutti su Bitcoin, senza custode e senza server obbligatori. I bitcoin veri invece non si possono rendere privati così con le regole di oggi: serve sempre qualcuno che firmi l'uscita.

## Cosa si possiede davvero

- Delle **note** di un asset nuovo (PBIT-TEST). Una nota è un valore cifrato, scritto su Bitcoin dentro una transazione normale.
- **Non** si possiedono bitcoin, Rune o inscription. Le note non si cambiano in BTC per regola: valgono solo perché tutti i programmi applicano le stesse regole, come succede per Runes e BRC-20.

## Chi può spenderlo

- Solo chi ha le **12 parole** (il seed) del proprietario.
- Nessun operatore, relayer o emittente può spostare le note di un altro. L'emittente può solo coniarne di nuove, entro un tetto fissato e con la sua firma.
- Un relayer può solo **non pubblicare**. In quel caso il wallet propone un altro relayer o la pubblicazione in proprio.
- Non serve nessun file da scaricare: il programma ricava da solo le chiavi delle prove e ne controlla l'impronta.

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
| Da solo | 1.440 vB | 14.400 sat |
| In un gruppo di 32 | 1.190 vB ciascuno | circa 11.900 sat ciascuno |
| In un gruppo pieno, da 84 | 1.185 vB ciascuno | circa 11.850 sat ciascuno |

Se si usa un relayer, si aggiunge la sua commissione, pagata con una nota. La versione precedente, con Groth16, occupava 454 vB da sola e 177 in un gruppo di 32: lo spazio in più è il prezzo per non dipendere da una cerimonia.

## Cosa succede se il team sparisce

- Le regole, la chiave di verifica, i parametri e il codice sorgente del circuito si possono **iscrivere su Bitcoin** e ritrovare partendo dal solo manifest. Su regtest è stato fatto: dal sorgente riletto dalla catena si ricava la stessa chiave. Il codice è open source (MIT).
- Chiunque abbia un nodo Bitcoin completo ricostruisce lo stato, e ogni wallet si ripristina dalle 12 parole leggendo la catena.
- Resta una dipendenza: qualcuno deve conservare la catena completa. Un nodo ridotto ("pruned") non basta per ripristinare un wallet, e il programma lo segnala.

## Verdetto di sicurezza (Fasi 11 e finale)

**Versione con Groth16.** F, il revisore indipendente, ha rifatto tutto da zero su una rete di prova nuova e poi ha ricontrollato le correzioni: `research/F-adversary/REVIEW-wave3.md` e `REVIEW-wave4.md`.

- **Cosa regge.**
  - Nessun difetto trovato crea denaro o lo sottrae.
  - I due lettori indipendenti danno lo stesso stato a ogni blocco, in ogni prova, anche dopo una riorganizzazione.
  - Lo scenario completo passa, 22 controlli su 22, con e senza relayer.
  - Partendo dal solo manifest, si ritrovano su Bitcoin le regole, la chiave di verifica e i parametri, e ognuno corrisponde alla sua impronta.
- **Difetti trovati e corretti** (verificati da F con gli stessi attacchi):
  - una chiave per le prove manomessa da chi pubblica il manifest marchiava le prove del wallet. Ora il wallet controlla la chiave quando la carica e verifica ogni sua prova prima di farla uscire;
  - un relayer che accetta lavoro non pagato poteva essere sfruttato senza limiti. Ora ha un budget: 1 record per blocco e una spesa massima al giorno (20.000 sat con le prove nuove, più grandi);
  - il wallet ripubblicava un record che un relayer aveva già messo in un blocco;
  - il manifest accettava parametri fuori norma;
  - `pbit cancel` non può annullare un pagamento che qualcuno ha già visto. I fondi non si perdono, ma restano bloccati fino alla scadenza. Non si può correggere, quindi adesso il wallet lo spiega.
- **Costo dello spam**, misurato a macchina libera, nel caso peggiore:
  - 7,1 µs/vB con un thread per envelope e 7,8–8,4 con 4 thread, sotto la soglia di 10;
  - con 10 thread, il valore predefinito di prima, si arrivava a 10,9.

  Il valore predefinito ora è 4 thread.
- **Versione con Halo2** (collaudi rifatti il 22 dicembre):
  - scenario 63/25/12 superato, con e senza relayer, e i due lettori danno lo stesso stato a ogni blocco;
  - corretto un difetto del relayer: cancellava i dati di un gruppo di pagamenti dopo una sola conferma, e una riorganizzazione poteva fargli perdere la commissione. Ora li conserva fino a 6 conferme;
  - costo dello spam nel caso peggiore, senza altri lavori pesanti in corso: 5,8–6,0 µs/vB con un thread e 6,0–6,4 con 4, sotto la soglia di 10. Su un computer occupato la soglia si può superare.
- **Prima di un uso con valore reale servono:**
  - una nuova revisione indipendente completa della versione con Halo2;
  - una revisione esterna del circuito, dove finora sono stati alterati per prova solo 5 vincoli su 14, e del codice;
  - una misura della privacy di rete e dei tempi, mai fatta;
  - una valutazione legale.

## Quale esperimento cambierebbe il verdetto

- Verifica troppo lenta su un telefono: si alzerebbe la fee minima delle transazioni.
- Una regola di Bitcoin che limita i dati nel witness: il trasporto andrebbe riprogettato.
- Un errore nel circuito o nelle librerie di Halo2, come quello trovato nel 2026 in un componente che qui non è usato (ZIP 257): le prove andrebbero sospese fino alla correzione.
- Un computer quantistico capace di rompere le curve ellittiche: cadrebbero sia le prove sia la cifratura delle note già scritte sulla catena.
- L'attivazione di CCV o OP_CAT: un pool di bitcoin veri senza operatore diventerebbe progettabile.

## Precedenti e contributo ancora da dimostrare

- **Il più vicino è Tacit**, attivo su mainnet. Usa la curva BN254, che l'Ethereum Foundation considera insicura dal 6 dicembre 2026, mostra quale asset si muove, e sulla catena si vedono entrate e uscite collegate. Per i pezzi unici esiste SHORD (Shielded Ordinals).
- **Le primitive non sono nuove:** note, nullifier e prove Halo2 vengono da Zcash.
- **Già mostrato su regtest:**
  - un pool senza cerimonia, con le regole iscritte e un formato indipendente dal sistema di prova: il passaggio da Groth16 a Halo2 lo ha dimostrato;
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

Oggi il wallet è un programma a riga di comando: funziona, ma non è per tutti. Prima di qualunque uso reale servono un'interfaccia semplice, un audit indipendente e un parere legale.
