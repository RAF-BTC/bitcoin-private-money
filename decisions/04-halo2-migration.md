# Quinta ondata — passaggio a Halo2

Data: 2026-12-20. Coordinatore. Decisione dell'utente dello stesso giorno: il prototipo passa da Groth16 a Halo2.

Base normativa:
- `spec/PBIT-v0.md` DRAFT 0.12 (Δ12);
- `decision.md` §5.5: le condizioni (b) e (c) sono rispettate, la (a) solo a livello di circuito;
- `research/D2-halo2/REPORT.md` e `URGENT.md`;
- `benchmarks/results/halo2_spam.csv`.

L'ultima versione con Groth16 è il commit `109bc65`. Non resta nel workspace: chi la vuole la prende dalla cronologia.

## Perché

- Groth16 richiede un setup fidato. Chi lo ha fatto può creare note dal nulla, e in un asset privato nessuno lo vede.
- La chiave per le prove pesa 6,3 MB, va scaricata e verificata, ed è il vettore dell'attacco trovato da F (chiave sovvertita).
- Halo2 non ha setup e non ha file da scaricare. Il prezzo è lo spazio: record da 4.696 B invece di 664.

## Decisioni

| # | Tema | Decisione |
|---|---|---|
| 1 | Campo | `F` è il campo base di Pallas. Il tipo resta `pbit_core::Fr` e le funzioni `fr_*` tengono il nome, per non toccare ogni riga dei crate a valle |
| 2 | Hash | Poseidon `P128Pow5T3` (larghezza 3, quello di Orchard), spugna con il tag nella capacità, come nel prototipo di D2 (`research/D2-halo2/r-transfer-halo2/src/hash.rs`). Tag 1–8 invariati |
| 3 | Prova | `halo2_proofs` 0.4.2, IPA su Vesta, k = 11, layout a due corsie. Prova di **4.224 B esatti** |
| 4 | Layout | Solo quello a due corsie. Quello a una corsia (k = 12) supera la soglia di spam: 12,3 µs/vB contro 10 |
| 5 | Chiave di verifica | Si rigenera dal codice del circuito. La identifica il testo "pinned" (55.992 B per questo circuito): `vk_id = SHA256(testo)`. Quel testo viene iscritto ed è ciò che legge il secondo verificatore |
| 6 | Chiave per le prove | Si calcola in locale in meno di un secondo. Nessun file, nessun pin: spariscono `pk_sha256`, `pk_load*`, `pk_check` |
| 7 | Record | `record_version = 0x01`. Cambia solo il campo `proof`: 4.224 B. TRANSFER 4.696 B, MINT 4.768 B. I record `0x00` sono ignorati |
| 8 | Manifest | `version` resta 0. `vks[0].system = "halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2"`. Un client rifiuta un manifest con un `system` che non implementa |
| 9 | Verifica | Un thread per envelope, come in §8.5.11. Con 10 thread dentro il verificatore la CPU raddoppia (12,3 ms contro 6,6) |
| 10 | Batch | La regola resta: un envelope vale solo se ogni prova è valida da sola. La verifica in batch è un'ottimizzazione facoltativa |
| 11 | Trasporto | Le tx portanti restano versione 2, non TRUC, quindi il limite di 1.000 vB non si applica. Misurato da A su regtest: 1.440 vB per un pagamento singolo, 1.181,53 vB per ogni record in più, 84 record per tx portante, 842 per blocco |
| 12 | Secondo verificatore | Python puro, scritto da F, senza `halo2_proofs`. Ricalcola i generatori IPA con hash-to-curve: non si fida di punti esportati |
| 13 | E2 (cifratura verificata) | Fuori da questa ondata |
| 14 | Sorgente | Il manifest fissa anche un archivio del sorgente (`source_inscription`, `source_sha256`), iscritto come gli altri artefatti. Il testo della chiave non dice da solo che la chiave è quella giusta (F URGENT 30): lo si controlla rigenerandola dal sorgente |

## Fasi

**Fase 1, in parallelo.**
- D: `pbit-core` e `pbit-circuit` su Pallas e Halo2, con test, vettori e suite di mutazione sul layout a due corsie.
- F: verificatore Halo2 in Python puro, provato sulle prove del prototipo di D2.
- A: limiti di trasporto con record da 4.696 B su regtest (`pbit-btc` non dipende dal campo).

**Fase 2.** B adatta il ledger. Poi, in parallelo, C il wallet e A il relayer.

**Fase 3.** F riesegue il piano di accettazione e T19 sul ledger vero. Misure di costo rifatte su regtest. Documenti aggiornati.

**Migrazione chiusa il 2026-12-22**: tutte e tre le fasi sono eseguite. In fase 3, in più: T19 a macchina libera e sulle due disposizioni di §8.2; `run_extra.py` con il tetto dei non pagati esplicito e una moneta confermata per envelope.

## Proprietà dei file in questa ondata

| Ruolo | File |
|---|---|
| D | `crates/pbit-core/**` (solo in fase 1), `crates/pbit-circuit/**`, `params/**`, `vectors/**`, `research/D-crypto/**`, e in via eccezionale `[workspace.dependencies]` e `Cargo.lock` |
| B | `crates/pbit-ledger/**`, `crates/pbit-core/src/{manifest,record}.rs` (dalla fase 2), `research/B-ordinals/**` |
| C | `crates/pbit-wallet/**`, `crates/pbit-core/src/{address,encryption}.rs` (dalla fase 2), `research/C-gloam/**` |
| A | `crates/pbit-btc/**`, `crates/pbit-relayer/**`, `transport/**`, `research/A-core/**` |
| F | `acceptance/**`, `research/F-adversary/**` |
| Coordinatore | `spec/**`, `decisions/**`, `docs/**`, `README.md`, `EXECUTION_LOG.md`, commit e push |

## Regole comuni

1. Solo regtest isolato, chiavi effimere, unità sintetiche.
2. Nessun agente fa commit o push.
3. Build `--offline`. Chi non è D non aggiunge dipendenze.
4. Nei file e nei log niente percorsi assoluti, nomi utente o nomi della macchina.
5. Commenti solo dove servono. Niente codice morto, segnaposto o racconto delle modifiche.
6. Ogni affermazione nel rapporto porta un'etichetta: `[REPL]` eseguito, `[CODE]` letto nel codice, `[INF]` dedotto.
7. Un dubbio sulla spec si scrive in `research/<ruolo>/URGENT.md` e si segnala nel messaggio finale. Non si cambia la spec.

## Cosa resta aperto dopo il passaggio

- Il circuito e il codice non sono auditati.
- `halo2_proofs` 0.4.1–0.4.2 cambia MSM e batch del verificatore dopo l'ultimo audit (D2 R3).
- Il formato del testo "pinned" dipende dalla versione del crate: versione e `Cargo.lock` sono fissati.
- Capacità: circa 840 pagamenti per blocco invece di 5.650.
