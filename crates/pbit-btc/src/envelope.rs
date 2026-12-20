//! Canonical PBIT envelope (spec/PBIT-v0.md §7.1): encoder and strict decoder.
//!
//! Leaf produced by the encoder:
//! ```text
//! <32-byte x-only key> OP_CHECKSIG OP_FALSE OP_IF <"PBIT"> <0x00> <chunk_1> ... <chunk_k> OP_ENDIF
//! ```
//! Canonical push of n bytes: `OP_PUSHBYTES_n` (1..=75), `OP_PUSHDATA1` (76..=255),
//! `OP_PUSHDATA2` (256..=520). Nothing else is accepted between the version push and `OP_ENDIF`.
//!
//! Decoder rule (normative clarification of §7.1, aligned with the ledger's provisional reader
//! `pbit-ledger/src/chain.rs` and recorded in `transport/README.md`): **exact leaf match**.
//! - per input (DRAFT 0.7 §7.1): the prevout is witness v1 with a 32-byte program; the witness has
//!   at least 2 elements, no annex, and its last element is a control block (33 + 32k bytes,
//!   k <= 128, first byte & 0xfe == 0xc0); the tapscript is the second-to-last element. Other inputs
//!   (P2WSH, P2WPKH, key path) are never read;
//! - the tapscript must be, token by token and with nothing after it,
//!   `OP_PUSHBYTES_32 <key> OP_CHECKSIG OP_0 OP_IF OP_PUSHBYTES_4 "PBIT" OP_PUSHBYTES_1 0x00
//!    <canonical push>* OP_ENDIF`;
//! - anything else (other opcode, non-canonical push, truncated push, trailing bytes, a second
//!   envelope, zero chunks: DRAFT 0.10 §7.1) => the input carries no envelope. Hence at most one envelope per input; a
//!   transaction carries several envelopes only through several inputs (input order).

use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::{ScriptBuf, Transaction, TxOut};

pub const ENVELOPE_TAG: &[u8; 4] = b"PBIT";
pub const ENVELOPE_VERSION: u8 = 0x00;
/// Consensus limit for a push (MAX_SCRIPT_ELEMENT_SIZE).
pub const MAX_CHUNK: usize = 520;
/// Taproot annex marker (BIP341).
pub const ANNEX_TAG: u8 = 0x50;

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_IF: u8 = 0x63;
const OP_ENDIF: u8 = 0x68;
const OP_CHECKSIG: u8 = 0xac;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok<'a> {
    /// a push opcode (0x00..=0x4e) and its data
    Push { op: u8, data: &'a [u8] },
    /// any other opcode
    Op(u8),
}

/// Tokenize a script; `None` if a push runs past the end of the script.
fn tokenize(s: &[u8]) -> Option<Vec<Tok<'_>>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        let op = s[i];
        i += 1;
        let n = match op {
            OP_0 => 0usize,
            0x01..=0x4b => op as usize,
            OP_PUSHDATA1 => {
                let n = *s.get(i)? as usize;
                i += 1;
                n
            }
            OP_PUSHDATA2 => {
                let b = s.get(i..i + 2)?;
                i += 2;
                u16::from_le_bytes([b[0], b[1]]) as usize
            }
            OP_PUSHDATA4 => {
                let b = s.get(i..i + 4)?;
                i += 4;
                usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok()?
            }
            _ => {
                out.push(Tok::Op(op));
                continue;
            }
        };
        let end = i.checked_add(n)?;
        let data = s.get(i..end)?;
        out.push(Tok::Push { op, data });
        i = end;
    }
    Some(out)
}

/// The canonical opcode for a push of `len` bytes (1..=520), as required by §7.1.
fn canonical_push_op(len: usize) -> Option<u8> {
    match len {
        1..=75 => Some(len as u8),
        76..=255 => Some(OP_PUSHDATA1),
        256..=MAX_CHUNK => Some(OP_PUSHDATA2),
        _ => None,
    }
}

fn canonical_chunk<'a>(t: &Tok<'a>) -> Option<&'a [u8]> {
    match *t {
        Tok::Push { op, data } if canonical_push_op(data.len()) == Some(op) => Some(data),
        _ => None,
    }
}

/// Payload of a tapscript that is exactly a canonical PBIT envelope leaf with at least one chunk
/// (spec DRAFT 0.10 §7.1); `None` otherwise.
pub fn parse_envelope_leaf(script: &[u8]) -> Option<Vec<u8>> {
    let toks = tokenize(script)?;
    let head_ok = matches!(
        toks.get(0..6),
        Some([
            Tok::Push { op: 0x20, .. },
            Tok::Op(OP_CHECKSIG),
            Tok::Push { op: OP_0, .. },
            Tok::Op(OP_IF),
            Tok::Push { op: 0x04, data: tag },
            Tok::Push { op: 0x01, data: ver },
        ]) if *tag == ENVELOPE_TAG.as_slice() && *ver == [ENVELOPE_VERSION].as_slice()
    );
    if !head_ok {
        return None;
    }
    let (last, chunks) = toks[6..].split_last()?;
    if *last != Tok::Op(OP_ENDIF) || chunks.is_empty() {
        return None;
    }
    let mut payload = Vec::new();
    for t in chunks {
        payload.extend_from_slice(canonical_chunk(t)?);
    }
    Some(payload)
}

/// True for a taproot (witness v1, 32-byte program) scriptPubKey.
fn is_p2tr(spk: &[u8]) -> bool {
    spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20
}

/// True for a BIP341 control block: 33 + 32k bytes, k <= 128, leaf version 0xc0 (tapscript).
fn is_tapscript_control_block(cb: &[u8]) -> bool {
    cb.len() >= 33
        && (cb.len() - 33).is_multiple_of(32)
        && (cb.len() - 33) / 32 <= 128
        && cb[0] & 0xfe == 0xc0
}

/// `(input index, payload)` for every input that is a taproot script-path spend whose tapscript is a
/// PBIT envelope leaf, in input order (spec DRAFT 0.7 §7.1). `prevouts[i]` is the output spent by
/// input i (from `getblock` verbosity 3); an input without its prevout is not read. Any input whose
/// prevout is not witness v1 / 32 bytes (P2WSH, P2WPKH, ...) is never read: its witness arguments
/// can be malleated by third parties and could imitate the template.
pub fn extract_envelopes(tx: &Transaction, prevouts: &[TxOut]) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    for (idx, input) in tx.input.iter().enumerate() {
        let Some(prev) = prevouts.get(idx) else {
            continue;
        };
        if !is_p2tr(prev.script_pubkey.as_bytes()) {
            continue;
        }
        let w = &input.witness;
        if w.len() < 2 {
            continue; // key-path spend
        }
        let last = w.last().expect("len >= 2");
        if last.first() == Some(&ANNEX_TAG) {
            continue; // annex present: not read
        }
        if !is_tapscript_control_block(last) {
            continue;
        }
        let tapscript = w.second_to_last().expect("len >= 2");
        if let Some(p) = parse_envelope_leaf(tapscript) {
            out.push((idx as u32, p));
        }
    }
    out
}

/// BIP342 OP_SUCCESSx opcodes.
pub fn is_op_success(op: u8) -> bool {
    matches!(op, 80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153 | 187..=254)
}

fn push_canonical(out: &mut Vec<u8>, data: &[u8]) {
    let op = canonical_push_op(data.len()).expect("chunk length 1..=520");
    out.push(op);
    match op {
        OP_PUSHDATA1 => out.push(data.len() as u8),
        OP_PUSHDATA2 => out.extend_from_slice(&(data.len() as u16).to_le_bytes()),
        _ => {}
    }
    out.extend_from_slice(data);
}

/// `OP_FALSE OP_IF <"PBIT"> <0x00> <chunks...> OP_ENDIF` for `payload`.
pub fn envelope_bytes(payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::with_capacity(payload.len() + payload.len() / MAX_CHUNK * 3 + 16);
    s.push(OP_0);
    s.push(OP_IF);
    push_canonical(&mut s, ENVELOPE_TAG);
    push_canonical(&mut s, &[ENVELOPE_VERSION]);
    for chunk in payload.chunks(MAX_CHUNK) {
        push_canonical(&mut s, chunk);
    }
    s.push(OP_ENDIF);
    s
}

/// Checks that every non-push opcode of `script` is one the envelope leaf uses and none is an
/// OP_SUCCESSx; `false` also if the script does not tokenize.
pub fn leaf_is_safe(script: &[u8]) -> bool {
    match tokenize(script) {
        None => false,
        Some(toks) => toks.iter().all(|t| match *t {
            Tok::Push { .. } => true,
            Tok::Op(op) => !is_op_success(op) && matches!(op, OP_IF | OP_ENDIF | OP_CHECKSIG),
        }),
    }
}

/// Canonical leaf `<xonly> OP_CHECKSIG <envelope(payload)>`.
///
/// Panics only if the produced script would contain a byte outside a push that is not one of
/// OP_CHECKSIG/OP_IF/OP_ENDIF (cannot happen by construction; checked per spec §7.1 "Encoders").
pub fn envelope_leaf(xonly: &XOnlyPublicKey, payload: &[u8]) -> ScriptBuf {
    let mut s = Vec::with_capacity(34 + payload.len() + payload.len() / MAX_CHUNK * 3 + 16);
    s.push(0x20);
    s.extend_from_slice(&xonly.serialize());
    s.push(OP_CHECKSIG);
    s.extend_from_slice(&envelope_bytes(payload));
    assert!(
        leaf_is_safe(&s),
        "envelope leaf contains a non-push byte outside the allowed set"
    );
    ScriptBuf::from_bytes(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{absolute::LockTime, transaction::Version, OutPoint, Sequence, TxIn, Witness};

    const K: [u8; 32] = [0x11; 32];

    fn leaf_bytes(payload: &[u8]) -> Vec<u8> {
        let mut s = vec![0x20];
        s.extend_from_slice(&K);
        s.push(OP_CHECKSIG);
        s.extend(envelope_bytes(payload));
        s
    }

    fn tx_with_witnesses(ws: Vec<Vec<Vec<u8>>>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ws
                .into_iter()
                .map(|items| TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::from_slice(&items),
                })
                .collect(),
            output: vec![],
        }
    }

    #[test]
    fn op_success_table_matches_bip342() {
        let list: Vec<u8> = (0u8..=255).filter(|o| is_op_success(*o)).collect();
        let mut expect = vec![80u8, 98];
        expect.extend(126..=129);
        expect.extend(131..=134);
        expect.extend(137..=138);
        expect.extend(141..=142);
        expect.extend(149..=153);
        expect.extend(187..=254);
        assert_eq!(list, expect);
    }

    #[test]
    fn chunk_boundaries_round_trip() {
        for n in [
            0usize, 1, 2, 75, 76, 255, 256, 519, 520, 521, 1040, 1041, 50_000,
        ] {
            let p: Vec<u8> = (0..n).map(|i| (i * 13 + 5) as u8).collect();
            let l = leaf_bytes(&p);
            assert!(leaf_is_safe(&l));
            let expect = if n == 0 { None } else { Some(p) };
            assert_eq!(
                parse_envelope_leaf(&l),
                expect,
                "n={n} (zero chunks: no envelope)"
            );
        }
    }

    #[test]
    fn single_byte_values_use_pushbytes_1() {
        for b in [0x00u8, 0x01, 0x10, 0x81] {
            let l = leaf_bytes(&[b]);
            assert_eq!(&l[l.len() - 3..], &[0x01, b, OP_ENDIF]);
            assert_eq!(parse_envelope_leaf(&l), Some(vec![b]));
        }
    }

    /// Record sizes of spec DRAFT 0.12 §6.2.
    const TRANSFER: usize = 4_696;
    const MINT: usize = 4_768;

    /// `varint(n) ‖ varbytes(record)*` (spec §7.1) for `n` opaque records of `len` bytes.
    fn batch(n: usize, len: usize) -> Vec<u8> {
        use bitcoin::consensus::encode::{serialize, VarInt};
        let mut p = serialize(&VarInt(n as u64));
        for i in 0..n {
            p.extend(serialize(&VarInt(len as u64)));
            p.extend((0..len).map(|j| (i * 31 + j * 7 + j / 251) as u8));
        }
        p
    }

    #[test]
    fn a_4696_byte_record_is_nine_full_chunks_and_a_tail() {
        let p = batch(1, TRANSFER);
        assert_eq!(p.len(), 4_700);
        let l = leaf_bytes(&p);
        assert_eq!(l.len(), 4_772);
        let toks = tokenize(&l).unwrap();
        let chunks: Vec<(u8, usize)> = toks[6..toks.len() - 1]
            .iter()
            .map(|t| match t {
                Tok::Push { op, data } => (*op, data.len()),
                Tok::Op(op) => panic!("opcode {op:#x} between the chunks"),
            })
            .collect();
        let mut expect = vec![(OP_PUSHDATA2, MAX_CHUNK); 9];
        expect.push((20, 20));
        assert_eq!(chunks, expect);
        assert_eq!(parse_envelope_leaf(&l), Some(p));
    }

    #[test]
    fn batches_of_4696_byte_records_round_trip() {
        // 84 TRANSFER or 83 MINT records are the largest standard envelope, 840 fill a block
        for (n, len, leaf_len) in [
            (1usize, MINT, 4_845usize),
            (13, TRANSFER, 61_485),
            (14, TRANSFER, 66_212),
            (84, TRANSFER, 397_039),
            (85, TRANSFER, 401_765),
            (83, MINT, 398_324),
            (840, TRANSFER, 3_969_980),
        ] {
            let p = batch(n, len);
            let l = leaf_bytes(&p);
            assert_eq!(l.len(), leaf_len, "{n} records of {len} B");
            assert!(leaf_is_safe(&l));
            assert_eq!(parse_envelope_leaf(&l), Some(p), "{n} records of {len} B");
        }
    }

    #[test]
    fn a_damaged_large_leaf_is_no_envelope() {
        let p = batch(84, TRANSFER);
        let l = leaf_bytes(&p);
        let chunk_300 = 43 + 300 * 523;
        assert_eq!(l[chunk_300], OP_PUSHDATA2);
        let mut non_canonical = l.clone();
        non_canonical[chunk_300] = OP_PUSHDATA4;
        non_canonical.splice(chunk_300 + 3..chunk_300 + 3, [0, 0]);
        let mut opcode = l.clone();
        opcode.insert(chunk_300, 0x61);
        let mut trailing = l.clone();
        trailing.push(0x51);
        for (name, bad) in [
            ("OP_PUSHDATA4 for a 520-byte chunk", non_canonical),
            ("OP_NOP between two chunks", opcode),
            ("a byte after OP_ENDIF", trailing),
            ("truncated", l[..l.len() - 1].to_vec()),
            ("cut inside a chunk", l[..chunk_300 + 100].to_vec()),
        ] {
            assert_eq!(parse_envelope_leaf(&bad), None, "{name}");
        }
        assert_eq!(parse_envelope_leaf(&l), Some(p));
    }

    fn p2tr() -> TxOut {
        TxOut {
            value: bitcoin::Amount::from_sat(1000),
            script_pubkey: ScriptBuf::from_bytes([&[0x51u8, 0x20][..], &[7u8; 32]].concat()),
        }
    }
    fn p2wsh() -> TxOut {
        TxOut {
            value: bitcoin::Amount::from_sat(1000),
            script_pubkey: ScriptBuf::from_bytes([&[0x00u8, 0x20][..], &[7u8; 32]].concat()),
        }
    }

    #[test]
    fn witness_selection_rules() {
        let p = b"hello".to_vec();
        let l = leaf_bytes(&p);
        let cb = vec![0xc0u8; 33];
        let one = |items: Vec<Vec<u8>>, prev: TxOut| {
            extract_envelopes(&tx_with_witnesses(vec![items]), &[prev])
        };
        assert!(one(vec![vec![1u8; 64]], p2tr()).is_empty(), "key path");
        assert_eq!(
            one(vec![vec![1u8; 64], l.clone(), cb.clone()], p2tr()),
            vec![(0, p.clone())]
        );
        assert_eq!(
            one(vec![vec![1u8; 64], l.clone(), vec![0xc1u8; 65]], p2tr()),
            vec![(0, p.clone())],
            "parity bit, depth 1"
        );
        assert!(
            one(
                vec![vec![1u8; 64], l.clone(), cb.clone(), vec![ANNEX_TAG, 1, 2]],
                p2tr()
            )
            .is_empty(),
            "annex"
        );
        assert!(
            one(vec![vec![1u8; 64], l.clone()], p2tr()).is_empty(),
            "no control block"
        );
        assert!(
            one(vec![vec![1u8; 64], l.clone(), vec![0xc2u8; 33]], p2tr()).is_empty(),
            "leaf version 0xc2"
        );
        assert!(
            one(vec![vec![1u8; 64], l.clone(), vec![0xc0u8; 34]], p2tr()).is_empty(),
            "control block length"
        );
        assert!(
            one(
                vec![vec![1u8; 64], l.clone(), vec![0xc0u8; 33 + 32 * 129]],
                p2tr()
            )
            .is_empty(),
            "depth 129"
        );
        // P2WSH input whose malleable argument (second-to-last) imitates the template: never read
        assert!(
            one(vec![vec![1u8; 64], l.clone(), cb.clone()], p2wsh()).is_empty(),
            "P2WSH"
        );
        // missing prevout: not read
        assert!(extract_envelopes(
            &tx_with_witnesses(vec![vec![vec![1u8; 64], l.clone(), cb.clone()]]),
            &[]
        )
        .is_empty());
        let (a, c) = (b"a".to_vec(), b"ccc".to_vec());
        let t = tx_with_witnesses(vec![
            vec![vec![1u8; 64]],
            vec![vec![1u8; 64], leaf_bytes(&a), cb.clone()],
            vec![vec![1u8; 64], leaf_bytes(&c), cb.clone()],
            vec![vec![1u8; 64], leaf_bytes(&c), cb.clone()],
        ]);
        assert_eq!(
            extract_envelopes(&t, &[p2tr(), p2tr(), p2tr(), p2wsh()]),
            vec![(1, a), (2, c)]
        );
    }

    #[test]
    fn independent_python_vectors() {
        use bitcoin::hashes::{sha256, Hash};
        use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
        use bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder};
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../transport/vectors/envelope_v0.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).unwrap();
        let secp = Secp256k1::new();
        let sk =
            SecretKey::from_slice(&hex::decode(v["signing_secret_key"].as_str().unwrap()).unwrap())
                .unwrap();
        let (xonly, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
        assert_eq!(
            hex::encode(xonly.serialize()),
            v["signing_xonly"].as_str().unwrap()
        );
        for lv in v["leaf_vectors"].as_array().unwrap() {
            let n = lv["payload_len"].as_u64().unwrap() as usize;
            let p: Vec<u8> = (0..n).map(|i| ((7 * i + n) % 256) as u8).collect();
            let leaf = envelope_leaf(&xonly, &p);
            assert_eq!(leaf.len() as u64, lv["leaf_len"].as_u64().unwrap(), "n={n}");
            assert_eq!(
                sha256::Hash::hash(leaf.as_bytes()).to_string(),
                lv["leaf_sha256"].as_str().unwrap(),
                "n={n}"
            );
            let lh = TapLeafHash::from_script(&leaf, LeafVersion::TapScript);
            assert_eq!(
                hex::encode(lh.to_byte_array()),
                lv["tapleaf_hash"].as_str().unwrap(),
                "n={n}"
            );
            let info = TaprootBuilder::new()
                .add_leaf(0, leaf.clone())
                .unwrap()
                .finalize(&secp, xonly)
                .unwrap();
            assert_eq!(
                hex::encode(info.output_key().to_x_only_public_key().serialize()),
                lv["output_key"].as_str().unwrap()
            );
            let cb = info
                .control_block(&(leaf.clone(), LeafVersion::TapScript))
                .unwrap();
            assert_eq!(
                hex::encode(cb.serialize()),
                lv["control_block"].as_str().unwrap()
            );
            let addr = bitcoin::Address::p2tr_tweaked(info.output_key(), bitcoin::Network::Regtest);
            assert_eq!(addr.to_string(), lv["address_regtest"].as_str().unwrap());
            assert_eq!(parse_envelope_leaf(leaf.as_bytes()), Some(p));
        }
        for iv in v["input_vectors"].as_array().unwrap() {
            let wit: Vec<Vec<u8>> = iv["witness_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
                .collect();
            let prev = TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: ScriptBuf::from_bytes(
                    hex::decode(iv["prevout_spk_hex"].as_str().unwrap()).unwrap(),
                ),
            };
            let got = extract_envelopes(&tx_with_witnesses(vec![wit]), &[prev]);
            let expect: Vec<(u32, Vec<u8>)> = iv["expected_payload_hex"]
                .as_str()
                .map(|x| vec![(0, hex::decode(x).unwrap())])
                .unwrap_or_default();
            assert_eq!(got, expect, "{}", iv["name"]);
        }
        for dv in v["decoder_vectors"].as_array().unwrap() {
            let s = hex::decode(dv["tapscript_hex"].as_str().unwrap()).unwrap();
            let expect = dv["expected_payload_hex"]
                .as_str()
                .map(|x| hex::decode(x).unwrap());
            assert_eq!(parse_envelope_leaf(&s), expect, "{}", dv["name"]);
        }
    }
}
