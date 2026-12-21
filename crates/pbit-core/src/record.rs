//! Record byte format, payload framing, message M and ext_hash (spec §6, §7.1 payload). Owner: B.
use crate::encryption::CT_LEN;
use crate::field::{fr_from_le_canonical, fr_from_sha256_be_253, fr_from_u64, fr_to_le};
use crate::{CoreError, Fr};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Transfer = 1,
    Mint = 2,
    Burn = 3,
}

/// Length of the Halo 2 proof transcript of R_transfer v0.1 (spec §5, §6.2).
pub const PROOF_LEN: usize = 4224;
pub const EXPIRY_NONE: u32 = u32::MAX;

/// Only accepted record version (spec §6.2). 0x00 was the Groth16 layout; such records are unknown.
pub const RECORD_VERSION: u8 = 0x01;
/// Offset of the kind tail (spec §6.2): everything before it has a fixed layout.
pub const FIXED_LEN: usize = 4695;
/// Offset of the issuer signature in a MINT record; `record[0..MINT_SIG_OFFSET]` is signed (spec §6.5).
pub const MINT_SIG_OFFSET: usize = 4703;
pub const MAX_MEMO: usize = 512;
pub const MAX_DEST: usize = 80;

const OFF_NF: usize = 11;
const OFF_EPK: usize = 171;
const OFF_PROOF: usize = 471;

impl TryFrom<u8> for Kind {
    type Error = CoreError;
    fn try_from(b: u8) -> Result<Self, CoreError> {
        match b {
            1 => Ok(Kind::Transfer),
            2 => Ok(Kind::Mint),
            3 => Ok(Kind::Burn),
            _ => Err(CoreError::Unsupported),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub record_version: u8,
    pub kind: Kind,
    pub vk_index: u8,
    pub anchor_height: u32,
    pub expiry_height: u32,
    pub nf: [Fr; 2],
    pub cm: [Fr; 3],
    pub epk: [u8; 33],
    pub ct: [[u8; crate::encryption::CT_LEN]; 3],
    pub proof: [u8; PROOF_LEN],
    pub v_pub_in: u64,
    pub v_pub_out: u64,
    pub issuer_sig: Option<[u8; 64]>,
    pub dest: Vec<u8>,
    pub memo: Vec<u8>,
}

// ------------------------------------------------------------------ varint (Bitcoin CompactSize)

/// Minimal CompactSize encoding.
pub fn write_varint(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// Strict reader over a byte slice: every read is bounds-checked, varints must be minimal.
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .p
            .checked_add(n)
            .ok_or(CoreError::Malformed("length overflow"))?;
        if end > self.b.len() {
            return Err(CoreError::Malformed("truncated"));
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], CoreError> {
        Ok(self.take(N)?.try_into().expect("exact length"))
    }
    fn u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, CoreError> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, CoreError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn varint(&mut self) -> Result<u64, CoreError> {
        let first = self.u8()?;
        let (v, min) = match first {
            0xfd => (u16::from_le_bytes(self.arr()?) as u64, 0xfd),
            0xfe => (u32::from_le_bytes(self.arr()?) as u64, 0x1_0000),
            0xff => (self.u64()?, 0x1_0000_0000),
            b => return Ok(b as u64),
        };
        if v < min {
            return Err(CoreError::Malformed("non-minimal varint"));
        }
        Ok(v)
    }
    fn varbytes(&mut self, max: usize) -> Result<&'a [u8], CoreError> {
        let n = self.varint()?;
        if n > max as u64 {
            return Err(CoreError::Malformed("varbytes too long"));
        }
        self.take(n as usize)
    }
    fn fr(&mut self) -> Result<Fr, CoreError> {
        fr_from_le_canonical(&self.arr()?)
    }
    fn done(&self) -> bool {
        self.p == self.b.len()
    }
}

fn write_varbytes(out: &mut Vec<u8>, b: &[u8]) {
    write_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn check_epk(epk: &[u8; 33]) -> Result<(), CoreError> {
    bitcoin::secp256k1::PublicKey::from_slice(epk)
        .map(|_| ())
        .map_err(|_| CoreError::InvalidPoint)
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + 80);
        out.push(self.record_version);
        out.push(self.kind as u8);
        out.push(self.vk_index);
        out.extend_from_slice(&self.anchor_height.to_le_bytes());
        out.extend_from_slice(&self.expiry_height.to_le_bytes());
        for x in self.nf.iter().chain(self.cm.iter()) {
            out.extend_from_slice(&fr_to_le(x));
        }
        out.extend_from_slice(&self.epk);
        for c in &self.ct {
            out.extend_from_slice(c);
        }
        out.extend_from_slice(&self.proof);
        debug_assert_eq!(out.len(), FIXED_LEN);
        match self.kind {
            Kind::Transfer => {}
            Kind::Mint => {
                out.extend_from_slice(&self.v_pub_in.to_le_bytes());
                out.extend_from_slice(&self.issuer_sig.unwrap_or([0u8; 64]));
            }
            Kind::Burn => {
                out.extend_from_slice(&self.v_pub_out.to_le_bytes());
                write_varbytes(&mut out, &self.dest);
            }
        }
        write_varbytes(&mut out, &self.memo);
        out
    }

    /// Strict decoding (V1, V2): known version and kind, exact lengths, canonical field elements,
    /// minimal varints, `epk` a valid secp256k1 point. The proof is opaque here: its points and scalars
    /// are checked by the verifier (V7). Checks that need the manifest (known `vk_index`) are the ledger's.
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut r = Reader::new(bytes);
        let record_version = r.u8()?;
        if record_version != RECORD_VERSION {
            return Err(CoreError::Unsupported);
        }
        let kind = Kind::try_from(r.u8()?)?;
        let vk_index = r.u8()?;
        let anchor_height = r.u32()?;
        let expiry_height = r.u32()?;
        debug_assert_eq!(r.p, OFF_NF);
        let nf = [r.fr()?, r.fr()?];
        let cm = [r.fr()?, r.fr()?, r.fr()?];
        debug_assert_eq!(r.p, OFF_EPK);
        let epk: [u8; 33] = r.arr()?;
        let ct = [r.arr::<CT_LEN>()?, r.arr::<CT_LEN>()?, r.arr::<CT_LEN>()?];
        debug_assert_eq!(r.p, OFF_PROOF);
        let proof: [u8; PROOF_LEN] = r.arr()?;
        debug_assert_eq!(r.p, FIXED_LEN);
        let (mut v_pub_in, mut v_pub_out, mut issuer_sig, mut dest) =
            (0u64, 0u64, None, Vec::new());
        match kind {
            Kind::Transfer => {}
            Kind::Mint => {
                v_pub_in = r.u64()?;
                issuer_sig = Some(r.arr::<64>()?);
            }
            Kind::Burn => {
                v_pub_out = r.u64()?;
                dest = r.varbytes(MAX_DEST)?.to_vec();
            }
        }
        let memo = r.varbytes(MAX_MEMO)?.to_vec();
        if !r.done() {
            return Err(CoreError::Malformed("trailing bytes"));
        }
        check_epk(&epk)?;
        Ok(Record {
            record_version,
            kind,
            vk_index,
            anchor_height,
            expiry_height,
            nf,
            cm,
            epk,
            ct,
            proof,
            v_pub_in,
            v_pub_out,
            issuer_sig,
            dest,
            memo,
        })
    }

    /// Message M (spec §6.3).
    pub fn message_m(
        &self,
        magic: &[u8; 4],
        vk_id: &[u8; 32],
        anchor_block_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut m = Vec::with_capacity(
            4 + 2 + 32 + 4 + 32 + 4 + 33 + 3 * CT_LEN + 16 + self.dest.len() + self.memo.len(),
        );
        m.extend_from_slice(magic);
        m.push(self.record_version);
        m.push(self.kind as u8);
        m.extend_from_slice(vk_id);
        m.extend_from_slice(&self.anchor_height.to_le_bytes());
        m.extend_from_slice(anchor_block_hash);
        m.extend_from_slice(&self.expiry_height.to_le_bytes());
        m.extend_from_slice(&self.epk);
        for c in &self.ct {
            m.extend_from_slice(c);
        }
        match self.kind {
            Kind::Transfer => {}
            Kind::Mint => m.extend_from_slice(&self.v_pub_in.to_le_bytes()),
            Kind::Burn => {
                m.extend_from_slice(&self.v_pub_out.to_le_bytes());
                write_varbytes(&mut m, &self.dest);
            }
        }
        write_varbytes(&mut m, &self.memo);
        m
    }

    /// ext_hash = int_BE(SHA256(DOMAIN_EXT || M)) mod 2^253.
    pub fn ext_hash(&self, magic: &[u8; 4], vk_id: &[u8; 32], anchor_block_hash: &[u8; 32]) -> Fr {
        let mut h = Sha256::new();
        h.update(crate::DOMAIN_EXT);
        h.update(self.message_m(magic, vk_id, anchor_block_hash));
        fr_from_sha256_be_253(&h.finalize().into())
    }

    /// Public inputs in circuit order (spec §5): anchor, nf0, nf1, cm0, cm1, cm2, v_pub_in, v_pub_out, asset_pub, ext_hash.
    /// `asset` is the deployment asset; `asset_pub` is 0 for TRANSFER and `asset` for MINT and BURN (spec §6.1).
    pub fn public_inputs(&self, anchor: Fr, asset: Fr, ext_hash: Fr) -> [Fr; 10] {
        let asset_pub = match self.kind {
            Kind::Transfer => Fr::from(0u64),
            Kind::Mint | Kind::Burn => asset,
        };
        [
            anchor,
            self.nf[0],
            self.nf[1],
            self.cm[0],
            self.cm[1],
            self.cm[2],
            fr_from_u64(self.v_pub_in),
            fr_from_u64(self.v_pub_out),
            asset_pub,
            ext_hash,
        ]
    }

    /// SHA256(DOMAIN_MINT || record[0..4703]) for MINT (spec §6.5). Defined only for MINT records: for other
    /// kinds the signed prefix does not exist and the hash covers the whole encoding (never used by the ledger).
    pub fn mint_sighash(&self) -> [u8; 32] {
        let enc = self.encode();
        let end = MINT_SIG_OFFSET.min(enc.len());
        let mut h = Sha256::new();
        h.update(crate::DOMAIN_MINT);
        h.update(&enc[..end]);
        h.finalize().into()
    }
}

/// Payload framing (spec §7.1): varint(n) || varbytes(record)*.
pub fn encode_payload(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    write_varint(&mut out, records.len() as u64);
    for r in records {
        write_varbytes(&mut out, r);
    }
    out
}

/// Strict framing decode: minimal varints, every length in bounds, no trailing bytes. Records are not
/// decoded here; each record is validated individually by the ledger (a bad record must not void others).
pub fn decode_payload(payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
    let mut r = Reader::new(payload);
    let n = r.varint()?;
    // every record needs at least one length byte: cheap bound against huge counts
    if n > payload.len() as u64 {
        return Err(CoreError::Malformed("record count exceeds payload"));
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        out.push(r.varbytes(usize::MAX)?.to_vec());
    }
    if !r.done() {
        return Err(CoreError::Malformed("trailing bytes"));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::field::FR_MODULUS_LE;
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    use serde_json::{json, Value};

    /// Proof-shaped filler. The record layer never interprets these bytes (V7 does).
    pub fn filler_proof() -> [u8; PROOF_LEN] {
        std::array::from_fn(|i| (i % 251) as u8)
    }

    pub fn secp_g() -> [u8; 33] {
        let s = Secp256k1::new();
        let sk = SecretKey::from_slice(&[1u8; 32]).unwrap();
        bitcoin::secp256k1::PublicKey::from_secret_key(&s, &sk).serialize()
    }

    pub fn sample(kind: Kind) -> Record {
        Record {
            record_version: RECORD_VERSION,
            kind,
            vk_index: 0,
            anchor_height: 100,
            expiry_height: EXPIRY_NONE,
            nf: [fr_from_u64(11), fr_from_u64(12)],
            cm: [fr_from_u64(21), fr_from_u64(22), fr_from_u64(23)],
            epk: secp_g(),
            ct: [[0xa0; CT_LEN], [0xa1; CT_LEN], [0xa2; CT_LEN]],
            proof: filler_proof(),
            v_pub_in: if kind == Kind::Mint { 100 } else { 0 },
            v_pub_out: if kind == Kind::Burn { 25 } else { 0 },
            issuer_sig: if kind == Kind::Mint {
                Some([0x55; 64])
            } else {
                None
            },
            dest: if kind == Kind::Burn {
                vec![0x00, 0x14, 0x77]
            } else {
                vec![]
            },
            memo: vec![],
        }
    }

    fn add_modulus(bytes: &mut [u8]) {
        let mut carry = 0u16;
        for (b, m) in bytes.iter_mut().zip(FR_MODULUS_LE) {
            let s = *b as u16 + m as u16 + carry;
            *b = s as u8;
            carry = s >> 8;
        }
        assert_eq!(carry, 0);
    }

    #[test]
    fn sizes_and_offsets_match_spec() {
        assert_eq!(sample(Kind::Transfer).encode().len(), 4696);
        assert_eq!(sample(Kind::Mint).encode().len(), 4768);
        assert_eq!(sample(Kind::Burn).encode().len(), 4695 + 8 + 1 + 3 + 1);
        assert_eq!(OFF_PROOF + PROOF_LEN, FIXED_LEN);
        assert_eq!(MINT_SIG_OFFSET, FIXED_LEN + 8);
        let enc = sample(Kind::Mint).encode();
        assert_eq!(enc[0], 0x01);
        assert_eq!(&enc[OFF_PROOF..FIXED_LEN], &filler_proof()[..]);
        assert_eq!(&enc[FIXED_LEN..MINT_SIG_OFFSET], &100u64.to_le_bytes());
        assert_eq!(&enc[MINT_SIG_OFFSET..MINT_SIG_OFFSET + 64], &[0x55; 64]);
    }

    #[test]
    fn roundtrip_all_kinds() {
        for k in [Kind::Transfer, Kind::Mint, Kind::Burn] {
            let r = sample(k);
            assert_eq!(Record::decode(&r.encode()).unwrap(), r);
        }
    }

    #[test]
    fn rejects() {
        let enc = sample(Kind::Transfer).encode();
        assert_eq!(
            Record::decode(&enc[..enc.len() - 1]),
            Err(CoreError::Malformed("truncated"))
        );
        assert_eq!(Record::decode(&[]), Err(CoreError::Malformed("truncated")));
        let mut t = enc.clone();
        t.push(0);
        assert_eq!(
            Record::decode(&t),
            Err(CoreError::Malformed("trailing bytes"))
        );
        let mut t = enc.clone();
        t[1] = 9;
        assert_eq!(Record::decode(&t), Err(CoreError::Unsupported));
        // nf_0 + p: same value, non-canonical encoding
        let mut t = enc.clone();
        add_modulus(&mut t[OFF_NF..OFF_NF + 32]);
        assert_eq!(Record::decode(&t), Err(CoreError::NonCanonical));
        // non-minimal memo varint: 0xfd 0x00 0x00 instead of 0x00
        let mut t = enc[..enc.len() - 1].to_vec();
        t.extend_from_slice(&[0xfd, 0x00, 0x00]);
        assert_eq!(
            Record::decode(&t),
            Err(CoreError::Malformed("non-minimal varint"))
        );
        // epk with an uncompressed-point prefix
        let mut t = enc.clone();
        t[OFF_EPK] = 0x04;
        assert_eq!(Record::decode(&t), Err(CoreError::InvalidPoint));
        // memo too long
        let mut r = sample(Kind::Transfer);
        r.memo = vec![0; MAX_MEMO + 1];
        assert_eq!(
            Record::decode(&r.encode()),
            Err(CoreError::Malformed("varbytes too long"))
        );
        // burn dest too long
        let mut r = sample(Kind::Burn);
        r.dest = vec![0; MAX_DEST + 1];
        assert_eq!(
            Record::decode(&r.encode()),
            Err(CoreError::Malformed("varbytes too long"))
        );
    }

    /// Spec §6.2 (Δ12): only record_version 0x01 exists. The Groth16 layout (0x00) is unknown, both
    /// with its own length (664 bytes for a TRANSFER) and with the new one.
    #[test]
    fn other_record_versions_are_unknown() {
        let enc = sample(Kind::Transfer).encode();
        for v in [0x00u8, 0x02, 0xff] {
            let mut t = enc.clone();
            t[0] = v;
            assert_eq!(Record::decode(&t), Err(CoreError::Unsupported), "{v:#04x}");
        }
        let groth16_layout = groth16_layout_transfer();
        assert_eq!(groth16_layout.len(), 664);
        assert_eq!(Record::decode(&groth16_layout), Err(CoreError::Unsupported));
    }

    /// A TRANSFER in the record_version 0x00 layout: the same fields with a 192-byte proof.
    fn groth16_layout_transfer() -> Vec<u8> {
        let enc = vector_base(Kind::Transfer).encode();
        let mut old = enc[..OFF_PROOF].to_vec();
        old[0] = 0x00;
        old.extend_from_slice(&[0x77; 192]);
        old.push(0x00);
        old
    }

    /// The proof field is opaque to the record decoder (V2, Δ12): any 4,224 bytes decode.
    #[test]
    fn proof_bytes_are_not_interpreted() {
        for fill in [0x00u8, 0xff] {
            let mut r = sample(Kind::Transfer);
            r.proof = [fill; PROOF_LEN];
            assert_eq!(Record::decode(&r.encode()).unwrap(), r);
        }
    }

    #[test]
    fn message_m_layout() {
        let r = sample(Kind::Burn);
        let m = r.message_m(&crate::MAGIC_REGTEST, &[7u8; 32], &[9u8; 32]);
        assert_eq!(
            m.len(),
            4 + 1 + 1 + 32 + 4 + 32 + 4 + 33 + 3 * CT_LEN + 8 + 1 + 3 + 1
        );
        assert_eq!(&m[0..4], &crate::MAGIC_REGTEST);
        assert_eq!(m[4], RECORD_VERSION);
        // every byte of M changes ext_hash
        let e0 = r.ext_hash(&crate::MAGIC_REGTEST, &[7u8; 32], &[9u8; 32]);
        let mut r2 = r.clone();
        r2.ct[2][88] ^= 1;
        assert_ne!(
            e0,
            r2.ext_hash(&crate::MAGIC_REGTEST, &[7u8; 32], &[9u8; 32])
        );
        assert_ne!(
            e0,
            r.ext_hash(&crate::MAGIC_REGTEST, &[7u8; 32], &[8u8; 32])
        );
        // fields outside M (nf, cm, proof, vk_index, issuer_sig) do not change ext_hash
        let mut r3 = r.clone();
        r3.vk_index = 3;
        r3.nf[0] = fr_from_u64(99);
        r3.proof = [0; PROOF_LEN];
        assert_eq!(
            e0,
            r3.ext_hash(&crate::MAGIC_REGTEST, &[7u8; 32], &[9u8; 32])
        );
    }

    #[test]
    fn mint_sighash_covers_the_prefix_before_the_signature() {
        let mut r = sample(Kind::Mint);
        let h0 = r.mint_sighash();
        let enc = r.encode();
        let mut h = Sha256::new();
        h.update(b"PBIT/v0/mint");
        h.update(&enc[..4703]);
        assert_eq!(h0, <[u8; 32]>::from(h.finalize()));
        r.issuer_sig = Some([0x66; 64]);
        r.memo = vec![1, 2, 3];
        assert_eq!(h0, r.mint_sighash());
        r.v_pub_in += 1;
        assert_ne!(h0, r.mint_sighash());
        let mut r = sample(Kind::Mint);
        r.proof[PROOF_LEN - 1] ^= 1;
        assert_ne!(h0, r.mint_sighash(), "the proof is signed");
    }

    #[test]
    fn payload_framing() {
        let a = sample(Kind::Transfer).encode();
        let b = sample(Kind::Mint).encode();
        let p = encode_payload(&[a.clone(), b.clone()]);
        assert_eq!(decode_payload(&p).unwrap(), vec![a.clone(), b]);
        assert_eq!(p[0], 2);
        assert_eq!(&p[1..4], &[0xfd, 0x58, 0x12]); // 4696 = 0x1258
        assert!(decode_payload(&p[..p.len() - 1]).is_err());
        let mut t = p.clone();
        t.push(0);
        assert_eq!(
            decode_payload(&t),
            Err(CoreError::Malformed("trailing bytes"))
        );
        assert_eq!(
            decode_payload(&[0xfd, 0x01, 0x00]),
            Err(CoreError::Malformed("non-minimal varint"))
        );
        assert_eq!(decode_payload(&[0x00]).unwrap(), Vec::<Vec<u8>>::new());
    }

    // ------------------------------------------------------------ canonical vectors (vectors/records)

    const VK_ID: [u8; 32] = [0xab; 32];
    const ANCHOR_HASH: [u8; 32] = [0xcd; 32];
    const ISSUER_SK: [u8; 32] = [0x42; 32];
    const EPK_SK: [u8; 32] = [0x09; 32];

    fn issuer() -> Keypair {
        Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&ISSUER_SK).unwrap(),
        )
    }

    /// Base record of the vectors. All keys are public test constants.
    fn vector_base(kind: Kind) -> Record {
        let secp = Secp256k1::new();
        let mut r = Record {
            record_version: RECORD_VERSION,
            kind,
            vk_index: 0,
            anchor_height: 1000,
            expiry_height: EXPIRY_NONE,
            nf: [fr_from_u64(11), fr_from_u64(12)],
            cm: [fr_from_u64(21), fr_from_u64(22), fr_from_u64(23)],
            epk: Keypair::from_secret_key(&secp, &SecretKey::from_slice(&EPK_SK).unwrap())
                .public_key()
                .serialize(),
            ct: [[0xa0; CT_LEN], [0xa1; CT_LEN], [0xa2; CT_LEN]],
            proof: filler_proof(),
            v_pub_in: 0,
            v_pub_out: 0,
            issuer_sig: None,
            dest: vec![],
            memo: vec![],
        };
        match kind {
            Kind::Transfer => {}
            Kind::Mint => {
                r.v_pub_in = 100;
                let sig = secp
                    .sign_schnorr_no_aux_rand(&Message::from_digest(r.mint_sighash()), &issuer());
                r.issuer_sig = Some(*sig.as_ref());
            }
            Kind::Burn => {
                r.v_pub_out = 25;
                r.dest = hex::decode("0014000102030405060708090a0b0c0d0e0f10111213").unwrap();
            }
        }
        r
    }

    fn valid_vector(name: &str, kind: Kind) -> (String, Value) {
        let r = vector_base(kind);
        let enc = r.encode();
        assert_eq!(Record::decode(&enc).unwrap(), r);
        let m = r.message_m(&crate::MAGIC_REGTEST, &VK_ID, &ANCHOR_HASH);
        let ext = r.ext_hash(&crate::MAGIC_REGTEST, &VK_ID, &ANCHOR_HASH);
        let mut v = json!({
            "description": format!("valid {name} record (record_version 0x01); the proof field is filler: byte i = i mod 251, not a Halo 2 proof"),
            "record_hex": hex::encode(&enc),
            "length": enc.len(),
            "expect": "ok",
            "fields": {
                "kind": kind as u8, "vk_index": r.vk_index, "anchor_height": r.anchor_height, "expiry_height": r.expiry_height,
                "nf_le": r.nf.iter().map(|x| hex::encode(fr_to_le(x))).collect::<Vec<_>>(),
                "cm_le": r.cm.iter().map(|x| hex::encode(fr_to_le(x))).collect::<Vec<_>>(),
                "epk": hex::encode(r.epk), "v_pub_in": r.v_pub_in, "v_pub_out": r.v_pub_out,
                "dest": hex::encode(&r.dest), "memo": hex::encode(&r.memo),
            },
            "m_inputs": {"magic": hex::encode(crate::MAGIC_REGTEST), "vk_id": hex::encode(VK_ID), "anchor_block_hash_internal": hex::encode(ANCHOR_HASH)},
            "m_hex": hex::encode(&m),
            "ext_hash_le": hex::encode(fr_to_le(&ext)),
        });
        if kind == Kind::Mint {
            v["mint_sighash"] = json!(hex::encode(r.mint_sighash()));
            v["mint_signed_prefix_length"] = json!(MINT_SIG_OFFSET);
            v["issuer_xonly"] = json!(hex::encode(issuer().x_only_public_key().0.serialize()));
        }
        (format!("{name}.json"), v)
    }

    fn negative_vector(name: &str, desc: &str, bytes: Vec<u8>, err: CoreError) -> (String, Value) {
        let msg = err.to_string();
        assert_eq!(Record::decode(&bytes), Err(err), "{name}");
        (
            format!("neg_{name}.json"),
            json!({"description": desc, "record_hex": hex::encode(&bytes), "expect": "error", "error": msg}),
        )
    }

    fn vector_files() -> Vec<(String, Value)> {
        let mut files = vec![
            valid_vector("transfer", Kind::Transfer),
            valid_vector("mint", Kind::Mint),
            valid_vector("burn", Kind::Burn),
        ];
        let t = vector_base(Kind::Transfer).encode();
        files.push(negative_vector(
            "truncated",
            "TRANSFER record missing its last byte (memo length)",
            t[..t.len() - 1].to_vec(),
            CoreError::Malformed("truncated"),
        ));
        let mut nf = t.clone();
        add_modulus(&mut nf[OFF_NF..OFF_NF + 32]);
        files.push(negative_vector(
            "nf0_plus_p",
            "nf_0 encoded as 11 + p (same value mod p, non-canonical)",
            nf,
            CoreError::NonCanonical,
        ));
        let mut vi = t[..t.len() - 1].to_vec();
        vi.extend_from_slice(&[0xfd, 0x00, 0x00]);
        files.push(negative_vector(
            "varint_nonminimal",
            "memo length 0 encoded as 0xfd 0x0000",
            vi,
            CoreError::Malformed("non-minimal varint"),
        ));
        let mut uk = t.clone();
        uk[1] = 0x04;
        files.push(negative_vector(
            "unknown_kind",
            "kind = 0x04",
            uk,
            CoreError::Unsupported,
        ));
        let mut uv = t.clone();
        uv[0] = 0x02;
        files.push(negative_vector(
            "unknown_version",
            "record_version = 0x02",
            uv,
            CoreError::Unsupported,
        ));
        let mut v0 = t.clone();
        v0[0] = 0x00;
        files.push(negative_vector(
            "version_00",
            "record_version = 0x00 (the Groth16 layout of earlier drafts) with the 4,696-byte length",
            v0,
            CoreError::Unsupported,
        ));
        files.push(negative_vector(
            "version_00_groth16_layout",
            "a 664-byte TRANSFER in the record_version 0x00 layout (192-byte proof)",
            groth16_layout_transfer(),
            CoreError::Unsupported,
        ));
        let mut tr = t.clone();
        tr.push(0x00);
        files.push(negative_vector(
            "trailing_byte",
            "TRANSFER record with one extra byte",
            tr,
            CoreError::Malformed("trailing bytes"),
        ));
        let mut ep = t.clone();
        ep[OFF_EPK] = 0x04;
        files.push(negative_vector(
            "epk_bad_prefix",
            "epk with prefix 0x04 (not a compressed point)",
            ep,
            CoreError::InvalidPoint,
        ));
        let mut mm = vector_base(Kind::Transfer);
        mm.memo = vec![0; 513];
        files.push(negative_vector(
            "memo_too_long",
            "memo of 513 bytes",
            mm.encode(),
            CoreError::Malformed("varbytes too long"),
        ));

        let m = crate::manifest::Manifest {
            activation_height: 1000,
            anchor_window: 2016,
            asset: crate::manifest::AssetInfo {
                decimals: 0,
                issuer_xonly: hex::encode(issuer().x_only_public_key().0.serialize()),
                name: "PBIT-TEST".into(),
                supply_cap: 21_000_000,
            },
            min_carrier_feerate: 1,
            network: "regtest".into(),
            poseidon_params_inscription: format!("{}i0", "c1".repeat(32)),
            poseidon_params_sha256: hex::encode(Sha256::digest(
                crate::poseidon::export_params_json(),
            )),
            protocol: "PBIT".into(),
            source_inscription: format!("{}i0", "c3".repeat(32)),
            source_sha256: "00".repeat(32),
            spec_inscription: format!("{}i0", "c2".repeat(32)),
            spec_sha256: "00".repeat(32),
            version: 0,
            vks: vec![crate::manifest::VkEntry {
                index: 0,
                system: crate::manifest::SYSTEM_V0.into(),
                vk_inscription: format!("{}i0", "ef".repeat(32)),
                vk_sha256: hex::encode(VK_ID),
            }],
        };
        let mj = m.canonical_json();
        assert_eq!(
            crate::manifest::Manifest::from_canonical_json(&mj).unwrap(),
            m
        );
        files.push(("manifest_example.json".into(), json!({
            "description": "canonical manifest JSON (spec 0.13 §9: sorted keys, source_inscription and source_sha256, exactly one vks entry); sha256 is over the UTF-8 bytes of manifest_canonical; poseidon_params_sha256 is the SHA256 of params/poseidon-pallas-p128pow5t3-v0.json, the other hex pins and the inscription ids are placeholders",
            "manifest_canonical": mj, "sha256": hex::encode(Sha256::digest(mj.as_bytes())),
        })));
        let p = encode_payload(&[
            vector_base(Kind::Transfer).encode(),
            vector_base(Kind::Mint).encode(),
        ]);
        files.push((
            "payload_two_records.json".into(),
            json!({
                "description": "payload framing: varint(2) || varbytes(TRANSFER) || varbytes(MINT)",
                "payload_hex": hex::encode(&p), "records": 2,
            }),
        ));
        files
    }

    /// The files of vectors/records are exactly these vectors, and nothing else is in the directory.
    /// PBIT_WRITE_VECTORS=1 rewrites them. Deterministic: the keys are public test constants.
    #[test]
    fn canonical_vectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/records");
        let files = vector_files();
        let write = std::env::var("PBIT_WRITE_VECTORS").is_ok();
        if write {
            std::fs::create_dir_all(&dir).unwrap();
        }
        for (name, v) in &files {
            let text = serde_json::to_string_pretty(v).unwrap() + "\n";
            if write {
                std::fs::write(dir.join(name), &text).unwrap();
            }
            let on_disk = std::fs::read_to_string(dir.join(name)).unwrap_or_else(|_| {
                panic!("vectors/records/{name} missing (run with PBIT_WRITE_VECTORS=1)")
            });
            assert_eq!(on_disk, text, "vectors/records/{name}");
        }
        let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        on_disk.sort();
        let mut expected: Vec<String> = files.into_iter().map(|(n, _)| n).collect();
        expected.sort();
        assert_eq!(
            on_disk, expected,
            "stale or missing files in vectors/records"
        );
    }
}
