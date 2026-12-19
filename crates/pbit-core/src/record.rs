//! Record byte format, payload framing, message M and ext_hash (spec §6, §7.1 payload). Owner: B.
use crate::encryption::CT_LEN;
use crate::field::{fr_from_le_canonical, fr_from_sha256_be_253, fr_from_u64, fr_to_le};
use crate::{CoreError, Fr};
use ark_serialize::CanonicalDeserialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Transfer = 1,
    Mint = 2,
    Burn = 3,
}

pub const PROOF_LEN: usize = 192;
pub const EXPIRY_NONE: u32 = u32::MAX;

/// Only record version defined by spec §6.2.
pub const RECORD_VERSION: u8 = 0x00;
/// Offset of the kind tail (spec §6.2): everything before it has a fixed layout.
pub const FIXED_LEN: usize = 663;
/// Offset of the issuer signature in a MINT record; `record[0..MINT_SIG_OFFSET]` is signed (spec §6.5).
pub const MINT_SIG_OFFSET: usize = 671;
pub const MAX_MEMO: usize = 512;
pub const MAX_DEST: usize = 80;

const OFF_NF: usize = 11;
const OFF_EPK: usize = 171;
#[cfg(test)]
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

/// V2 check of the Groth16 proof bytes: arkworks compressed (A: G1, B: G2, C: G1), every point on the
/// curve and in the prime-order subgroup (`deserialize_compressed` validates both), not the point at infinity.
pub fn check_proof_points(proof: &[u8; PROOF_LEN]) -> Result<(), CoreError> {
    use ark_bls12_381::{G1Affine, G2Affine};
    let a = G1Affine::deserialize_compressed(&proof[0..48]).map_err(|_| CoreError::InvalidPoint)?;
    let b =
        G2Affine::deserialize_compressed(&proof[48..144]).map_err(|_| CoreError::InvalidPoint)?;
    let c =
        G1Affine::deserialize_compressed(&proof[144..192]).map_err(|_| CoreError::InvalidPoint)?;
    // spec 0.4 V2 (Δ4): the point at infinity is rejected too
    if a == G1Affine::identity() || b == G2Affine::identity() || c == G1Affine::identity() {
        return Err(CoreError::InvalidPoint);
    }
    Ok(())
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

    /// Strict decoding (V1, V2): exact lengths, canonical field elements, minimal varints.
    /// Also checks that `epk` is a valid secp256k1 point and that the proof points are on the curve and in
    /// the prime-order subgroup. Checks that need the manifest (known `vk_index`) are the ledger's.
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() < FIXED_LEN + 1 {
            return Err(CoreError::Malformed("truncated"));
        }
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
        check_proof_points(&proof)?;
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

    /// SHA256(DOMAIN_MINT || record[0..671]) for MINT (spec §6.5). Defined only for MINT records: for other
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
    use ark_ff::BigInteger;
    use ark_serialize::CanonicalSerialize;

    /// Valid proof-shaped bytes: compressed generators of G1, G2, G1 (pass the V2 point checks).
    pub fn generator_proof() -> [u8; PROOF_LEN] {
        use ark_bls12_381::{g1, g2, G1Affine, G2Affine};
        let g1 = G1Affine::new_unchecked(g1::G1_GENERATOR_X, g1::G1_GENERATOR_Y);
        let g2 = G2Affine::new_unchecked(g2::G2_GENERATOR_X, g2::G2_GENERATOR_Y);
        let mut out = Vec::new();
        g1.serialize_compressed(&mut out).unwrap();
        g2.serialize_compressed(&mut out).unwrap();
        g1.serialize_compressed(&mut out).unwrap();
        out.try_into().unwrap()
    }

    pub fn secp_g() -> [u8; 33] {
        let s = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
        bitcoin::secp256k1::PublicKey::from_secret_key(&s, &sk).serialize()
    }

    pub fn sample(kind: Kind) -> Record {
        Record {
            record_version: 0,
            kind,
            vk_index: 0,
            anchor_height: 100,
            expiry_height: EXPIRY_NONE,
            nf: [fr_from_u64(11), fr_from_u64(12)],
            cm: [fr_from_u64(21), fr_from_u64(22), fr_from_u64(23)],
            epk: secp_g(),
            ct: [[0xa0; CT_LEN], [0xa1; CT_LEN], [0xa2; CT_LEN]],
            proof: generator_proof(),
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

    #[test]
    fn sizes_match_spec() {
        assert_eq!(sample(Kind::Transfer).encode().len(), 664);
        assert_eq!(sample(Kind::Mint).encode().len(), 736);
        assert_eq!(sample(Kind::Burn).encode().len(), 663 + 8 + 1 + 3 + 1);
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
        let mut t = enc.clone();
        t.push(0);
        assert_eq!(
            Record::decode(&t),
            Err(CoreError::Malformed("trailing bytes"))
        );
        let mut t = enc.clone();
        t[1] = 9;
        assert_eq!(Record::decode(&t), Err(CoreError::Unsupported));
        let mut t = enc.clone();
        t[0] = 1;
        assert_eq!(Record::decode(&t), Err(CoreError::Unsupported));
        // nf_0 + r: same value, non-canonical encoding
        let mut t = enc.clone();
        let r_le = <Fr as ark_ff::PrimeField>::MODULUS.to_bytes_le();
        let mut carry = 0u16;
        for i in 0..32 {
            let s = t[OFF_NF + i] as u16 + r_le[i] as u16 + carry;
            t[OFF_NF + i] = s as u8;
            carry = s >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(Record::decode(&t), Err(CoreError::NonCanonical));
        // non-minimal memo varint: 0xfd 0x00 0x00 instead of 0x00
        let mut t = enc[..enc.len() - 1].to_vec();
        t.extend_from_slice(&[0xfd, 0x00, 0x00]);
        assert_eq!(
            Record::decode(&t),
            Err(CoreError::Malformed("non-minimal varint"))
        );
        // epk not on the curve (x = 5 has no point with prefix 0x02 on secp256k1? check both ways)
        let mut t = enc.clone();
        t[OFF_EPK] = 0x04;
        assert_eq!(Record::decode(&t), Err(CoreError::InvalidPoint));
        // proof point not on the curve
        let mut t = enc.clone();
        t[OFF_PROOF + 10] ^= 0xff;
        assert_eq!(Record::decode(&t), Err(CoreError::InvalidPoint));
        // proof point at infinity (valid encoding, rejected by V2 since spec 0.4)
        let mut t = enc.clone();
        let mut inf = Vec::new();
        ark_bls12_381::G1Affine::identity()
            .serialize_compressed(&mut inf)
            .unwrap();
        t[OFF_PROOF..OFF_PROOF + 48].copy_from_slice(&inf);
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

    #[test]
    fn message_m_layout() {
        let r = sample(Kind::Burn);
        let m = r.message_m(&crate::MAGIC_REGTEST, &[7u8; 32], &[9u8; 32]);
        assert_eq!(
            m.len(),
            4 + 1 + 1 + 32 + 4 + 32 + 4 + 33 + 3 * CT_LEN + 8 + 1 + 3 + 1
        );
        assert_eq!(&m[0..4], &crate::MAGIC_REGTEST);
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
        assert_eq!(
            e0,
            r3.ext_hash(&crate::MAGIC_REGTEST, &[7u8; 32], &[9u8; 32])
        );
    }

    #[test]
    fn mint_sighash_excludes_signature_and_memo() {
        let mut r = sample(Kind::Mint);
        let h0 = r.mint_sighash();
        r.issuer_sig = Some([0x66; 64]);
        r.memo = vec![1, 2, 3];
        assert_eq!(h0, r.mint_sighash());
        r.v_pub_in += 1;
        assert_ne!(h0, r.mint_sighash());
    }

    /// Regression check against vectors/records (written by `pbit-record-vectors`, crate pbit-ledger).
    #[test]
    fn canonical_vectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/records");
        let mut n = 0;
        for e in std::fs::read_dir(&dir).expect("vectors/records present") {
            let p = e.unwrap().path();
            let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            if let Some(mj) = v.get("manifest_canonical").and_then(|x| x.as_str()) {
                let m = crate::manifest::Manifest::from_canonical_json(mj)
                    .expect("canonical manifest vector");
                assert_eq!(m.canonical_json(), mj);
                assert_eq!(
                    hex::encode(Sha256::digest(mj.as_bytes())),
                    v["sha256"].as_str().unwrap()
                );
                continue;
            }
            let Some(rh) = v.get("record_hex") else {
                let pl = hex::decode(v["payload_hex"].as_str().unwrap()).unwrap();
                assert_eq!(
                    decode_payload(&pl).unwrap().len() as u64,
                    v["records"].as_u64().unwrap()
                );
                continue;
            };
            let bytes = hex::decode(rh.as_str().unwrap()).unwrap();
            match v["expect"].as_str().unwrap() {
                "ok" => {
                    let r =
                        Record::decode(&bytes).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
                    assert_eq!(r.encode(), bytes);
                    let mi = &v["m_inputs"];
                    let h = |k: &str| -> [u8; 32] {
                        hex::decode(mi[k].as_str().unwrap())
                            .unwrap()
                            .try_into()
                            .unwrap()
                    };
                    let magic: [u8; 4] = hex::decode(mi["magic"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let (vk, ah) = (h("vk_id"), h("anchor_block_hash_internal"));
                    assert_eq!(
                        hex::encode(r.message_m(&magic, &vk, &ah)),
                        v["m_hex"].as_str().unwrap()
                    );
                    assert_eq!(
                        hex::encode(fr_to_le(&r.ext_hash(&magic, &vk, &ah))),
                        v["ext_hash_le"].as_str().unwrap()
                    );
                }
                _ => assert_eq!(
                    Record::decode(&bytes).unwrap_err().to_string(),
                    v["error"].as_str().unwrap(),
                    "{}",
                    p.display()
                ),
            }
            n += 1;
        }
        assert!(n >= 12);
    }

    #[test]
    fn payload_framing() {
        let a = sample(Kind::Transfer).encode();
        let b = sample(Kind::Mint).encode();
        let p = encode_payload(&[a.clone(), b.clone()]);
        assert_eq!(decode_payload(&p).unwrap(), vec![a.clone(), b]);
        assert_eq!(p[0], 2);
        assert_eq!(&p[1..4], &[0xfd, 0x98, 0x02]); // 664 = 0x0298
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
}
