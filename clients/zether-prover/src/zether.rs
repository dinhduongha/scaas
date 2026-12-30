//! Statements, Σ-protocol and proofs for `transfer` and `burn`, byte-exact per zether-design
//! §6 (statement), §7 (Σ), §8 (Bulletproofs), §9 (wire + payload). `mtxShield` carries no proof
//! (public amount, §5). The verifier here mirrors the Solidity verifier for tests/vectors.

use ark_ff::{PrimeField, Zero};
use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::bulletproofs::{self as bp, msm, nz_challenge, Gens, RangeProof};
use crate::curve::{
    decode_point, decode_scalar, encode_point, encode_scalar, generator, keccak256, point_len,
    proof_system_id, proof_system_id_multi, secret_mul, ua_of, Fr, ZCurve, G,
};
use crate::elgamal::Ciphertext;
use crate::keys::ZetherKey;
use crate::nonce::Nonces;
use crate::transcript::Transcript;
use crate::ZError;

/// Range of a transferred value (limits D1). `n_v = n_b` relaxes SRS §7.3 `n_b − n_v ≥ 24`;
/// soundness comes from `MAX_TOTAL_SHIELDED` instead (zether-design ruling RS-NV64-1).
pub const N_V: usize = 64;
pub const N_B: usize = 64;
pub const HEADER_LEN: usize = 512;
/// `MAX_TOTAL_SHIELDED` (§1): ceiling of `maxDecryptableShielded`.
pub const MAX_TOTAL_SHIELDED: u64 = 1 << 54;

/// `v < 2^n_v` — the bound on a transfer value, the inner fee and a disclosed amount. With
/// `n_v = 64` every `u64` is in range; the check keeps the bound in one place.
pub fn value_in_range(v: u64) -> bool {
    (v as u128) < 1u128 << N_V
}

pub fn op_tag_transfer() -> [u8; 32] {
    keccak256(b"SCAAS-ZETHER-OP-TRANSFER-V1")
}
pub fn op_tag_burn() -> [u8; 32] {
    keccak256(b"SCAAS-ZETHER-OP-BURN-V1")
}

/// NET-ALL-0022: the chain's word, `keccak256("scaas.chain-uid.v1" ‖ genesis ‖ chain_id_be)` (the chain id as its 32-byte
/// unsigned big-endian word), for the reader's R2 (`zether-read-balance`); this crate's one copy (it does not depend on
/// `ua-rs`). KAT: `smartcontracts/vectors/chainuid/chain_uid.json` (`tests/chain_uid.rs`).
pub fn chain_uid_raw(genesis: &[u8; 32], chain_id_be: &[u8; 32]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::new()
        .chain_update(b"scaas.chain-uid.v1")
        .chain_update(genesis)
        .chain_update(chain_id_be)
        .finalize()
        .into()
}

/// [`chain_uid_raw`] with the chain id zero-extended from `u64`.
pub fn chain_uid(genesis: &[u8; 32], chain_id: u64) -> [u8; 32] {
    let mut id = [0u8; 32];
    id[24..].copy_from_slice(&chain_id.to_be_bytes());
    chain_uid_raw(genesis, &id)
}

/// `bindingTag` + `envelopeBinding` (zether.md §7, §12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    /// `ZTX_V1_DIRECT`, binding 0: the subject calls the token itself.
    Direct,
    /// `ZTX_V1_RELAYED` with `envelopeBinding` from [`crate::envelope::envelope_binding`].
    Relayed([u8; 32]),
    /// `ZTX_V1_DIRECT` with a word that is not 0, by the operation: [`crate::envelope::unwrap_binding`] on a direct
    /// `mtxUnshieldUnwrap`, its leg and `minOut` (controller ruling, pending the owner); a payment's
    /// [`crate::envelope::NamedAuditor::binding`] (ABS-0011); the statement digest on a pool deposit's transfer
    /// ([`prove_pool_deposit`]; ZAP-0015 (7)).
    Unwrap([u8; 32]),
}

/// The 512-byte statement header (zether.md §7, `…/v3`): `chainUid` is word 3 (CTR-ZTH-0036), the build salt word 13
/// (`16 zero bytes ‖ salt`, CTR-ZTH-0030), `memoHash` word 14 (`keccak256(memo)` on commit-reveal, CTR-ZTH-0050; else 0),
/// `validUntilBlock` word 15 (review C0-9: the token refuses the statement once `block.number > validUntilBlock`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub chain_id: u64,
    /// The token's `chainUid()`: the chain's `chain_uid`, derived from its genesis hash and chain id (NET-ALL-0022, CTR-GEN-0005).
    pub chain_uid: [u8; 32],
    pub token: [u8; 20],
    pub binding: Binding,
    pub send_counter: u64,
    pub acc_seq: u64,
    /// Inner fee in shielded units; must be 0 when `beneficiary` is 0.
    pub fee: u64,
    pub beneficiary: [u8; 32],
    /// Burn only (transfer: 0).
    pub amount: u64,
    /// Burn only (transfer: 0): the recipient id, a padded address or a derived SIGNING UA (CTR-ZTH-0051; word 12).
    pub recipient: [u8; 32],
    /// Transfer only (burn: 0): 16 bytes per build, hedged ([`draw_salt`], CZT-2), an input of [`derive_s`]; the prove functions draw it.
    pub salt: [u8; 16],
    /// Commit-reveal only (else 0): `keccak256` of the sender memo the payload ends with ([`seal_memo`]).
    pub memo_hash: [u8; 32],
    /// The last block the token accepts the proof in (`TransferExpired`), every transfer and burn (review C0-9).
    pub valid_until_block: u64,
}

fn salt_word(salt: &[u8; 16]) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[16..].copy_from_slice(salt);
    o
}

pub(crate) fn be32_u64(v: u64) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[24..].copy_from_slice(&v.to_be_bytes());
    o
}

fn be32_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[12..].copy_from_slice(a);
    o
}

pub(crate) fn u64_of(w: &[u8]) -> Result<u64, ZError> {
    if w[..24].iter().any(|&b| b != 0) {
        return Err(ZError::BadStatement("word does not fit uint64"));
    }
    Ok(u64::from_be_bytes(w[24..32].try_into().unwrap()))
}

fn addr_of(w: &[u8]) -> Result<[u8; 20], ZError> {
    if w[..12].iter().any(|&b| b != 0) {
        return Err(ZError::BadStatement("address word has dirty high bytes"));
    }
    Ok(w[12..32].try_into().unwrap())
}

impl Header {
    pub fn encode<C: ZCurve>(&self, op_tag: [u8; 32]) -> Vec<u8> {
        self.encode_with(op_tag, proof_system_id::<C>())
    }

    pub(crate) fn encode_with(&self, op_tag: [u8; 32], psid: [u8; 32]) -> Vec<u8> {
        let (tag, binding) = match self.binding {
            Binding::Direct => (keccak256(b"ZTX_V1_DIRECT"), [0u8; 32]),
            Binding::Relayed(b) => (keccak256(b"ZTX_V1_RELAYED"), b),
            Binding::Unwrap(b) => (keccak256(b"ZTX_V1_DIRECT"), b),
        };
        let words: [[u8; 32]; 16] = [
            op_tag,
            psid,
            be32_u64(self.chain_id),
            self.chain_uid,
            be32_addr(&self.token),
            tag,
            binding,
            be32_u64(self.send_counter),
            be32_u64(self.acc_seq),
            be32_u64(self.fee),
            self.beneficiary,
            be32_u64(self.amount),
            self.recipient,
            salt_word(&self.salt),
            self.memo_hash,
            be32_u64(self.valid_until_block),
        ];
        words.concat()
    }

    pub fn decode<C: ZCurve>(b: &[u8], op_tag: [u8; 32]) -> Result<Self, ZError> {
        Self::decode_with(b, op_tag, proof_system_id::<C>())
    }

    pub(crate) fn decode_with(b: &[u8], op_tag: [u8; 32], psid: [u8; 32]) -> Result<Self, ZError> {
        if b.len() < HEADER_LEN {
            return Err(ZError::BadStatement("short header"));
        }
        let w = |i: usize| &b[32 * i..32 * i + 32];
        if w(0) != op_tag {
            return Err(ZError::BadStatement("opTag"));
        }
        if w(1) != psid {
            return Err(ZError::BadStatement("proofSystemId"));
        }
        let binding = if w(5) == keccak256(b"ZTX_V1_DIRECT") {
            let b: [u8; 32] = w(6).try_into().unwrap();
            if b == [0u8; 32] {
                Binding::Direct
            } else {
                Binding::Unwrap(b)
            }
        } else if w(5) == keccak256(b"ZTX_V1_RELAYED") {
            Binding::Relayed(w(6).try_into().unwrap())
        } else {
            return Err(ZError::BadStatement("bindingTag"));
        };
        if w(13)[..16].iter().any(|&b| b != 0) {
            return Err(ZError::BadStatement("salt word has dirty high bytes"));
        }
        Ok(Self {
            chain_id: u64_of(w(2))?,
            chain_uid: w(3).try_into().unwrap(),
            token: addr_of(w(4))?,
            binding,
            send_counter: u64_of(w(7))?,
            acc_seq: u64_of(w(8))?,
            fee: u64_of(w(9))?,
            beneficiary: w(10).try_into().unwrap(),
            amount: u64_of(w(11))?,
            recipient: w(12).try_into().unwrap(),
            salt: w(13)[16..].try_into().unwrap(),
            memo_hash: w(14).try_into().unwrap(),
            valid_until_block: u64_of(w(15))?,
        })
    }

    fn check_fee(&self) -> Result<(), ZError> {
        if !value_in_range(self.fee) {
            return Err(ZError::BadStatement("fee >= 2^n_v"));
        }
        if self.beneficiary == [0u8; 32] && self.fee != 0 {
            return Err(ZError::BadStatement("fee without beneficiary"));
        }
        Ok(())
    }
}

pub(crate) struct Reader<'a, C: ZCurve> {
    b: &'a [u8],
    at: usize,
    _c: std::marker::PhantomData<C>,
}

impl<'a, C: ZCurve> Reader<'a, C> {
    pub(crate) fn new(b: &'a [u8], at: usize) -> Self {
        Self {
            b,
            at,
            _c: Default::default(),
        }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], ZError> {
        let s = self
            .b
            .get(self.at..self.at + n)
            .ok_or(ZError::BadProof("truncated"))?;
        self.at += n;
        Ok(s)
    }
    pub(crate) fn point(&mut self) -> Result<G<C>, ZError> {
        decode_point::<C>(self.take(point_len::<C>())?)
    }
    fn scalar(&mut self) -> Result<Fr<C>, ZError> {
        decode_scalar::<C>(self.take(32)?)
    }
    fn range_proof(&mut self, n: usize) -> Result<RangeProof<C>, ZError> {
        RangeProof::<C>::decode(n, self.take(RangeProof::<C>::wire_len(n))?)
    }
    fn done(&self) -> Result<(), ZError> {
        if self.at != self.b.len() {
            return Err(ZError::BadProof("trailing bytes"));
        }
        Ok(())
    }
}

pub(crate) fn cat<C: ZCurve>(pts: &[&G<C>]) -> Vec<u8> {
    pts.iter().flat_map(|p| encode_point::<C>(p)).collect()
}

pub(crate) fn cat_s<C: ZCurve>(ss: &[&Fr<C>]) -> Vec<u8> {
    ss.iter().flat_map(|s| encode_scalar::<C>(s)).collect()
}

fn is_zero_msm<C: ZCurve>(
    bases: &[G<C>],
    scalars: &[Fr<C>],
    what: &'static str,
) -> Result<(), ZError> {
    if msm(bases, scalars).is_zero() {
        Ok(())
    } else {
        Err(ZError::Verify(what))
    }
}

// ---------------------------------------------------------------------------------------------
// Transfer
// ---------------------------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct TransferStatement<C: ZCurve> {
    pub header: Header,
    pub y_f: G<C>,
    pub y_t: G<C>,
    /// Token auditor key, `O` when the auditor is off.
    pub y_a: G<C>,
    pub acc: Ciphertext<C>,
    pub c_out: G<C>,
    pub d_out: G<C>,
    pub c_deb: G<C>,
    pub c_aud: G<C>,
}

impl<C: ZCurve> TransferStatement<C> {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.header.encode::<C>(op_tag_transfer());
        b.extend(cat::<C>(&[
            &self.y_f,
            &self.y_t,
            &self.y_a,
            &self.acc.c,
            &self.acc.d,
            &self.c_out,
            &self.d_out,
            &self.c_deb,
            &self.c_aud,
        ]));
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        if b.len() != HEADER_LEN + 9 * point_len::<C>() {
            return Err(ZError::BadStatement("transfer statement length"));
        }
        let header = Header::decode::<C>(b, op_tag_transfer())?;
        let mut r = Reader::<C>::new(b, HEADER_LEN);
        let st = Self {
            header,
            y_f: r.point()?,
            y_t: r.point()?,
            y_a: r.point()?,
            acc: Ciphertext {
                c: r.point()?,
                d: r.point()?,
            },
            c_out: r.point()?,
            d_out: r.point()?,
            c_deb: r.point()?,
            c_aud: r.point()?,
        };
        Ok(st)
    }

    /// `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock) ‖ salt(16) ‖ Y_f ‖ Y_t ‖ C_out ‖ D_out ‖ C_deb ‖ C_aud`
    /// (§9).
    pub fn payload(&self) -> Vec<u8> {
        let mut b = payload_head(&self.header);
        b.extend_from_slice(&self.header.salt);
        b.extend(cat::<C>(&[
            &self.y_f,
            &self.y_t,
            &self.c_out,
            &self.d_out,
            &self.c_deb,
            &self.c_aud,
        ]));
        b
    }

    /// The record the token stores, `R = salt ‖ Y_t ‖ C_out ‖ D_out ‖ C_aud` (CTR-ZTH-0038).
    pub fn record(&self) -> Vec<u8> {
        let mut b = self.header.salt.to_vec();
        b.extend(cat::<C>(&[
            &self.y_t,
            &self.c_out,
            &self.d_out,
            &self.c_aud,
        ]));
        b
    }

    pub fn auditor_on(&self) -> bool {
        !self.y_a.is_zero()
    }

    /// Structural rules the token enforces before verify (§2, §6).
    pub fn validate(&self) -> Result<(), ZError> {
        let h = &self.header;
        h.check_fee()?;
        if h.amount != 0 || h.recipient != [0u8; 32] {
            return Err(ZError::BadStatement("transfer with amount/recipient"));
        }
        if self.y_f.is_zero() || self.y_t.is_zero() {
            return Err(ZError::BadStatement("Y = O"));
        }
        if self.y_f == self.y_t {
            return Err(ZError::BadStatement("Y_from == Y_to"));
        }
        if h.memo_hash != [0u8; 32] {
            return Err(ZError::BadStatement("a memo hash on the single format"));
        }
        if self.d_out.is_zero() {
            return Err(ZError::BadStatement("D_out = O"));
        }
        if !self.auditor_on() && !self.c_aud.is_zero() {
            return Err(ZError::BadStatement("auditor off but C_aud != O"));
        }
        no_auditor_party(self.y_a, &[self.y_f, self.y_t])
    }
}

/// `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock)`: how every payload starts (§9).
fn payload_head(h: &Header) -> Vec<u8> {
    [
        be32_u64(h.acc_seq),
        be32_u64(h.send_counter),
        be32_u64(h.valid_until_block),
    ]
    .concat()
}

/// With the auditor on, the auditor key is neither the sender nor a recipient (`AuditorKeyAsParty`, review C0-1 note;
/// the Zether twin of PQZ F-4): `C_out_j` or `C_deb` under `Y_a` would sit next to the auditor copies.
pub(crate) fn no_auditor_party<C: ZCurve>(y_a: G<C>, parties: &[G<C>]) -> Result<(), ZError> {
    if !y_a.is_zero() && parties.contains(&y_a) {
        return Err(ZError::BadStatement(
            "AuditorKeyAsParty: the auditor key is the sender or a recipient",
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub struct TransferWitness<C: ZCurve> {
    pub x: Fr<C>,
    pub v: Fr<C>,
    pub s: Fr<C>,
    pub b: Fr<C>,
    pub b_prime: Fr<C>,
    pub gamma_v: Fr<C>,
    pub gamma_b: Fr<C>,
}

// ponytail: Fr is Copy, so stack copies made while proving are not wiped; this clears the
// long-lived structs. Full coverage needs a non-Copy secret scalar type.
impl<C: ZCurve> Drop for TransferWitness<C> {
    fn drop(&mut self) {
        for f in [
            &mut self.x,
            &mut self.v,
            &mut self.s,
            &mut self.b,
            &mut self.b_prime,
            &mut self.gamma_v,
            &mut self.gamma_b,
        ] {
            f.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TransferProof<C: ZCurve> {
    pub v_v: G<C>,
    pub v_b: G<C>,
    pub a_y: G<C>,
    pub a_d: G<C>,
    pub a_out: G<C>,
    pub a_deb: G<C>,
    pub a_bal: G<C>,
    pub a_aud: G<C>,
    pub a_vv: G<C>,
    pub a_vb: G<C>,
    pub z_x: Fr<C>,
    pub z_v: Fr<C>,
    pub z_s: Fr<C>,
    pub z_b: Fr<C>,
    pub z_gv: Fr<C>,
    pub z_gb: Fr<C>,
    pub bp_v: RangeProof<C>,
    pub bp_b: RangeProof<C>,
}

impl<C: ZCurve> TransferProof<C> {
    fn commit_bytes(&self) -> Vec<u8> {
        cat::<C>(&[
            &self.v_v,
            &self.v_b,
            &self.a_y,
            &self.a_d,
            &self.a_out,
            &self.a_deb,
            &self.a_bal,
            &self.a_aud,
            &self.a_vv,
            &self.a_vb,
        ])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.commit_bytes();
        b.extend(cat_s::<C>(&[
            &self.z_x, &self.z_v, &self.z_s, &self.z_b, &self.z_gv, &self.z_gb,
        ]));
        b.extend(self.bp_v.encode());
        b.extend(self.bp_b.encode());
        b
    }

    /// Σ `10P + 192` ‖ BP(n_v = 64) `16P + 160` ‖ BP(n_b = 64) `16P + 160`.
    pub fn wire_len() -> usize {
        42 * point_len::<C>() + 512
    }

    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        if b.len() != Self::wire_len() {
            return Err(ZError::BadProof("transfer proof length"));
        }
        let mut r = Reader::<C>::new(b, 0);
        let p = Self {
            v_v: r.point()?,
            v_b: r.point()?,
            a_y: r.point()?,
            a_d: r.point()?,
            a_out: r.point()?,
            a_deb: r.point()?,
            a_bal: r.point()?,
            a_aud: r.point()?,
            a_vv: r.point()?,
            a_vb: r.point()?,
            z_x: r.scalar()?,
            z_v: r.scalar()?,
            z_s: r.scalar()?,
            z_b: r.scalar()?,
            z_gv: r.scalar()?,
            z_gb: r.scalar()?,
            bp_v: r.range_proof(N_V)?,
            bp_b: r.range_proof(N_B)?,
        };
        r.done()?;
        Ok(p)
    }
}

pub(crate) fn witness_bytes<C: ZCurve>(
    ss: &[&Fr<C>],
    statement: &[u8],
) -> zeroize::Zeroizing<Vec<u8>> {
    // Fable F-3 / cx D-12: the final size first (`cat_s`'s collect grows), each scalar's bytes wiped
    let mut b = zeroize::Zeroizing::new(Vec::with_capacity(32 * ss.len() + statement.len()));
    for s in ss {
        b.extend_from_slice(&zeroize::Zeroizing::new(encode_scalar::<C>(s))[..]);
    }
    b.extend_from_slice(statement);
    b
}

/// Σ + both Bulletproofs for a given statement and witness. No consistency checks: the
/// public API [`prove_transfer`] checks first; tests call this directly to show that an
/// inconsistent witness yields a proof the verifier rejects.
#[doc(hidden)]
pub fn prove_transfer_core<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    st: &TransferStatement<C>,
    w: &TransferWitness<C>,
    rng: &mut R,
) -> Result<TransferProof<C>, ZError> {
    let g = gens.g;
    let hb = gens.h;
    let stmt = st.encode();
    let mut n = Nonces::new(
        &witness_bytes::<C>(
            &[&w.x, &w.v, &w.s, &w.b_prime, &w.gamma_v, &w.gamma_b],
            &stmt,
        ),
        rng,
    )?;
    // early audit CZT-3: the Σ nonces wiped on every exit
    let ks: Zeroizing<[Fr<C>; 6]> = Zeroizing::new(std::array::from_fn(|_| n.next::<C>()));
    let [k_x, k_v, k_s, k_b, k_gv, k_gb] = &*ks;
    let v_v = g * w.v + hb * w.gamma_v;
    let v_b = g * w.b_prime + hb * w.gamma_b;
    let a_y = g * k_x;
    let a_d = g * k_s;
    let a_out = g * k_v + st.y_t * k_s;
    let a_deb = g * k_v + st.y_f * k_s;
    let a_bal = g * k_b + secret_mul(&(st.acc.d - st.d_out), k_x)?;
    let a_aud = if st.auditor_on() {
        g * k_v + st.y_a * k_s
    } else {
        G::<C>::zero()
    };
    let a_vv = g * k_v + hb * k_gv;
    let a_vb = g * k_b + hb * k_gb;

    let mut tr = Transcript::new();
    tr.absorb("statement", &stmt);
    tr.absorb(
        "sigma.commit",
        &cat::<C>(&[
            &v_v, &v_b, &a_y, &a_d, &a_out, &a_deb, &a_bal, &a_aud, &a_vv, &a_vb,
        ]),
    );
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    let bp_v = bp::prove_low_bits(&mut tr, gens, N_V, &w.v, &w.gamma_v, &mut n)?;
    let bp_b = bp::prove_low_bits(&mut tr, gens, N_B, &w.b_prime, &w.gamma_b, &mut n)?;
    Ok(TransferProof {
        v_v,
        v_b,
        a_y,
        a_d,
        a_out,
        a_deb,
        a_bal,
        a_aud,
        a_vv,
        a_vb,
        z_x: *k_x + c * w.x,
        z_v: *k_v + c * w.v,
        z_s: *k_s + c * w.s,
        z_b: *k_b + c * w.b_prime,
        z_gv: *k_gv + c * w.gamma_v,
        z_gb: *k_gb + c * w.gamma_b,
        bp_v,
        bp_b,
    })
}

/// Native mirror of the on-chain transfer verifier (E1–E8 + BP(64, V_v) + BP(64, V_b)).
/// Returns the transcript on success (the byte vectors are cut from it).
pub fn verify_transfer<C: ZCurve>(
    gens: &Gens<C>,
    st: &TransferStatement<C>,
    p: &TransferProof<C>,
) -> Result<Transcript, ZError> {
    st.validate()?;
    if !st.auditor_on() && !p.a_aud.is_zero() {
        return Err(ZError::Verify("auditor off but A_aud != O"));
    }
    let (g, hb) = (gens.g, gens.h);
    let mut tr = Transcript::new();
    tr.absorb("statement", &st.encode());
    tr.absorb("sigma.commit", &p.commit_bytes());
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    let one = Fr::<C>::from(1u64);
    let fee = Fr::<C>::from(st.header.fee);
    is_zero_msm::<C>(&[g, st.y_f, p.a_y], &[p.z_x, -c, -one], "E1")?;
    is_zero_msm::<C>(&[g, st.d_out, p.a_d], &[p.z_s, -c, -one], "E2")?;
    is_zero_msm::<C>(
        &[g, st.y_t, st.c_out, p.a_out],
        &[p.z_v, p.z_s, -c, -one],
        "E3",
    )?;
    is_zero_msm::<C>(
        &[g, st.y_f, st.c_deb, p.a_deb],
        &[p.z_v, p.z_s, -c, -one],
        "E4",
    )?;
    is_zero_msm::<C>(
        &[g, st.acc.d, st.d_out, st.acc.c, st.c_deb, p.a_bal],
        &[p.z_b + c * fee, p.z_x, -p.z_x, -c, c, -one],
        "E5",
    )?;
    if st.auditor_on() {
        is_zero_msm::<C>(
            &[g, st.y_a, st.c_aud, p.a_aud],
            &[p.z_v, p.z_s, -c, -one],
            "E6",
        )?;
    }
    is_zero_msm::<C>(&[g, hb, p.v_v, p.a_vv], &[p.z_v, p.z_gv, -c, -one], "E7")?;
    is_zero_msm::<C>(&[g, hb, p.v_b, p.a_vb], &[p.z_b, p.z_gb, -c, -one], "E8")?;
    bp::verify(&mut tr, gens, N_V, &p.v_v, &p.bp_v)?;
    bp::verify(&mut tr, gens, N_B, &p.v_b, &p.bp_b)?;
    Ok(tr)
}

/// `info = tag ‖ chainUid ‖ token(20) ‖ fromUA ‖ be32(sendCounter) ‖ salt` (CTR-ZTH-0030, CTR-ZTH-0050).
pub(crate) fn sender_info(tag: &[u8], h: &Header, from_ua: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
    [
        tag,
        &h.chain_uid,
        &h.token,
        from_ua,
        &be32_u64(h.send_counter),
        salt,
    ]
    .concat()
}

/// `HKDF-SHA256(IKM = seed_zether, salt = ∅, info, L)`; `seed_zether` is the R33 conf key `x` (the per-account Zether
/// secret the wallet seed determines; controller ruling, pending the owner).
pub(crate) fn sender_hkdf<C: ZCurve>(x: &Fr<C>, info: &[u8], out: &mut [u8]) {
    let mut ikm = encode_scalar::<C>(x);
    Hkdf::<Sha256>::new(None, &ikm)
        .expand(info, out)
        .expect("L <= 255*32");
    ikm.zeroize();
}

/// The transfer randomness `s` (CTR-ZTH-0030): `OKM mod r`, `OKM = HKDF-SHA256(seed_zether, "ZTX/s/v2" ‖ chainUid ‖ token
/// ‖ fromUA ‖ be32(sendCounter) ‖ salt, L = 64)`. The salt (16 hedged bytes per build, [`draw_salt`], re-drawn on `s = 0`) and
/// `sendCounter` are on chain, so the sender rebuilds `s` from its key and chain data alone, remembers no amount, and two
/// builds at one counter (a retry after a failed transaction) never share `s` (which would leak `v1 − v2` through
/// `C_aud`). One `s` per transfer, every recipient (owner Z3).
pub fn derive_s<C: ZCurve>(x: &Fr<C>, h: &Header, from_ua: &[u8; 32], salt: &[u8; 16]) -> Fr<C> {
    let mut okm = [0u8; 64];
    sender_hkdf::<C>(x, &sender_info(b"ZTX/s/v2", h, from_ua, salt), &mut okm);
    let s = Fr::<C>::from_be_bytes_mod_order(&okm);
    okm.zeroize();
    s
}

/// The auditor randomness `t_j` of leg `j` of an audited multi-recipient transfer (review C0-1, owner ruling
/// 2026-10-27 option (ii)): `OKM mod r`, `OKM = HKDF-SHA256(seed_zether, "SCAAS-ZETHER-AUD-T-V1" ‖ chainUid ‖ token ‖
/// fromUA ‖ be32(sendCounter) ‖ salt ‖ be32(j), L = 64)`, `j` 0-based. Its own tag and `j` make every `t_j` independent of
/// `s` and of each other, so the auditor copies `C_aud_j = [v_j]G + [t_j]Y_a` share no mask; the sender re-derives every
/// `t_j` from its key and chain data like `s` (wallet recovery).
pub fn derive_t<C: ZCurve>(
    x: &Fr<C>,
    h: &Header,
    from_ua: &[u8; 32],
    salt: &[u8; 16],
    j: usize,
) -> Fr<C> {
    let mut info = sender_info(b"SCAAS-ZETHER-AUD-T-V1", h, from_ua, salt);
    info.extend(be32_u64(j as u64));
    let mut okm = [0u8; 64];
    sender_hkdf::<C>(x, &info, &mut okm);
    let t = Fr::<C>::from_be_bytes_mod_order(&okm);
    okm.zeroize();
    t
}

/// What a build's salt is hedged over besides `x` (early audit CZT-2): the header as the prover holds it before the salt
/// (binding, counters, fee, beneficiary, expiry), `acc`, the auditor keys (`Y_a`; then `Y_c` in a form with a second auditor)
/// and every `(Y_j, v_j)`.
pub(crate) fn salt_context<C: ZCurve>(
    h: &Header,
    acc: &Ciphertext<C>,
    auditors: &[&G<C>],
    legs: &[(G<C>, u64)],
) -> Zeroizing<Vec<u8>> {
    let binding = match h.binding {
        Binding::Direct => [0u8; 33],
        Binding::Relayed(b) => {
            let mut o = [1u8; 33];
            o[1..].copy_from_slice(&b);
            o
        }
        Binding::Unwrap(b) => {
            let mut o = [2u8; 33];
            o[1..].copy_from_slice(&b);
            o
        }
    };
    // at its final size, so no grown block keeps an amount unwiped
    let points = 2 + auditors.len() + legs.len();
    let size = 33 + 40 + 32 + points * point_len::<C>() + 8 * legs.len();
    let mut c = Zeroizing::new(Vec::with_capacity(size));
    c.extend_from_slice(&binding);
    for n in [
        h.chain_id,
        h.send_counter,
        h.acc_seq,
        h.fee,
        h.valid_until_block,
    ] {
        c.extend_from_slice(&n.to_be_bytes());
    }
    c.extend_from_slice(&h.beneficiary);
    c.extend(cat::<C>(&[&acc.c, &acc.d]));
    c.extend(cat::<C>(auditors));
    for (y, v) in legs {
        c.extend(encode_point::<C>(y));
        c.extend_from_slice(&v.to_be_bytes());
    }
    c
}

/// A salt whose `s` and first `n_t` auditor randomness `t_j` are not 0 (CTR-ZTH-0030: re-drawn on 0), and those;
/// `ZError::Rng` if the RNG fails (early audit CZT-5). Hedged as the proof nonces are (early audit CZT-2, ZTH §14):
/// `salt = SHA-512("ZETHER-SALT-v1" ‖ be8(|x ‖ ctx|) ‖ x ‖ ctx ‖ rng16 ‖ be8(i))[..16]` (16 RNG bytes, as before), `ctx` = [`salt_context`], `i` the
/// draw; a stuck RNG then repeats a salt only for a byte-identical build. The salt stays an opaque on-chain value: recovery,
/// the statement and the verifier do not change.
pub(crate) fn draw_salt<C: ZCurve, R: RngCore>(
    x: &Fr<C>,
    h: &Header,
    from_ua: &[u8; 32],
    n_t: usize,
    ctx: &[u8],
    rng: &mut R,
) -> Result<([u8; 16], Fr<C>, Vec<Fr<C>>), ZError> {
    use sha2::{Digest, Sha512};
    let xs = Zeroizing::new(encode_scalar::<C>(x));
    let secret = crate::secret_cat(&[&xs[..], ctx]);
    for i in 0u64.. {
        let mut r = Zeroizing::new([0u8; 16]);
        rng.try_fill_bytes(&mut r[..]).map_err(|_| ZError::Rng)?;
        let mut d = Sha512::new();
        d.update(b"ZETHER-SALT-v1");
        d.update((secret.len() as u64).to_be_bytes());
        d.update(&secret[..]);
        d.update(&r[..]);
        d.update(i.to_be_bytes());
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&d.finalize()[..16]);
        let s = derive_s::<C>(x, h, from_ua, &salt);
        // early audit CZT-3: a re-drawn salt's `t` is wiped
        let mut t: Zeroizing<Vec<Fr<C>>> = Zeroizing::new(
            (0..n_t)
                .map(|j| derive_t::<C>(x, h, from_ua, &salt, j))
                .collect(),
        );
        if !s.is_zero() && t.iter().all(|t| !t.is_zero()) {
            return Ok((salt, s, std::mem::take(&mut *t)));
        }
    }
    unreachable!("2^64 draws")
}

/// Length of the sender memo of `m` legs: `17 + 40·m` (CTR-ZTH-0050).
pub fn memo_len(m: usize) -> usize {
    17 + 40 * m
}

/// The memo keystream: `key = HKDF-SHA256(seed_zether, "ZTX/memo/v1" ‖ chainUid ‖ token ‖ fromUA ‖ be32(sendCounter) ‖
/// salt)` (32 B), `ks = HKDF-Expand-SHA256(key, "ZTX/memo/ks/v1", L)`.
fn memo_stream<C: ZCurve>(
    x: &Fr<C>,
    h: &Header,
    from_ua: &[u8; 32],
    salt: &[u8; 16],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut key = [0u8; 32];
    sender_hkdf::<C>(x, &sender_info(b"ZTX/memo/v1", h, from_ua, salt), &mut key);
    let mut ks = Zeroizing::new(vec![0u8; len]);
    Hkdf::<Sha256>::from_prk(&key)
        .expect("32-byte PRK")
        .expand(b"ZTX/memo/ks/v1", &mut ks)
        .expect("L <= 255*32");
    key.zeroize();
    ks
}

/// The sender memo (CTR-ZTH-0050): `salt ‖ ((flags ‖ (be8(v_j) ‖ toUA_j)_j) XOR ks)`, `flags` bit0 = the auditor included.
/// The token stores it next to the commitment; with it, the key and `sendCounter` the sender rebuilds every bundle from
/// storage alone (the recipients' keys from the registry). No MAC: a wrong key or a tampered memo rebuilds a record that
/// misses the commitment.
pub fn seal_memo<C: ZCurve>(
    x: &Fr<C>,
    h: &Header,
    from_ua: &[u8; 32],
    salt: &[u8; 16],
    auditor: bool,
    legs: &[(G<C>, u64)],
) -> Result<Vec<u8>, ZError> {
    seal_memo_to::<C>(
        x,
        h,
        from_ua,
        salt,
        auditor,
        legs.iter().map(|(y, v)| (*v, ua_of::<C>(y))),
    )
}

/// [`seal_memo`] over `(v_j, toUA_j)`: the pool deposit's leg names no UA (`toUA_1 = 0`, ZAP-0015 (7)). The pairs stream
/// into the one wiped plaintext buffer, never a second list (review Z-4, Codex A-5).
fn seal_memo_to<C: ZCurve>(
    x: &Fr<C>,
    h: &Header,
    from_ua: &[u8; 32],
    salt: &[u8; 16],
    auditor: bool,
    legs: impl Iterator<Item = (u64, [u8; 32])>,
) -> Result<Vec<u8>, ZError> {
    // sized once for the most legs, so no growth leaves a partial plaintext behind in a freed buffer; a leg past
    // MAX_RECIPIENTS refused before it is written (review CX2 A-2)
    let mut plain = Zeroizing::new(Vec::with_capacity(memo_len(MAX_RECIPIENTS)));
    plain.push(u8::from(auditor));
    for (i, (v, ua)) in legs.enumerate() {
        if i == MAX_RECIPIENTS {
            return Err(ZError::BadStatement("memo: more legs than MAX_RECIPIENTS"));
        }
        plain.extend_from_slice(&v.to_be_bytes());
        plain.extend_from_slice(&ua);
    }
    if plain.len() == 1 {
        return Err(ZError::BadStatement("memo: no leg"));
    }
    let ks = memo_stream::<C>(x, h, from_ua, salt, plain.len());
    let mut memo = salt.to_vec();
    memo.extend(plain.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
    Ok(memo)
}

/// Prints no amount: a log line holds none.
impl core::fmt::Debug for MemoLeg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemoLeg").finish_non_exhaustive()
    }
}

/// One leg of an opened memo.
#[derive(Clone, PartialEq, Eq)]
pub struct MemoLeg {
    pub amount: u64,
    pub to_ua: [u8; 32],
}

hazmat_pub! {
/// [`seal_memo`] backwards: the salt, the auditor flag and every `(v_j, toUA_j)`; `h` needs `chainUid`, `token` and
/// `sendCounter`. A wrong key gives garbage, caught by the commitment.
fn open_memo<C: ZCurve>(
    x: &Fr<C>,
    h: &Header,
    from_ua: &[u8; 32],
    memo: &[u8],
) -> Result<([u8; 16], bool, Vec<MemoLeg>), ZError> {
    // 1 to MAX_RECIPIENTS legs, checked before the keystream is drawn (review CX2 A-2)
    if memo.len() < memo_len(1)
        || memo.len() > memo_len(MAX_RECIPIENTS)
        || !(memo.len() - 17).is_multiple_of(40)
    {
        return Err(ZError::BadStatement("memo length"));
    }
    let salt: [u8; 16] = memo[..16].try_into().unwrap();
    let ks = memo_stream::<C>(x, h, from_ua, &salt, memo.len() - 16);
    let plain: Zeroizing<Vec<u8>> =
        Zeroizing::new(memo[16..].iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect());
    let legs = plain[1..]
        .chunks(40)
        .map(|c| MemoLeg {
            amount: u64::from_be_bytes(c[..8].try_into().unwrap()),
            to_ua: c[8..].try_into().unwrap(),
        })
        .collect();
    Ok((salt, plain[0] & 1 == 1, legs))
}
}

/// Build the statement from the sender's state and prove it.
///
/// `acc` is the sender's on-chain `acc` slot and `balance` its plaintext (from BSGS); the
/// prover refuses when they disagree, when `balance < v + fee`, or when the
/// header breaks the token's structural rules.
#[allow(clippy::too_many_arguments)]
pub fn prove_transfer<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    key: &ZetherKey<C>,
    header: Header,
    y_to: G<C>,
    y_aud: G<C>,
    acc: Ciphertext<C>,
    balance: u64,
    v: u64,
    rng: &mut R,
) -> Result<(TransferStatement<C>, TransferProof<C>, TransferWitness<C>), ZError> {
    let mut header = header;
    let g = generator::<C>();
    if !value_in_range(v) {
        return Err(ZError::OutOfRange);
    }
    if acc.c - secret_mul(&acc.d, &key.x)? != g * Fr::<C>::from(balance) {
        return Err(ZError::BadStatement("balance does not decrypt from acc"));
    }
    let b_prime = (balance as u128)
        .checked_sub(v as u128 + header.fee as u128)
        .ok_or(ZError::BadStatement("insufficient balance"))? as u64;
    let ctx = salt_context::<C>(&header, &acc, &[&y_aud], &[(y_to, v)]);
    let (salt, s, _) = draw_salt::<C, R>(&key.x, &header, &key.ua(), 0, &ctx, rng)?;
    (header.salt, header.memo_hash) = (salt, [0; 32]); // the single format has no memo
    let (vf, sf) = (Fr::<C>::from(v), s);
    let st = TransferStatement {
        y_f: key.y,
        y_t: y_to,
        y_a: y_aud,
        acc,
        c_out: g * vf + y_to * sf,
        d_out: g * sf,
        c_deb: g * vf + key.y * sf,
        c_aud: if y_aud.is_zero() {
            G::<C>::zero()
        } else {
            g * vf + y_aud * sf
        },
        header,
    };
    st.validate()?;
    let mut n = Nonces::new(&witness_bytes::<C>(&[&key.x], &st.encode()), rng)?;
    let w = TransferWitness {
        x: key.x,
        v: vf,
        s,
        b: Fr::<C>::from(balance),
        b_prime: Fr::<C>::from(b_prime),
        gamma_v: n.next::<C>(),
        gamma_b: n.next::<C>(),
    };
    let p = prove_transfer_core(gens, &st, &w, rng)?;
    Ok((st, p, w))
}

// ---------------------------------------------------------------------------------------------
// Multi-recipient transfer (spec 2026-10-08-zether-multi-recipient-design §3–§4)
// ---------------------------------------------------------------------------------------------

/// `1 ≤ M ≤ MAX_RECIPIENTS` recipients per transfer.
pub const MAX_RECIPIENTS: usize = 16;
/// EIP-7825's cap, 2^24: one chain's figure, not the contract's. A build takes its chain's own ([`prove_transfer_multi_ua`]'s
/// `tx_gas_cap`, `None` on a chain without one); this is what a caller gives that names none. Under Amsterdam (EIP-8037, every chain after its Glamsterdam fork, owner 2026-10-21) it caps a
/// transaction's REGULAR gas (intrinsic, calldata floor, execution); state gas (new slots 97,920 each) comes on top, so
/// the transaction's gas LIMIT is larger and comes from `eth_estimateGas`, never from this table: the largest admitted
/// cells need up to 60.7 M in total (BLS12-381, 2026-12-28: bundle with the auditor, M = 14, relayed: 15.8 M regular + 44.9 M
/// state; `ZetherGasLimit` `test_edge_*` settles them at `2^24 + 60 M`).
pub const TX_GAS_CAP: u64 = 16_777_216;
/// Headroom the prover keeps under a chain's cap: 1 % (167,772 gas at 2^24) for bytecode, calldata and state drift; the
/// measured limits are already the dear case (cold accounts, every account's first credit).
pub const fn gas_margin(cap: u64) -> u64 {
    cap / 100
}

/// Whether `gas` fits a chain's cap less [`gas_margin`]; a chain without a cap takes any.
pub(crate) fn fits_cap(gas: u64, tx_gas_cap: Option<u64>) -> bool {
    tx_gas_cap.is_none_or(|cap| gas <= cap - gas_margin(cap))
}

/// zether.md §19 (a): the REGULAR gas (EIP-7825's dimension: intrinsic 21,000, the calldata floor, execution) of a
/// transfer to `M = 1, 2, …` recipients, BLS12-381, measured 2026-12-28
/// (`smartcontracts/evm/runs/2026-12-28-zether-gas-probe.txt`): `ZetherGasLimit.t.sol`, `ZETHER_GAS_PROBE=true`, every call
/// its own isolated transaction (cold accounts and slots, every account's first credit, inner fee paid),
/// `vm.lastCallGas()`; forge gas is deterministic. The EIP-8037 STATE gas of the
/// same transaction (new slots, the SSTORE2 record) is NOT in these rows: it comes on top of the cap and a sender's
/// gas limit covers it (`eth_estimateGas`; figures in zether.md §19). Relayed = through `mtxExecute` (the envelope).
/// A BLS12-381 row ends at [`MAX_RECIPIENTS`], over 2^24 too: a chain with a higher cap reads it
/// (the two bundle cells with the auditor at 16 measured 2026-12-30). Re-measure with §19 and the edges
/// move (`gas_table_edges` pins them; `ZetherGasLimit` `test_edge_*` settles each form's largest `M` on chain).
/// The bn254 rows are LEGACY: minimum gas limits measured on Osaka before UA-6 and before the audited `…/v3` legs, kept
/// as they were (no bn254 verifier is deployed any more, so forge cannot re-measure them; the stop-gap
/// [`HASH_RECORD_GAS`] still rides on bn254 compact).
fn gas_limits(bls: bool, mode: TransferMode, auditor: bool, relayed: bool) -> &'static [u64] {
    use TransferMode::*;
    match (bls, mode, auditor, relayed) {
        (false, Hash, true, false) => &[
            3_478_200, 5_127_191, 6_757_333, 8_391_120, 10_028_787, 11_672_911, 13_339_034,
            14_988_311, 16_641_769,
        ],
        (false, Hash, true, true) => &[
            3_631_311, 5_333_664, 7_016_459, 8_703_431, 10_394_341, 12_091_786, 13_811_970,
            15_515_275, 17_222_681,
        ],
        (false, Hash, false, false) => &[
            3_448_616, 5_067_362, 6_666_998, 8_270_124, 9_876_934, 11_489_853, 13_124_849,
            14_742_559, 16_364_440, 18_012_699,
        ],
        (false, Hash, false, true) => &[
            3_600_794, 5_272_053, 6_923_390, 8_578_782, 10_237_824, 11_903_226, 13_591_309,
            15_262_054, 16_936_814,
        ],
        (false, Bundle, true, false) => &[
            3_609_610, 5_393_165, 7_180_560, 8_971_885, 10_766_855, 12_565_789, 14_368_615,
            16_175_389, 17_986_008,
        ],
        (false, Bundle, true, true) => &[
            3_766_809, 5_608_032, 7_453_356, 9_302_535, 11_155_836, 13_013_253, 14_874_606,
            16_739_892,
        ],
        (false, Bundle, false, false) => &[
            3_538_940, 5_271_739, 7_008_161, 8_748_026, 10_491_746, 12_239_058, 13_990_088,
            15_744_842, 17_503_407,
        ],
        (false, Bundle, false, true) => &[
            3_693_950, 5_482_779, 7_275_523, 9_071_916, 10_872_083, 12_676_303, 14_484_274,
            16_295_902, 18_111_911,
        ],
        (true, Hash, true, false) => &[
            2_626_065, 3_362_110, 4_091_796, 4_827_420, 5_569_033, 6_318_842, 7_082_300, 7_842_312,
            8_607_984, 9_392_184, 10_170_612, 10_955_834, 11_747_167, 12_557_351, 13_361_937,
            14_173_578,
        ],
        (true, Hash, true, true) => &[
            2_705_673, 3_445_757, 4_179_691, 4_920_076, 5_666_842, 6_421_651, 7_190_699, 7_956_706,
            8_728_478, 9_518_973, 10_303_962, 11_096_064, 11_894_660, 12_712_242, 13_524_745,
            14_344_535,
        ],
        (true, Hash, false, false) => &[
            2_615_376, 3_342_939, 4_063_490, 4_789_327, 5_520_060, 6_257_954, 7_008_896, 7_755_211,
            8_506_597, 9_275_921, 10_038_223, 10_806_704, 11_580_310, 12_371_841, 13_157_027,
            13_948_497,
        ],
        (true, Hash, false, true) => &[
            2_695_030, 3_426_935, 4_151_797, 4_882_171, 5_617_857, 6_361_175, 7_117_651, 7_870_062,
            8_627_302, 9_402_866, 10_171_951, 10_947_270, 11_728_038, 12_527_093, 13_320_299,
            14_119_854,
        ],
        (true, Bundle, true, false) => &[
            2_822_981, 3_772_216, 4_726_774, 5_687_386, 6_653_399, 7_625_855, 8_603_912, 9_588_215,
            10_578_422, 11_574_514, 12_577_143, 13_586_111, 14_601_441, 15_622_911, 16_650_761,
            17_685_682,
        ],
        (true, Bundle, true, true) => &[
            2_902_334, 3_855_590, 4_814_670, 5_779_740, 6_750_666, 7_728_139, 8_711_835, 9_701_881,
            10_697_840, 11_700_678, 12_709_664, 13_725_229, 14_747_620, 15_776_567, 16_812_229,
            17_854_938,
        ],
        (true, Bundle, false, false) => &[
            2_732_232, 3_593_141, 4_458_711, 5_329_060, 6_204_253, 7_084_803, 7_970_347, 8_861_173,
            9_757_049, 10_658_098, 11_564_913, 12_477_176, 13_394_262, 14_317_364, 15_245_919,
            16_180_347,
        ],
        (true, Bundle, false, true) => &[
            2_811_811, 3_676_803, 4_546_610, 5_421_672, 6_301_852, 7_187_471, 8_078_478, 8_975_051,
            9_876_804, 10_784_531, 11_697_421, 12_616_430, 13_541_003, 14_470_965, 15_407_589,
            16_349_783,
        ],
    }
}

/// The transaction gas limit of a multi-recipient transfer (`1 ≤ m`), [`gas_limits`]; past its row (bn254, legacy), the row's
/// last step per extra recipient.
pub fn transfer_gas<C: ZCurve>(mode: TransferMode, auditor: bool, relayed: bool, m: usize) -> u64 {
    let t = gas_limits(C::NAME == "bls12381", mode, auditor, relayed);
    let n = t.len();
    let row = if m <= n {
        t[m - 1]
    } else {
        t[n - 1] + (t[n - 1] - t[n - 2]) * (m - n) as u64
    };
    row + if C::NAME != "bls12381" && mode == TransferMode::Hash {
        HASH_RECORD_GAS
    } else {
        0
    }
}

/// LEGACY bn254 only: what commit-reveal's SSTORE2 write of `R` adds to a transfer's regular gas (12,900 at M = 1 to
/// 16,100 at M = 8, measured on BLS12-381). The BLS12-381 rows of [`gas_limits`] are measured with it and carry no
/// stop-gap. (Its STATE gas, +1.19 M at M = 1 to +8.04 M at M = 8, is outside the cap.)
pub const HASH_RECORD_GAS: u64 = 17_000;

/// The largest `M` whose [`transfer_gas`] fits the chain's `tx_gas_cap` less [`gas_margin`] (`mtxConfidentialTransfer*` builds
/// above it are refused, [`ZError::GasCap`]); [`MAX_RECIPIENTS`], the contract's bound, on a chain without a cap.
pub fn max_recipients<C: ZCurve>(
    mode: TransferMode,
    auditor: bool,
    relayed: bool,
    tx_gas_cap: Option<u64>,
) -> usize {
    (1..=MAX_RECIPIENTS)
        .rev()
        .find(|&m| fits_cap(transfer_gas::<C>(mode, auditor, relayed, m), tx_gas_cap))
        .unwrap_or(0)
}

/// What a non-zero `decoyFee` adds per leg on top of [`transfer_gas`] (the pool → leg payout, the leg's first UA-ledger
/// credit): 116,698 measured under Amsterdam (F185, `ZetherDecoyFee.test_gas_decoyFeePerLeg`, which pins the bound
/// 120,000; EIP-8037 state gas for the new balance slot, EIP-8038 for the writes; 28,663 on Osaka, then bound 32,000).
/// The total is counted against the regular cap, so the check errs on the safe side.
pub const DECOY_LEG_GAS: u64 = 120_000;

/// C3-2: what `uaExecute`'s `_uaAuthorize` adds to the `mtxExecute` figures of [`gas_limits`] for a UA signer of this
/// kind: the kind's gen-1 `verifyCap` (accounts.md, measured P6a / P6c: `fndsa512` 2.3 M measured, cap 2.5 M; `mldsa65`
/// 5.80 M measured, cap 5.95 M on the cached expanded key). ESTIMATES from those caps, not re-measured with the audited
/// `…/v3` legs (a gas run on the owner's go); a chain with a precompile verifies for far less (`mldsa65` ≈ 236 k), so
/// the cap is the safe side (a documented over-estimate there, no per-chain logic). Any other kind (e.g. an `msig`: the sum of its members' caps) passes its own number as `uaSignerGas` (api).
pub fn ua_signer_gas(kind: &str) -> Option<u64> {
    match kind {
        "ecdsa" => Some(0), // the `mtxExecute` envelope: the figures of `gas_limits` already hold it
        "fndsa512" => Some(2_500_000),
        "mldsa65" => Some(5_950_000),
        // accounts.md verify-cap table (gen-1 caps, no precompile), same estimate label:
        "mldsa44" => Some(4_250_000),
        "slhdsa128s" => Some(1_400_000),
        // CTR-UA-0039: precompile only; the cap of the precompile path, a PROVISIONAL estimate (spec 2026-11-04-mldsa87 §4)
        "mldsa87" => Some(250_000),
        // CTR-UA-0040: pure Solidity on every EVM chain; cap 5,250,000, PROVISIONAL until T-GAS (spec 2026-11-04-fndsa1024 F6)
        "fndsa1024" => Some(5_250_000),
        "ed25519" => Some(210_000),
        "p256" | "webauthn-p256" => Some(400_000),
        _ => None,
    }
}

/// [`transfer_gas`] plus [`DECOY_LEG_GAS`] per leg when the build pays a `decoyFee`, plus `signer_gas` (a `uaExecute`
/// relay's [`ua_signer_gas`]; a direct build has no UA envelope, so it adds nothing there). A sum past `u64` (a caller's
/// `uaSignerGas` near 2^64, early audit CZT-4) is refused, never wrapped below the cap.
pub fn build_gas<C: ZCurve>(
    mode: TransferMode,
    auditor: bool,
    relayed: bool,
    m: usize,
    decoy: bool,
    signer_gas: u64,
) -> Result<u64, ZError> {
    let row = transfer_gas::<C>(mode, auditor, relayed, m);
    gas_over(row, relayed, m, decoy, signer_gas)
}

/// [`build_gas`] over the form's measured `row`.
fn gas_over(
    row: u64,
    relayed: bool,
    m: usize,
    decoy: bool,
    signer_gas: u64,
) -> Result<u64, ZError> {
    let decoy_gas = if decoy {
        (m as u64).checked_mul(DECOY_LEG_GAS)
    } else {
        Some(0)
    };
    decoy_gas
        .and_then(|d| row.checked_add(d))
        .and_then(|g| g.checked_add(if relayed { signer_gas } else { 0 }))
        .ok_or(ZError::BadStatement(
            "gas estimate overflows u64 (uaSignerGas)",
        ))
}

/// Refuse a build over the chain's cap, naming the estimate, the most recipients this form takes and the cheaper forms that
/// fit at this `M` (leaving the auditor out is the sender's choice on an `OPTIONAL` token only; `bundle`
/// need a `BUNDLE` token). `relayed`: the build carries a binding, so the relayed column applies; `decoy`:
/// it pays a `decoyFee` ([`build_gas`]). `second`: the transfer has a second auditor, whose form has rows of its own
/// ([`crate::aud2::transfer_gas_aud2`]).
#[allow(clippy::too_many_arguments)]
fn check_gas<C: ZCurve>(
    mode: TransferMode,
    auditor: bool,
    relayed: bool,
    m: usize,
    decoy: bool,
    signer_gas: u64,
    tx_gas_cap: Option<u64>,
    second: bool,
) -> Result<(), ZError> {
    let of = |f, a, n| {
        let row = if second {
            crate::aud2::transfer_gas_aud2(f, a, n)
        } else {
            transfer_gas::<C>(f, a, relayed, n)
        };
        gas_over(row, relayed, n, decoy, signer_gas)
    };
    let fits = |f, a, n| of(f, a, n).is_ok_and(|g| fits_cap(g, tx_gas_cap));
    let gas = of(mode, auditor, m)?;
    let Some(cap) = tx_gas_cap.filter(|_| !fits_cap(gas, tx_gas_cap)) else {
        return Ok(());
    };
    let aud = |a: bool| {
        if a {
            "with the auditor"
        } else {
            "without the auditor"
        }
    };
    let alternatives = TransferMode::ALL
        .into_iter()
        .flat_map(|f| [(f, true), (f, false)])
        .filter(|&(f, a)| (a <= auditor) && (f, a) != (mode, auditor))
        .filter_map(|(f, a)| {
            let g = of(f, a, m).ok()?;
            fits(f, a, m).then(|| format!("{} {} (~{g})", f.name(), aud(a)))
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(ZError::GasCap {
        what: format!(
            "{} {} {}{}, {}",
            C::NAME,
            mode.name(),
            aud(auditor),
            if second { " and a second auditor" } else { "" },
            if relayed { "relayed" } else { "direct" }
        ),
        m,
        gas,
        cap,
        margin: gas_margin(cap),
        max_m: (1..=MAX_RECIPIENTS)
            .rev()
            .find(|&n| fits(mode, auditor, n))
            .unwrap_or(0),
        alternatives: if alternatives.is_empty() {
            "none".into()
        } else {
            alternatives
        },
    })
}

/// Where the token keeps the disclosure bundles; part of `opTag`, so a relayer cannot switch it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferMode {
    /// Commit-reveal: `R` stored by SSTORE2 (a pointer in the slot) with the sender memo next to it, `R` also in an
    /// event (`mtxConfidentialTransferCompact`; `mtxConfidentialTransfer` on a `COMPACT` token, its only form). JSON
    /// `compact`.
    Hash,
    /// `R = salt ‖ B_1 ‖ … ‖ B_M` stored inline (`mtxConfidentialTransfer` on a `BUNDLE` token, the default).
    Bundle,
    // No "nothing stored" form: review C0-3 (owner 2026-10-27) retired `NONE` and `mtxConfidentialTransferNoBundle`;
    // the ciphertext stays in contract state.
}

impl TransferMode {
    pub const ALL: [Self; 2] = [Self::Hash, Self::Bundle];

    pub fn op_tag(self) -> [u8; 32] {
        keccak256(match self {
            Self::Hash => b"SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/HASH".as_slice(),
            Self::Bundle => b"SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/BUNDLE",
        })
    }

    /// The JSON name (the entries: `mtxConfidentialTransfer` the token's default, `…Compact`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Hash => "compact",
            Self::Bundle => "bundle",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == s)
    }

    fn from_tag(t: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.op_tag() == t)
    }

    fn from_pool_tag(t: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|m| op_tag_pool_deposit(*m == Self::Bundle) == t)
    }
}

/// The pool deposit's multi-transfer opTag (overview §2, ZAP-0015 (7)): `keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/" ‖
/// mode)`, `BUNDLE` or `HASH` (commit-reveal) as the token's mode. Relation and transcript are the multi transfer's.
pub fn op_tag_pool_deposit(bundle: bool) -> [u8; 32] {
    keccak256(if bundle {
        b"SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/BUNDLE".as_slice()
    } else {
        b"SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/HASH"
    })
}

/// One recipient: `Y_t`, `C_out = [v]G + [s]Y_t`, and the auditor copy under its own randomness `t` (review C0-1, owner
/// ruling 2026-10-27 (ii)): `C_aud = [v]G + [t]Y_a`, `D_aud = [t]G` (both `O` when the auditor is off).
#[derive(Clone, PartialEq, Eq)]
pub struct Leg<C: ZCurve> {
    pub y_t: G<C>,
    pub c_out: G<C>,
    pub c_aud: G<C>,
    pub d_aud: G<C>,
}

/// Shared `s` and `D_out = [s]G` for every recipient leg; one debit `C_deb = [Σv]G + [s]Y_f`; each auditor copy its own
/// `t_j`.
#[derive(Clone, PartialEq, Eq)]
pub struct MultiTransferStatement<C: ZCurve> {
    pub header: Header,
    pub mode: TransferMode,
    /// A pool deposit's transfer ([`prove_pool_deposit`]): the pool opTag, one leg to `H_pool`.
    pub pool: bool,
    pub y_f: G<C>,
    pub y_a: G<C>,
    pub acc: Ciphertext<C>,
    pub d_out: G<C>,
    pub c_deb: G<C>,
    pub legs: Vec<Leg<C>>,
}

impl<C: ZCurve> MultiTransferStatement<C> {
    fn leg_bytes(&self) -> Vec<u8> {
        self.legs
            .iter()
            .flat_map(|l| cat::<C>(&[&l.y_t, &l.c_out, &l.c_aud, &l.d_aud]))
            .collect()
    }

    /// Word 0: the mode's multi-transfer opTag, or the pool deposit's.
    pub fn op_tag(&self) -> [u8; 32] {
        if self.pool {
            op_tag_pool_deposit(self.mode == TransferMode::Bundle)
        } else {
            self.mode.op_tag()
        }
    }

    /// `header ‖ Y_f ‖ Y_a ‖ C_acc ‖ D_acc ‖ D_out ‖ C_deb ‖ be32(M) ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_j`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self
            .header
            .encode_with(self.op_tag(), proof_system_id_multi::<C>());
        b.extend(cat::<C>(&[
            &self.y_f,
            &self.y_a,
            &self.acc.c,
            &self.acc.d,
            &self.d_out,
            &self.c_deb,
        ]));
        b.extend(be32_u64(self.legs.len() as u64));
        b.extend(self.leg_bytes());
        b
    }

    /// The mode comes from `opTag`; a pool deposit's opTag is refused (`BadStatement("opTag")`, [`Self::decode_pool`]).
    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        Self::decode_as(b, false)
    }

    /// A pool deposit's transfer: the pool opTags only.
    pub fn decode_pool(b: &[u8]) -> Result<Self, ZError> {
        Self::decode_as(b, true)
    }

    fn decode_as(b: &[u8], pool: bool) -> Result<Self, ZError> {
        let p = point_len::<C>();
        let at_m = HEADER_LEN + 6 * p;
        if b.len() < at_m + 32 {
            return Err(ZError::BadStatement("multi transfer statement length"));
        }
        let mode = if pool {
            TransferMode::from_pool_tag(&b[..32])
        } else {
            TransferMode::from_tag(&b[..32])
        }
        .ok_or(ZError::BadStatement("opTag"))?;
        // bounded as a u64 before the cast (L0 M23: wasm32 read 2^32 + M as M)
        let m = u64_of(&b[at_m..at_m + 32])?;
        if m == 0 || m > MAX_RECIPIENTS as u64 {
            return Err(ZError::BadStatement("multi transfer statement length"));
        }
        let m = m as usize;
        if b.len() != at_m + 32 + 4 * p * m {
            return Err(ZError::BadStatement("multi transfer statement length"));
        }
        let header =
            Header::decode_with(b, b[..32].try_into().unwrap(), proof_system_id_multi::<C>())?;
        let mut r = Reader::<C>::new(b, HEADER_LEN);
        let (y_f, y_a) = (r.point()?, r.point()?);
        let acc = Ciphertext {
            c: r.point()?,
            d: r.point()?,
        };
        let (d_out, c_deb) = (r.point()?, r.point()?);
        r.take(32)?;
        let legs = (0..m)
            .map(|_| {
                Ok(Leg {
                    y_t: r.point()?,
                    c_out: r.point()?,
                    c_aud: r.point()?,
                    d_aud: r.point()?,
                })
            })
            .collect::<Result<_, ZError>>()?;
        Ok(Self {
            header,
            mode,
            pool,
            y_f,
            y_a,
            acc,
            d_out,
            c_deb,
            legs,
        })
    }

    /// `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock) ‖ salt(16) ‖ be32(M) ‖ be32(decoyFee) ‖ Y_f ‖ D_out ‖
    /// C_deb ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_j`, then `memo` (the witness's: commit-reveal only, empty otherwise).
    /// `decoy_fee` is the witness's too: the payload carries it, the statement binds it through `fee = txFee + M · decoyFee`.
    pub fn payload(&self, decoy_fee: u64, memo: &[u8]) -> Vec<u8> {
        let mut b = payload_head(&self.header);
        b.extend_from_slice(&self.header.salt);
        b.extend(be32_u64(self.legs.len() as u64));
        b.extend(be32_u64(decoy_fee));
        b.extend(cat::<C>(&[&self.y_f, &self.d_out, &self.c_deb]));
        b.extend(self.leg_bytes());
        b.extend_from_slice(memo);
        b
    }

    /// The record `R = salt ‖ B_1 ‖ … ‖ B_M`, `B_j = Y_tj ‖ C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j` — what the token stores or
    /// hashes.
    pub fn bundles(&self) -> Vec<u8> {
        let mut b = self.header.salt.to_vec();
        b.extend(
            self.legs
                .iter()
                .flat_map(|l| cat::<C>(&[&l.y_t, &l.c_out, &self.d_out, &l.c_aud, &l.d_aud])),
        );
        b
    }

    pub fn auditor_on(&self) -> bool {
        !self.y_a.is_zero()
    }

    /// Structural rules the token enforces before verify (spec §4). The fee word is `txFee + M · decoyFee` (owner
    /// 2026-10-20): `< 2^n_v`, and without a beneficiary (no txFee) a multiple of `M`.
    pub fn validate(&self) -> Result<(), ZError> {
        self.validate_with(false)
    }

    /// [`Self::validate`]; `second`: a form with a second auditor's copies (SAU-0010), where every leg has its `D_aud_j`
    /// without the state's copies too.
    pub(crate) fn validate_with(&self, second: bool) -> Result<(), ZError> {
        let h = &self.header;
        if !value_in_range(h.fee) {
            return Err(ZError::BadStatement("fee >= 2^n_v"));
        }
        if h.amount != 0 || h.recipient != [0u8; 32] {
            return Err(ZError::BadStatement("transfer with amount/recipient"));
        }
        if self.legs.is_empty() || self.legs.len() > MAX_RECIPIENTS {
            return Err(ZError::BadStatement("recipient count"));
        }
        // ZAP-0015 (7): one leg (to H_pool), ZTX_V1_DIRECT with envelopeBinding = statementDigest (never 0)
        if self.pool
            && (self.legs.len() != 1 || !matches!(h.binding, Binding::Unwrap(b) if b != [0u8; 32]))
        {
            return Err(ZError::BadStatement(
                "pool deposit: one leg, direct, binding = statementDigest",
            ));
        }
        // ZAP-0015 (2) `PoolSinkKey`: the one leg's key is this token's H_pool (review Z-6)
        if self.pool
            && encode_point::<C>(&self.legs[0].y_t)
                != crate::pool::h_pool_bytes(&h.chain_uid, &h.token)
        {
            return Err(ZError::BadStatement(
                "pool deposit: the leg's key is not the token's H_pool",
            ));
        }
        if h.beneficiary == [0u8; 32] && !h.fee.is_multiple_of(self.legs.len() as u64) {
            return Err(ZError::BadStatement(
                "fee without beneficiary is not M · decoyFee",
            ));
        }
        if (h.memo_hash != [0u8; 32]) != (self.mode == TransferMode::Hash) {
            return Err(ZError::BadStatement("a memo hash exactly on commit-reveal"));
        }
        if self.y_f.is_zero() || self.d_out.is_zero() {
            return Err(ZError::BadStatement("Y_f or D_out = O"));
        }
        for (j, l) in self.legs.iter().enumerate() {
            if l.y_t.is_zero() || l.y_t == self.y_f {
                return Err(ZError::BadStatement("Y_to = O or Y_from"));
            }
            if self.legs[..j].iter().any(|o| o.y_t == l.y_t) {
                return Err(ZError::BadStatement("duplicate recipient"));
            }
            if !self.auditor_on() && !(l.c_aud.is_zero() && (second || l.d_aud.is_zero())) {
                return Err(ZError::BadStatement("auditor off but C_aud or D_aud != O"));
            }
            if (self.auditor_on() || second) && l.d_aud.is_zero() {
                // with a second auditor `D_aud_j` is there in both forms
                return Err(ZError::BadStatement(if second {
                    "D_aud = O"
                } else {
                    "auditor on but D_aud = O"
                }));
            }
            // a reused t_j would make C_aud_j − C_aud_k = [v_j − v_k]G public (review C0-1)
            let aud = self.auditor_on();
            let shared =
                |o: &Leg<C>| aud && o.c_aud == l.c_aud || (aud || second) && o.d_aud == l.d_aud;
            if self.legs[..j].iter().any(shared) {
                return Err(ZError::BadStatement("two legs share C_aud or D_aud"));
            }
        }
        let mut parties = vec![self.y_f];
        parties.extend(self.legs.iter().map(|l| l.y_t));
        no_auditor_party(self.y_a, &parties)
    }
}

#[derive(Clone)]
pub struct MultiTransferWitness<C: ZCurve> {
    pub x: Fr<C>,
    pub s: Fr<C>,
    pub v: Vec<Fr<C>>,
    /// The auditor randomness `t_j` per leg ([`derive_t`]); 0 when the auditor is off.
    pub t: Vec<Fr<C>>,
    pub b: Fr<C>,
    pub b_prime: Fr<C>,
    pub gamma_v: Vec<Fr<C>>,
    pub gamma_b: Fr<C>,
    /// The sender memo a commit-reveal payload ends with ([`seal_memo`]); empty for the other forms.
    pub memo: Vec<u8>,
    /// The per-leg `decoyFee` the payload carries (public; in the statement only through `fee`).
    pub decoy_fee: u64,
}

impl<C: ZCurve> Drop for MultiTransferWitness<C> {
    fn drop(&mut self) {
        for f in [
            &mut self.x,
            &mut self.s,
            &mut self.b,
            &mut self.b_prime,
            &mut self.gamma_b,
        ] {
            f.zeroize();
        }
        self.v
            .iter_mut()
            .chain(self.t.iter_mut())
            .chain(self.gamma_v.iter_mut())
            .for_each(|f| f.zeroize());
    }
}

/// Per recipient: `V_vj`, `A_out_j`, `A_aud_j`, `A_Daud_j`, `A_Vvj`, `z_vj`, `z_gvj`, `z_tj` and the range proof of `v_j`
/// (`A_aud_j = A_Daud_j = O`, `z_tj = 0` when the auditor is off).
#[derive(Clone, PartialEq, Eq)]
pub struct LegProof<C: ZCurve> {
    pub v_v: G<C>,
    pub a_out: G<C>,
    pub a_aud: G<C>,
    pub a_daud: G<C>,
    pub a_vv: G<C>,
    pub z_v: Fr<C>,
    pub z_gv: Fr<C>,
    pub z_t: Fr<C>,
    pub bp_v: RangeProof<C>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct MultiTransferProof<C: ZCurve> {
    pub v_b: G<C>,
    pub a_y: G<C>,
    pub a_d: G<C>,
    pub a_deb: G<C>,
    pub a_bal: G<C>,
    pub a_vb: G<C>,
    pub z_x: Fr<C>,
    pub z_s: Fr<C>,
    pub z_b: Fr<C>,
    pub z_gb: Fr<C>,
    pub legs: Vec<LegProof<C>>,
    pub bp_b: RangeProof<C>,
}

impl<C: ZCurve> MultiTransferProof<C> {
    /// `V_b ‖ A_y ‖ A_D ‖ A_deb ‖ A_bal ‖ A_Vb ‖ (V_vj ‖ A_out_j ‖ A_aud_j ‖ A_Daud_j ‖ A_Vvj)_j` — what `sigma.commit`
    /// absorbs.
    pub(crate) fn commit_bytes(&self) -> Vec<u8> {
        self.commit_bytes_with(&[])
    }

    /// [`Self::commit_bytes`] with the second auditor's `A_aud2_j` after `A_Daud_j` on the first `a_aud2.len()` legs
    /// (SAU-0010, SAU-0012).
    pub(crate) fn commit_bytes_with(&self, a_aud2: &[G<C>]) -> Vec<u8> {
        let mut b = cat::<C>(&[
            &self.v_b,
            &self.a_y,
            &self.a_d,
            &self.a_deb,
            &self.a_bal,
            &self.a_vb,
        ]);
        for (j, l) in self.legs.iter().enumerate() {
            b.extend(cat::<C>(&[&l.v_v, &l.a_out, &l.a_aud, &l.a_daud]));
            b.extend(cat::<C>(&a_aud2.get(j).into_iter().collect::<Vec<_>>()));
            b.extend(cat::<C>(&[&l.a_vv]));
        }
        b
    }

    /// commitments ‖ `z_x z_s z_b z_gb (z_vj z_gvj z_tj)_j` ‖ `BP(v_1) … BP(v_M)` ‖ `BP(b')`.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(&[])
    }

    pub(crate) fn encode_with(&self, a_aud2: &[G<C>]) -> Vec<u8> {
        let mut b = self.commit_bytes_with(a_aud2);
        b.extend(cat_s::<C>(&[&self.z_x, &self.z_s, &self.z_b, &self.z_gb]));
        for l in &self.legs {
            b.extend(cat_s::<C>(&[&l.z_v, &l.z_gv, &l.z_t]));
        }
        for l in &self.legs {
            b.extend(l.bp_v.encode());
        }
        b.extend(self.bp_b.encode());
        b
    }

    /// `(6 + 5M)P + (4 + 3M)·32 + (M + 1)·(16P + 160)`.
    pub fn wire_len(m: usize) -> usize {
        (6 + 5 * m) * point_len::<C>() + (4 + 3 * m) * 32 + (m + 1) * RangeProof::<C>::wire_len(N_V)
    }

    pub fn decode(b: &[u8], m: usize) -> Result<Self, ZError> {
        Self::decode_with(b, m, 0).map(|(p, _)| p)
    }

    /// A proof whose first `copies` legs carry `A_aud2_j`, and those.
    pub(crate) fn decode_with(
        b: &[u8],
        m: usize,
        copies: usize,
    ) -> Result<(Self, Vec<G<C>>), ZError> {
        let len = Self::wire_len(m.min(MAX_RECIPIENTS)) + copies * point_len::<C>();
        if m == 0 || m > MAX_RECIPIENTS || copies > m || b.len() != len {
            return Err(ZError::BadProof("multi transfer proof length"));
        }
        let mut r = Reader::<C>::new(b, 0);
        let (v_b, a_y, a_d, a_deb, a_bal, a_vb) = (
            r.point()?,
            r.point()?,
            r.point()?,
            r.point()?,
            r.point()?,
            r.point()?,
        );
        let mut a_aud2 = Vec::with_capacity(copies);
        let pts = (0..m)
            .map(|j| {
                let [v_v, a_out, a_aud, a_daud] = [r.point()?, r.point()?, r.point()?, r.point()?];
                if j < copies {
                    a_aud2.push(r.point()?);
                }
                Ok([v_v, a_out, a_aud, a_daud, r.point()?])
            })
            .collect::<Result<Vec<_>, ZError>>()?;
        let (z_x, z_s, z_b, z_gb) = (r.scalar()?, r.scalar()?, r.scalar()?, r.scalar()?);
        let zs = (0..m)
            .map(|_| Ok((r.scalar()?, r.scalar()?, r.scalar()?)))
            .collect::<Result<Vec<_>, ZError>>()?;
        let bps = (0..m)
            .map(|_| r.range_proof(N_V))
            .collect::<Result<Vec<_>, ZError>>()?;
        let bp_b = r.range_proof(N_B)?;
        r.done()?;
        let legs = pts
            .into_iter()
            .zip(zs)
            .zip(bps)
            .map(
                |(([v_v, a_out, a_aud, a_daud, a_vv], (z_v, z_gv, z_t)), bp_v)| LegProof {
                    v_v,
                    a_out,
                    a_aud,
                    a_daud,
                    a_vv,
                    z_v,
                    z_gv,
                    z_t,
                    bp_v,
                },
            )
            .collect();
        let p = Self {
            v_b,
            a_y,
            a_d,
            a_deb,
            a_bal,
            a_vb,
            z_x,
            z_s,
            z_b,
            z_gb,
            legs,
            bp_b,
        };
        Ok((p, a_aud2))
    }
}

/// The points of a multi-recipient statement its Σ part speaks of; the taxed payment (ZTX-0012) proves the same relation
/// over a statement of its own.
pub(crate) struct SigmaPoints<'a, C: ZCurve> {
    pub y_f: G<C>,
    pub y_a: G<C>,
    pub acc: Ciphertext<C>,
    pub d_out: G<C>,
    pub legs: &'a [Leg<C>],
    /// `Y_c` and how many of the first legs hold the second auditor's copy; `None` in the built forms.
    pub second: Option<(G<C>, usize)>,
}

/// The Σ part of a multi-recipient proof: commitments and responses, the range proofs still to come.
pub(crate) struct SigmaMulti<C: ZCurve> {
    head: [G<C>; 6],
    legs: Vec<[G<C>; 5]>,
    /// `A_aud2_j` of the legs with the second auditor's copy.
    pub aud2: Vec<G<C>>,
    /// `z_x z_s z_b z_gb`
    z: [Fr<C>; 4],
    /// `z_vj z_gvj z_tj`
    z_legs: Vec<[Fr<C>; 3]>,
}

impl<C: ZCurve> SigmaMulti<C> {
    /// The proof with the range proofs of `v_1 … v_M` and of `b'`.
    pub(crate) fn with_ranges(
        self,
        bps: Vec<RangeProof<C>>,
        bp_b: RangeProof<C>,
    ) -> MultiTransferProof<C> {
        let [v_b, a_y, a_d, a_deb, a_bal, a_vb] = self.head;
        let [z_x, z_s, z_b, z_gb] = self.z;
        let legs = self.legs.into_iter().zip(self.z_legs).zip(bps);
        MultiTransferProof {
            v_b,
            a_y,
            a_d,
            a_deb,
            a_bal,
            a_vb,
            z_x,
            z_s,
            z_b,
            z_gb,
            legs: legs
                .map(
                    |(([v_v, a_out, a_aud, a_daud, a_vv], [z_v, z_gv, z_t]), bp_v)| LegProof {
                        v_v,
                        a_out,
                        a_aud,
                        a_daud,
                        a_vv,
                        z_v,
                        z_gv,
                        z_t,
                        bp_v,
                    },
                )
                .collect(),
            bp_b,
        }
    }
}

/// Σ (E1–E8 with E3_j/E6_j/E6′_j/E7_j per recipient, and E6″_j on a leg with the second auditor's copy, which also keeps its
/// `t_j` and E6′_j without the state's copies) over the statement's bytes `stmt`: the transcript after `sigma.c` and
/// the nonces the range proofs go on with. `commitments` sees each leg's `V_j A_out_j A_aud_j A_Daud_j A_Vj` before they are
/// absorbed: a test hook's junk, nothing in every other caller.
pub(crate) fn prove_sigma_multi<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    stmt: &[u8],
    st: &SigmaPoints<C>,
    w: &MultiTransferWitness<C>,
    commitments: impl FnOnce(&mut [[G<C>; 5]]),
    rng: &mut R,
) -> Result<(SigmaMulti<C>, Transcript, Nonces), ZError> {
    let (g, hb) = (gens.g, gens.h);
    let aud = !st.y_a.is_zero();
    let (y_c, copies) = st.second.unwrap_or((G::<C>::zero(), 0));
    let m = st.legs.len();
    if w.v.len() != m || w.gamma_v.len() != m || w.t.len() != m {
        return Err(ZError::BadStatement("witness: one v, gamma and t a leg"));
    }
    let mut secrets = vec![&w.x, &w.s, &w.b_prime, &w.gamma_b];
    secrets.extend(w.v.iter().chain(&w.t).chain(&w.gamma_v));
    let mut n = Nonces::new(&witness_bytes::<C>(&secrets, stmt), rng)?;
    // early audit CZT-3: the Σ nonces wiped on every exit
    let ks: Zeroizing<[Fr<C>; 4]> = Zeroizing::new(std::array::from_fn(|_| n.next::<C>()));
    let [k_x, k_s, k_b, k_gb] = &*ks;
    // [k_vj, k_gvj, k_tj]
    let k: Zeroizing<Vec<[Fr<C>; 3]>> = Zeroizing::new(
        st.legs
            .iter()
            .map(|_| std::array::from_fn(|_| n.next::<C>()))
            .collect(),
    );
    let k_v_sum: Zeroizing<Fr<C>> = Zeroizing::new(k.iter().map(|x| x[0]).sum());
    let head = [
        g * w.b_prime + hb * w.gamma_b,                     // V_b
        g * k_x,                                            // A_y
        g * k_s,                                            // A_D
        g * *k_v_sum + st.y_f * k_s,                        // A_deb
        g * k_b + secret_mul(&(st.acc.d - st.d_out), k_x)?, // A_bal
        g * k_b + hb * k_gb,                                // A_Vb
    ];
    let o = G::<C>::zero();
    let mut legs: Vec<[G<C>; 5]> = st
        .legs
        .iter()
        .zip(k.iter())
        .enumerate()
        .map(|(j, (l, [k_v, k_gv, k_t]))| {
            [
                g * w.v[j] + hb * w.gamma_v[j],               // V_vj
                g * k_v + l.y_t * k_s,                        // A_out_j
                if aud { g * k_v + st.y_a * k_t } else { o }, // A_aud_j
                if aud || j < copies { g * k_t } else { o },  // A_Daud_j
                g * k_v + hb * k_gv,                          // A_Vvj
            ]
        })
        .collect();
    commitments(&mut legs);
    // A_aud2_j, under the leg's own k_vj and k_tj
    let aud2: Vec<G<C>> = (k.iter().take(copies))
        .map(|[k_v, _, k_t]| g * k_v + y_c * k_t)
        .collect();
    let mut commits = cat::<C>(&head.iter().collect::<Vec<_>>());
    for (j, l) in legs.iter().enumerate() {
        commits.extend(cat::<C>(&l[..4].iter().collect::<Vec<_>>()));
        commits.extend(cat::<C>(&aud2.get(j).into_iter().collect::<Vec<_>>()));
        commits.extend(cat::<C>(&[&l[4]]));
    }
    let mut tr = Transcript::new();
    tr.absorb("statement", stmt);
    tr.absorb("sigma.commit", &commits);
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    let z_legs = k
        .iter()
        .enumerate()
        .map(|(j, [k_v, k_gv, k_t])| {
            [
                *k_v + c * w.v[j],
                *k_gv + c * w.gamma_v[j],
                if aud || j < copies {
                    *k_t + c * w.t[j]
                } else {
                    Fr::<C>::zero()
                },
            ]
        })
        .collect();
    let z = [
        *k_x + c * w.x,
        *k_s + c * w.s,
        *k_b + c * w.b_prime,
        *k_gb + c * w.gamma_b,
    ];
    Ok((
        SigmaMulti {
            head,
            legs,
            aud2,
            z,
            z_legs,
        },
        tr,
        n,
    ))
}

/// Σ ([`prove_sigma_multi`]) + one Bulletproof per `v_j` + one for `b'`, one transcript. No consistency checks, as
/// [`prove_transfer_core`].
#[doc(hidden)]
pub fn prove_transfer_multi_core<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    st: &MultiTransferStatement<C>,
    w: &MultiTransferWitness<C>,
    rng: &mut R,
) -> Result<MultiTransferProof<C>, ZError> {
    let points = SigmaPoints {
        y_f: st.y_f,
        y_a: st.y_a,
        acc: st.acc,
        d_out: st.d_out,
        legs: &st.legs,
        second: None,
    };
    let (sigma, mut tr, mut n) = prove_sigma_multi(gens, &st.encode(), &points, w, |_| (), rng)?;
    let bps = (w.v.iter().zip(&w.gamma_v))
        .map(|(v, g)| bp::prove_low_bits(&mut tr, gens, N_V, v, g, &mut n))
        .collect::<Result<_, _>>()?;
    let bp_b = bp::prove_low_bits(&mut tr, gens, N_B, &w.b_prime, &w.gamma_b, &mut n)?;
    Ok(sigma.with_ranges(bps, bp_b))
}

/// Native mirror of the on-chain multi-recipient verifier.
pub fn verify_transfer_multi<C: ZCurve>(
    gens: &Gens<C>,
    st: &MultiTransferStatement<C>,
    p: &MultiTransferProof<C>,
) -> Result<Transcript, ZError> {
    st.validate()?;
    if p.legs.len() != st.legs.len() {
        return Err(ZError::Verify("leg count"));
    }
    let (g, hb) = (gens.g, gens.h);
    let mut tr = Transcript::new();
    tr.absorb("statement", &st.encode());
    tr.absorb("sigma.commit", &p.commit_bytes());
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    let one = Fr::<C>::from(1u64);
    let fee = Fr::<C>::from(st.header.fee);
    let z_v_sum: Fr<C> = p.legs.iter().map(|l| l.z_v).sum();
    is_zero_msm::<C>(&[g, st.y_f, p.a_y], &[p.z_x, -c, -one], "E1")?;
    is_zero_msm::<C>(&[g, st.d_out, p.a_d], &[p.z_s, -c, -one], "E2")?;
    for (l, lp) in st.legs.iter().zip(&p.legs) {
        is_zero_msm::<C>(
            &[g, l.y_t, l.c_out, lp.a_out],
            &[lp.z_v, p.z_s, -c, -one],
            "E3",
        )?;
        if st.auditor_on() {
            is_zero_msm::<C>(
                &[g, st.y_a, l.c_aud, lp.a_aud],
                &[lp.z_v, lp.z_t, -c, -one],
                "E6",
            )?;
            is_zero_msm::<C>(&[g, l.d_aud, lp.a_daud], &[lp.z_t, -c, -one], "E6'")?;
        } else if !(lp.a_aud.is_zero() && lp.a_daud.is_zero() && lp.z_t.is_zero()) {
            return Err(ZError::Verify("auditor off but A_aud, A_Daud or z_t != 0"));
        }
        is_zero_msm::<C>(
            &[g, hb, lp.v_v, lp.a_vv],
            &[lp.z_v, lp.z_gv, -c, -one],
            "E7",
        )?;
    }
    is_zero_msm::<C>(
        &[g, st.y_f, st.c_deb, p.a_deb],
        &[z_v_sum, p.z_s, -c, -one],
        "E4",
    )?;
    is_zero_msm::<C>(
        &[g, st.acc.d, st.d_out, st.acc.c, st.c_deb, p.a_bal],
        &[p.z_b + c * fee, p.z_x, -p.z_x, -c, c, -one],
        "E5",
    )?;
    is_zero_msm::<C>(&[g, hb, p.v_b, p.a_vb], &[p.z_b, p.z_gb, -c, -one], "E8")?;
    for lp in &p.legs {
        bp::verify(&mut tr, gens, N_V, &lp.v_v, &lp.bp_v)?;
    }
    bp::verify(&mut tr, gens, N_B, &p.v_b, &p.bp_b)?;
    Ok(tr)
}

/// Build the statement for `recipients` (`(Y_to, v)`, decoys with `v = 0`) and prove it; the
/// same checks as [`prove_transfer`], with `balance ≥ Σv + fee`. `header.fee` is the txFee (the token's
/// `confidentialFee` when a beneficiary is named, else 0); the statement's fee is `txFee + M · decoy_fee` (owner
/// 2026-10-20: the sender's per-leg `decoyFee`, `≥` the token's `minDecoyFee`, paid to every leg).
#[allow(clippy::too_many_arguments)]
pub fn prove_transfer_multi<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    key: &ZetherKey<C>,
    header: Header,
    decoy_fee: u64,
    mode: TransferMode,
    recipients: &[(G<C>, u64)],
    y_aud: G<C>,
    acc: Ciphertext<C>,
    balance: u64,
    rng: &mut R,
) -> Result<
    (
        MultiTransferStatement<C>,
        MultiTransferProof<C>,
        MultiTransferWitness<C>,
    ),
    ZError,
> {
    prove_transfer_multi_ua(
        gens,
        key,
        header,
        decoy_fee,
        mode,
        recipients,
        y_aud,
        acc,
        balance,
        0,
        Some(TX_GAS_CAP),
        rng,
    )
}

/// [`prove_transfer_multi`] for a relay through `uaExecute`, on a chain with its own cap: `signer_gas` ([`ua_signer_gas`]) is
/// added to the gas-cap check of a relayed build; `tx_gas_cap` the chain's cap on a transaction's regular gas, `None` on a
/// chain without one.
#[allow(clippy::too_many_arguments)]
pub fn prove_transfer_multi_ua<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    key: &ZetherKey<C>,
    header: Header,
    decoy_fee: u64,
    mode: TransferMode,
    recipients: &[(G<C>, u64)],
    y_aud: G<C>,
    acc: Ciphertext<C>,
    balance: u64,
    signer_gas: u64,
    tx_gas_cap: Option<u64>,
    rng: &mut R,
) -> Result<
    (
        MultiTransferStatement<C>,
        MultiTransferProof<C>,
        MultiTransferWitness<C>,
    ),
    ZError,
> {
    let (st, w) = build_multi(
        key, header, decoy_fee, mode, false, recipients, y_aud, acc, balance, signer_gas,
        tx_gas_cap, None, rng,
    )?;
    prove_built(gens, st, w, rng)
}

/// The pool deposit's transfer (overview §2, ZAP-0015 (7)): the multi-transfer relation under the pool opTag of `mode`,
/// one leg of `v` to the sink key `h_pool` ([`crate::pool::h_pool`] of the header's `chainUid` and token, another key
/// refused: ZAP-0015 (2); no UA, no registry lookup), `bindingTag = ZTX_V1_DIRECT` with `envelopeBinding =
/// statementDigest` (the deposit's signed statement digest, never 0), no decoy fee (`minDecoyFee` does not apply), and
/// on commit-reveal the memo's `toUA_1 = 0`. `header.fee` is the txFee.
///
/// Two steps (review Z-5): the digest covers the typed transfer (its salt, points and memo) and the leaf, so the
/// transfer is built first ([`prepare_pool_deposit`], its `envelopeBinding` still 0, the salt hedged over the build
/// without it: CTR-ZTH-0030's "as the prover holds it before the salt"), the caller computes the digest over
/// [`PoolDeposit::statement`], and [`prove_pool_deposit`] proves that same transfer with the digest bound.
pub struct PoolDeposit<C: ZCurve> {
    st: MultiTransferStatement<C>,
    w: MultiTransferWitness<C>,
}

impl<C: ZCurve> PoolDeposit<C> {
    /// The transfer the deposit's statement digest is computed over (`envelopeBinding` still 0).
    pub fn statement(&self) -> &MultiTransferStatement<C> {
        &self.st
    }

    /// The sender memo (commit-reveal; empty otherwise).
    pub fn memo(&self) -> &[u8] {
        &self.w.memo
    }
}

/// Step 1 of the pool deposit's transfer: the salt, the leg to `h_pool` and the memo, no proof.
#[allow(clippy::too_many_arguments)]
pub fn prepare_pool_deposit<C: ZCurve, R: RngCore + CryptoRng>(
    key: &ZetherKey<C>,
    header: Header,
    mode: TransferMode,
    h_pool: G<C>,
    v: u64,
    y_aud: G<C>,
    acc: Ciphertext<C>,
    balance: u64,
    rng: &mut R,
) -> Result<PoolDeposit<C>, ZError> {
    // ZAP-0015 (2) before anything is encrypted to the sink (review R2-1; `validate` repeats it in step 2)
    if encode_point::<C>(&h_pool) != crate::pool::h_pool_bytes(&header.chain_uid, &header.token) {
        return Err(ZError::BadStatement(
            "pool deposit: the leg's key is not the token's H_pool",
        ));
    }
    let header = Header {
        binding: Binding::Unwrap([0u8; 32]),
        ..header
    };
    // no cap: one leg, and the deposit's gas is the pool entry's, which the caller's quote holds to its chain's
    let (st, w) = build_multi(
        key,
        header,
        0,
        mode,
        true,
        &[(h_pool, v)],
        y_aud,
        acc,
        balance,
        0,
        None,
        None,
        rng,
    )?;
    Ok(PoolDeposit { st, w })
}

/// Step 2: the prepared transfer with `envelopeBinding = statement_digest`, checked and proved; nothing else changes.
pub fn prove_pool_deposit<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    prep: PoolDeposit<C>,
    statement_digest: [u8; 32],
    rng: &mut R,
) -> Result<
    (
        MultiTransferStatement<C>,
        MultiTransferProof<C>,
        MultiTransferWitness<C>,
    ),
    ZError,
> {
    if statement_digest == [0u8; 32] {
        return Err(ZError::BadStatement("pool deposit: statementDigest = 0"));
    }
    let PoolDeposit { mut st, w } = prep;
    st.header.binding = Binding::Unwrap(statement_digest);
    prove_built(gens, st, w, rng)
}

/// The legs `(Y_j, C_out_j, C_aud_j, D_aud_j)` of the values `vs` under the shared `s` and each copy's own `t_j` (all `O`
/// when `y_aud` is).
pub(crate) fn encrypt_legs<C: ZCurve>(
    keys: impl Iterator<Item = G<C>>,
    vs: &[Fr<C>],
    s: &Fr<C>,
    y_aud: &G<C>,
    t: &[Fr<C>],
) -> Vec<Leg<C>> {
    let (g, o, aud) = (generator::<C>(), G::<C>::zero(), !y_aud.is_zero());
    keys.zip(vs)
        .zip(t)
        .map(|((y, v), t)| Leg {
            y_t: y,
            c_out: g * v + y * s,
            c_aud: if aud { g * v + *y_aud * t } else { o },
            d_aud: if aud { g * t } else { o },
        })
        .collect()
}

/// Build a multi transfer (salt, legs, memo) without its proof: the statement and the witness, `γ` still unset. `second`:
/// `Y_c` and `payId` of a transfer with a second auditor (SAU-0010), whose every leg draws a `t_j` without the state's
/// copies too; its copies are [`crate::aud2`]'s.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_multi<C: ZCurve, R: RngCore + CryptoRng>(
    key: &ZetherKey<C>,
    header: Header,
    decoy_fee: u64,
    mode: TransferMode,
    pool: bool,
    recipients: &[(G<C>, u64)],
    y_aud: G<C>,
    acc: Ciphertext<C>,
    balance: u64,
    signer_gas: u64,
    tx_gas_cap: Option<u64>,
    second: Option<(&G<C>, &[u8; 32])>,
    rng: &mut R,
) -> Result<(MultiTransferStatement<C>, MultiTransferWitness<C>), ZError> {
    let mut header = header;
    let g = generator::<C>();
    if acc.c - secret_mul(&acc.d, &key.x)? != g * Fr::<C>::from(balance) {
        return Err(ZError::BadStatement("balance does not decrypt from acc"));
    }
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(ZError::BadStatement("recipient count"));
    }
    if header.beneficiary == [0u8; 32] && header.fee != 0 {
        return Err(ZError::BadStatement("fee without beneficiary"));
    }
    let fee = header.fee as u128 + recipients.len() as u128 * decoy_fee as u128;
    if fee >= 1u128 << N_V {
        return Err(ZError::BadStatement("txFee + M · decoyFee >= 2^n_v"));
    }
    header.fee = fee as u64;
    let total: u128 = recipients.iter().map(|(_, v)| *v as u128).sum();
    let b_prime = (balance as u128)
        .checked_sub(total + header.fee as u128)
        .ok_or(ZError::BadStatement("insufficient balance"))? as u64;
    // ABS-0011: a direct payment that names its auditor takes the relayed column, the safe side
    let relayed = match header.binding {
        Binding::Direct => false,
        Binding::Relayed(_) => true,
        Binding::Unwrap(_) => !pool,
    };
    let aud = !y_aud.is_zero();
    check_gas::<C>(
        mode,
        aud,
        relayed,
        recipients.len(),
        decoy_fee != 0,
        signer_gas,
        tx_gas_cap,
        second.is_some(),
    )?;
    let ctx = match second {
        None => salt_context::<C>(&header, &acc, &[&y_aud], recipients),
        Some((y_c, pay_id)) => crate::secret_cat(&[
            &crate::aud2::op_tag_aud2(mode),
            &salt_context::<C>(&header, &acc, &[&y_aud, y_c], recipients),
            pay_id,
        ]),
    };
    let own_t = aud || second.is_some();
    let (salt, s, t) = draw_salt::<C, R>(
        &key.x,
        &header,
        &key.ua(),
        if own_t { recipients.len() } else { 0 },
        &ctx,
        rng,
    )?;
    let t = if own_t {
        t
    } else {
        vec![Fr::<C>::zero(); recipients.len()]
    };
    header.salt = salt;
    let memo = if mode == TransferMode::Hash {
        let to = recipients
            .iter()
            .map(|(y, v)| (*v, if pool { [0u8; 32] } else { ua_of::<C>(y) }));
        seal_memo_to::<C>(&key.x, &header, &key.ua(), &salt, aud, to)?
    } else {
        Vec::new()
    };
    header.memo_hash = if memo.is_empty() {
        [0; 32]
    } else {
        keccak256(&memo)
    };
    let vs: Vec<Fr<C>> = recipients.iter().map(|(_, v)| Fr::<C>::from(*v)).collect();
    let legs = encrypt_legs(recipients.iter().map(|(y, _)| *y), &vs, &s, &y_aud, &t);
    let st = MultiTransferStatement {
        mode,
        pool,
        y_f: key.y,
        y_a: y_aud,
        acc,
        d_out: g * s,
        c_deb: g * vs.iter().copied().sum::<Fr<C>>() + key.y * s,
        legs,
        header,
    };
    let w = MultiTransferWitness {
        x: key.x,
        s,
        gamma_v: Vec::new(),
        v: vs,
        t,
        b: Fr::<C>::from(balance),
        b_prime: Fr::<C>::from(b_prime),
        gamma_b: Fr::<C>::zero(),
        memo,
        decoy_fee,
    };
    Ok((st, w))
}

/// The statement's checks, the commitment blinds `γ` (hedged over the final statement) and the proof of a built
/// transfer.
fn prove_built<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    st: MultiTransferStatement<C>,
    mut w: MultiTransferWitness<C>,
    rng: &mut R,
) -> Result<
    (
        MultiTransferStatement<C>,
        MultiTransferProof<C>,
        MultiTransferWitness<C>,
    ),
    ZError,
> {
    st.validate()?;
    let mut n = Nonces::new(&witness_bytes::<C>(&[&w.x], &st.encode()), rng)?;
    w.gamma_v = w.v.iter().map(|_| n.next::<C>()).collect();
    w.gamma_b = n.next::<C>();
    let p = prove_transfer_multi_core(gens, &st, &w, rng)?;
    Ok((st, p, w))
}

// ---------------------------------------------------------------------------------------------
// Burn
// ---------------------------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct BurnStatement<C: ZCurve> {
    pub header: Header,
    pub y_f: G<C>,
    pub acc: Ciphertext<C>,
}

impl<C: ZCurve> BurnStatement<C> {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.header.encode::<C>(op_tag_burn());
        b.extend(cat::<C>(&[&self.y_f, &self.acc.c, &self.acc.d]));
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        if b.len() != HEADER_LEN + 3 * point_len::<C>() {
            return Err(ZError::BadStatement("burn statement length"));
        }
        let header = Header::decode::<C>(b, op_tag_burn())?;
        let mut r = Reader::<C>::new(b, HEADER_LEN);
        Ok(Self {
            header,
            y_f: r.point()?,
            acc: Ciphertext {
                c: r.point()?,
                d: r.point()?,
            },
        })
    }

    /// `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock) ‖ Y_f` (§9).
    pub fn payload(&self) -> Vec<u8> {
        let mut b = payload_head(&self.header);
        b.extend(encode_point::<C>(&self.y_f));
        b
    }

    pub fn validate(&self) -> Result<(), ZError> {
        self.header.check_fee()?;
        // §10: 0 < amount <= maxDecryptableShielded (<= 2^54) — with fee < 2^64, amount + fee < r.
        if self.header.amount == 0 || self.header.amount > MAX_TOTAL_SHIELDED {
            return Err(ZError::BadStatement("burn amount outside (0, 2^54]"));
        }
        if self.header.salt != [0u8; 16] || self.header.memo_hash != [0u8; 32] {
            return Err(ZError::BadStatement("salt or memo on a burn"));
        }
        if self.y_f.is_zero() {
            return Err(ZError::BadStatement("Y = O"));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct BurnWitness<C: ZCurve> {
    pub x: Fr<C>,
    pub b: Fr<C>,
    pub b_prime: Fr<C>,
    pub gamma_b: Fr<C>,
}

impl<C: ZCurve> Drop for BurnWitness<C> {
    fn drop(&mut self) {
        for f in [
            &mut self.x,
            &mut self.b,
            &mut self.b_prime,
            &mut self.gamma_b,
        ] {
            f.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct BurnProof<C: ZCurve> {
    pub v_b: G<C>,
    pub a_y: G<C>,
    pub a_bal: G<C>,
    pub a_vb: G<C>,
    pub z_x: Fr<C>,
    pub z_b: Fr<C>,
    pub z_gb: Fr<C>,
    pub bp_b: RangeProof<C>,
}

impl<C: ZCurve> BurnProof<C> {
    fn commit_bytes(&self) -> Vec<u8> {
        cat::<C>(&[&self.v_b, &self.a_y, &self.a_bal, &self.a_vb])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.commit_bytes();
        b.extend(cat_s::<C>(&[&self.z_x, &self.z_b, &self.z_gb]));
        b.extend(self.bp_b.encode());
        b
    }

    pub fn wire_len() -> usize {
        20 * point_len::<C>() + 256
    }

    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        if b.len() != Self::wire_len() {
            return Err(ZError::BadProof("burn proof length"));
        }
        let mut r = Reader::<C>::new(b, 0);
        let p = Self {
            v_b: r.point()?,
            a_y: r.point()?,
            a_bal: r.point()?,
            a_vb: r.point()?,
            z_x: r.scalar()?,
            z_b: r.scalar()?,
            z_gb: r.scalar()?,
            bp_b: r.range_proof(N_B)?,
        };
        r.done()?;
        Ok(p)
    }
}

#[doc(hidden)]
pub fn prove_burn_core<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    st: &BurnStatement<C>,
    w: &BurnWitness<C>,
    rng: &mut R,
) -> Result<BurnProof<C>, ZError> {
    let (g, hb) = (gens.g, gens.h);
    let stmt = st.encode();
    let mut n = Nonces::new(
        &witness_bytes::<C>(&[&w.x, &w.b_prime, &w.gamma_b], &stmt),
        rng,
    )?;
    // early audit CZT-3: the Σ nonces wiped on every exit
    let ks: Zeroizing<[Fr<C>; 3]> = Zeroizing::new(std::array::from_fn(|_| n.next::<C>()));
    let [k_x, k_b, k_gb] = &*ks;
    let v_b = g * w.b_prime + hb * w.gamma_b;
    let a_y = g * k_x;
    let a_bal = g * k_b + secret_mul(&st.acc.d, k_x)?;
    let a_vb = g * k_b + hb * k_gb;
    let mut tr = Transcript::new();
    tr.absorb("statement", &stmt);
    tr.absorb("sigma.commit", &cat::<C>(&[&v_b, &a_y, &a_bal, &a_vb]));
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    let bp_b = bp::prove_low_bits(&mut tr, gens, N_B, &w.b_prime, &w.gamma_b, &mut n)?;
    Ok(BurnProof {
        v_b,
        a_y,
        a_bal,
        a_vb,
        z_x: *k_x + c * w.x,
        z_b: *k_b + c * w.b_prime,
        z_gb: *k_gb + c * w.gamma_b,
        bp_b,
    })
}

/// Native mirror of the on-chain burn verifier (E1, E5, E8 + BP(64, V_b)).
pub fn verify_burn<C: ZCurve>(
    gens: &Gens<C>,
    st: &BurnStatement<C>,
    p: &BurnProof<C>,
) -> Result<Transcript, ZError> {
    st.validate()?;
    let (g, hb) = (gens.g, gens.h);
    let mut tr = Transcript::new();
    tr.absorb("statement", &st.encode());
    tr.absorb("sigma.commit", &p.commit_bytes());
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    let one = Fr::<C>::from(1u64);
    let out = Fr::<C>::from(st.header.amount) + Fr::<C>::from(st.header.fee);
    is_zero_msm::<C>(&[g, st.y_f, p.a_y], &[p.z_x, -c, -one], "E1")?;
    is_zero_msm::<C>(
        &[g, st.acc.d, st.acc.c, p.a_bal],
        &[p.z_b + c * out, p.z_x, -c, -one],
        "E5",
    )?;
    is_zero_msm::<C>(&[g, hb, p.v_b, p.a_vb], &[p.z_b, p.z_gb, -c, -one], "E8")?;
    bp::verify(&mut tr, gens, N_B, &p.v_b, &p.bp_b)?;
    Ok(tr)
}

/// Build and prove a burn of `amount` (shielded units) to `header.recipient`.
pub fn prove_burn<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    key: &ZetherKey<C>,
    header: Header,
    acc: Ciphertext<C>,
    balance: u64,
    rng: &mut R,
) -> Result<(BurnStatement<C>, BurnProof<C>, BurnWitness<C>), ZError> {
    if acc.c - secret_mul(&acc.d, &key.x)? != generator::<C>() * Fr::<C>::from(balance) {
        return Err(ZError::BadStatement("balance does not decrypt from acc"));
    }
    let b_prime = (balance as u128)
        .checked_sub(header.amount as u128 + header.fee as u128)
        .ok_or(ZError::BadStatement("insufficient balance"))? as u64;
    let st = BurnStatement {
        header,
        y_f: key.y,
        acc,
    };
    st.validate()?;
    let mut n = Nonces::new(&witness_bytes::<C>(&[&key.x], &st.encode()), rng)?;
    let w = BurnWitness {
        x: key.x,
        b: Fr::<C>::from(balance),
        b_prime: Fr::<C>::from(b_prime),
        gamma_b: n.next::<C>(),
    };
    let p = prove_burn_core(gens, &st, &w, rng)?;
    Ok((st, p, w))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::Bls12381;
    use crate::elgamal::encrypt;
    use crate::pool::h_pool;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// Overview §2, ZAP-0015 (7): the multi-transfer builder under both pool opTags, `H_pool` the one receiver key,
    /// `bindingTag = ZTX_V1_DIRECT` with `envelopeBinding = statementDigest`, the memo's `toUA_1 = 0`; the plain
    /// multi-transfer decoder refuses a pool statement and the pool decoder a plain one.
    #[test]
    fn pool_tags_roundtrip() {
        type C = Bls12381;
        let gens = Gens::<C>::new();
        let key = ZetherKey::<C>::conf(&[7u8; 64], 60, 0).unwrap();
        let acc = encrypt(&key.y, 1_000_000, &Fr::<C>::from(987_654_321u64)).unwrap();
        let (uid, token, digest) = ([0x24u8; 32], [0x11u8; 20], [0x5du8; 32]);
        let header = Header {
            chain_id: 31337,
            chain_uid: uid,
            token,
            binding: Binding::Direct,
            send_counter: 3,
            acc_seq: 5,
            fee: 0,
            beneficiary: [0; 32],
            amount: 0,
            recipient: [0; 32],
            salt: [0; 16],
            memo_hash: [0; 32],
            valid_until_block: 1_000,
        };
        let hp = h_pool(&uid, &token);
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        assert_ne!(op_tag_pool_deposit(true), op_tag_pool_deposit(false));
        for mode in TransferMode::ALL {
            let prep = prepare_pool_deposit(
                &key,
                header.clone(),
                mode,
                hp,
                250_000,
                G::<C>::zero(),
                acc,
                1_000_000,
                &mut rng,
            )
            .unwrap();
            let (st, p, w) = prove_pool_deposit(&gens, prep, digest, &mut rng).unwrap();
            let b = st.encode();
            assert_eq!(b[..32], op_tag_pool_deposit(mode == TransferMode::Bundle));
            assert_eq!(b[160..192], keccak256(b"ZTX_V1_DIRECT"), "bindingTag");
            assert_eq!(b[192..224], digest, "envelopeBinding = statementDigest");
            assert_eq!(st.legs.len(), 1);
            assert!(st.legs[0].y_t == hp);
            let back = MultiTransferStatement::<C>::decode_pool(&b).unwrap();
            assert!(back == st);
            verify_transfer_multi(&gens, &back, &p).unwrap();
            assert!(matches!(
                MultiTransferStatement::<C>::decode(&b),
                Err(ZError::BadStatement("opTag"))
            ));
            let mut plain = b.clone();
            plain[..32].copy_from_slice(&mode.op_tag());
            assert!(matches!(
                MultiTransferStatement::<C>::decode_pool(&plain),
                Err(ZError::BadStatement("opTag"))
            ));
            if mode == TransferMode::Hash {
                let (_, _, legs) = open_memo::<C>(&key.x, &st.header, &key.ua(), &w.memo).unwrap();
                assert_eq!(
                    (legs[0].amount, legs[0].to_ua),
                    (250_000, [0u8; 32]),
                    "toUA_1 = 0"
                );
            }
        }
        let prep = prepare_pool_deposit(
            &key,
            header,
            TransferMode::Bundle,
            hp,
            1,
            G::<C>::zero(),
            acc,
            1_000_000,
            &mut rng,
        )
        .unwrap();
        let zero = prove_pool_deposit(&gens, prep, [0u8; 32], &mut rng);
        assert!(matches!(zero, Err(ZError::BadStatement(_))));
    }

    /// Review Z-6 (ZAP-0015 (2) `PoolSinkKey`): the pool deposit's one leg must be this token's `H_pool`; another
    /// token's sink, or any other key, is refused by the builder (before the amount is encrypted to it) and by the
    /// statement check; the token's own sink is accepted.
    #[test]
    fn pool_sink_is_the_tokens() {
        type C = Bls12381;
        let gens = Gens::<C>::new();
        let key = ZetherKey::<C>::conf(&[7u8; 64], 60, 0).unwrap();
        let acc = encrypt(&key.y, 1_000_000, &Fr::<C>::from(987_654_321u64)).unwrap();
        let (uid, token) = ([0x24u8; 32], [0x11u8; 20]);
        let header = Header {
            chain_id: 31337,
            chain_uid: uid,
            token,
            binding: Binding::Direct,
            send_counter: 3,
            acc_seq: 5,
            fee: 0,
            beneficiary: [0; 32],
            amount: 0,
            recipient: [0; 32],
            salt: [0; 16],
            memo_hash: [0; 32],
            valid_until_block: 1_000,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(43);
        let mut deposit = |sink: G<C>| {
            let prep = prepare_pool_deposit(
                &key,
                header.clone(),
                TransferMode::Bundle,
                sink,
                250_000,
                G::<C>::zero(),
                acc,
                1_000_000,
                &mut rng,
            )?;
            prove_pool_deposit(&gens, prep, [0x5d; 32], &mut rng)
        };
        let (st, _, _) = deposit(h_pool(&uid, &token)).unwrap();
        for (name, sink) in [
            ("another token's sink", h_pool(&uid, &[0x12; 20])),
            ("another chain's sink", h_pool(&[0x25; 32], &token)),
            ("an account key", key.y),
        ] {
            assert!(
                matches!(deposit(sink), Err(ZError::BadStatement(_))),
                "{name} accepted"
            );
            // refused by step 1 in both modes, before the amount is encrypted to it (review R2-1, CX2 A-1)
            for mode in [TransferMode::Bundle, TransferMode::Hash] {
                let prep = prepare_pool_deposit(
                    &key,
                    header.clone(),
                    mode,
                    sink,
                    250_000,
                    G::<C>::zero(),
                    acc,
                    1_000_000,
                    &mut ChaCha20Rng::seed_from_u64(44),
                );
                assert!(
                    matches!(prep, Err(ZError::BadStatement(_))),
                    "{name}, {mode:?}: prepared, the amount encrypted to it"
                );
            }
            let mut bad = st.clone();
            bad.legs[0].y_t = sink;
            assert!(bad.validate().is_err(), "{name} passed the statement check");
        }
    }

    /// Review Z-5 (Codex A-7, X-3, C-1, E-1): the pool deposit's transfer is built once, its digest computed over it, and
    /// that same transfer proved with the digest bound: under either digest every field but `envelopeBinding` is the
    /// prepared one, in both storage modes, and the proof verifies.
    #[test]
    fn pool_transfer_independent_of_digest() {
        type C = Bls12381;
        let gens = Gens::<C>::new();
        let key = ZetherKey::<C>::conf(&[7u8; 64], 60, 0).unwrap();
        let acc = encrypt(&key.y, 1_000_000, &Fr::<C>::from(987_654_321u64)).unwrap();
        let (uid, token) = ([0x24u8; 32], [0x11u8; 20]);
        let header = Header {
            chain_id: 31337,
            chain_uid: uid,
            token,
            binding: Binding::Direct,
            send_counter: 3,
            acc_seq: 5,
            fee: 0,
            beneficiary: [0; 32],
            amount: 0,
            recipient: [0; 32],
            salt: [0; 16],
            memo_hash: [0; 32],
            valid_until_block: 1_000,
        };
        for mode in TransferMode::ALL {
            let prep = || {
                prepare_pool_deposit(
                    &key,
                    header.clone(),
                    mode,
                    h_pool(&uid, &token),
                    250_000,
                    G::<C>::zero(),
                    acc,
                    1_000_000,
                    &mut ChaCha20Rng::seed_from_u64(44),
                )
                .unwrap()
            };
            let built = prep().statement().clone();
            // the caller's digest of the built transfer (a stand-in for §5's typed digest)
            let digest = keccak256(&built.encode());
            for d in [digest, [0x5e; 32]] {
                let (st, p, _) =
                    prove_pool_deposit(&gens, prep(), d, &mut ChaCha20Rng::seed_from_u64(45))
                        .unwrap();
                let mut back = st.clone();
                back.header.binding = Binding::Unwrap([0u8; 32]);
                assert!(
                    back == built,
                    "{mode:?}: the proved transfer is not the prepared one"
                );
                assert_eq!(st.encode()[192..224], d, "envelopeBinding");
                verify_transfer_multi(&gens, &st, &p).unwrap();
            }
        }
    }
}
