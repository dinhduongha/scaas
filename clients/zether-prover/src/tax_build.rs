// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Around the proof of a taxed payment (spec 2026-12-22-zether-taxed-payment, ZTX-0004; PTX-0010, PTX-0011): the sender's
//! `seedPay`, the salt's context, and the payment envelope of family 1 (`zether-pool`).
//!
//! ```text
//! payId    = keccak256("scaas.pay.meta.v3" ‖ salt ‖ keccak256(abi.encode(payNo, false, uint16(0), bytes(""))))
//! seedPay  = HKDF-SHA256(seed_zether, info = "ZTX/pay-env/v1" ‖ chainUid ‖ token ‖ fromUA ‖ be32(sendCounter) ‖ salt, L = 32)
//! coins    = SHAKE256("SCAAS-PAY-ENV-COINS-V1" ‖ seedPay ‖ u8(role) ‖ payId ‖ keccak256(kemPk))[0..64)
//! ss       = scheme 1 of the KEM record: SHA3-256(ss_M ‖ ss_X ‖ E ‖ pk_X ‖ "scaas.kem.1")
//! key      = HKDF-SHA256(ikm = ss, salt = ∅, info = "scaas/pay-envelope/v1" ‖ u8(family) ‖ u8(role)), 32 B
//! sealed   = AES-256-GCM(key, 0^96, salt ‖ payNo, aad = chainUid ‖ token ‖ recipientUA ‖ be8(kemVersion) ‖ payId ‖ u8(role))
//! envelope = mlkemCt (1,568) ‖ E (32) ‖ sealed (80) = 1,680 B
//! envHash  = keccak256(u8(n) ‖ (u8(role) ‖ envelope ‖ be8(kemVersion)) per envelope in role order), 0 without one
//! ```
//!
//! No Zether key touches an envelope (ARCH-POS-0013: the KEM is IND-CCA and the AEAD authenticates). The coins come from
//! `seedPay` alone, so the sender re-opens its envelope from state and its key; no build takes a caller's coins. The KEM
//! record's own check (whose key it is, which version is the latest) is the caller's, before this module sees a key.
//! UNAUDITED.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use curve25519_dalek::{montgomery::MontgomeryPoint, scalar::Scalar};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, MlKem1024};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::curve::{keccak256, Fr, ZCurve, G};
use crate::elgamal::Ciphertext;
use crate::tax::Block;
use crate::zether::{salt_context, sender_hkdf, sender_info, Header};
use crate::ZError;

type Dk = ml_kem::DecapsulationKey<MlKem1024>;
type Ek = ml_kem::EncapsulationKey<MlKem1024>;

/// The payment KEM record's family of a Zether token (ZAP-0054).
pub const FAMILY_ZETHER_POOL: u8 = 1;
/// `kemPk` of scheme 1: `0x01 ‖ ek (1,568) ‖ pk_X (32)`.
pub const KEM_PK_LEN: usize = 1_601;
pub const ENVELOPE_LEN: usize = 1_680;
const EK: usize = 1_568;
const CT: usize = 1_568;
const LABEL_SEED: &[u8] = b"ZTX/pay-env/v1";

/// Whose envelope: the payee's, or the second one, the tax account's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Payee = 0,
    TaxAccount = 1,
}

impl Role {
    /// The block word of the envelope's recipient.
    pub fn recipient(self, block: &Block) -> &[u8; 32] {
        match self {
            Role::Payee => &block.payee,
            Role::TaxAccount => &block.tax_account,
        }
    }
}

/// The payment reference behind `payId`: `PayMeta{salt, payNo, save = false, schema = 0, body = empty}`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PayRef {
    pub salt: [u8; 32],
    pub pay_no: [u8; 32],
}

impl PayRef {
    /// PTX-0010's commitment.
    pub fn pay_id(&self) -> [u8; 32] {
        // abi.encode(bytes32 payNo, bool false, uint16 0, bytes "")
        let mut meta = Zeroizing::new([0u8; 160]);
        meta[..32].copy_from_slice(&self.pay_no);
        meta[127] = 0x80;
        let inner = Zeroizing::new(keccak256(&meta[..]));
        keccak256(&crate::secret_cat(&[
            b"scaas.pay.meta.v3",
            &self.salt,
            &inner[..],
        ]))
    }

    /// Whether this reference commits to `pay_id`: a salt that is not 0 (CTR-MTX-0026, as `MtxPipelineLib` and every
    /// other reader of a payment reference) and its commitment. The one test of the builder, the sealer and the opener.
    pub fn commits_to(&self, pay_id: &[u8; 32]) -> bool {
        self.salt != [0u8; 32] && self.pay_id() == *pay_id
    }

    fn plain(&self) -> Zeroizing<[u8; 64]> {
        let mut p = Zeroizing::new([0u8; 64]);
        p[..32].copy_from_slice(&self.salt);
        p[32..].copy_from_slice(&self.pay_no);
        p
    }
}

/// An envelope to seal: the role and the recipient's KEM key at the version the call names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeTo {
    pub role: Role,
    pub kem_version: u64,
    pub kem_pk: Vec<u8>,
}

/// An envelope as the call carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub role: Role,
    pub kem_version: u64,
    pub bytes: Vec<u8>,
}

/// What an envelope is bound to: its `aad`.
#[derive(Clone, Copy)]
pub struct EnvelopeContext<'a> {
    pub family: u8,
    pub role: Role,
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    pub recipient: &'a [u8; 32],
    pub kem_version: u64,
    pub pay_id: &'a [u8; 32],
}

impl EnvelopeContext<'_> {
    fn aad(&self) -> Vec<u8> {
        [
            &self.chain_uid[..],
            self.token,
            self.recipient,
            &self.kem_version.to_be_bytes(),
            self.pay_id,
            &[self.role as u8],
        ]
        .concat()
    }

    fn cipher(&self, ss: &[u8; 32]) -> Aes256Gcm {
        let mut k = Zeroizing::new([0u8; 32]);
        let info = [
            &b"scaas/pay-envelope/v1"[..],
            &[self.family, self.role as u8],
        ]
        .concat();
        Hkdf::<Sha256>::new(None, ss)
            .expand(&info, &mut k[..])
            .expect("L <= 255*32");
        Aes256Gcm::new_from_slice(&k[..]).expect("32-byte key")
    }

    /// `salt ‖ payNo` when the AEAD opens and the pair commits to this `payId`.
    fn unseal(&self, ss: &[u8; 32], sealed: &[u8]) -> Option<PayRef> {
        let aad = self.aad();
        let payload = Payload {
            msg: sealed,
            aad: &aad,
        };
        let plain = Zeroizing::new(
            self.cipher(ss)
                .decrypt(&Nonce::from([0; 12]), payload)
                .ok()?,
        );
        let r = PayRef {
            salt: plain.get(..32)?.try_into().ok()?,
            pay_no: plain.get(32..)?.try_into().ok()?,
        };
        r.commits_to(self.pay_id).then_some(r)
    }
}

/// `(ct ‖ E, ss)` of scheme 1 under the coins of `seed`, `None` for a key the public check refuses (CTR-UA-0079: its length,
/// its scheme byte, an `ek` coefficient `≥ q`, a `pk_X` that is not canonical or of small order).
#[allow(clippy::type_complexity)]
fn encapsulate(
    seed: &[u8; 32],
    c: &EnvelopeContext,
    kem_pk: &[u8],
) -> Option<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    if kem_pk.len() != KEM_PK_LEN || kem_pk[0] != 1 {
        return None;
    }
    let (ek, pk_x) = kem_pk[1..].split_at(EK);
    let ek = Ek::new(&ml_kem::Key::<Ek>::try_from(ek).ok()?).ok()?;
    let pk_x: [u8; 32] = pk_x.try_into().ok()?;
    // 1·u is u's canonical encoding: bit 255 set or u >= p changes it (the small orders give the zero share below)
    if (MontgomeryPoint(pk_x) * Scalar::ONE).to_bytes() != pk_x {
        return None;
    }
    let mut coins = Zeroizing::new([0u8; 64]);
    let mut h = Shake256::default();
    for p in [
        &b"SCAAS-PAY-ENV-COINS-V1"[..],
        seed,
        &[c.role as u8],
        c.pay_id,
        &keccak256(kem_pk),
    ] {
        h.update(p);
    }
    h.finalize_xof().read(&mut coins[..]);
    let m = Zeroizing::new(ml_kem::B32::try_from(&coins[..32]).ok()?);
    let e: Zeroizing<[u8; 32]> = Zeroizing::new(coins[32..].try_into().ok()?);
    let ss_x = Zeroizing::new(MontgomeryPoint(pk_x).mul_clamped(*e).to_bytes());
    let big_e = MontgomeryPoint::mul_base_clamped(*e).to_bytes();
    if *ss_x == [0; 32] {
        return None;
    }
    let (ct, ss_m) = ek.encapsulate_deterministic(&m);
    let ss_m = Zeroizing::new(ss_m);
    let ss = combine(&ss_m[..], &ss_x, &big_e, &pk_x);
    Some(([&ct[..], &big_e].concat(), ss))
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], e: &[u8; 32], pk_x: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for p in [ss_m, ss_x, e, pk_x, b"scaas.kem.1"] {
        Digest::update(&mut h, p);
    }
    Zeroizing::new(h.finalize().into())
}

/// Seal `r` to `kem_pk` under the coins of `seed` (`seedPay`). `r` must commit to the context's `payId`.
pub fn seal_envelope(
    seed: &[u8; 32],
    c: &EnvelopeContext,
    kem_pk: &[u8],
    r: &PayRef,
) -> Result<Vec<u8>, ZError> {
    if !r.commits_to(c.pay_id) {
        return Err(ZError::BadStatement(
            "envelope: payId is not its reference's",
        ));
    }
    seal_unchecked(seed, c, kem_pk, r)
}

/// A build's reference and envelopes before anything is drawn: the reference `block.pay_id` commits to, no envelope without
/// one, at most one a role and in role order. A KEM key is [`seal_envelope`]'s to refuse.
pub fn check_envelopes(
    block: &Block,
    reference: Option<&PayRef>,
    envelopes: &[EnvelopeTo],
) -> Result<(), ZError> {
    if reference.is_some_and(|r| !r.commits_to(&block.pay_id)) {
        return Err(ZError::BadStatement("tax: payId is not its reference's"));
    }
    if reference.is_none() && !envelopes.is_empty() {
        return Err(ZError::BadStatement("tax: an envelope without a reference"));
    }
    if envelopes.len() > 2 || !envelopes.is_sorted_by(|a, b| a.role < b.role) {
        return Err(ZError::BadStatement("tax: one envelope a role, in order"));
    }
    Ok(())
}

/// The envelopes [`check_envelopes`] admits, each to its role's recipient in `block`, under the coins of `seed`; `chain`: the
/// chain UID and the token.
pub fn seal_envelopes(
    seed: &[u8; 32],
    chain: (&[u8; 32], &[u8; 20]),
    block: &Block,
    reference: Option<&PayRef>,
    envelopes: &[EnvelopeTo],
) -> Result<Vec<Envelope>, ZError> {
    let Some(r) = reference else {
        return Ok(Vec::new());
    };
    envelopes
        .iter()
        .map(|e| {
            let c = EnvelopeContext {
                family: FAMILY_ZETHER_POOL,
                role: e.role,
                chain_uid: chain.0,
                token: chain.1,
                recipient: e.role.recipient(block),
                kem_version: e.kem_version,
                pay_id: &block.pay_id,
            };
            Ok(Envelope {
                role: e.role,
                kem_version: e.kem_version,
                bytes: seal_envelope(seed, &c, &e.kem_pk, r)?,
            })
        })
        .collect()
}

fn seal_unchecked(
    seed: &[u8; 32],
    c: &EnvelopeContext,
    kem_pk: &[u8],
    r: &PayRef,
) -> Result<Vec<u8>, ZError> {
    let (mut out, ss) = encapsulate(seed, c, kem_pk)
        .ok_or(ZError::BadStatement("envelope: not a scheme 1 KEM key"))?;
    let (plain, aad) = (r.plain(), c.aad());
    let payload = Payload {
        msg: &plain[..],
        aad: &aad,
    };
    let sealed = c
        .cipher(&ss)
        .encrypt(&Nonce::from([0; 12]), payload)
        .map_err(|_| ZError::BadStatement("envelope: AEAD"))?;
    out.extend(sealed);
    debug_assert_eq!(out.len(), ENVELOPE_LEN);
    Ok(out)
}

/// The recipient's opening with its 96-byte KEM seed (`d ‖ z ‖ sk_X`, CTR-UA-0032). Every failure is the one answer `None`:
/// a wrong length, another key, a changed byte of the envelope or of the context, a pair that commits to another `payId`.
pub fn open_envelope(kem_seed: &[u8; 96], c: &EnvelopeContext, envelope: &[u8]) -> Option<PayRef> {
    if envelope.len() != ENVELOPE_LEN {
        return None;
    }
    let d_z = Zeroizing::new(ml_kem::Seed::try_from(&kem_seed[..64]).ok()?);
    let dk = Dk::from_seed(*d_z);
    let sk_x: Zeroizing<[u8; 32]> = Zeroizing::new(kem_seed[64..].try_into().ok()?);
    let pk_x = MontgomeryPoint::mul_base_clamped(*sk_x).to_bytes();
    let (ct, rest) = envelope.split_at(CT);
    let (big_e, sealed) = rest.split_at(32);
    let big_e: [u8; 32] = big_e.try_into().ok()?;
    let ss_m = Zeroizing::new(dk.decapsulate(&ml_kem::Ciphertext::<MlKem1024>::try_from(ct).ok()?));
    let ss_x = Zeroizing::new(MontgomeryPoint(big_e).mul_clamped(*sk_x).to_bytes());
    if *ss_x == [0; 32] {
        return None;
    }
    c.unseal(&combine(&ss_m[..], &ss_x, &big_e, &pk_x), sealed)
}

/// The sender's own envelope, from state and its key: `seed` its `seedPay`, `kem_pk` the recipient's key at the recorded
/// version. `None` when the version's key is no longer the one it sealed to (ZTX-0005's replaced record), as for any failure.
pub fn reopen_envelope(
    seed: &[u8; 32],
    c: &EnvelopeContext,
    kem_pk: &[u8],
    envelope: &[u8],
) -> Option<PayRef> {
    let (head, ss) = encapsulate(seed, c, kem_pk)?;
    let sealed = envelope.strip_prefix(&head[..])?;
    c.unseal(&ss, sealed)
}

/// Block word 11: 0 without an envelope. The envelopes in role order.
pub fn env_hash(envelopes: &[Envelope]) -> [u8; 32] {
    if envelopes.is_empty() {
        return [0; 32];
    }
    let mut b = vec![envelopes.len() as u8];
    for e in envelopes {
        b.push(e.role as u8);
        b.extend_from_slice(&e.bytes);
        b.extend_from_slice(&e.kem_version.to_be_bytes());
    }
    keccak256(&b)
}

/// `seedPay` (ZTX-0004): its label is used by no other derivation, so for the same chain UID and token an envelope's coins
/// share nothing with `s`, a `t_j` or the memo key.
pub fn seed_pay<C: ZCurve>(
    x: &Fr<C>,
    h: &Header,
    from_ua: &[u8; 32],
    salt: &[u8; 16],
) -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    sender_hkdf::<C>(x, &sender_info(LABEL_SEED, h, from_ua, salt), &mut seed[..]);
    seed
}

/// One envelope's part of the salt's context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeSalt {
    pub role: Role,
    pub recipient: [u8; 32],
    pub kem_version: u64,
    /// `keccak256(kemPk)`
    pub kem_pk_hash: [u8; 32],
    /// `keccak256(salt_meta ‖ payNo)`
    pub reference_hash: [u8; 32],
}

/// The context a taxed build's salt is hedged over (ZTX-0004): the built one, the block words but `envHash`, `taxClass`, and
/// each envelope's fields; `auditors`: `Y_a`, then `Y_c` with a second auditor, whose op tag its builder puts first. A stuck random source then repeats a salt, and with it `s`, every `t_j` and the coins, only for a
/// byte-identical payment.
pub(crate) fn tax_salt_context<C: ZCurve>(
    h: &Header,
    acc: &Ciphertext<C>,
    auditors: &[&G<C>],
    legs: &[(G<C>, u64)],
    block: &Block,
    tax_class: u8,
    envelopes: &[EnvelopeSalt],
) -> Zeroizing<Vec<u8>> {
    let mut env = Vec::with_capacity(1 + 105 * envelopes.len()); // hashes and public words
    env.push(envelopes.len() as u8);
    for e in envelopes {
        env.push(e.role as u8);
        env.extend_from_slice(&e.recipient);
        env.extend_from_slice(&e.kem_version.to_be_bytes());
        env.extend_from_slice(&e.kem_pk_hash);
        env.extend_from_slice(&e.reference_hash);
    }
    crate::secret_cat(&[
        &salt_context::<C>(h, acc, auditors, legs),
        &block.encode()[..352],
        &[tax_class],
        &env,
    ])
}

/// `kemPk = 0x01 ‖ ek ‖ X25519(sk_X, 9)` of a 96-byte KEM seed (CTR-UA-0032), for the vectors and tests: a wallet publishes
/// its key through `ua-rs`.
#[cfg(feature = "test-hooks")]
pub fn kem_public_key(kem_seed: &[u8; 96]) -> Vec<u8> {
    use ml_kem::KeyExport;
    let ek = Dk::from_seed(ml_kem::Seed::try_from(&kem_seed[..64]).expect("64 bytes"))
        .encapsulation_key()
        .to_bytes();
    let sk_x: [u8; 32] = kem_seed[64..].try_into().expect("32 bytes");
    let pk_x = MontgomeryPoint::mul_base_clamped(sk_x).to_bytes();
    [&[1u8][..], &ek, &pk_x].concat()
}

/// The sealer without its reference check, so that a test shows the opener refuses a pair that does not commit itself (a
/// salt of 0, CTR-MTX-0026). Never in a product build.
#[cfg(feature = "test-hooks")]
pub mod hooks {
    use super::*;

    pub fn seal_any(
        seed: &[u8; 32],
        c: &EnvelopeContext,
        kem_pk: &[u8],
        r: &PayRef,
    ) -> Result<Vec<u8>, ZError> {
        seal_unchecked(seed, c, kem_pk, r)
    }
}
