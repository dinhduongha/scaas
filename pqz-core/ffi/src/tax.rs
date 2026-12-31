// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A taxed confidential payment's build (spec 2026-12-22-pqz-taxed-payment PTX-0022; feature `prove`): the encryption, the
//! sealed openings of an opening token and the guard "one `seed_enc` seals one payment". UNAUDITED.
//!
//! ```text
//! coins   = SHAKE256("SCAAS-PQZ-OPEN-TAX-COINS-V1" ‖ seed_grp(g) ‖ u8(role) ‖ u8(leg) ‖ keccak256(kemPk))[0..64)
//! kek     = HKDF-SHA256(ikm = ss, salt = ∅, info = "SCAAS-PQZ-OPEN-TAX-KEK-V1" ‖ u8(role) ‖ u8(leg)), 32 B
//! opening = mlkemCt ‖ x25519Eph ‖ AES-256-GCM(kek, 0^96, seed_grp(g), aad)                                   (1,648 B)
//! aad     = chainUid ‖ token(20) ‖ ua ‖ be8(keyVersion) ‖ keccak256(P(u_g) ‖ P(v))      v: the auditor's, its copies of
//!                                                                                      the group in leg order
//! ```
//!
//! Role 0 a recipient, `leg` its index in the payment (0 the payee, 1 the tax account, 2 the fee payee); role 1 the auditor,
//! `leg` the group's number (1 payment, 2 fee). KEM scheme 1, as [`crate::opening`].
//!
//! The payment reference `salt ‖ payNo` (64 B), which `payId` commits to: with `S = 0` in up to two envelopes (PTX-0011),
//! with `S = 1` sealed once for the payment group (PTX-0016):
//!
//! ```text
//! coins     = SHAKE256("SCAAS-PAY-ENV-COINS-V1" ‖ seedPay ‖ u8(role) ‖ payId ‖ keccak256(kemPk))[0..64)
//! envelope  = mlkemCt ‖ x25519Eph ‖ AES-256-GCM(HKDF(ss, ∅, "scaas/pay-envelope/v1" ‖ u8(family) ‖ u8(role)), 0^96,
//!             salt ‖ payNo, chainUid ‖ token(20) ‖ recipientUA ‖ be8(kemVersion) ‖ payId ‖ u8(role))              (1,680 B)
//! ctx       = chainUid ‖ token(20) ‖ payee ‖ taxAccount ‖ auditorUA (0 when off) ‖ payId
//! sealedRef = AES-256-GCM(HKDF(seed_grp(1), ∅, "SCAAS-PQZ-TAX-PAYREF-V1" ‖ ctx), 0^96, salt ‖ payNo, ctx)            (80 B)
//! envHash   = keccak256(u8(n) ‖ (u8(role) ‖ envelope ‖ be8(kemVersion)) in role order), keccak256(1 ‖ 2 ‖ sealedRef), or 0
//! ```
//!
//! The guard's fingerprint of a payment, kept in memory only:
//!
//! ```text
//! keccak256("SCAAS-PQZ-SEAL-GUARD-TAX-V1" ‖ chainUid ‖ token(20) ‖ form ‖ [P(u_f)] ‖ P(v_f) ‖ P(u_pay) ‖ [P(u_fee)]
//!           ‖ (party_j ‖ P(v_j) ‖ [P(v_a,j)]) in leg order ‖ [party_a] ‖ payId
//!           ‖ S = 1: [keccak256(salt ‖ payNo)]
//!           ‖ S = 0: (u8(role) ‖ recipientUA ‖ be8(kemVersion) ‖ keccak256(kemPk) ‖ keccak256(salt ‖ payNo)) per envelope)
//! form    = u8(S) ‖ u8(F) ‖ u8(A), each 0 or 1         (they say which brackets are there, the reference's and the envelopes'
//!                                                       number aside: 0 or 32 bytes, 105 bytes each, at the end)
//! party   = ua ‖ keccak256(pk) ‖ be8(keyVersion) ‖ [keccak256(openKem) with S = 1]
//! ```
//!
//! **The pool's taxed payout** (spec 2026-12-22-pqz-pool-taxed-payment PPX-0012, PPX-0013) is the same build with `seed_pay` in
//! `seed_enc`'s place ([`Source::Pool`]): no sender leg, every group from `seed_grp` on both key classes, the fee leg in the
//! payment group where the set's bound holds three legs. Its fingerprint has the pool's form and no sender's objects:
//!
//! ```text
//! keccak256("SCAAS-PQZ-SEAL-GUARD-TAX-V1" ‖ chainUid ‖ token(20) ‖ u8(S) ‖ u8(F) ‖ u8(G) ‖ u8(A) ‖ nf(64) ‖ salt(16) ‖ P(u_pay)
//!           ‖ [P(u_fee)] ‖ the legs, the auditor, payId and the reference's inputs as above)               G groups
//! ```
//!
//! **With the second auditor C** (spec 2026-12-27-second-auditor SAU-0024, SAU-0028; [`Payment::second`]) the same build under
//! labels of its own, [`Labels`]: no opening, seal guard or sealed reference of a payment with C is one of a payment without.
//! C is one more reader of the payment group (role 2, `leg` 1, `v` its copy of the payee's leg); `ctx` has `secondAuditorUA`
//! after `auditorUA`; the fingerprint has `party_c ‖ P(v_c)` after the auditor's party.
use crate::opening::{digits, keccak, open_from, seal_to, Hasher, Role, SealError, Sealer};
use crate::opening::{KEM_PK, MLKEM_CT, OPENING};
use crate::pqzl::{self as pl, EncMulti, NodeFault, PK_BYTES};
use crate::tax_enc::{self, balance_groups, grp_seed, pool_groups_aud2, Auditors};
use crate::tax_enc::{enc_tax_aud2, enc_tax_pool_aud2};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// What a payment seals under: the built labels, or those of a payment with the second auditor.
struct Labels {
    coins: &'static [u8],
    kek: &'static [u8],
    pay_ref: &'static [u8],
    guard: &'static [u8],
}
const BUILT: Labels = Labels {
    coins: b"SCAAS-PQZ-OPEN-TAX-COINS-V1",
    kek: b"SCAAS-PQZ-OPEN-TAX-KEK-V1",
    pay_ref: b"SCAAS-PQZ-TAX-PAYREF-V1",
    guard: b"SCAAS-PQZ-SEAL-GUARD-TAX-V1",
};
const AUD2: Labels = Labels {
    coins: b"SCAAS-PQZ-OPEN-TAX-AUD2-COINS-V1",
    kek: b"SCAAS-PQZ-OPEN-TAX-AUD2-KEK-V1",
    pay_ref: b"SCAAS-PQZ-TAX-AUD2-PAYREF-V1",
    guard: b"SCAAS-PQZ-SEAL-GUARD-TAX-AUD2-V1",
};
const fn labels(second: bool) -> &'static Labels {
    if second {
        &AUD2
    } else {
        &BUILT
    }
}

/// One reader of a taxed payment: its UA, its PQZ key at `key_version`, its opening KEM key (`S = 1`; not read otherwise).
#[derive(Clone, Copy)]
pub struct Party<'a> {
    pub ua: &'a [u8; 32],
    pub key_version: u64,
    pub pk: &'a [u8; PK_BYTES],
    pub kem_pk: &'a [u8],
}

/// What a taxed payment is paid from.
#[derive(Clone, Copy)]
pub enum Source<'a> {
    /// a confidential balance (op 16): the sender's key and its new balance's digits
    Balance {
        pk_f: &'a [u8; PK_BYTES],
        d_f: [u8; 16],
    },
    /// a pool's step-A record (op 17): its nullifier's eight `be8` words, and this build's own fresh salt, both already in
    /// `seed_pay`; the caller draws the salt, never step A's
    Pool {
        nf: &'a [u8; 64],
        salt: &'a [u8; 16],
    },
}

/// A taxed payment to build. The digits are secret and the caller's to clear.
#[derive(Clone, Copy)]
pub struct Payment<'a> {
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    /// `S`: an opening token
    pub split: bool,
    pub source: Source<'a>,
    /// the payee, the tax account and, with a hidden fee, the fee payee, each with its amount's digits
    pub legs: &'a [(Party<'a>, [u8; 16])],
    pub auditor: Option<Party<'a>>,
    /// the payer's second auditor C (SAU-0024): a copy of the payee's leg, on an opening token an opening of the payment group
    pub second: Option<Party<'a>>,
    /// the block word, 0 without a reference
    pub pay_id: &'a [u8; 32],
    /// the reference to seal, which `pay_id` commits to: `None` seals none (it may be handed over off chain). With `S = 0` and no
    /// envelope it is checked against `pay_id` and **not sealed**: the payee then sees `payId` alone.
    pub reference: Option<Reference>,
    /// `S = 0` with a reference: who gets an envelope, in role order; empty on an opening token
    pub envelopes: &'a [EnvelopeTo<'a>],
}

/// `salt ‖ payNo`, the opening of a `payId` (`save = false`, `schema = 0`, an empty body). Its `Debug` names neither: a log line
/// would publish the document's number and the opening of its public commitment.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    pub salt: [u8; 32],
    pub pay_no: [u8; 32],
}

impl std::fmt::Debug for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Reference(..)")
    }
}

/// `salt ‖ payNo` in one buffer, cleared on drop.
struct Plain([u8; 64]);
impl Drop for Plain {
    fn drop(&mut self) {
        pl::clear(&mut self.0);
    }
}

/// A recipient of an envelope: role 0 the payee, 1 the tax account, its UA and its payment KEM key at `kem_version`.
#[derive(Clone, Copy)]
pub struct EnvelopeTo<'a> {
    pub role: u8,
    pub ua: &'a [u8; 32],
    pub kem_version: u64,
    pub kem_pk: &'a [u8],
}

/// One sealed opening and who reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub role: Role,
    /// the recipient's leg; an auditor's group number
    pub leg: u8,
    pub bytes: Vec<u8>,
}

/// A built payment: the groups in the statement's order (`u_pay`, `[u_fee]`, `[u_f]`; a pool payout has no `u_f` and its
/// `v_f` is 0); with `S = 1` its openings, group by group, the recipients in leg order, then the auditor, then the payment
/// group's second auditor.
pub struct Built {
    pub enc: EncMulti,
    pub openings: Vec<Opening>,
    /// `S = 1` with a reference: `sealedRef`, 80 B
    pub sealed_ref: Option<Vec<u8>>,
    /// `S = 0`: the envelopes asked for, in their order, 1,680 B each
    pub envelopes: Vec<Vec<u8>>,
    /// the block word `envHash`
    pub env_hash: [u8; 32],
}

/// The family byte of the PQZ routes' envelopes (`pqz-pool`; 1 is `zether-pool`).
pub const FAMILY_PQZ: u8 = 2;
/// `mlkemCt ‖ x25519Eph ‖ sealed(64 + 16)`
pub const ENVELOPE: usize = MLKEM_CT + 32 + 80;
pub const SEALED_REF: usize = 80;

impl Reference {
    fn plain(&self) -> Plain {
        let mut b = Plain([0; 64]);
        b.0[..32].copy_from_slice(&self.salt);
        b.0[32..].copy_from_slice(&self.pay_no);
        b
    }

    /// `keccak256("scaas.pay.meta.v3" ‖ salt ‖ keccak256(abi.encode(payNo, false, uint16(0), bytes(""))))` (CTR-MTX-0026).
    pub fn pay_id(&self) -> [u8; 32] {
        let mut meta = [0u8; 160]; // payNo ‖ save ‖ schema ‖ the body's offset 128 ‖ its length 0
        meta[..32].copy_from_slice(&self.pay_no);
        meta[127] = 128;
        let h = keccak(&[&meta]);
        pl::clear(&mut meta);
        keccak(&[b"scaas.pay.meta.v3", &self.salt, &h])
    }

    /// Whether it is the opening of `pay_id`. A zero salt is none, as in the contract, `ua-rs` and `clientkeys`: `payNo` could be
    /// guessed from such a `payId` (PTX-0010).
    fn commits_to(&self, pay_id: &[u8; 32]) -> bool {
        self.salt != [0; 32] && self.pay_id() == *pay_id
    }

    /// The reference in an opened plaintext, when it commits to `pay_id`; the plaintext is cleared either way.
    fn of(mut plain: Vec<u8>, pay_id: &[u8; 32]) -> Option<Reference> {
        let r = plain.split_at_checked(32).and_then(|(salt, pay_no)| {
            Some(Reference {
                salt: salt.try_into().ok()?,
                pay_no: pay_no.try_into().ok()?,
            })
        });
        pl::clear(&mut plain);
        r.filter(|r| r.commits_to(pay_id))
    }
}

/// Where an envelope belongs: everything its `aad` and its key's `info` name.
#[derive(Clone, Copy)]
pub struct EnvelopeAt<'a> {
    pub family: u8,
    pub role: u8,
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    pub recipient: &'a [u8; 32],
    pub kem_version: u64,
    pub pay_id: &'a [u8; 32],
}

impl EnvelopeAt<'_> {
    /// a family (1 `zether-pool`, 2 `pqz-pool`) and a role (0 the payee, 1 the tax account) the format has
    fn known(&self) -> bool {
        matches!((self.family, self.role), (1 | 2, 0 | 1))
    }
    fn aad(&self) -> Vec<u8> {
        [
            &self.chain_uid[..],
            self.token,
            self.recipient,
            &self.kem_version.to_be_bytes(),
            self.pay_id,
            &[self.role],
        ]
        .concat()
    }
    fn info(&self) -> Vec<u8> {
        [&b"scaas/pay-envelope/v1"[..], &[self.family, self.role]].concat()
    }
}

fn envelope_coins(at: &EnvelopeAt, kem_pk: &[u8], seed_pay: &[u8; 32]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(b"SCAAS-PAY-ENV-COINS-V1");
    h.update(seed_pay);
    h.update(&[at.role]);
    h.update(at.pay_id);
    h.update(&keccak(&[kem_pk]));
    let mut cn = [0; 64];
    h.finalize_xof().read(&mut cn);
    cn
}

/// The envelope of `r` to `kem_pk` from `seed_pay`, the payment's own seed. Never `pub` in a production build: the guard of
/// [`Sealer::build_tax`] is what keeps one seed to one payment.
fn seal_envelope(
    at: &EnvelopeAt,
    r: &Reference,
    kem_pk: &[u8],
    seed_pay: &[u8; 32],
) -> Option<Vec<u8>> {
    let mut cn = envelope_coins(at, kem_pk, seed_pay);
    let out = seal_to(kem_pk, &cn, &at.info(), &r.plain().0, &at.aad());
    pl::clear(&mut cn);
    out
}

/// The reference in an envelope, with the recipient's KEM seed (`d ‖ z ‖ sk_X`) and key; `None` for every failure, a
/// plaintext that does not commit to `payId` and a family or role the format does not have included.
pub fn open_envelope(
    at: &EnvelopeAt,
    kem_seed: &[u8; 96],
    kem_pk: &[u8],
    envelope: &[u8],
) -> Option<Reference> {
    if envelope.len() != ENVELOPE || !at.known() {
        return None;
    }
    Reference::of(
        open_from(kem_seed, kem_pk, envelope, &at.info(), &at.aad())?,
        at.pay_id,
    )
}

/// The sender's own read of an envelope it sealed, from `seed_pay` (`seed_enc` on this route) and the recipient's KEM key of that
/// version, once the blob's `ownTag` verifies (the blob is the sender's own); `None` for every failure, as [`open_envelope`].
pub fn open_own_envelope(
    at: &EnvelopeAt,
    seed_pay: &[u8; 32],
    kem_pk: &[u8],
    envelope: &[u8],
) -> Option<Reference> {
    if envelope.len() != ENVELOPE || kem_pk.len() != KEM_PK || !at.known() {
        return None;
    }
    let mut cn = envelope_coins(at, kem_pk, seed_pay);
    let pt = crate::opening::open_own(kem_pk, &cn, &at.info(), envelope, &at.aad());
    pl::clear(&mut cn);
    Reference::of(pt?, at.pay_id)
}

/// The context of an opening token's sealed reference: its key's and its `aad`'s.
#[derive(Clone, Copy)]
pub struct RefContext<'a> {
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    pub payee: &'a [u8; 32],
    pub tax_account: &'a [u8; 32],
    /// 0 with the auditor off
    pub auditor: &'a [u8; 32],
    /// the payment's second auditor: its context, key and label are then SAU-0024's
    pub second_auditor: Option<&'a [u8; 32]>,
    pub pay_id: &'a [u8; 32],
}

impl RefContext<'_> {
    fn bytes(&self) -> Vec<u8> {
        [
            &self.chain_uid[..],
            self.token,
            self.payee,
            self.tax_account,
            self.auditor,
            self.second_auditor.map_or(&[][..], |c| c),
            self.pay_id,
        ]
        .concat()
    }

    fn key(&self, seed_grp1: &[u8; 32]) -> [u8; 32] {
        let mut k = [0; 32];
        Hkdf::<Sha256>::new(None, seed_grp1)
            .expand_multi_info(
                &[labels(self.second_auditor.is_some()).pay_ref, &self.bytes()],
                &mut k,
            )
            .expect("HKDF length");
        k
    }

    fn seal(&self, seed_grp1: &[u8; 32], r: &Reference) -> Option<Vec<u8>> {
        let mut k = self.key(seed_grp1);
        let out = Aes256Gcm::new_from_slice(&k).expect("32-byte key").encrypt(
            &Nonce::from([0; 12]),
            Payload {
                msg: &r.plain().0,
                aad: &self.bytes(),
            },
        );
        pl::clear(&mut k);
        out.ok()
    }

    /// The reference in `sealed` for a reader of the payment group; `None` for every failure, a plaintext that does not commit to
    /// `payId` included. The seed comes from the reader's own check of its credit ([`check_recipient`], [`check_auditor`]) and
    /// from nowhere else; the caller records that check's outcome first, and nothing of this answer changes it or anything the
    /// wallet sends (PTX-0016 "Reading", ARCH-POS-0013).
    pub fn open(&self, seed: &GroupSeed, sealed: &[u8]) -> Option<Reference> {
        self.open_with(&seed.0, sealed)
    }

    /// The sender's own read, from its `seed_enc` and the PQZ keys of the payee and the tax account the payment named, once the
    /// blob's `ownTag` verifies (the blob is the sender's own).
    pub fn open_own(
        &self,
        seed_enc: &[u8; 32],
        pk_payee: &[u8; PK_BYTES],
        pk_tax: &[u8; PK_BYTES],
        sealed: &[u8],
    ) -> Option<Reference> {
        let leg = |ua, pk| tax_enc::Leg { ua, pk, d: [0; 16] };
        let legs = [leg(self.payee, pk_payee), leg(self.tax_account, pk_tax)];
        let mut seed = grp_seed(seed_enc, 1, &legs);
        let r = self.open_with(&seed, sealed);
        pl::clear(&mut seed);
        r
    }

    fn open_with(&self, seed_grp1: &[u8; 32], sealed: &[u8]) -> Option<Reference> {
        if sealed.len() != SEALED_REF {
            return None;
        }
        let mut k = self.key(seed_grp1);
        let pt = Aes256Gcm::new_from_slice(&k).expect("32-byte key").decrypt(
            &Nonce::from([0; 12]),
            Payload {
                msg: sealed,
                aad: &self.bytes(),
            },
        );
        pl::clear(&mut k);
        Reference::of(pt.ok()?, self.pay_id)
    }
}

fn ref_context<'a>(p: &Payment<'a>) -> RefContext<'a> {
    RefContext {
        chain_uid: p.chain_uid,
        token: p.token,
        payee: p.legs[0].0.ua,
        tax_account: p.legs[1].0.ua,
        auditor: p.auditor.map_or(&[0; 32], |a| a.ua),
        second_auditor: p.second.map(|c| c.ua),
        pay_id: p.pay_id,
    }
}

/// What every step after it takes for granted, checked before anything is copied, hashed or encrypted: two or three legs, a third
/// one with a UA (the block's `feePayee = 0` says there is none, so no statement could carry it), at most two envelopes, and
/// each KEM key that is read of scheme 1's length. On an opening token a second auditor's opening KEM key is not the fee payee's
/// (`EQUAL_OPENING_KEYS`, SAU-0024): equal bytes are one secret, and each would read the other's group.
fn shape_ok(p: &Payment) -> bool {
    let kem = |k: &[u8]| k.len() == KEM_PK;
    matches!(p.legs.len(), 2 | 3)
        && p.legs.get(2).is_none_or(|(w, _)| *w.ua != [0; 32])
        && p.envelopes.len() <= 2
        && p.envelopes.iter().all(|e| kem(e.kem_pk))
        && (!p.split
            || p.legs
                .iter()
                .map(|l| &l.0)
                .chain(&p.auditor)
                .chain(&p.second)
                .all(|w| kem(w.kem_pk)))
        && (!p.split
            || p.second
                .zip(p.legs.get(2))
                .is_none_or(|(c, (fee, _))| c.kem_pk != fee.kem_pk))
}

/// What a payment may ask to seal: a reference its `payId` commits to, under a salt that is not 0; envelopes only with `S = 0` and a reference, each role
/// once, in order, to that role's own UA.
fn reference_ok(p: &Payment) -> bool {
    let named = p.envelopes.iter().map(|e| e.role);
    let roles =
        named.clone().all(|r| r < 2) && named.clone().zip(named.skip(1)).all(|(a, b)| a < b);
    p.reference.as_ref().is_none_or(|r| r.commits_to(p.pay_id))
        && (p.envelopes.is_empty() || (!p.split && p.reference.is_some()))
        && roles
        && p.envelopes
            .iter()
            .all(|e| e.ua == p.legs[e.role as usize].0.ua)
}

/// `(sealedRef, envelopes, envHash)` of a payment that passed the guard and [`reference_ok`].
type Sealed = (Option<Vec<u8>>, Vec<Vec<u8>>, [u8; 32]);
fn seal_reference(p: &Payment, seed_enc: &[u8; 32]) -> Option<Sealed> {
    let Some(r) = &p.reference else {
        return Some((None, Vec::new(), [0; 32]));
    };
    if p.split {
        let mut seed = grp_seed(seed_enc, 1, &raw_legs(p, false)[..2]);
        let s = ref_context(p).seal(&seed, r);
        pl::clear(&mut seed);
        let s = s?;
        let h = keccak(&[&[1, 2], &s]);
        return Some((Some(s), Vec::new(), h));
    }
    let mut out = Vec::new();
    let mut h = vec![p.envelopes.len() as u8];
    for e in p.envelopes {
        let at = EnvelopeAt {
            family: FAMILY_PQZ,
            role: e.role,
            chain_uid: p.chain_uid,
            token: p.token,
            recipient: e.ua,
            kem_version: e.kem_version,
            pay_id: p.pay_id,
        };
        let env = seal_envelope(&at, r, e.kem_pk, seed_enc)?;
        h.push(e.role);
        h.extend_from_slice(&env);
        h.extend_from_slice(&e.kem_version.to_be_bytes());
        out.push(env);
    }
    let h = if out.is_empty() {
        [0; 32]
    } else {
        keccak(&[&h])
    };
    Some((None, out, h))
}

/// The encapsulation coins of an opening: `m ‖ e`.
fn coins(l: &Labels, seed_grp: &[u8; 32], role: Role, leg: u8, kem_pk: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(l.coins);
    h.update(seed_grp);
    h.update(&[role as u8, leg]);
    h.update(&keccak(&[kem_pk]));
    let mut c = [0; 64];
    h.finalize_xof().read(&mut c);
    c
}

/// The `info` of an opening's `kek`.
fn kek_info(l: &Labels, role: Role, leg: u8) -> Vec<u8> {
    [l.kek, &[role as u8, leg]].concat()
}

/// An opening's `aad`: `who`'s, over the group's `u` and the ciphertexts `who` reads.
fn aad(
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    who: &Party,
    u: &[u8; PK_BYTES],
    vs: &[[u8; 128]],
) -> Vec<u8> {
    let mut h = Hasher::new();
    h.packed(&u[..]);
    vs.iter().for_each(|v| _ = h.packed(v));
    [
        &chain_uid[..],
        token,
        who.ua,
        &who.key_version.to_be_bytes(),
        &h.done(),
    ]
    .concat()
}

/// The opening of a group's seed to `who`, a function of the seed.
fn seal_opening(
    l: &Labels,
    seed: &[u8; 32],
    role: Role,
    leg: u8,
    who: &Party,
    aad: &[u8],
) -> Option<Vec<u8>> {
    let mut cn = coins(l, seed, role, leg, who.kem_pk);
    let o = seal_to(who.kem_pk, &cn, &kek_info(l, role, leg), seed, aad);
    pl::clear(&mut cn);
    o
}

/// A group's number and legs: 1 the payment's (payee, tax account; the fee payee too where a pool payout's groups are one), 2
/// the fee's. With a second auditor and no opening the payee's leg may be a group alone, the others the second.
fn groups(p: &Payment) -> impl Iterator<Item = (u8, std::ops::Range<usize>)> {
    let n = p.legs.len();
    let [a, b] = match p.source {
        Source::Balance { .. } => balance_groups(p.split, n, &auditors(p)),
        Source::Pool { .. } => pool_groups_aud2(p.split, n, &auditors(p)),
    };
    [(1, a), (2, b)].into_iter().filter(|(_, r)| !r.is_empty())
}

fn auditors<'a>(p: &Payment<'a>) -> Auditors<'a> {
    Auditors {
        state: p.auditor.map(|a| a.pk),
        second: p.second.map(|c| c.pk),
    }
}

/// The legs as the encryption takes them; without `digits` with zero ones, for the seeds and the masks.
fn raw_legs<'a>(p: &Payment<'a>, digits: bool) -> Vec<tax_enc::Leg<'a>> {
    p.legs
        .iter()
        .map(|(w, d)| tax_enc::Leg {
            ua: w.ua,
            pk: w.pk,
            d: if digits { *d } else { [0; 16] },
        })
        .collect()
}

/// The payment's fingerprint (this module's doc): every input of the build `seed_enc` fixes.
fn fingerprint(p: &Payment, c: &EncMulti) -> [u8; 32] {
    let mut h = Hasher::new();
    let party = |h: &mut Hasher, w: &Party| {
        h.put(w.ua)
            .put(&keccak(&[&w.pk[..]]))
            .put(&w.key_version.to_be_bytes());
        if p.split {
            h.put(&keccak(&[w.kem_pk]));
        }
    };
    let (fee, aud) = (p.legs.len() == 3, p.auditor.is_some());
    h.put(labels(p.second.is_some()).guard)
        .put(p.chain_uid)
        .put(p.token);
    let n = groups(p).count();
    match p.source {
        Source::Balance { .. } => {
            h.put(&[p.split as u8, fee as u8, aud as u8]);
            if p.split {
                h.packed(&c.groups[n].u[..]);
            }
            h.packed(&c.v_f);
        }
        Source::Pool { nf, salt } => {
            h.put(&[p.split as u8, fee as u8, n as u8, aud as u8])
                .put(nf)
                .put(salt);
        }
    }
    for g in &c.groups[..n] {
        h.packed(&g.u[..]);
    }
    for (j, (w, _)) in p.legs.iter().enumerate() {
        party(&mut h, w);
        h.packed(&c.v[j]);
        if aud {
            h.packed(&c.v_a[j]);
        }
    }
    if let Some(a) = &p.auditor {
        party(&mut h, a);
    }
    if let Some(s) = &p.second {
        party(&mut h, s);
        c.v_c.iter().for_each(|v| _ = h.packed(v));
    }
    h.put(p.pay_id);
    let plain = p.reference.as_ref().map(|r| keccak(&[&r.plain().0]));
    if p.split {
        plain.iter().for_each(|x| _ = h.put(x));
    }
    for e in p.envelopes {
        h.put(&[e.role]).put(e.ua).put(&e.kem_version.to_be_bytes());
        h.put(&keccak(&[e.kem_pk]));
        plain.iter().for_each(|x| _ = h.put(x));
    }
    h.done()
}

/// The openings of an opening token's payment, each group's seed derived here from `seed_enc`.
fn openings(p: &Payment, c: &EncMulti, seed_enc: &[u8; 32]) -> Option<Vec<Opening>> {
    let legs = raw_legs(p, false);
    let names = labels(p.second.is_some());
    let mut out = Vec::new();
    let mut ok = true;
    for (g, js) in groups(p) {
        let mut seed = grp_seed(seed_enc, g as u32, &legs[js.clone()]);
        let u = &c.groups[g as usize - 1].u;
        let mut one = |role: Role, leg: u8, who: &Party, vs: &[[u8; 128]]| {
            let o = seal_opening(
                names,
                &seed,
                role,
                leg,
                who,
                &aad(p.chain_uid, p.token, who, u, vs),
            );
            ok &= o.is_some();
            out.extend(o.map(|bytes| Opening { role, leg, bytes }));
        };
        for j in js.clone() {
            one(Role::Recipient, j as u8, &p.legs[j].0, &c.v[j..j + 1]);
        }
        if let Some(a) = &p.auditor {
            one(Role::Auditor, g, a, &c.v_a[js]);
        }
        if let Some(s) = p.second.as_ref().filter(|_| g == 1) {
            one(Role::SecondAuditor, g, s, &c.v_c);
        }
        pl::clear(&mut seed);
    }
    ok.then_some(out)
}

/// The payment's encryption; without `digits` its masks.
fn encrypt(p: &Payment, digits: bool, seed: &[u8; 32]) -> Result<Option<EncMulti>, NodeFault> {
    let mut legs = raw_legs(p, digits);
    let a = auditors(p);
    let enc = match p.source {
        Source::Balance { pk_f, d_f } => {
            let d_f = if digits { d_f } else { [0; 16] };
            enc_tax_aud2(p.split, pk_f, d_f, &legs, a, seed)
        }
        Source::Pool { .. } => enc_tax_pool_aud2(p.split, &legs, a, seed),
    };
    legs.iter_mut().for_each(|l| pl::clear(&mut l.d));
    enc
}

/// Whether `seed_enc` gives every `u` of `c`: the build again with zero digits, `u` being a function of the seeds alone. It is a
/// second encryption of the whole payment, and in [`Sealer::build_tax`] only a wrong core could make it `false`. Its ciphertexts
/// are the payment's masks: their drop clears them on every exit, a fault after the first group included.
fn gives_u(p: &Payment, c: &EncMulti, seed_enc: &[u8; 32]) -> Result<bool, NodeFault> {
    let Some(e) = encrypt(p, false, seed_enc)? else {
        return Ok(false);
    };
    Ok(e.groups.len() == c.groups.len() && e.groups.iter().zip(&c.groups).all(|(a, b)| a.u == b.u))
}

impl From<NodeFault> for SealError {
    fn from(_: NodeFault) -> SealError {
        SealError::NodeFault
    }
}

impl Sealer {
    /// Builds a taxed payment from `seed_enc` (a pool payout: from its `seed_pay`): the encryption of its form, with `S = 1`
    /// its openings, and its reference sealed as asked. **One `seed_enc` builds one payment:** the same payment again gives the same bytes, any other is
    /// [`SealError::SeedReused`], in every form, also when nothing is sealed: build it under a fresh build salt (the statement's),
    /// never under this seed. The reference's own salt is another value: 32 random secret bytes, never the statement's. The guard
    /// answers before the reference is looked at, so where the reference is sealed (a sealed reference with `S = 1`, an
    /// envelope with `S = 0`) a retry with a mistyped `payNo` is `SeedReused` first; with `S = 0` and no envelope the fingerprint
    /// holds nothing of it, and that retry is `Refused`.
    ///
    /// `Refused`: not two or three legs, a third one with UA 0, two equal PQZ keys (compared before any draw) or one that is
    /// not canonical, a digit above 15, on an opening token a second auditor whose opening KEM key is the fee payee's, a form the set
    /// does not have, a KEM key that is not scheme 1 (a party's opening key with `S = 1`, an envelope's
    /// recipient's), a reference `payId` does not commit to or with a zero salt, an envelope its form does not take, or not
    /// in role order. It does not say which, nor whose key. `NodeFault`: a fault of this process, never a verdict on the payment.
    /// Nothing is returned, and the seed is not recorded, on any error.
    ///
    /// **The caller's, not checked here:** `split` is the token's opening flag; each key belongs to its UA and version and is
    /// registered; the payee is the first leg and the tax account the second; `kem_pk` of a [`Party`] is its opening KEM key and
    /// that of an [`EnvelopeTo`] its payment KEM key (both have one length); the fee payee's opening KEM key is no other
    /// reader's (`EQUAL_OPENING_KEYS`: that key would read the payment group too); the memo is sealed after this call
    /// answered (its keystream is the salt's); the amounts meet the terms. The statement must name the same chain, token,
    /// UAs, public keys and `payId` as `p` and the `envHash` returned, and the stored record the same key versions: no relation
    /// ties a UA or a version to an opening, so with another one the proof verifies and that reader skips its credit.
    pub fn build_tax(&mut self, seed_enc: &[u8; 32], p: &Payment) -> Result<Built, SealError> {
        if !shape_ok(p) {
            return Err(SealError::Refused);
        }
        let enc = encrypt(p, true, seed_enc)?;
        self.seal_tax(seed_enc, p, enc.ok_or(SealError::Refused)?)
    }

    /// The guard and the seals over a payment's ciphertexts.
    fn seal_tax(
        &mut self,
        seed_enc: &[u8; 32],
        p: &Payment,
        enc: EncMulti,
    ) -> Result<Built, SealError> {
        let fp = fingerprint(p, &enc);
        let key = self.admit(seed_enc, &fp)?;
        if !gives_u(p, &enc, seed_enc)? {
            return Err(SealError::Refused);
        }
        if !reference_ok(p) {
            return Err(SealError::Refused);
        }
        let openings = if p.split {
            openings(p, &enc, seed_enc).ok_or(SealError::Refused)?
        } else {
            Vec::new()
        };
        let (sealed_ref, envelopes, env_hash) =
            seal_reference(p, seed_enc).ok_or(SealError::Refused)?;
        self.record(key, fp);
        Ok(Built {
            enc,
            openings,
            sealed_ref,
            envelopes,
            env_hash,
        })
    }

    /// Test hook: [`Sealer::build_tax`]'s guard over ciphertexts the caller gives.
    #[cfg(feature = "test-hooks")]
    pub fn seal_tax_hook(
        &mut self,
        seed_enc: &[u8; 32],
        p: &Payment,
        enc: EncMulti,
    ) -> Result<Built, SealError> {
        self.seal_tax(seed_enc, p, enc)
    }
}

/// The coins and the `kek` info of an opening, for tests.
#[cfg(feature = "test-hooks")]
pub fn opening_inputs(
    seed_grp: &[u8; 32],
    role: Role,
    leg: u8,
    kem_pk: &[u8],
) -> ([u8; 64], Vec<u8>) {
    (
        coins(&BUILT, seed_grp, role, leg, kem_pk),
        kek_info(&BUILT, role, leg),
    )
}

/// [`opening_inputs`] of a payment with the second auditor.
#[cfg(feature = "test-hooks")]
pub fn opening_inputs_aud2(
    seed_grp: &[u8; 32],
    role: Role,
    leg: u8,
    kem_pk: &[u8],
) -> ([u8; 64], Vec<u8>) {
    (
        coins(&AUD2, seed_grp, role, leg, kem_pk),
        kek_info(&AUD2, role, leg),
    )
}

/// Test hooks: an envelope and a sealed reference outside the guard, the reference's key (the vectors' rows), and the KEM and
/// AEAD of an opening from coins, `info` and `aad` a test writes itself.
#[cfg(feature = "test-hooks")]
pub mod hooks {
    use super::*;
    pub fn seal_raw(
        kem_pk: &[u8],
        coins: &[u8; 64],
        info: &[u8],
        msg: &[u8],
        aad: &[u8],
    ) -> Option<Vec<u8>> {
        seal_to(kem_pk, coins, info, msg, aad)
    }
    pub fn envelope(
        at: &EnvelopeAt,
        r: &Reference,
        kem_pk: &[u8],
        seed_pay: &[u8; 32],
    ) -> Option<Vec<u8>> {
        seal_envelope(at, r, kem_pk, seed_pay)
    }
    pub fn sealed_ref(at: &RefContext, seed_grp1: &[u8; 32], r: &Reference) -> Option<Vec<u8>> {
        at.seal(seed_grp1, r)
    }
    pub fn open_ref(at: &RefContext, seed_grp1: &[u8; 32], sealed: &[u8]) -> Option<Reference> {
        at.open_with(seed_grp1, sealed)
    }
    pub fn ref_key(at: &RefContext, seed_grp1: &[u8; 32]) -> [u8; 32] {
        at.key(seed_grp1)
    }
}

/// The guard's fingerprint, for tests.
#[cfg(feature = "test-hooks")]
pub fn fingerprint_hook(p: &Payment, c: &EncMulti) -> [u8; 32] {
    fingerprint(p, c)
}

// ------------------------------------------------------------------ reading (PTX-0016 "Reading", PTX-0022, CLI-SGN-0051)

/// One group of an opening token's taxed payment as state holds it: two legs are the payment group (the payee, the tax
/// account), one is the fee group (the fee payee).
#[derive(Clone, Copy)]
pub struct Group<'a> {
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    pub u: &'a [u8; PK_BYTES],
    pub legs: &'a [GroupLeg<'a>],
    /// the auditor of the landing (the blob record's, never the token's current one)
    pub auditor: Option<GroupAuditor<'a>>,
    /// the payment's second auditor (the entry's second-auditor words'), in every group of the payment: it chooses the openings'
    /// labels
    pub second: Option<GroupSecond<'a>>,
}

/// The second auditor in a [`Group`] of its payment.
#[derive(Clone, Copy)]
pub enum GroupSecond<'a> {
    /// the payment group: its one copy, of the payee's leg, and its opening
    Reads(GroupAuditor<'a>),
    /// the fee group: the payment has a second auditor, which reads nothing here
    Named,
}

/// A leg of a [`Group`]: its reader, the ciphertext and the opening stored for it.
#[derive(Clone, Copy)]
pub struct GroupLeg<'a> {
    pub who: Party<'a>,
    pub v: &'a [u8; 128],
    pub opening: &'a [u8],
}

/// The auditor of a [`Group`]: its copies in leg order and its one opening of the group.
#[derive(Clone, Copy)]
pub struct GroupAuditor<'a> {
    pub who: Party<'a>,
    pub vs: &'a [[u8; 128]],
    pub opening: &'a [u8],
}

/// A group's seed that passed its reader's check. Only [`check_recipient`] and [`check_auditor`] make one; it shows nothing and is
/// cleared on drop.
pub struct GroupSeed([u8; 32]);

impl Drop for GroupSeed {
    fn drop(&mut self) {
        pl::clear(&mut self.0);
    }
}

impl std::fmt::Debug for GroupSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("GroupSeed(..)")
    }
}

/// A leg as its auditor finds it; the digits are cleared on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditedLeg {
    /// the digits of the auditor's copy of this leg; `None`: that copy has none, which says nothing of the other leg
    pub d: Option<[u8; 16]>,
    /// the recipient's own ciphertext and opening are good too; `false`: an honest recipient skips the credit
    /// (`recipient-unreadable`, CLI-SGN-0051). For the auditor's own report alone: never sent, and no payment depends on it
    pub recipient_reads: bool,
    /// the payee's leg of a payment with a second auditor: whether C can read it (`v_c` the same digits, `O_c` the seed's);
    /// `None` on another leg or without one. For the report alone, as above
    pub second_reads: Option<bool>,
}

impl Drop for AuditedLeg {
    fn drop(&mut self) {
        if let Some(d) = &mut self.d {
            pl::clear(d);
        }
    }
}

impl Group<'_> {
    /// The group's number, 1 the payment's, 2 the fee's; `None`: no group has these legs and copies.
    fn number(&self) -> Option<u8> {
        let n = self.legs.len();
        if !matches!(n, 1 | 2) {
            return None;
        }
        let copies = self.auditor.is_none_or(|a| a.vs.len() == n)
            && self.second.is_none_or(|c| match c {
                GroupSecond::Reads(c) => n == 2 && c.vs.len() == 1,
                GroupSecond::Named => n == 1,
            });
        copies.then(|| 3 - n as u8)
    }

    fn aad(&self, who: &Party, vs: &[[u8; 128]]) -> Vec<u8> {
        aad(self.chain_uid, self.token, who, self.u, vs)
    }

    fn labels(&self) -> &'static Labels {
        labels(self.second.is_some())
    }

    /// C with its copy: the payment group's.
    fn reader_c(&self) -> Option<GroupAuditor<'_>> {
        match self.second? {
            GroupSecond::Reads(c) => Some(c),
            GroupSecond::Named => None,
        }
    }

    /// The seed in one stored opening; `None` for every failure. A seed alone accepts nothing: [`Group::verify`].
    fn unseal(
        &self,
        kem_seed: &[u8; 96],
        role: Role,
        leg: u8,
        who: &Party,
        vs: &[[u8; 128]],
        opening: &[u8],
    ) -> Option<GroupSeed> {
        if opening.len() != OPENING {
            return None;
        }
        let info = kek_info(self.labels(), role, leg);
        let mut pt = open_from(kem_seed, who.kem_pk, opening, &info, &self.aad(who, vs))?;
        let seed = pt.as_slice().try_into().ok().map(GroupSeed);
        pl::clear(&mut pt);
        seed
    }

    /// The group re-encrypted from `seed` and compared with what is stored: per leg the digits of its `v` and whether its
    /// opening is the seed's, the same for the auditor. `None`: the seed does not give `u`. `Err`: the re-encryption did not run.
    fn verify(&self, g: u8, seed: &GroupSeed) -> Result<Option<Vec<CheckedLeg>>, NodeFault> {
        let raw: Vec<_> = self
            .legs
            .iter()
            .map(|l| tax_enc::Leg {
                ua: l.who.ua,
                pk: l.who.pk,
                d: [0; 16],
            })
            .collect();
        let pk_a = self.auditor.map(|a| a.who.pk);
        let pk_c = self.reader_c().map(|c| c.who.pk);
        let mut e = tax_enc::empty();
        if tax_enc::enc_group(&mut e, &raw, None, pk_a, pk_c, &seed.0)?.is_none()
            || e.groups[0].u[..] != self.u[..]
        {
            return Ok(None);
        }
        // a KEM key of another length is refused before it is hashed, so it decides only its own reader's opening (X2-2)
        let sealed = |role, leg, who: &Party, vs: &[[u8; 128]], stored: &[u8]| {
            who.kem_pk.len() == KEM_PK
                && seal_opening(self.labels(), &seed.0, role, leg, who, &self.aad(who, vs))
                    .is_some_and(|o| o == stored)
        };
        let auditor = self
            .auditor
            .is_none_or(|a| sealed(Role::Auditor, g, &a.who, a.vs, a.opening));
        let second = self.reader_c().map(|c| {
            let d = c.vs.first().and_then(|v| digits(v, &e.v_c[0]));
            let opening = sealed(Role::SecondAuditor, g, &c.who, c.vs, c.opening);
            d.filter(|_| opening)
        });
        let first = 2 * (g - 1);
        let legs = self.legs.iter().enumerate().map(|(i, l)| {
            let vs = std::slice::from_ref(l.v);
            CheckedLeg {
                own: digits(l.v, &e.v[i]),
                copy: self.auditor.and_then(|a| digits(&a.vs[i], &e.v_a[i])),
                opening: sealed(Role::Recipient, first + i as u8, &l.who, vs, l.opening),
                auditor,
                second: second.filter(|_| i == 0),
            }
        });
        Ok(Some(legs.collect()))
    }
}

/// What [`Group::verify`] finds of one leg: its digits, those of its auditor copy, whether each opening is the seed's.
struct CheckedLeg {
    own: Option<[u8; 16]>,
    copy: Option<[u8; 16]>,
    opening: bool,
    auditor: bool,
    /// the payee's leg of a group with a second auditor: the digits of its copy where its opening is the seed's too
    second: Option<Option<[u8; 16]>>,
}

impl CheckedLeg {
    /// The recipient's verdict on its own leg: its digits, where its opening and the auditor's part are good.
    fn held(&self, audited: bool) -> Option<[u8; 16]> {
        let d = self.own.filter(|_| self.opening && self.auditor);
        d.filter(|_| !audited || self.copy == self.own)
    }

    fn second_reads(&self) -> Option<bool> {
        let d = self.second?;
        Some(d.is_some() && d == self.own)
    }
}

impl Drop for CheckedLeg {
    fn drop(&mut self) {
        for d in [&mut self.own, &mut self.copy].into_iter().flatten() {
            pl::clear(d);
        }
        if let Some(Some(d)) = &mut self.second {
            pl::clear(d);
        }
    }
}

/// The holder check of a taxed credit on its reader's own leg (PTX-0022, CLI-SGN-0051 with `seed_leg` replaced by the group's
/// seed), with the reader's opening KEM seed of the key version the leg is encrypted to; `leg` is the payment's index (0 the
/// payee, 1 the tax account, 2 the fee payee). Unseal, re-encrypt the group, compare `u`, the leg's `v` and opening byte for
/// byte and, with an auditor, its copy of this leg and its opening. The digits of an accepted credit, those of the group's other
/// leg (the tax account's to the payee, the payee's to the tax account; `None` for the fee group or a `v` of no digits) and the
/// group's seed; `Ok(None)` for every failure alike: skip. The other leg's digits are read only once the reader's own credit is
/// accepted and decide nothing (the seller's `opened` read, PTX-0015). The PQZ secret is never an input. `Err(NodeFault)`: the
/// check did not run, which is no outcome, never a skip and never a mark (PQH-1).
///
/// PTX-0022: "The recipient's check is the holder check (CLI-SGN-0051) on its own leg: re-derive the group, re-encrypt, compare
/// `u_g` and its `v` bytes; it never applies its PQZ secret to the credit." So another leg's ciphertext or opening decides
/// nothing here.
///
/// **The caller's, not checked here** (each is a skip if wrong, and a skip may be marked): `leg` is the reader's index in the
/// payment; `c` holds every leg of the group and, when the blob record names an auditor, that auditor with all its copies
/// (`auditor: None` for an audited group skips the auditor's part of the check); each key and KEM key is the one of its UA
/// and version the record names; the KEM seed is the reader's of the version the leg is encrypted to.
pub fn check_recipient(
    open_kem_seed: &[u8; 96],
    c: &Group,
    leg: u8,
) -> Result<Option<Recipient>, NodeFault> {
    let Some((g, i, l)) = c.number().and_then(|g| {
        let i = (leg as usize).checked_sub(2 * (g as usize - 1))?;
        Some((g, i, c.legs.get(i)?))
    }) else {
        return Ok(None);
    };
    let vs = std::slice::from_ref(l.v);
    let Some(seed) = c.unseal(open_kem_seed, Role::Recipient, leg, &l.who, vs, l.opening) else {
        return Ok(None);
    };
    let Some(legs) = c.verify(g, &seed)? else {
        return Ok(None);
    };
    let x = &legs[i];
    let d = x.held(c.auditor.is_some());
    // the payee's other leg is the tax account's and the reverse; a fee payee has none (a pool's group of three legs too)
    let other = [Some(1), Some(0)].get(i).copied().flatten();
    let other = other.and_then(|k| legs.get(k)).and_then(|y| y.own);
    let second_reads = legs[0].second_reads();
    Ok(d.map(|d| Recipient {
        d,
        other,
        second_reads,
        seed,
    }))
}

/// C's own check of a payment on an opening token (SAU-0024), with its opening KEM seed and without its PQZ secret: its own part
/// (`u_pay`, `v_c`, `O_c`, byte for byte), then the recipient's check for the payee's leg and for the tax account's (both `v`,
/// both openings, with the state's auditor its two copies and its opening). The payee's digits, the tax account's and the
/// payment group's seed (the sealed reference's reader); `Ok(None)` (`unreadable`) for every failure alike: to C the payment did
/// not happen. `Err(NodeFault)`: the check did not run, no outcome. The caller's part is [`check_recipient`]'s.
pub fn check_second_auditor(
    open_kem_seed: &[u8; 96],
    c: &Group,
) -> Result<Option<Recipient>, NodeFault> {
    let (Some(g @ 1), Some(s)) = (c.number(), c.reader_c()) else {
        return Ok(None);
    };
    let seed = c.unseal(
        open_kem_seed,
        Role::SecondAuditor,
        g,
        &s.who,
        s.vs,
        s.opening,
    );
    let Some(seed) = seed else {
        return Ok(None);
    };
    let Some(legs) = c.verify(g, &seed)? else {
        return Ok(None);
    };
    let audited = c.auditor.is_some();
    let read = legs[0].held(audited).zip(legs[1].held(audited));
    let read = read.filter(|_| legs[0].second_reads() == Some(true));
    Ok(read.map(|(d, tax)| Recipient {
        d,
        other: Some(tax),
        second_reads: Some(true),
        seed,
    }))
}

/// What [`check_recipient`] accepts. Its `Debug` names no digit: a log line would publish both legs' amounts. The digits are
/// cleared on drop, the seed by its own.
pub struct Recipient {
    /// the reader's digits
    pub d: [u8; 16],
    /// the group's other leg's digits, if it has them
    pub other: Option<[u8; 16]>,
    /// whether the payment's second auditor can read it; `None` without one. It decided nothing: to C an unreadable payment did
    /// not happen, to its recipients it did (SAU-0023)
    pub second_reads: Option<bool>,
    /// the group's seed
    pub seed: GroupSeed,
}

impl Drop for Recipient {
    fn drop(&mut self) {
        pl::clear(&mut self.d);
        if let Some(d) = &mut self.other {
            pl::clear(d);
        }
    }
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Recipient(..)")
    }
}

/// The auditor's check of its opening of a group, with its opening KEM seed: the opening opens, its seed gives `u` and the
/// opening is the seed's. Then one result per leg, in order: the digits of its copy, `None` for a copy that has none (that
/// leg's alone: the other leg still reads, fourth review OW-1), and the group's seed. `Ok(None)` (`unreadable`) when the
/// opening does not open, the seed does not give `u` or the opening is not the seed's, alike; `Err(NodeFault)` as
/// [`check_recipient`]. So an auditor whose PQZ key in the record is another key reads the seed and no copy (every `d` is
/// `None`): its own opening gave it that seed, and nothing else is revealed (controller 2026-12-23).
///
/// PTX-0016 "Reading": "the auditor only after the check of its own opening of the payment group has passed (the seed re-encrypts
/// to its copies, CTR-PQZ-0040; an unreadable opening reads nothing)". Per leg here; the spec's sentence is to say so (text
/// batch).
///
/// **The caller's, not checked here:** `c` holds every leg of the group and all the auditor's copies in leg order, as the blob
/// record of the landing names them, with the auditor's own key, version and KEM key; the KEM seed is the auditor's of that
/// version. A wrong one is `unreadable`.
pub fn check_auditor(
    open_kem_seed: &[u8; 96],
    c: &Group,
) -> Result<Option<(Vec<AuditedLeg>, GroupSeed)>, NodeFault> {
    let (Some(g), Some(a)) = (c.number(), c.auditor) else {
        return Ok(None);
    };
    let Some(seed) = c.unseal(open_kem_seed, Role::Auditor, g, &a.who, a.vs, a.opening) else {
        return Ok(None);
    };
    let Some(legs) = c.verify(g, &seed)? else {
        return Ok(None);
    };
    if !legs.iter().all(|x| x.auditor) {
        return Ok(None);
    }
    let read = legs.iter().map(|x| AuditedLeg {
        d: x.copy,
        recipient_reads: x.copy.is_some() && x.opening && x.own == x.copy,
        second_reads: x.second.map(|d| d.is_some() && d == x.copy),
    });
    Ok(Some((read.collect(), seed)))
}

/// Test hook: the seed one opening of a built payment carries, without the check.
#[cfg(feature = "test-hooks")]
pub fn open_opening_hook(
    open_kem_seed: &[u8; 96],
    p: &Payment,
    c: &EncMulti,
    o: &Opening,
) -> Option<[u8; 32]> {
    let (who, g, vs) = match o.role {
        Role::Recipient => {
            let j = o.leg as usize;
            (p.legs.get(j)?.0, j / 2, c.v.get(j..j + 1)?)
        }
        Role::Auditor => {
            let (_, js) = groups(p).find(|(g, _)| *g == o.leg)?;
            (p.auditor?, o.leg as usize - 1, c.v_a.get(js)?)
        }
        Role::SecondAuditor => (p.second?, 0, &c.v_c[..]),
    };
    let group = Group {
        chain_uid: p.chain_uid,
        token: p.token,
        u: &c.groups.get(g)?.u,
        legs: &[],
        auditor: None,
        // the labels' choice; a hook's group has no copy of its own
        second: p.second.map(|_| GroupSecond::Named),
    };
    let seed = group.unseal(open_kem_seed, o.role, o.leg, &who, vs, &o.bytes)?;
    Some(seed.0)
}
