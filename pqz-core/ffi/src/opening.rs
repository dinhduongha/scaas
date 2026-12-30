// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Opening tokens (spec "three-key model" K3-0004, K3-0006, K3-0006b, K3-0007; feature `prove`): split randomness, the sealed
//! opening and the holder check. UNAUDITED.
//!
//! ```text
//! seed_leg   = SHAKE256("SCAAS-PQZ-ENC-LEG-V1" ‖ seed_enc ‖ be4(0) ‖ toUA ‖ keccak256(pk_t))[0..32)
//! own        = Enc([pk_f], [d_f], seed_enc)            -> u_f, v_f          (the sender's own randomness)
//! leg        = Enc([pk_t, (pk_a)], [d, (d)], seed_leg) -> u, v_t, (v_a)     (r, e1, then e2_t, then e2_a)
//! coins      = SHAKE256("SCAAS-PQZ-OPEN-COINS-V1" ‖ seed_leg ‖ u8(role) ‖ keccak256(kemPk))[0..64)   role 0 recipient, 1 auditor
//! (ct, E, ss)= encaps(kemPk, m = coins[0..32), e = coins[32..64))  ss = SHA3-256(ss_M ‖ ss_X ‖ E ‖ pk_X ‖ "scaas.kem.1")
//! kek        = HKDF-SHA256(ikm = ss, salt = ∅, info = "PQZ/opening/kek/v1"), 32 B
//! sealedSeed = AES-256-GCM(kek, nonce 0^96, seed_leg, aad = chainUid ‖ token ‖ ua ‖ be8(keyVersion) ‖ keccak256(P(u) ‖ P(v)))
//! opening    = mlkemCt (1,568) ‖ x25519Eph (32) ‖ sealedSeed (48)  = 1,648 B
//! openKemSeed= HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.kem.v1", info, L = 96)
//!              info "scaas.kem.pqz-opening.1" ‖ ua ‖ chainUid ‖ be64(v)                 (offchain-shared)
//!                   "scaas.kem.pqz-opening-token.1" ‖ ua ‖ chainUid ‖ token ‖ be64(v)   (offchain-token, opening on)
//! (ek, dk)   = ML-KEM-1024.KeyGen_internal(d = seed[0:32], z = seed[32:64]); sk_X = seed[64:96]; kemPk = 0x01 ‖ ek ‖ X25519(sk_X, 9)
//! ```
//!
//! The holder check ([`check_recipient`], [`check_auditor`]) takes public bytes and the opening KEM seed only: the PQZ
//! secret `s` is never an input, and every failure is the one outcome (`None` / [`AuditorOutcome::Unreadable`]): no
//! error detail leaves. A check that did not run (a fault of this process: the PQZL worker or memory) is
//! `Err(NodeFault)`, which is no outcome at all, never a skip a wallet may mark (early audit 2026-12-02, PQH-1). There is no entry that decrypts an opening token's credit with `s`. The KEM is CTR-UA-0032's
//! scheme 1 with fixed randomness (`encaps` as ua-rs `wallet/kem.rs`); ML-KEM's implicit rejection and a small-order
//! X25519 point both end in the same outcome. Timing: the check stops at the first failing step (local work only; the
//! wallet reports nothing but the outcome).
//!
//! Wiping (best effort, as `pqzl::clear`): the explicit secrets are cleared on every exit; the ML-KEM decapsulation key,
//! the KEK's AES-256 key schedule, the GHASH key and the X25519 types clear on drop (their crates' `zeroize` features).
//! Not reached: the SHA3-256 / SHAKE256 / Keccak / HKDF-SHA256 states that absorbed `ss_M`, `ss_X`, `seed_leg` or
//! `seed_enc` (`combine`, `coins`, `kek`, the `Sealer` key; the `sha3` / `shake` / `sha2` / `hkdf` crates give no hook),
//! copies passed by value, and register spills (3zh Fable F-5).
use crate::pqzl::{self as pl, NodeFault, PK_BYTES};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use sha2::Sha256;
use sha3::{Digest, Keccak256, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

type Dk = ml_kem::DecapsulationKey<MlKem1024>;
type Ek = ml_kem::EncapsulationKey<MlKem1024>;

/// `kemPk` (CTR-UA-0032 scheme 1): `0x01 ‖ ek ‖ pk_X`.
pub const KEM_PK: usize = 1601;
pub const MLKEM_CT: usize = 1568;
pub const SEALED: usize = 48;
/// one opening in state: `mlkemCt ‖ x25519Eph ‖ sealedSeed`
pub const OPENING: usize = MLKEM_CT + 32 + SEALED;
const EK: usize = 1568;

/// Who reads an opening: the leg's recipient (`O_t`) or the token's auditor (`O_a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Recipient = 0,
    Auditor = 1,
    /// the payer's second auditor C (SAU-0023): on a payment that names one, and no other
    SecondAuditor = 2,
}

/// What a payment with the second auditor seals under of its own (SAU-0023), so that no opening of it is one of a built payment
/// or the reverse; the role is in its `kek` too, since three readers share one seed.
const AUD2_COINS: &[u8] = b"SCAAS-PQZ-OPEN-AUD2-COINS-V1";
const AUD2_KEK: &[u8] = b"SCAAS-PQZ-OPEN-AUD2-KEK-V1";

pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    h.finalize().into()
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    parts.iter().for_each(|p| h.update(p));
    h.finalize_xof().read(out);
}

/// The leg seed (K3-0004).
pub fn leg_seed(seed_enc: &[u8; 32], to_ua: &[u8; 32], pk_t: &[u8; PK_BYTES]) -> [u8; 32] {
    pl::enc_leg_seed(seed_enc, to_ua, &keccak(&[&pk_t[..]]))
}

/// An op 1 encryption with split randomness (K3-0004): `own` = `(u_f, [v_f])` under `seed_enc`, `leg` = `(u, [v_t,
/// (v_a)])` under `seed_leg`. `seed_leg` is cleared on drop (each `Enc` clears its own short vectors).
pub struct Split {
    pub own: pl::Enc,
    pub leg: pl::Enc,
    pub seed_leg: [u8; 32],
}

impl Drop for Split {
    fn drop(&mut self) {
        pl::clear(&mut self.seed_leg);
    }
}

/// `Ok(None)`, the verdict on the inputs: two of `pk_f`, `pk_t`, `pk_a` are equal (the contract refuses it), `Enc` refuses
/// them, or `u_f == u` (spec §14 item 21: the builder refuses it). `Err(NodeFault)`: a fault of this process, no verdict.
pub fn enc_split(
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    to_ua: &[u8; 32],
    pk_t: &[u8; PK_BYTES],
    d: [u8; 16],
    pk_a: Option<&[u8; PK_BYTES]>,
    seed_enc: &[u8; 32],
) -> Result<Option<Split>, NodeFault> {
    split_to(pk_f, d_f, to_ua, pk_t, d, [pk_a, None], seed_enc)
}

/// [`enc_split`] with the second auditor's key (SAU-0023, op 18 on an opening token): `leg.vs` = `[v_t, (v_a), v_c]`, every copy
/// at window 0, `e2_c` drawn last from `seed_leg`, whose inputs are the built ones.
#[allow(clippy::too_many_arguments)] // `enc_split`'s, plus one key
pub fn enc_split_aud2(
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    to_ua: &[u8; 32],
    pk_t: &[u8; PK_BYTES],
    d: [u8; 16],
    pk_a: Option<&[u8; PK_BYTES]>,
    pk_c: &[u8; PK_BYTES],
    seed_enc: &[u8; 32],
) -> Result<Option<Split>, NodeFault> {
    split_to(pk_f, d_f, to_ua, pk_t, d, [pk_a, Some(pk_c)], seed_enc)
}

fn split_to(
    pk_f: &[u8; PK_BYTES],
    d_f: [u8; 16],
    to_ua: &[u8; 32],
    pk_t: &[u8; PK_BYTES],
    d: [u8; 16],
    auditors: [Option<&[u8; PK_BYTES]>; 2],
    seed_enc: &[u8; 32],
) -> Result<Option<Split>, NodeFault> {
    let pks: Vec<&[u8; PK_BYTES]> = std::iter::once(pk_t)
        .chain(auditors.into_iter().flatten())
        .collect();
    if (0..pks.len()).any(|k| pks[k] == pk_f || pks[..k].contains(&pks[k])) {
        return Ok(None);
    }
    let Some(own) = pl::try_enc_win(&[pk_f], None, &[d_f], seed_enc)? else {
        return Ok(None);
    };
    let mut seed_leg = leg_seed(seed_enc, to_ua, pk_t);
    let mut msgs = vec![d; pks.len()];
    let leg = pl::try_enc_win(&pks, None, &msgs, &seed_leg);
    msgs.iter_mut().for_each(|m| pl::clear(m)); // the amount's digits (review 3w-delta U2-1)
    let leg = match leg {
        Ok(Some(leg)) => leg,
        r => {
            pl::clear(&mut seed_leg); // an error exit before the clearing `Split` exists (U2-1)
            return r.map(|_| None);
        }
    };
    let s = Split { own, leg, seed_leg };
    Ok((s.own.u != s.leg.u).then_some(s))
}

/// The opening's encapsulation coins (K3-0006): `m ‖ e`. `None` for the second auditor, which reads no payment under these labels
/// (SAU-0023).
pub fn coins(seed_leg: &[u8; 32], role: Role, kem_pk: &[u8]) -> Option<[u8; 64]> {
    (role != Role::SecondAuditor)
        .then(|| coins_under(b"SCAAS-PQZ-OPEN-COINS-V1", seed_leg, role, kem_pk))
}

fn coins_under(label: &[u8], seed_leg: &[u8; 32], role: Role, kem_pk: &[u8]) -> [u8; 64] {
    let mut c = [0u8; 64];
    shake(
        &[label, seed_leg, &[role as u8], &keccak(&[kem_pk])],
        &mut c,
    );
    c
}

/// The opening KEM seed (K3-0006b): `token` `None` for offchain-shared, `Some` for offchain-token with the opening on.
pub fn open_kem_seed(
    bip39_seed: &[u8; 64],
    ua: &[u8; 32],
    chain_uid: &[u8; 32],
    token: Option<&[u8; 20]>,
    v: u64,
) -> [u8; 96] {
    let label: &[u8] = if token.is_some() {
        b"scaas.kem.pqz-opening-token.1"
    } else {
        b"scaas.kem.pqz-opening.1"
    };
    kem_seed(bip39_seed, label, ua, chain_uid, token, v)
}

/// The opening KEM seed of a key held for an `msig` (spec 2026-12-23-pqz-msig-opening-keys MOK-0002): the same derivation
/// from the group's `seed32`, under the two held labels, which nothing else uses; `ua` is the group's UA, `v` the record's
/// version. The key pair and `kemPk` follow K3-0006b ([`open_kem_pk`]). UNAUDITED.
pub fn held_kem_seed(
    seed32: &[u8; 32],
    ua: &[u8; 32],
    chain_uid: &[u8; 32],
    token: Option<&[u8; 20]>,
    v: u64,
) -> [u8; 96] {
    let label: &[u8] = if token.is_some() {
        b"scaas.kem.pqz-opening-held-token.1"
    } else {
        b"scaas.kem.pqz-opening-held.1"
    };
    kem_seed(seed32, label, ua, chain_uid, token, v)
}

/// `HKDF-SHA256(ikm, salt = "scaas.ua.kem.v1", info = label ‖ ua ‖ chainUid ‖ [token] ‖ be64(v), L = 96)`
fn kem_seed(
    ikm: &[u8],
    label: &[u8],
    ua: &[u8; 32],
    chain_uid: &[u8; 32],
    token: Option<&[u8; 20]>,
    v: u64,
) -> [u8; 96] {
    let mut okm = [0u8; 96];
    let info = [
        label,
        ua,
        chain_uid,
        token.map_or(&[][..], |t| &t[..]),
        &v.to_be_bytes(),
    ];
    // 96 <= 255 * 32: never fails
    Hkdf::<Sha256>::new(Some(b"scaas.ua.kem.v1"), ikm)
        .expand_multi_info(&info, &mut okm)
        .expect("HKDF length");
    okm
}

fn dk_of(seed: &[u8; 96]) -> Dk {
    Dk::from_seed(ml_kem::Seed::try_from(&seed[..64]).expect("64 bytes"))
}

fn sk_x(seed: &[u8; 96]) -> [u8; 32] {
    seed[64..].try_into().expect("32 bytes")
}

/// `kemPk = 0x01 ‖ ek ‖ X25519(sk_X, 9)` of an opening KEM seed.
pub fn open_kem_pk(seed: &[u8; 96]) -> Vec<u8> {
    let ek = dk_of(seed).encapsulation_key().to_bytes(); // the decapsulation key is cleared on drop (ml-kem `zeroize`)
    let mut skx = sk_x(seed);
    let pk_x = MontgomeryPoint::mul_base_clamped(skx).to_bytes();
    pl::clear(&mut skx);
    [&[1u8][..], &ek, &pk_x].concat()
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], e: &[u8; 32], pk_x: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in [ss_m, ss_x, e, pk_x, b"scaas.kem.1"] {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

const KEK_INFO: &[u8] = b"PQZ/opening/kek/v1";

/// `info` of an opening's `kek`: the built label, or with a second auditor `"SCAAS-PQZ-OPEN-AUD2-KEK-V1" ‖ u8(role)`
fn kek_info(role: Role, aud2: bool) -> Vec<u8> {
    if aud2 {
        [AUD2_KEK, &[role as u8]].concat()
    } else {
        KEK_INFO.to_vec()
    }
}

/// `HKDF-SHA256(ikm = ss, salt = ∅, info)`, 32 B
fn kek(ss: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    Hkdf::<Sha256>::new(None, ss)
        .expand(info, &mut k)
        .expect("HKDF length");
    k
}

/// One reader of a leg: its UA, key version, PQZ key, opening KEM key (the scoped record's), its `v`, and the opening
/// bytes stored for it.
#[derive(Clone, Copy)]
pub struct Party<'a> {
    pub ua: &'a [u8; 32],
    pub key_version: u64,
    pub pk: &'a [u8; PK_BYTES],
    pub kem_pk: &'a [u8],
    pub v: &'a [u8; 128],
    pub opening: &'a [u8],
}

/// A credit read from state: the token, the leg's `u`, the recipient, the auditor when `v_a` exists.
#[derive(Clone, Copy)]
pub struct Credit<'a> {
    pub chain_uid: &'a [u8; 32],
    pub token: &'a [u8; 20],
    pub u: &'a [u8; PK_BYTES],
    pub to: Party<'a>,
    pub auditor: Option<Party<'a>>,
}

/// The stored form `P` of a ciphertext part (the contract's packing, `PqzSet.PACK_BITS`, P46): each be8 lane (a
/// coefficient `< q`) as `PACK_BITS = ceil(log2 q)` bits, big-endian, concatenated. `lanes.len()` is a multiple of 8 and
/// the bit count a multiple of 8 (every part here: `u` of `PK_BYTES`, `v` of 128 bytes).
pub fn pack(lanes: &[u8]) -> Vec<u8> {
    let b = 64 - (crate::stmt::Q - 1).leading_zeros() as usize;
    let n = lanes.len() / 8;
    assert!(
        lanes.len() == 8 * n && (n * b) % 8 == 0,
        "pack: whole lanes and bytes"
    );
    let mut out = Vec::with_capacity(n * b / 8);
    let (mut acc, mut bits) = (0u128, 0usize);
    for i in 0..n {
        let x = u64::from_be_bytes(lanes[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        acc = (acc << b) | (x as u128 & ((1u128 << b) - 1));
        bits += b;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1u128 << bits) - 1;
    }
    out
}

/// Keccak-256 over parts given in order: the same bytes as [`keccak`] of their concatenation, with no buffer of them. A
/// ciphertext part goes in [`pack`]ed and its packed copy is cleared at once: the ciphertexts of a refused or faulted build were
/// never published, and beside those its seed did publish they give the digits' differences (fourth review OA-1, OS-1).
pub(crate) struct Hasher(Keccak256);

impl Hasher {
    pub(crate) fn new() -> Hasher {
        Hasher(Keccak256::new())
    }
    pub(crate) fn put(&mut self, b: &[u8]) -> &mut Hasher {
        Digest::update(&mut self.0, b);
        self
    }
    /// `P(lanes)`, cleared after it is hashed
    pub(crate) fn packed(&mut self, lanes: &[u8]) -> &mut Hasher {
        let mut p = pack(lanes);
        self.put(&p);
        pl::clear(&mut p);
        self
    }
    pub(crate) fn done(&mut self) -> [u8; 32] {
        std::mem::take(&mut self.0).finalize().into()
    }
}

/// The sealed seed's `aad` (CTR-PQZ-0040): `chainUid ‖ token(20) ‖ ua ‖ be8(keyVersion) ‖ keccak256(P(u) ‖ P(v))`, `P` the
/// stored form ([`pack`]) the reader finds in the op blob, with the reader's `ua`, `keyVersion` and `v`.
pub fn aad(c: &Credit, p: &Party) -> Vec<u8> {
    let h = Hasher::new().packed(&c.u[..]).packed(&p.v[..]).done();
    [
        &c.chain_uid[..],
        c.token,
        p.ua,
        &p.key_version.to_be_bytes(),
        &h,
    ]
    .concat()
}

/// The opening of `seed_leg` to `p` (K3-0006), deterministic: `None` for a `kemPk` that is not scheme 1, not 1,601 bytes,
/// has an `ek` coefficient >= q, or a small-order `pk_X`, and for the second auditor ([`coins`]).
pub fn seal(role: Role, c: &Credit, p: &Party, seed_leg: &[u8; 32]) -> Option<Vec<u8>> {
    seal_under(role, c, p, seed_leg, false)
}

/// [`seal`], under the labels of a payment with the second auditor (`aud2`): every opening of such a payment, whoever reads it.
fn seal_under(
    role: Role,
    c: &Credit,
    p: &Party,
    seed_leg: &[u8; 32],
    aud2: bool,
) -> Option<Vec<u8>> {
    let mut cn = match aud2 {
        false => coins(seed_leg, role, p.kem_pk)?,
        true => coins_under(AUD2_COINS, seed_leg, role, p.kem_pk),
    };
    let info = kek_info(role, aud2);
    let out = seal_to(p.kem_pk, &cn, &info, seed_leg, &aad(c, p));
    pl::clear(&mut cn);
    out
}

/// Scheme 1 to `kem_pk` with the coins `cn` = `m ‖ e` (the caller's to clear), then `msg` under AES-256-GCM at nonce 0 with
/// the key `kek(ss, info)`: `mlkemCt ‖ x25519Eph ‖ sealed`. `None` as [`seal`].
pub(crate) fn seal_to(
    kem_pk: &[u8],
    cn: &[u8; 64],
    info: &[u8],
    msg: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let mut e = encaps(kem_pk, cn)?;
    let mut k = kek(&e.ss, info);
    pl::clear(&mut e.ss);
    let sealed = Aes256Gcm::new_from_slice(&k)
        .expect("32-byte key")
        .encrypt(&Nonce::from([0; 12]), Payload { msg, aad });
    pl::clear(&mut k);
    sealed.ok().map(|s| [&e.ct[..], &e.eph, &s].concat())
}

/// [`seal_to`]'s bytes read back by who drew `cn`: they must be this encapsulation's; the plaintext is the caller's to clear.
pub(crate) fn open_own(
    kem_pk: &[u8],
    cn: &[u8; 64],
    info: &[u8],
    bytes: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let mut e = encaps(kem_pk, cn)?;
    let mut k = kek(&e.ss, info);
    pl::clear(&mut e.ss);
    let head = [&e.ct[..], &e.eph].concat();
    let pt = bytes.strip_prefix(&head[..]).and_then(|sealed| {
        Aes256Gcm::new_from_slice(&k)
            .expect("32-byte key")
            .decrypt(&Nonce::from([0; 12]), Payload { msg: sealed, aad })
            .ok()
    });
    pl::clear(&mut k);
    pt
}

/// An encapsulation of scheme 1; `ss` is secret and its user's to clear.
struct Encaps {
    ct: Vec<u8>,
    eph: [u8; 32],
    ss: [u8; 32],
}

fn encaps(kem_pk: &[u8], cn: &[u8; 64]) -> Option<Encaps> {
    if kem_pk.len() != KEM_PK || kem_pk[0] != 1 {
        return None;
    }
    let (ek, pk_x) = kem_pk[1..].split_at(EK);
    let ek = Ek::new(&ml_kem::Key::<Ek>::try_from(ek).ok()?).ok()?;
    let pk_x: [u8; 32] = pk_x.try_into().ok()?;
    // the ML-KEM message m, the X25519 secret e and ss_X are cleared on every exit after this point
    // (review 3w-delta U2-1); copies the compiler makes (e and m passed by value) are not reached
    let mut e: [u8; 32] = cn[32..].try_into().expect("32 bytes");
    let mut m = ml_kem::B32::try_from(&cn[..32]).expect("32 bytes");
    let mut ss_x = MontgomeryPoint(pk_x).mul_clamped(e).to_bytes();
    let big_e = MontgomeryPoint::mul_base_clamped(e).to_bytes();
    pl::clear(&mut e);
    let out = (ss_x != [0; 32]).then(|| {
        let (ct, mut ss_m) = ek.encapsulate_deterministic(&m);
        let ss = combine(&ss_m, &ss_x, &big_e, &pk_x);
        pl::clear(&mut ss_m);
        Encaps {
            ct: ct.to_vec(),
            eph: big_e,
            ss,
        }
    });
    pl::clear(&mut m);
    pl::clear(&mut ss_x);
    out
}

/// Why [`Sealer::seal_leg`] or [`Sealer::build_tax`] refused (review 3w-delta, the seal-side `seed_enc` repeat guard; owner
/// 2026-11-15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// this `seed_enc` was sealed for another credit or payment before (another amount, recipient, token, chain, key, key version
    /// or KEM key; for a taxed payment also another form, `payId`, reference or envelope): build again under a fresh build salt
    /// (the statement's; a taxed payment's reference salt is another, secret value)
    SeedReused,
    /// the table holds [`SEALER_CAP`] seeds: it refuses, it never evicts
    Full,
    /// [`seal`]'s own refusal (`kemPk` not scheme 1, wrong length, ek >= q, small-order `pk_X`), no auditor copy for
    /// [`Role::Auditor`], or a `seed_enc` whose leg expansion does not give the credit's `u` (K3-0007 step 6's check: the
    /// recipient would skip that credit; 3zh Fable F-8)
    Refused,
    /// a fault of this process (the core did not run), which says nothing of the credit or the payment; the seed is not
    /// recorded and the same call may be tried again
    NodeFault,
}

/// The most `seed_enc` values one [`Sealer`] remembers. **Caller rule** (3zh Fable F-8): one `Sealer` per wallet
/// process, kept for the process's life and used for every opening it builds; `Full` after 4,096 distinct seeds is
/// permanent for that `Sealer` (the wallet then ends the process; a new `Sealer` inside the same process would forget
/// every seed); across processes CTR-PQZ-0019's fresh salt per build is the guarantee.
pub const SEALER_CAP: usize = 4096;

/// The sender's sealer with the `seed_enc` repeat guard: one `seed_enc` seals one credit only (its recipient's and
/// its auditor's openings, as often as asked), never a second one, whose GCM key and nonce (K3-0006's coins) and PQZ
/// randomness (CTR-PQZ-0019) would repeat. Caller-owned and in memory: it catches a repeat within one process only (a
/// restart forgets; CTR-PQZ-0019's fresh salt stays the guarantee across processes). It keeps `SHA3-256(label ‖
/// seed_enc)` and the credit's fingerprint, never `seed_enc`. The openings are byte-identical to [`seal`]'s, which the
/// holder check keeps using (K3-0007 step 8 re-seals on purpose).
#[derive(Default)]
pub struct Sealer {
    seen: std::collections::HashMap<[u8; 32], [u8; 32]>,
}

impl Sealer {
    pub fn new() -> Sealer {
        Sealer::default()
    }

    /// The opening of the leg of `c` for `role` (its recipient `c.to`, or its auditor), with `seed_leg` derived here
    /// from `seed_enc` (K3-0004), so it cannot drift from the credit's recipient and key; `own_u`, `own_v` are the sender's
    /// own `u_f`, `v_f` of the same build (from `seed_enc` too). Fail closed: no opening on any error.
    pub fn seal_leg(
        &mut self,
        seed_enc: &[u8; 32],
        role: Role,
        c: &Credit,
        own_u: &[u8; PK_BYTES],
        own_v: &[u8; 128],
    ) -> Result<Vec<u8>, SealError> {
        self.seal_credit(seed_enc, role, c, None, own_u, own_v)
    }

    /// [`Sealer::seal_leg`] of a credit with the second auditor `second` (SAU-0023): its fingerprint names C (UA, key, version,
    /// opening KEM key, `v_c`) under a label of its own, in the one table, so another C, version or KEM key under a used
    /// `seed_enc` is [`SealError::SeedReused`], and so is a built credit under it and the reverse. `role` may be C.
    pub fn seal_leg_aud2(
        &mut self,
        seed_enc: &[u8; 32],
        role: Role,
        c: &Credit,
        second: &Party,
        own_u: &[u8; PK_BYTES],
        own_v: &[u8; 128],
    ) -> Result<Vec<u8>, SealError> {
        self.seal_credit(seed_enc, role, c, Some(second), own_u, own_v)
    }

    fn seal_credit(
        &mut self,
        seed_enc: &[u8; 32],
        role: Role,
        c: &Credit,
        second: Option<&Party>,
        own_u: &[u8; PK_BYTES],
        own_v: &[u8; 128],
    ) -> Result<Vec<u8>, SealError> {
        let p = match role {
            Role::Recipient => c.to,
            Role::Auditor => c.auditor.ok_or(SealError::Refused)?,
            Role::SecondAuditor => *second.ok_or(SealError::Refused)?,
        };
        let fp = credit_fingerprint(c, second, own_u, own_v);
        let key = self.admit(seed_enc, &fp)?;
        let mut seed_leg = leg_seed(seed_enc, c.to.ua, c.to.pk);
        // F-8: the seed must give the credit's u (K3-0007 step 6), else the recipient skips the credit
        let pks = readers(c, second);
        let zero = vec![[0u8; 16]; pks.len()];
        let gives_u = pl::try_enc_win(&pks, None, &zero, &seed_leg).map(|e| {
            e.is_some_and(|mut e| {
                let ok = e.u[..] == c.u[..];
                e.vs.iter_mut().for_each(|v| pl::clear(v)); // the credit's masks (U2-1)
                ok
            })
        });
        let out = match gives_u {
            Ok(true) => {
                seal_under(role, c, &p, &seed_leg, second.is_some()).ok_or(SealError::Refused)
            }
            Ok(false) => Err(SealError::Refused),
            Err(NodeFault) => Err(SealError::NodeFault),
        };
        pl::clear(&mut seed_leg);
        let out = out?;
        self.record(key, fp);
        Ok(out)
    }

    /// The table's key of `seed_enc` when it has sealed nothing or this same fingerprint; one table for the single
    /// transfer and the taxed payment ([`crate::tax`]).
    pub(crate) fn admit(&self, seed_enc: &[u8; 32], fp: &[u8; 32]) -> Result<[u8; 32], SealError> {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"SCAAS-PQZ-SEAL-GUARD-SEED-V1");
        Digest::update(&mut h, seed_enc);
        let key: [u8; 32] = h.finalize().into();
        match self.seen.get(&key) {
            Some(f) if f != fp => Err(SealError::SeedReused),
            None if self.seen.len() >= SEALER_CAP => Err(SealError::Full),
            _ => Ok(key),
        }
    }

    pub(crate) fn record(&mut self, key: [u8; 32], fp: [u8; 32]) {
        self.seen.insert(key, fp);
    }
}

/// The credit's fingerprint (3zh Fable F-2): every input of the build `seed_enc` fixes, so its reuse with any other is
/// a repeat: `keccak256("SCAAS-PQZ-SEAL-GUARD-V1" ‖ chainUid ‖ token ‖ P(u) ‖ party(to) ‖ [party(auditor)] ‖ P(u_f) ‖
/// P(v_f))`, `party(p) = ua ‖ be8(keyVersion) ‖ keccak256(pk) ‖ keccak256(kemPk) ‖ P(v)` (each reader's AAD inputs and
/// its key). Both roles of one credit share it. With a second auditor the label is `"SCAAS-PQZ-SEAL-GUARD-AUD2-V1"` and `party(C)`
/// follows the auditor's (SAU-0023): a payee and an auditor, and a payee and C alone, are else one encoding.
fn credit_fingerprint(
    c: &Credit,
    second: Option<&Party>,
    own_u: &[u8; PK_BYTES],
    own_v: &[u8; 128],
) -> [u8; 32] {
    let mut h = Hasher::new();
    let party = |h: &mut Hasher, p: &Party| {
        h.put(p.ua).put(&p.key_version.to_be_bytes());
        h.put(&keccak(&[&p.pk[..]])).put(&keccak(&[p.kem_pk]));
        h.packed(&p.v[..]);
    };
    let label: &[u8] = match second {
        None => b"SCAAS-PQZ-SEAL-GUARD-V1",
        Some(_) => b"SCAAS-PQZ-SEAL-GUARD-AUD2-V1",
    };
    h.put(label).put(c.chain_uid).put(c.token);
    h.packed(&c.u[..]);
    party(&mut h, &c.to);
    if let Some(a) = &c.auditor {
        party(&mut h, a);
    }
    if let Some(s) = second {
        party(&mut h, s);
    }
    h.packed(&own_u[..]).packed(&own_v[..]).done()
}

/// K3-0007 steps 3–4: decapsulate `p.opening` with the opening KEM seed and open the sealed seed.
fn open(seed: &[u8; 96], c: &Credit, p: &Party, info: &[u8]) -> Option<[u8; 32]> {
    if p.opening.len() != OPENING {
        return None;
    }
    let mut pt = open_from(seed, p.kem_pk, p.opening, info, &aad(c, p))?;
    let out = pt.as_slice().try_into().ok();
    pl::clear(&mut pt);
    out
}

/// [`seal_to`] backwards with the KEM seed of `kem_pk`; the plaintext is the caller's to clear. `None` for every failure.
pub(crate) fn open_from(
    seed: &[u8; 96],
    kem_pk: &[u8],
    bytes: &[u8],
    info: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if bytes.len() < MLKEM_CT + 32 || kem_pk.len() != KEM_PK {
        return None;
    }
    let (ct, rest) = bytes.split_at(MLKEM_CT);
    let (eph, sealed) = rest.split_at(32);
    let eph: [u8; 32] = eph.try_into().ok()?;
    let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct).ok()?;
    let mut skx = sk_x(seed);
    let mut ss_x = MontgomeryPoint(eph).mul_clamped(skx).to_bytes();
    pl::clear(&mut skx);
    if ss_x == [0; 32] {
        return None; // a small-order E: the same outcome as any other failure
    }
    // implicit rejection: a wrong ct gives another ss; the decapsulation key is cleared on drop (ml-kem `zeroize`)
    let mut ss_m = dk_of(seed).decapsulate(&ct);
    let mut ss = combine(&ss_m, &ss_x, &eph, &kem_pk[1 + EK..]);
    pl::clear(&mut ss_m);
    pl::clear(&mut ss_x);
    let mut k = kek(&ss, info);
    pl::clear(&mut ss);
    let pt = Aes256Gcm::new_from_slice(&k)
        .expect("32-byte key")
        .decrypt(&Nonce::from([0; 12]), Payload { msg: sealed, aad });
    pl::clear(&mut k);
    pt.ok()
}

/// K3-0007 step 7: `w_i = v_i − v0_i (mod q)` must be exactly `Δ·d_i`, `d_i < 16`, with `v` canonical (every be8 < q),
/// `v0` the zero-message encryption under the leg's randomness.
pub(crate) fn digits(v: &[u8; 128], v0: &[u8; 128]) -> Option<[u8; 16]> {
    let (q, delta) = (crate::stmt::Q, crate::stmt::DELTA as u64);
    let be =
        |b: &[u8], i: usize| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    let mut d = [0u8; 16];
    let mut ok = true;
    for i in 0..16 {
        let (a, b) = (be(v, i), be(v0, i));
        ok &= a < q;
        let w = (a % q + q - b) % q;
        let mut hit = false;
        for k in 0..16u8 {
            let h = w == delta * k as u64;
            hit |= h;
            d[i] |= k * h as u8;
        }
        ok &= hit;
    }
    ok.then_some(d)
}

/// the keys a leg is encrypted to, in the draws' order: the recipient, the auditor, C last
fn readers<'a>(c: &Credit<'a>, second: Option<&Party<'a>>) -> Vec<&'a [u8; PK_BYTES]> {
    std::iter::once(c.to.pk)
        .chain(c.auditor.map(|a| a.pk))
        .chain(second.map(|s| s.pk))
        .collect()
}

type Leg = (Option<[u8; 16]>, Option<[u8; 16]>, bool, bool);

/// [`verify_leg_aud2`] of a credit without a second auditor.
fn verify_leg(c: &Credit, seed_leg: &[u8; 32]) -> Result<Option<Leg>, NodeFault> {
    Ok(verify_leg_aud2(c, None, seed_leg)?.map(|(leg, _)| leg))
}

/// The digits of `v_c` and whether `O_c` is the seed's; `(None, false)` on a credit without C.
type SecondLeg = (Option<[u8; 16]>, bool);

/// Steps 5–9 on a known `seed_leg`: `(digits of v_t, digits of v_a, O_t good, O_a good)`; `None` when the expansion
/// fails on the credit's bytes or its `P(u)` is not byte-equal to the stored `u` (step 6); `Err` when the expansion
/// did not run (a fault of this process: no verdict, never a skip; early audit 2026-12-02, PQH-1).
fn verify_leg_aud2(
    c: &Credit,
    second: Option<&Party>,
    seed_leg: &[u8; 32],
) -> Result<Option<(Leg, SecondLeg)>, NodeFault> {
    let pks = readers(c, second);
    let aud2 = second.is_some();
    // step 5: the pinned sampler (resampled to the relation's norm bounds) with zero messages
    let Some(mut exp) = pl::try_enc_win(&pks, None, &vec![[0u8; 16]; pks.len()], seed_leg)? else {
        return Ok(None);
    };
    // step 6: packed bytes, not values mod q
    let r = (exp.u[..] == c.u[..]).then(|| {
        let d_t = digits(c.to.v, &exp.vs[0]); // step 7
        let sealed = |role, p: &Party| {
            seal_under(role, c, p, seed_leg, aud2).is_some_and(|o| o == p.opening)
        };
        let o_t = sealed(Role::Recipient, &c.to); // step 8
        let (d_a, o_a) = match c.auditor {
            Some(a) => (digits(a.v, &exp.vs[1]), sealed(Role::Auditor, &a)),
            None => (None, true),
        };
        let own = second.map_or((None, false), |s| {
            let v0 = &exp.vs[pks.len() - 1];
            (digits(s.v, v0), sealed(Role::SecondAuditor, s))
        });
        ((d_t, d_a, o_t, o_a), own)
    });
    // the zero-message encryptions are the credit's masks (v - v0 = Δ·d): cleared on every exit (review 3w-delta
    // U2-1); `Enc`'s drop clears r, e1, e2
    exp.vs.iter_mut().for_each(|v| pl::clear(v));
    Ok(r)
}

/// K3-0007 for the recipient, with its opening KEM seed of the key version the leg is encrypted to: the 16 digits of an
/// accepted credit (amount `Σ d_i·16^i`), `Ok(None)` = skip; `Err(NodeFault)` = the check did not run (a fault of
/// this process), which is no outcome: never a skip, never a mark (PQH-1).
pub fn check_recipient(
    open_kem_seed: &[u8; 96],
    c: &Credit,
) -> Result<Option<[u8; 16]>, NodeFault> {
    let Some(mut seed_leg) = open(open_kem_seed, c, &c.to, KEK_INFO) else {
        return Ok(None);
    };
    let r = verify_leg(c, &seed_leg);
    pl::clear(&mut seed_leg);
    Ok(r?.and_then(|leg| held(c, leg)))
}

/// The recipient's verdict on its own leg (steps 7 to 9): the digits of a credit it accepts.
fn held(c: &Credit, (d_t, d_a, o_t, o_a): Leg) -> Option<[u8; 16]> {
    let d = d_t.filter(|_| o_t);
    // step 9: with the auditor on, v_a carries the same digits and O_a is the deterministic opening
    d.filter(|&d| c.auditor.is_none() || (d_a == Some(d) && o_a))
}

/// [`check_recipient`] of a payment with the second auditor (SAU-0023): the same check, decided by the same values under that
/// payment's labels, and beside the digits whether C can read the payment (`v_c` the same digits and `O_c` the seed's on C's
/// public keys), which decides nothing here.
pub fn check_recipient_aud2(
    open_kem_seed: &[u8; 96],
    c: &Credit,
    second: &Party,
) -> Result<Option<([u8; 16], bool)>, NodeFault> {
    let r = read_aud2(open_kem_seed, Role::Recipient, c, &c.to, second)?;
    Ok(r.and_then(|(leg, own)| held(c, leg).map(|d| (d, own == (Some(d), true)))))
}

/// What C itself checks, with its opening KEM seed and without its PQZ secret (SAU-0023): its own part first (`u`, `v_c` and `O_c`,
/// byte for byte), then the payee's whole holder check, every comparison of which needs the seed and public keys only. The
/// digits when both pass; `Ok(None)` (`unreadable`) for every failure alike: to C the payment did not happen.
/// `Err(NodeFault)`: the check did not run, no outcome.
pub fn check_second_auditor(
    open_kem_seed: &[u8; 96],
    c: &Credit,
    second: &Party,
) -> Result<Option<[u8; 16]>, NodeFault> {
    let r = read_aud2(open_kem_seed, Role::SecondAuditor, c, second, second)?;
    Ok(r.and_then(|(leg, (d_c, o_c))| {
        let d = d_c.filter(|_| o_c)?;
        held(c, leg).filter(|&x| x == d)
    }))
}

/// The seed in `who`'s opening of a payment with C, and what it gives of the leg.
fn read_aud2(
    open_kem_seed: &[u8; 96],
    role: Role,
    c: &Credit,
    who: &Party,
    second: &Party,
) -> Result<Option<(Leg, SecondLeg)>, NodeFault> {
    let Some(mut seed_leg) = open(open_kem_seed, c, who, &kek_info(role, true)) else {
        return Ok(None);
    };
    let r = verify_leg_aud2(c, Some(second), &seed_leg);
    pl::clear(&mut seed_leg);
    r
}

/// The auditor tool's outcome per credit (K3-0007; spec review C-4). `unreadable, taken` is read from state: [`taken`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditorOutcome {
    /// both openings good: the amount's digits
    Read([u8; 16]),
    /// `O_a` good, `O_t` or `v_t` bad: an honest recipient skips it
    RecipientUnreadable,
    /// `O_a` fails (or the credit has no auditor copy)
    Unreadable,
}

/// K3-0007 with the roles swapped, with the auditor's opening KEM seed: never applies `s`. `Err(NodeFault)` = the
/// check did not run (PQH-1), no outcome.
pub fn check_auditor(open_kem_seed: &[u8; 96], c: &Credit) -> Result<AuditorOutcome, NodeFault> {
    let Some(a) = c.auditor else {
        return Ok(AuditorOutcome::Unreadable);
    };
    let Some(mut seed_leg) = open(open_kem_seed, c, &a, KEK_INFO) else {
        return Ok(AuditorOutcome::Unreadable);
    };
    let r = verify_leg(c, &seed_leg);
    pl::clear(&mut seed_leg);
    Ok(audited(r?))
}

fn audited(r: Option<Leg>) -> AuditorOutcome {
    match r {
        Some((d_t, Some(d), o_t, true)) => match d_t == Some(d) && o_t {
            true => AuditorOutcome::Read(d),
            false => AuditorOutcome::RecipientUnreadable,
        },
        _ => AuditorOutcome::Unreadable,
    }
}

/// [`check_auditor`] of a payment with the second auditor: the outcome decided by the same values under that payment's labels,
/// and whether C can read it (as [`check_recipient_aud2`]; `false` where this auditor reads nothing).
pub fn check_auditor_aud2(
    open_kem_seed: &[u8; 96],
    c: &Credit,
    second: &Party,
) -> Result<(AuditorOutcome, bool), NodeFault> {
    let Some(a) = c.auditor else {
        return Ok((AuditorOutcome::Unreadable, false));
    };
    let r = read_aud2(open_kem_seed, Role::Auditor, c, &a, second)?;
    let own = r.map_or((None, false), |(_, own)| own);
    Ok(match audited(r.map(|(leg, _)| leg)) {
        AuditorOutcome::Unreadable => (AuditorOutcome::Unreadable, false),
        o => (
            o,
            own.1 && own.0.is_some() && own.0 == r.and_then(|(leg, _)| leg.1),
        ),
    })
}

/// The auditor's read of a pool sink credit (pqz-pool L3, the auditor's read P-6): a credit whose recipient slot holds no
/// opening (`c.to.opening` is `OPENING` zero bytes), read from the auditor's own opening `O_a` as [`check_auditor`] reads
/// one, `O_t` ignored. The digits only when `O_a` opens, the leg's expansion gives `u`, `O_a` is the seed's and both `v_t`
/// and `v_a` decrypt to the same digits; `Ok(None)` for every other answer alike. Never returns `seed_leg`, never applies
/// `s` (ARCH-POS-0013). `Err(NodeFault)`: the expansion did not run (PQH-1), no outcome.
pub fn check_auditor_sink(
    open_kem_seed: &[u8; 96],
    c: &Credit,
) -> Result<Option<[u8; 16]>, NodeFault> {
    let Some(a) = c.auditor else {
        return Ok(None);
    };
    if c.to.opening.len() != OPENING || c.to.opening.iter().any(|&b| b != 0) {
        return Ok(None);
    }
    let Some(mut seed_leg) = open(open_kem_seed, c, &a, KEK_INFO) else {
        return Ok(None);
    };
    let r = verify_leg(c, &seed_leg);
    pl::clear(&mut seed_leg);
    Ok(match r? {
        Some((Some(d_t), Some(d_a), _, true)) if d_t == d_a => Some(d_a),
        _ => None,
    })
}

/// `unreadable, taken` (K3-0007): an entry the auditor found unreadable or recipient-unreadable that is not skip-marked
/// and that the recipient's own rollover or debit has taken (index below the account's `rolled` or `floor`).
pub fn taken(index: u64, rolled: u64, floor: u64, marked: bool) -> bool {
    !marked && (index < rolled || index < floor)
}

/// Test hooks of a payment with the second auditor: an opening outside the guard, and its coins and `kek` info.
#[cfg(feature = "test-hooks")]
pub mod aud2_hooks {
    use super::*;
    pub fn seal(role: Role, c: &Credit, p: &Party, seed_leg: &[u8; 32]) -> Option<Vec<u8>> {
        seal_under(role, c, p, seed_leg, true)
    }
    pub fn inputs(seed_leg: &[u8; 32], role: Role, kem_pk: &[u8]) -> ([u8; 64], Vec<u8>) {
        (
            coins_under(AUD2_COINS, seed_leg, role, kem_pk),
            kek_info(role, true),
        )
    }
}
