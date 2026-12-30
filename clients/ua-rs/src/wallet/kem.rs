// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The UA KEM key, scheme 1 (CTR-UA-0032: `kemPk = 0x01 ‖ ek (1,568) ‖ pk_X (32)`, 1,601 B), its encapsulation and
//! decapsulation with the checks, and the combiner (spec §6.1, §6.2; clientkeys `kem.js`; T7):
//!
//! ```text
//! kemSeed  = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.kem.v1", info = "scaas.kem.1" ‖ ua ‖ be64 version, L = 96)
//! (ek, dk) = ML-KEM-1024.KeyGen_internal(d = kemSeed[0:32], z = kemSeed[32:64]);  sk_X = kemSeed[64:96], pk_X = X25519(sk_X, 9)
//! ss       = SHA3-256(ss_M ‖ ss_X ‖ E ‖ pk_X ‖ "scaas.kem.1")
//! ```
//!
//! [`UaKey::kem_key`] takes no wallet: the seed is the one in the UA key handle's own store (C-05), so no call can combine a
//! handle with another wallet's seed. KEM holders only (`mldsa44`, `mldsa65`, `fndsa512`, `mldsa87`, `fndsa1024`; else
//! `KemHolder`); an `msig` has no KEM key (MD-11): no wallet handle of an `msig` exists, seal to its accepted members. The store
//! keeps the 96-byte `kemSeed` (`d ‖ z ‖ sk_X`: the ML-KEM key's seed form and `sk_X`), the crate's key rebuilt per call; the
//! FIPS 203 §7.3 decapsulation-key check runs once per store per `(ua, version)`, its record in the store. `m` and `e` come
//! from the OS RNG inside; fixed ones only through feature `vectors`. Whoever holds a [`KemKeyPair`] has a decapsulation
//! oracle. UNAUDITED.
use super::seal::RecipientId;
use super::store::{Handle, SecretStore};
use super::{Error, KeyId, Result, UaKey};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

type Dk = ml_kem::DecapsulationKey<MlKem1024>;
type Ek = ml_kem::EncapsulationKey<MlKem1024>;

const EK: usize = 1568;
const DK: usize = 3168;
const SEED: usize = 96;
const LABEL: &[u8] = b"scaas.kem.1";
const SALT: &[u8] = b"scaas.ua.kem.v1";

/// `(mlkem_ct, x25519_eph, ss)`.
pub type Encapsulated = (Vec<u8>, [u8; 32], Zeroizing<[u8; 32]>);

/// A KEM holder's kind (CTR-UA-0032); an `msig` is never one here (MD-11).
pub fn is_kem_holder(kind: u16) -> bool {
    crate::is_pqz_holder(kind)
}

fn kem_seed(seed: &[u8; 64], ua: &[u8; 32], version: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut okm = Zeroizing::new(vec![0u8; SEED]);
    Hkdf::<Sha256>::new(Some(SALT), seed)
        .expand_multi_info(&[LABEL, ua, &version.to_be_bytes()], &mut okm)
        .map_err(|_| Error::Argument)?;
    Ok(okm)
}

/// The ML-KEM key of a 96-byte KEM seed (`KeyGen_internal(d, z)`).
fn dk_of(s: &[u8]) -> Result<Dk> {
    let d_z = Zeroizing::new(
        ml_kem::Seed::try_from(s.get(..64).ok_or(Error::Argument)?).map_err(|_| Error::Argument)?,
    );
    Ok(Dk::from_seed(*d_z))
}

fn sk_x(s: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(
        s.get(64..SEED)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Argument)?,
    ))
}

/// `kemPk = 0x01 ‖ ek ‖ pk_X` of a 96-byte KEM seed.
pub(crate) fn kem_pk_of(s: &[u8]) -> Result<Vec<u8>> {
    if s.len() != SEED {
        return Err(Error::Argument);
    }
    let ek = dk_of(s)?.encapsulation_key().to_bytes();
    let pk_x = MontgomeryPoint::mul_base_clamped(*sk_x(s)?).to_bytes();
    Ok([&[1u8][..], &ek, &pk_x].concat())
}

/// RFC 7748 X25519(k, u) (the top bit of `u` ignored); a small-order `u` gives the all-zero output.
pub fn x25519(k: &[u8; 32], u: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(MontgomeryPoint(*u).mul_clamped(*k).to_bytes())
}

/// FIPS 203 §7.3 decapsulation-key check of an expanded `dk`: its length, and `H(dk[384k : 768k + 32]) == dk[768k + 32 :
/// 768k + 64]`.
pub fn dk_check_ok(dk: &[u8]) -> bool {
    match (dk.len(), dk.get(1536..3104), dk.get(3104..3136)) {
        (DK, Some(ek), Some(h)) => <[u8; 32]>::from(Sha3_256::digest(ek)).as_slice() == h,
        _ => false,
    }
}

/// The §7.3 check of the key a KEM seed derives (a self-test: a derived key always passes it).
#[allow(deprecated)] // the expanded form exists here for the check only
fn self_test(s: &[u8]) -> Result<()> {
    use ml_kem::ExpandedKeyEncoding;
    let mut dk = dk_of(s)?.to_expanded_bytes();
    let ok = dk_check_ok(&dk);
    dk.zeroize();
    ok.then_some(()).ok_or(Error::KemCheck)
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], e: &[u8; 32], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for part in [ss_m, ss_x, e, pk_x, LABEL] {
        h.update(part);
    }
    Zeroizing::new(h.finalize().into())
}

pub(super) fn encaps(kem_pk: &[u8], m: &[u8; 32], e: &[u8; 32]) -> Result<Encapsulated> {
    if crate::ua_portable::kem_admission(kem_pk).is_some() {
        return Err(Error::KemCheck);
    }
    let (ek, pk_x) = kem_pk
        .get(1..)
        .and_then(|b| b.split_at_checked(EK))
        .ok_or(Error::KemCheck)?;
    // the crate runs the same type and modulus checks (FIPS 203 §7.2) again
    let ek = Ek::new(&ml_kem::Key::<Ek>::try_from(ek).map_err(|_| Error::KemCheck)?)
        .map_err(|_| Error::KemCheck)?;
    let pk_x: &[u8; 32] = pk_x.try_into().map_err(|_| Error::KemCheck)?;
    let ss_x = x25519(e, pk_x);
    if *ss_x == [0; 32] {
        return Err(Error::KemCheck); // a small-order pk_X, refused above already
    }
    let big_e = MontgomeryPoint::mul_base_clamped(*e).to_bytes();
    let m = Zeroizing::new(ml_kem::B32::from(*m));
    let (ct, mut ss_m) = ek.encapsulate_deterministic(&m);
    let ss = combine(&ss_m, &ss_x, &big_e, pk_x);
    ss_m.zeroize();
    Ok((ct.to_vec(), big_e, ss))
}

/// `KemCheck` for a `kem_pk` that [`kem_encaps`] refuses (scheme, length, modulus, a small-order `pk_X`): an encapsulation to
/// it under fixed coins, thrown away. Nothing is sealed under them.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) fn kem_pk_check(kem_pk: &[u8]) -> Result<()> {
    encaps(kem_pk, &[1; 32], &[1; 32]).map(drop)
}

/// `(mlkem_ct, x25519_eph, ss)` to `kem_pk`, `m` and `e` from the OS RNG: `KemCheck` for a scheme other than 1, a length other
/// than 1,601, an `ek` coefficient ≥ q, or an all-zero `ss_X` (a small-order `pk_X`). Needs no secret.
pub fn kem_encaps(kem_pk: &[u8]) -> Result<Encapsulated> {
    let (mut m, mut e) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
    OsRng.try_fill_bytes(&mut m[..]).map_err(|_| Error::Rng)?;
    OsRng.try_fill_bytes(&mut e[..]).map_err(|_| Error::Rng)?;
    encaps(kem_pk, &m, &e)
}

#[cfg(feature = "vectors")]
thread_local! {
    static DECAPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many decapsulations this thread made or tried, by any KEM key (PQP-0172's recorder).
#[cfg(feature = "vectors")]
pub fn vectors_decapsulations() -> usize {
    DECAPS.with(|n| n.get())
}

fn decaps(s: &[u8], pk_x: &[u8], mlkem_ct: &[u8], eph: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    #[cfg(feature = "vectors")]
    DECAPS.with(|n| n.set(n.get().saturating_add(1)));
    let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(mlkem_ct).map_err(|_| Error::KemCheck)?; // 1,568 bytes
    let ss_x = x25519(&*sk_x(s)?, eph);
    if *ss_x == [0; 32] {
        return Err(Error::KemCheck); // a small-order E: not contributory
    }
    // a wrong ciphertext gives another ss (ML-KEM's implicit rejection), never a distinct error
    let mut ss_m = dk_of(s)?.decapsulate(&ct);
    let ss = combine(&ss_m, &ss_x, eph, pk_x);
    ss_m.zeroize();
    Ok(ss)
}

/// A KEM key: its `kemPk` and the handle of its 96-byte seed in a secret store (a UA's: its wallet's store, revoked with
/// it; an ephemeral key's: a store of its own, wiped on drop). No secret bytes of its own, no `Clone`.
pub struct KemKeyPair {
    kem_pk: Vec<u8>,
    recipient: RecipientId,
    secret: Handle,
}

impl KemKeyPair {
    /// A KEM key of no UA (a device without a seed yet, a link session), from the OS RNG; never stored.
    pub fn generate_ephemeral() -> Result<KemKeyPair> {
        let mut s = Zeroizing::new(vec![0u8; SEED]);
        OsRng.try_fill_bytes(&mut s).map_err(|_| Error::Rng)?;
        KemKeyPair::ephemeral(&s)
    }

    pub(super) fn ephemeral(s: &[u8]) -> Result<KemKeyPair> {
        #[cfg(feature = "vectors")]
        vectors::BUILDS.with(|n| n.set(n.get() + 1));
        let kem_pk = kem_pk_of(s)?;
        self_test(s)?; // its store's only key, checked once
        let recipient = RecipientId::KemPkHash(crate::keccak256(&kem_pk));
        Ok(KemKeyPair {
            kem_pk,
            recipient,
            secret: SecretStore::single(s)?,
        })
    }

    /// `0x01 ‖ ek ‖ pk_X`, 1,601 bytes.
    pub fn kem_pk(&self) -> Vec<u8> {
        self.kem_pk.clone()
    }

    /// The id a container names this key by (spec §6.3): `{ua, version}` of a UA's key, `keccak256(kemPk)` of an ephemeral one.
    pub fn recipient(&self) -> RecipientId {
        self.recipient
    }

    /// Whether this key is of the store `s`.
    #[cfg(feature = "pqz")]
    pub(super) fn of_store(&self, s: &std::sync::Arc<super::store::SecretStore>) -> bool {
        self.secret.of_store(s)
    }

    /// A second handle of the same key (a link session's probe, feature `vectors`).
    #[cfg_attr(not(feature = "vectors"), allow(dead_code))]
    pub(super) fn dup(&self) -> KemKeyPair {
        KemKeyPair {
            kem_pk: self.kem_pk.clone(),
            recipient: self.recipient,
            secret: self.secret.dup(),
        }
    }

    /// A read lease of the key's store (T21 L82).
    pub(super) fn lease(&self) -> super::store::Lease<'_> {
        self.secret.lease()
    }

    /// Wipes the key's store and revokes every handle of it: a link session's own store (spec §6.3), never a wallet's.
    pub(super) fn wipe_own_store(&self) {
        self.secret.revoke_store();
    }

    /// `HKDF-SHA-256(ikm = the key's 96-byte seed, salt empty, info, len)` (a TreeKEM committer's `ps[0]`, spec §5): computed
    /// inside the store; the bytes go to `tree.rs` only, which keeps them `Zeroizing` and hands out handles (B-11).
    #[cfg(feature = "app-core")]
    pub(super) fn seed_hkdf(&self, info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
        self.secret
            .with(|s| super::aead::hkdf_sha256(s, &[], info, len))?
    }

    /// `ss` of `(mlkem_ct, x25519_eph)`: `KemCheck` for an `mlkem_ct` of other than 1,568 bytes or a small-order `E`;
    /// `KeyRevoked` once the wallet was locked. ML-KEM's implicit rejection kept: a wrong `mlkem_ct` gives another `ss`.
    pub fn decaps(&self, mlkem_ct: &[u8], x25519_eph: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let pk_x = self.kem_pk.get(1 + EK..).ok_or(Error::Argument)?;
        self.secret
            .with(|s| decaps(s, pk_x, mlkem_ct, x25519_eph))?
    }
}

impl UaKey {
    /// The UA's KEM key of record version `version` (0 = the `register` key), derived from this handle's own store (spec
    /// §6.1, C-05; no wallet argument): `KemHolder` for a kind that holds none, `KeyRevoked` once the wallet was locked. The
    /// FIPS 203 §7.3 check runs once per store per `(ua, version)`.
    pub fn kem_key(&self, version: u64) -> Result<KemKeyPair> {
        let ua = match self.ua {
            Some(ua) if is_kem_holder(self.kind) => ua,
            _ => return Err(Error::KemHolder),
        };
        let id = KeyId::Kem(ua, version);
        let (secret, kem_pk) = self.secret.derive(id, |seed| {
            let s = kem_seed(seed, &ua, version)?;
            let kem_pk = kem_pk_of(&s)?;
            Ok((s, kem_pk))
        })?;
        secret.self_test(id, self_test)?;
        secret.note(|m| m.add_kem(ua, version));
        Ok(KemKeyPair {
            kem_pk,
            recipient: RecipientId::Ua { ua, version },
            secret,
        })
    }
}

const PAY_SALT: &[u8] = b"scaas.ua.payment-kem.v1";
const PAY_LABEL: &[u8] = b"scaas.payment-kem.1";
const PAY_VERSION: &[u8] = b"SCAAS-PAYMENT-KEM-VER-V1";

/// ZAP-0054's families: 1 `zether-pool`, 2 `pqz-pool`; any other is `Argument` (which ones a registry lists is its own).
fn family_ok(family: u8) -> Result<()> {
    matches!(family, 1 | 2).then_some(()).ok_or(Error::Argument)
}

/// `paymentKemRoot = HKDF-SHA256(BIP-39 seed, "scaas.ua.payment-kem.v1", "scaas.payment-kem.1" ‖ u8(family) ‖ ua, 32)`
/// (also the PQZ pool tiers' family-2 root, pqz-pool L3 Task 4).
pub(crate) fn payment_kem_root(
    seed: &[u8; 64],
    family: u8,
    ua: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    family_ok(family)?;
    super::aead::hkdf_sha256(seed, PAY_SALT, &[PAY_LABEL, &[family], ua].concat(), 32)
}

/// `paymentKemSeed = HKDF-SHA256(root, ∅, "SCAAS-PAYMENT-KEM-VER-V1" ‖ u64be(version), 96)`.
pub(crate) fn payment_kem_seed(root: &[u8], version: u64) -> Result<Zeroizing<Vec<u8>>> {
    super::aead::hkdf_sha256(
        root,
        &[],
        &[PAY_VERSION, &version.to_be_bytes()].concat(),
        SEED,
    )
}

/// A payment KEM key of one `(ua, family, version)` (ZAP-0054; zether-pool L3 Task 9): its `kemPk` and the handle of its
/// 96-byte seed in this wallet's store, laid out and checked as a UA KEM key (scheme 1). Unlike [`KemKeyPair`] it has no
/// decapsulation of its own: the key opens a delivery only inside the pool facade, which never returns the secret.
pub struct PaymentKemKey {
    ua: [u8; 32],
    family: u8,
    version: u64,
    kem: KemKeyPair,
}

impl PaymentKemKey {
    pub fn ua(&self) -> [u8; 32] {
        self.ua
    }
    pub fn family(&self) -> u8 {
        self.family
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    /// `0x01 ‖ ek ‖ pk_X`, 1,601 bytes.
    pub fn kem_pk(&self) -> Vec<u8> {
        self.kem.kem_pk()
    }
    /// `keccak256(kemPk)`.
    pub fn kem_pk_hash(&self) -> [u8; 32] {
        crate::keccak256(&self.kem.kem_pk)
    }
    /// `f` on the 96-byte seed, inside the store that holds it.
    #[cfg(feature = "zether")]
    pub(crate) fn with_seed<T>(&self, f: impl FnOnce(&[u8; 96]) -> T) -> Result<T> {
        self.kem
            .secret
            .with(|s| Ok(f(s.try_into().map_err(|_| Error::Argument)?)))?
    }
    /// The reference in this recipient's envelope of a taxed payment's main blob (PTX-0011). `Ok(None)`, "no envelope", for every
    /// failure of the envelope itself, alike; its caller changes nothing it sends by it. `Argument`: a key of another family,
    /// UA or version than the envelope's.
    #[cfg(feature = "pqz")]
    pub fn open_pay_envelope(
        &self,
        chain_uid: &[u8; 32],
        token: &[u8; 20],
        b: &crate::facade::pqz::MainBlob,
    ) -> Result<Option<crate::facade::pqz::Reference>> {
        let role = [b.payee, b.tax_account]
            .iter()
            .position(|ua| *ua == self.ua)
            .ok_or(Error::Argument)?;
        let Some(e) = b.envelopes.get(role).copied().flatten() else {
            return Ok(None);
        };
        if (self.family, self.version) != (pqz_ffi::tax::FAMILY_PQZ, e.kem_version) {
            return Err(Error::Argument);
        }
        let at = pqz_ffi::tax::EnvelopeAt {
            family: self.family,
            role: role as u8,
            chain_uid,
            token,
            recipient: &self.ua,
            kem_version: self.version,
            pay_id: &b.pay_id,
        };
        self.kem.secret.with(|s| {
            let seed: &[u8; 96] = s.try_into().map_err(|_| Error::Argument)?;
            Ok(pqz_ffi::tax::open_envelope(
                &at,
                seed,
                &self.kem.kem_pk,
                e.bytes,
            ))
        })?
    }
    /// `ss` of `(mlkem_ct, x25519_eph)`, as [`KemKeyPair::decaps`]: inside the key worker only (a delivery's opening;
    /// the shared secret is in no answer).
    #[cfg_attr(not(feature = "vectors"), allow(dead_code))]
    pub(crate) fn decaps(
        &self,
        mlkem_ct: &[u8],
        x25519_eph: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.kem.decaps(mlkem_ct, x25519_eph)
    }
    /// The `UAPaymentKemRecord` digest under the portable domain (`ua_portable::payment_kem_record_digest`).
    pub fn record_digest(&self) -> Result<[u8; 32]> {
        crate::ua_portable::payment_kem_record_digest(
            &self.ua,
            self.family,
            self.version,
            &self.kem.kem_pk,
        )
        .map_err(|_| Error::Argument)
    }
}

impl super::Wallet {
    /// The payment KEM key of `ua`, `family` (1 or 2, else `Argument`) and `version` (ZAP-0054's seed path, from this wallet's
    /// own seed; zether-pool L3 Task 9). Any kind that signs `uaMessage` holds one, a Zether UA included: the `KemHolder`
    /// rule is the chat KEM key's ([`UaKey::kem_key`]) and is lifted for this key only. `ua` is the UA the key is published
    /// for: this wallet's own, or the `msig` or group-key UA whose version this wallet's member builds (ZAP-0053). The
    /// FIPS 203 §7.3 check runs once per store per key; `lock()` revokes the handle; `WalletLocked` while locked.
    pub fn payment_kem_key(&self, ua: [u8; 32], family: u8, version: u64) -> Result<PaymentKemKey> {
        family_ok(family)?;
        let id = KeyId::PaymentKem(ua, family, version);
        let (secret, kem_pk) = self
            .store
            .key(id, payment_kem_derive(ua, family, version))?;
        payment_kem_built(id, ua, family, version, secret, kem_pk)
    }
}

/// A derivation's secret and public key data.
type Derived = Result<(Zeroizing<Vec<u8>>, Vec<u8>)>;

fn payment_kem_derive(ua: [u8; 32], family: u8, version: u64) -> impl FnOnce(&[u8; 64]) -> Derived {
    move |seed| {
        let s = payment_kem_seed(&payment_kem_root(seed, family, &ua)?, version)?;
        let kem_pk = kem_pk_of(&s)?;
        Ok((s, kem_pk))
    }
}

/// The key's FIPS 203 §7.3 check runs once per store under `id`, the id it is stored under: another seed's key of the
/// same `(ua, family, version)` (an imported view key's, `KeyId::PaymentKemIn`) is tested on its own (pqz-pool L3 Task 3).
fn payment_kem_built(
    id: KeyId,
    ua: [u8; 32],
    family: u8,
    version: u64,
    secret: Handle,
    kem_pk: Vec<u8>,
) -> Result<PaymentKemKey> {
    secret.self_test(id, self_test)?;
    let recipient = RecipientId::KemPkHash(crate::keccak256(&kem_pk));
    Ok(PaymentKemKey {
        ua,
        family,
        version,
        kem: KemKeyPair {
            kem_pk,
            recipient,
            secret,
        },
    })
}

/// The payment KEM key of `(ua, family, version)` in the store of `h` from `seed`, that version's 96-byte seed as a PQZ pool
/// tier's slot `h` gives it (its root's ZAP-0054 seed, or a one-version slot's own; pqz-pool L3 Task 4): built once per
/// slot. Keyed by the slot the seed comes from, never by `(ua, family, version)` alone: a view key imported from another
/// seed (an `msig` member's) for a UA and version this wallet also holds is another key, and a cached key of that id would
/// otherwise be returned for it (pqz-pool L3 Task 3). `KeyRevoked` once that store's generation moved.
#[cfg(feature = "pqz")]
pub(crate) fn payment_kem_key_in(
    h: &Handle,
    ua: [u8; 32],
    family: u8,
    version: u64,
    seed: Zeroizing<Vec<u8>>,
) -> Result<PaymentKemKey> {
    family_ok(family)?;
    let id = KeyId::PaymentKemIn(h.origin(), family, version);
    let (secret, kem_pk) = h.derive(id, |_| {
        let kem_pk = kem_pk_of(&seed)?;
        Ok((seed, kem_pk))
    })?;
    payment_kem_built(id, ua, family, version, secret, kem_pk)
}

/// The key of [`payment_kem_key_in`] for an open, whose `version` another party names (a delivery's record, a resend; Codex
/// P1-03; the Zether pool's is `payment_kem_open_key`): the stored key when the store of `h` holds it, else one of `seed` in a
/// store of its own, gone with the value. A caller that names versions so grows nothing.
#[cfg(feature = "pqz")]
pub(crate) fn payment_kem_open_key_in(
    h: &Handle,
    ua: [u8; 32],
    family: u8,
    version: u64,
    seed: Zeroizing<Vec<u8>>,
) -> Result<KemKeyPair> {
    family_ok(family)?;
    if h.holds(KeyId::PaymentKemIn(h.origin(), family, version))? {
        return Ok(payment_kem_key_in(h, ua, family, version, seed)?.kem);
    }
    KemKeyPair::ephemeral(&seed)
}

/// [`super::Wallet::payment_kem_key`] from the store of `h`, a pool handle's own (no other wallet can be named):
/// `KeyRevoked` once that store's generation moved.
#[cfg(feature = "zether")]
pub(super) fn payment_kem_key_of(
    h: &Handle,
    ua: [u8; 32],
    family: u8,
    version: u64,
) -> Result<PaymentKemKey> {
    family_ok(family)?;
    let id = KeyId::PaymentKem(ua, family, version);
    let (secret, kem_pk) = h.derive(id, payment_kem_derive(ua, family, version))?;
    payment_kem_built(id, ua, family, version, secret, kem_pk)
}

#[cfg(feature = "zether")]
/// The payment KEM key of `version` for an open (review A-6, ZAP-0076: a resend's `kemVersion` comes from another
/// party): the stored key when the store of `h` holds it (`true`), else one derived from that store and kept nowhere
/// (`false`), which the caller stores by [`payment_kem_key_of`] only once a note rebuilt its leaf with it.
pub(super) fn payment_kem_open_key(
    h: &Handle,
    ua: [u8; 32],
    family: u8,
    version: u64,
) -> Result<(KemKeyPair, bool)> {
    family_ok(family)?;
    if h.holds(KeyId::PaymentKem(ua, family, version))? {
        return Ok((payment_kem_key_of(h, ua, family, version)?.kem, true));
    }
    let s =
        h.with_store_seed(|seed| payment_kem_seed(&payment_kem_root(seed, family, &ua)?, version))?;
    Ok((KemKeyPair::ephemeral(&s)?, false))
}

#[cfg(feature = "zether")]
/// ZAP-0054's root of `(ua, family)` from the store of `h`, a pool handle's own, storing nothing (a view key's export,
/// zether-pool L3 Task 14): `KeyRevoked` once that store's generation moved.
pub(super) fn payment_kem_root_of(
    h: &Handle,
    ua: &[u8; 32],
    family: u8,
) -> Result<Zeroizing<Vec<u8>>> {
    h.with_store_seed(|seed| payment_kem_root(seed, family, ua))
}

/// What the signer of a payment KEM version was shown (ZAP-0075's payment KEM version row and, per family on, the
/// registration's; zether-pool L3 Task 19): the family, the version and `kemPkHash`. `custody_terms`: on a group UA (an
/// `msig`, `0x0110`-`0x0113`, `0x0121`), ZAP-0053's custody terms were shown before any participant signs (a single
/// UA's own record does not read it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KemVersionShown {
    pub family: u8,
    pub version: u64,
    pub kem_pk_hash: [u8; 32],
    pub custody_terms: bool,
}

/// The shown family, version and `kemPkHash` those of the record (`Argument` otherwise).
pub(crate) fn kem_shown(
    shown: &KemVersionShown,
    family: u8,
    version: u64,
    kem_pk_hash: &[u8; 32],
) -> Result<()> {
    if shown.family != family {
        return Err(Error::Argument);
    }
    if shown.version != version {
        return Err(Error::Argument);
    }
    if shown.kem_pk_hash != *kem_pk_hash {
        return Err(Error::Argument);
    }
    Ok(())
}

impl UaKey {
    /// The signature of this UA's payment KEM record `key` under `PURPOSE_PAYMENT_KEM` (ZAP-0054; the record's own
    /// signature, also a registration entry's), once `shown` equals the record (ZAP-0075): `Argument`, nothing signed,
    /// for a shown term that differs, a key of another UA or not this wallet's own key of `(ua, family, version)` (review
    /// cx-F-2, ZAP-0054: registration's own-key check; another seed's key for the same UA is no key this UA can recover),
    /// or a key handle with no UA (a MuSig2 participant, a `bls12381-multi` member: their group signs,
    /// `sign_group_kem_record` under either pool feature).
    pub fn sign_payment_kem_record(
        &self,
        key: &PaymentKemKey,
        shown: &KemVersionShown,
    ) -> Result<Vec<u8>> {
        own_record_digest(&self.secret, self.ua.ok_or(Error::Argument)?, key, shown)?;
        self.kem_record_sig(key)
    }

    fn kem_record_sig(&self, key: &PaymentKemKey) -> Result<Vec<u8>> {
        self.sign_ua(
            &crate::ua_portable::purpose_payment_kem(),
            &key.record_digest()?,
        )
    }
}

/// `ua`'s payment KEM key from the store behind `secret` (`KeyRevoked` once the wallet was locked).
fn payment_kem_of(
    secret: &Handle,
    ua: [u8; 32],
    family: u8,
    version: u64,
) -> Result<PaymentKemKey> {
    family_ok(family)?;
    let id = KeyId::PaymentKem(ua, family, version);
    let (secret, kem_pk) = secret.derive(id, |seed| {
        let s = payment_kem_seed(&payment_kem_root(seed, family, &ua)?, version)?;
        let kem_pk = kem_pk_of(&s)?;
        Ok((s, kem_pk))
    })?;
    secret.self_test(id, self_test)?;
    let recipient = RecipientId::KemPkHash(crate::keccak256(&kem_pk));
    Ok(PaymentKemKey {
        ua,
        family,
        version,
        kem: KemKeyPair {
            kem_pk,
            recipient,
            secret,
        },
    })
}

/// The digest of `ua`'s own record `key` to sign, once `shown` equals the record (ZAP-0075): `Argument` for a key of another
/// UA, one that is not this store's own key of `(ua, family, version)`, or a shown term that differs. The check of every
/// single key's record signature.
pub(crate) fn own_record_digest(
    secret: &Handle,
    ua: [u8; 32],
    key: &PaymentKemKey,
    shown: &KemVersionShown,
) -> Result<[u8; 32]> {
    // the store's key of this very UA: a key of another UA, or of another seed, has another hash
    if payment_kem_of(secret, ua, key.family, key.version)?.kem_pk_hash() != key.kem_pk_hash() {
        return Err(Error::Argument);
    }
    kem_shown(shown, key.family, key.version, &key.kem_pk_hash())?;
    key.record_digest()
}

/// What [`UaKey::registration_build`] puts into a registration (ZAP-0076's registration paragraph).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistrationOptions {
    /// The chat KEM key, version 0 (a KEM holder only, CTR-UA-0032).
    pub kem: bool,
    /// The PQZ key of this key's account and index with its hedged `R_REG` proof (a PQZ holder only; feature `pqz`).
    pub pqz: bool,
    /// The payment KEM families on, each entry version 1 (ZAP-0054); `None`: both for a single key, none for an `msig` or a
    /// group-key kind (`0x0110`–`0x0113`, `0x0121`; controller call 87), whose entries are the group's explicit choice.
    pub families: Option<Vec<u8>>,
    /// The chat KEM key's form, as `ua_portable::RegistrationInput::kem_commit`.
    pub kem_commit: Option<bool>,
}

/// A payment KEM record built and not signed (ZAP-0076): `UAPaymentKemRecord{ua, family, version, scheme 1, kemPkHash}` and
/// its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentKemRecord {
    pub ua: [u8; 32],
    pub family: u8,
    pub version: u64,
    pub kem_pk: Vec<u8>,
    pub kem_pk_hash: [u8; 32],
}

/// [`UaKey::registration_build`]'s fields, no signature made: the key data, the PQZ key and its proof, the chat KEM key
/// (version 0) and each family's payment KEM record unsigned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationFields {
    pub kind: u16,
    pub key_data: Vec<u8>,
    pub pqz_key: Vec<u8>,
    pub pqz_pop: Vec<u8>,
    pub kem_pk: Vec<u8>,
    pub kem_commit: Option<bool>,
    pub payment_kems: Vec<PaymentKemRecord>,
}

/// [`UaKey::registration_sign`]'s signatures: the PoP over the fields' `registrationDigest`, and one per listed record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationSignatures {
    pub pop: Vec<u8>,
    pub payment_kems: Vec<crate::ua_portable::UAPaymentKemAttr>,
}

impl UaKey {
    /// This UA's payment KEM key from this handle's own store (`KeyRevoked` once the wallet was locked).
    fn own_payment_kem(&self, family: u8, version: u64) -> Result<PaymentKemKey> {
        family_ok(family)?;
        payment_kem_of(
            &self.secret,
            self.ua.ok_or(Error::Argument)?,
            family,
            version,
        )
    }

    /// The PQZ key of this handle's account and index and its hedged `R_REG` proof over `kem_pk`'s registration.
    #[cfg(feature = "pqz")]
    fn pqz_registration(&self, ua: &[u8; 32], kem_pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        use super::{from_hex, to_hex};
        let pk = crate::facade::pqz::derive_of(&self.secret, self.account, self.index)?;
        let mut req = serde_json::Map::new();
        req.insert(
            "proofSystemId".into(),
            to_hex(&crate::facade::pqz::pqz_set().pqzl_id).into(),
        );
        req.insert("kind".into(), self.kind.into());
        req.insert("ua".into(), to_hex(ua).into());
        if !kem_pk.is_empty() {
            req.insert("kemPk".into(), to_hex(kem_pk).into());
        }
        let req = serde_json::Value::Object(req).to_string();
        let out: serde_json::Value =
            serde_json::from_str(&pk.call("proveRegister", req.as_bytes())?)
                .map_err(|_| Error::Argument)?;
        let proof = out
            .get("proof")
            .and_then(serde_json::Value::as_str)
            .and_then(from_hex)
            .ok_or(Error::Argument)?;
        Ok((pk.pk(), proof))
    }
    #[cfg(not(feature = "pqz"))]
    fn pqz_registration(&self, _: &[u8; 32], _: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        Err(Error::FeatureMissing)
    }

    /// This handle's PQZ key (no proof): what `registration_sign` compares the fields' key with.
    #[cfg(feature = "pqz")]
    fn pqz_pk(&self) -> Result<Vec<u8>> {
        Ok(crate::facade::pqz::derive_of(&self.secret, self.account, self.index)?.pk())
    }
    #[cfg(not(feature = "pqz"))]
    fn pqz_pk(&self) -> Result<Vec<u8>> {
        Err(Error::FeatureMissing)
    }

    /// The registration's named fields with no signature made (ZAP-0076, owner 2026-12-13): the key data, the PQZ key with
    /// its hedged proof (made here: two builds give two proofs), the chat KEM key (version 0) and, for each family on, its
    /// payment KEM record version 1 unsigned. `Argument`: a family other than 1 or 2 or named twice, an attribute this
    /// kind does not hold, a UA needed and missing (a MuSig2 participant).
    pub fn registration_build(&self, o: &RegistrationOptions) -> Result<RegistrationFields> {
        let group = matches!(self.kind, 0x0110..=0x0113 | 0x0121);
        let families = match &o.families {
            None if group => vec![],
            None => vec![1, 2],
            Some(f) => f.clone(),
        };
        if families.iter().any(|f| family_ok(*f).is_err())
            || families
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != families.len()
        {
            return Err(Error::Argument);
        }
        let kem_pk = if o.kem {
            self.kem_key(0)?.kem_pk()
        } else {
            vec![]
        };
        let (pqz_key, pqz_pop) = if o.pqz {
            if !crate::is_pqz_holder(self.kind) {
                return Err(Error::Argument);
            }
            self.pqz_registration(&self.ua.ok_or(Error::Argument)?, &kem_pk)?
        } else {
            (vec![], vec![])
        };
        let payment_kems = families
            .iter()
            .map(|f| {
                let k = self.own_payment_kem(*f, 1)?;
                Ok(PaymentKemRecord {
                    ua: k.ua,
                    family: k.family,
                    version: k.version,
                    kem_pk: k.kem_pk(),
                    kem_pk_hash: k.kem_pk_hash(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(RegistrationFields {
            kind: self.kind,
            key_data: self.key_data.clone(),
            pqz_key,
            pqz_pop,
            kem_pk,
            kem_commit: o.kem_commit,
            payment_kems,
        })
    }

    /// The PoP over `f`'s `registrationDigest` and the signature of each record in `records` (the records still to sign;
    /// one held signed is not passed) under `PURPOSE_PAYMENT_KEM` (ZAP-0076). Input checks before any signature: the key
    /// data, the chat KEM key, the PQZ key and each record are this handle's, and `shown` holds, entry for entry, each
    /// record's shown terms (ZAP-0075's registration row; `Argument` otherwise, nothing signed). Changes no field, makes
    /// no proof; not a binding to one build (ZAP-0077's opaque value is the SDK's).
    pub fn registration_sign(
        &self,
        f: &RegistrationFields,
        records: &[PaymentKemRecord],
        shown: &[KemVersionShown],
    ) -> Result<RegistrationSignatures> {
        use crate::ua_portable::{KemKey, UAPaymentKemAttr, UASig};
        let ua = self.ua.ok_or(Error::Argument)?;
        if f.kind != self.kind
            || f.key_data != self.key_data
            || (!f.kem_pk.is_empty() && f.kem_pk != self.kem_key(0)?.kem_pk())
            || (!f.pqz_key.is_empty() && f.pqz_key != self.pqz_pk()?)
        {
            return Err(Error::Argument);
        }
        if shown.len() != records.len() {
            return Err(Error::Argument);
        }
        // at most one entry per family, or the registration reverts whole (`PaymentKemFamily`; B-04)
        if records
            .iter()
            .enumerate()
            .any(|(i, r)| records.iter().take(i).any(|q| q.family == r.family))
        {
            return Err(Error::Argument);
        }
        let keys = records
            .iter()
            .zip(shown)
            .map(|(r, s)| {
                // the registration's entry is version 1 of its family (PQP-0115; Codex P4-7)
                if r.version != 1 {
                    return Err(Error::Argument);
                }
                let k = self.own_payment_kem(r.family, r.version)?;
                if r.ua != ua || r.kem_pk != k.kem_pk() || r.kem_pk_hash != k.kem_pk_hash() {
                    return Err(Error::Argument);
                }
                kem_shown(s, r.family, r.version, &r.kem_pk_hash)?;
                Ok(k)
            })
            .collect::<Result<Vec<_>>>()?;
        let hp = crate::ua_portable::holder_pop_message(
            self.kind,
            &ua,
            &self.key_data,
            Some(&f.pqz_key),
            Some(&f.pqz_pop),
            None,
            Some(&f.kem_pk),
        )
        .map_err(|_| Error::Argument)?;
        let pop = self.sign_ua(&crate::ua_portable::pop_v2_tag(), &hp.registration_digest)?;
        let payment_kems = keys
            .iter()
            .map(|k| {
                Ok(UAPaymentKemAttr {
                    family: k.family,
                    version: k.version,
                    kem: KemKey::from_kem_pk(&k.kem_pk()).map_err(|_| Error::Argument)?,
                    sig: UASig {
                        signature: self.kem_record_sig(k)?,
                        ..Default::default()
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(RegistrationSignatures { pop, payment_kems })
    }

    /// [`UaKey::registration_build`] and [`UaKey::registration_sign`] of every record in one call, assembled by
    /// `ua_portable::registration_args`: the registration with its payment KEM entries and the split's `setPaymentKemKey`
    /// arguments from the same entries. It takes no record from its caller (each is this handle's version 1 of a family
    /// asked), so the shown terms are the records it built; a caller that shows them first builds and signs apart.
    pub fn registration_args(
        &self,
        o: &RegistrationOptions,
    ) -> Result<crate::ua_portable::Registration> {
        let f = self.registration_build(o)?;
        let shown: Vec<_> = f
            .payment_kems
            .iter()
            .map(|r| KemVersionShown {
                family: r.family,
                version: r.version,
                kem_pk_hash: r.kem_pk_hash,
                custody_terms: false,
            })
            .collect();
        let s = self.registration_sign(&f, &f.payment_kems, &shown)?;
        crate::ua_portable::registration_args(&crate::ua_portable::RegistrationInput {
            kind: f.kind,
            key_data: f.key_data,
            pqz_key: f.pqz_key,
            pqz_pop: f.pqz_pop,
            kem_pk: f.kem_pk,
            pop: s.pop,
            kem_commit: f.kem_commit,
            payment_kems: s.payment_kems,
            ..Default::default()
        })
        .map_err(Error::Ua)
    }
}

/// A UA's KEM key as the caller read it from the registry (spec §8 step 5, codex-1; the reads are the SDK's, none here): a
/// version above 0 is `kemKeyAt(ua, version)` with its kept signature and the UA's registration key; version 0 is
/// `registrationOf(ua)` (its `attrs` holding the key in full or as the hash commit, its `pop`) with `kemKeyAt(ua, 0)`'s key.
#[cfg(feature = "wallet")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KemRecord {
    Version {
        kind: u16,
        key_data: Vec<u8>,
        kem_pk: Vec<u8>,
        sig: Vec<u8>,
    },
    Registration {
        kind: u16,
        key_data: Vec<u8>,
        attrs: crate::ua_portable::UAAttrs,
        pop: Vec<u8>,
        kem_pk: Vec<u8>,
    },
}

#[cfg(feature = "wallet")]
impl KemRecord {
    /// The key the record names, not yet authenticated (its registry record is checked before anything is sealed to it).
    pub fn kem_pk(&self) -> &[u8] {
        match self {
            KemRecord::Version { kem_pk, .. } | KemRecord::Registration { kem_pk, .. } => kem_pk,
        }
    }
}

/// The key of `(ua, version)` if its registry record `rec` authenticates it: the check of `tree_public::kem_record_key`, in every
/// wallet build (MOK-0005 seals a share only to a key that passed it). `None`: it does not; `KemCheck`: the key fails the public
/// check a record of it runs (CTR-UA-0079).
#[cfg(feature = "wallet")]
#[cfg_attr(not(any(feature = "app-core", feature = "pqz")), allow(dead_code))]
pub(crate) fn stored_kem_key(
    ua: &[u8; 32],
    version: u64,
    rec: &KemRecord,
) -> Result<Option<Vec<u8>>> {
    use crate::{ua_portable, UAError};
    let none = |_: [u8; 32]| None;
    let checked = match rec {
        KemRecord::Version {
            kind,
            key_data,
            kem_pk,
            sig,
        } => {
            // version 0 is the registration's: `KemVersion` there
            ua_portable::check_kem_record(*kind, key_data, ua, version, kem_pk, sig, &none)
        }
        KemRecord::Registration {
            kind,
            key_data,
            attrs,
            pop,
            kem_pk,
        } => {
            let committed = if attrs.kem_pk_hash == [0; 32] {
                attrs.kem.kem_pk() == *kem_pk
            } else {
                crate::keccak256(kem_pk) == attrs.kem_pk_hash
            };
            if version == 0
                && !kem_pk.is_empty()
                && committed
                && crate::derive_ua(*kind, key_data, false).ok() == Some(*ua)
            {
                ua_portable::check_registration(*kind, key_data, attrs, pop, &[], &none)
            } else {
                Err(UAError::Unauthorized)
            }
        }
    };
    match checked {
        Ok(()) => Ok(Some(rec.kem_pk().to_vec())),
        Err(UAError::KemCheck) => Err(Error::KemCheck),
        Err(_) => Ok(None),
    }
}

/// Test-only entry points (feature `vectors`, never in a release build).
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    /// [`kem_encaps`] with the given `m` (the ML-KEM message) and `e` (the X25519 ephemeral secret).
    pub fn vectors_encaps(kem_pk: &[u8], m: &[u8; 32], e: &[u8; 32]) -> Result<Encapsulated> {
        encaps(kem_pk, m, e)
    }

    /// `KeyGen_internal(d, z)`: `ek` and the expanded `dk`.
    #[allow(deprecated)]
    pub fn vectors_mlkem_keygen(d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        use ml_kem::ExpandedKeyEncoding;
        let dk = Dk::from_seed(ml_kem::B32::from(*d).concat(ml_kem::B32::from(*z)));
        (
            dk.encapsulation_key().to_bytes().to_vec(),
            Zeroizing::new(dk.to_expanded_bytes().to_vec()),
        )
    }

    /// `Encaps_internal(ek, m)`: `(c, K)`.
    pub fn vectors_mlkem_encaps(ek: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let ek = Ek::new(&ml_kem::Key::<Ek>::try_from(ek).map_err(|_| Error::KemCheck)?)
            .map_err(|_| Error::KemCheck)?;
        let (c, k) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
        Ok((c.to_vec(), Zeroizing::new(k.into())))
    }

    /// `Decaps_internal(dk, c)` with an expanded `dk`.
    #[allow(deprecated)]
    pub fn vectors_mlkem_decaps(dk: &[u8], c: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        use ml_kem::ExpandedKeyEncoding;
        let dk = ml_kem::ExpandedDecapsulationKey::<MlKem1024>::try_from(dk)
            .map_err(|_| Error::KemCheck)?;
        let dk = Dk::from_expanded_bytes(&dk).map_err(|_| Error::KemCheck)?;
        let c = ml_kem::Ciphertext::<MlKem1024>::try_from(c).map_err(|_| Error::KemCheck)?;
        Ok(Zeroizing::new(dk.decapsulate(&c).into()))
    }

    impl super::super::Wallet {
        /// `paymentKemRoot` of `(ua, family)` (ZAP-0054).
        pub fn vectors_payment_kem_root(&self, ua: [u8; 32], family: u8) -> Result<[u8; 32]> {
            self.store.with_seed(|seed| {
                payment_kem_root(seed, family, &ua)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Argument)
            })
        }
    }

    impl PaymentKemKey {
        /// The version's 96-byte seed, read from the store.
        pub fn vectors_seed(&self) -> Result<Zeroizing<Vec<u8>>> {
            self.kem.secret.with(|s| Zeroizing::new(s.to_vec()))
        }
        /// [`PaymentKemKey::decaps`]'s shared secret.
        pub fn vectors_decaps(
            &self,
            mlkem_ct: &[u8],
            x25519_eph: &[u8; 32],
        ) -> Result<Zeroizing<[u8; 32]>> {
            self.decaps(mlkem_ct, x25519_eph)
        }
    }

    std::thread_local! {
        pub(super) static BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    impl KemKeyPair {
        /// The ephemeral key of 96 given bytes laid out as `kemSeed`.
        pub fn vectors_ephemeral(bytes: &[u8; 96]) -> Result<KemKeyPair> {
            KemKeyPair::ephemeral(bytes)
        }
        /// How many keys of no store this thread built (key generation and its check: re-review FR1-4's measure).
        pub fn vectors_builds() -> usize {
            BUILDS.with(std::cell::Cell::get)
        }
        /// Whether the seed the handle's operations read lies in its store's arena and outside the handle itself.
        pub fn vectors_secret_in_arena(&self) -> Result<bool> {
            self.secret
                .in_arena((self as *const Self as usize, std::mem::size_of::<Self>()))
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{
    vectors_encaps, vectors_mlkem_decaps, vectors_mlkem_encaps, vectors_mlkem_keygen,
};

#[cfg(all(test, feature = "pqz"))]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// [`kem_pk_check`] passes a key and refuses each malformed one by `KemCheck`.
    #[test]
    fn a_malformed_kem_pk_is_refused() {
        let good = kem_pk_of(&[7; SEED]).unwrap();
        assert_eq!(kem_pk_check(&good), Ok(()), "control");
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut k = good.clone();
            f(&mut k);
            kem_pk_check(&k)
        };
        for (what, r) in [
            ("scheme 2", with(&|k| k[0] = 2)),
            ("a byte short", with(&|k| k.truncate(k.len() - 1))),
            ("a byte more", with(&|k| k.push(0))),
            ("a coefficient of q or more", with(&|k| k[1..4].fill(0xff))),
            ("pk_X zero", with(&|k| k[1 + EK..].fill(0))),
        ] {
            assert_eq!(r, Err(Error::KemCheck), "{what}");
        }
    }
}
