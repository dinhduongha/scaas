// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The delivery's seal and open, the creator memo and the dummy (zether-pool L3 Task 10; ZAP-0055, ZAP-0054's delivery
//! KDF and AAD, ZAP-0074 "a received note's ρ" and "The dummy delivery record"; clientkeys `zether-pool.js`, rows
//! `delivery.json` `sealing`):
//!
//! ```text
//! note       = u64be(v) ‖ Fr32be(label) ‖ Fr32be(ρ) ‖ u8(passed) ‖ u32be(k)                         (77 B)
//! leaf       = hash2(LEAF, hash2(PAIR, v, label), hash2(passed ? PASSED : PAIR, a, ρ))
//! kemCt      = mlkemCt (1,568) ‖ x25519Eph (32)                                                     (1,600 B)
//! key        = HKDF(kemSecret, ∅, "SCAAS-POOL-DELIVERY-V1" ‖ u8(1) ‖ chainUid ‖ token ‖ Fr32be(leaf), 32)
//! sealedNote = AES-256-GCM-SIV(key, nonce 0, AAD u8(1) ‖ chainUid ‖ token ‖ Fr32be(leaf), note)     (93 B)
//! memo       = AES-256-GCM-SIV(memoKey(leaf), nonce 0, AAD chainUid ‖ token ‖ Fr32be(leaf), Fr32be(a) ‖ u8(passed))  (49 B)
//! ```
//!
//! The payer's seal takes a [`PaymentRequest`] (only the payer's checks make one) for this handle's pool and the note's
//! `ρ` from inside the worker; its encapsulation randomness comes from the OS generator (given only under feature
//! `vectors`). The payee's open decapsulates with the handle's own family-1 version, rebuilds the leaf with `a_k` of the
//! sealed `k` and accepts only that leaf; it returns the public outputs and the note's kept entry, never `ρ`. The dummy is
//! the seal to a key pair drawn for the call and kept nowhere, never to an own version. UNAUDITED.
use super::kept::Pocket;
use super::{canonical, h2, key_used, Word, ZetherPoolSpend};
use crate::facade::zether_pool::wire::{PaymentRequest, KEM_CT, SEALED_NOTE};
use crate::wallet::aead::{aead_open, aead_seal, hkdf_sha256, Alg};
use crate::wallet::kem::{encaps, kem_pk_of, payment_kem_key_of, payment_kem_open_key};
use crate::wallet::{Error, Result};
use ::zether_pool::poseidon::tag;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const NOTE: usize = 77;
const MLKEM_CT: usize = 1_568;
const CREATOR_MEMO: usize = 49;
const NONCE: [u8; 12] = [0; 12];
const DELIVERY_LABEL: &[u8] = b"SCAAS-POOL-DELIVERY-V1";
/// The dummy's draws, in order: the key pair's 96-byte seed (`d ‖ z ‖ sk_X`), `m`, `e`, the 77 sealed bytes.
pub const POOL_DUMMY_DRAWS: usize = 96 + 32 + 32 + NOTE;

/// A delivery record's three byte fields (scheme 1; `creator_memo` empty under `LINEAGE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub kem_ct: Vec<u8>,
    pub sealed_note: Vec<u8>,
    pub creator_memo: Vec<u8>,
}

/// The payer's seal: the delivery, the leaf it was sealed to and `ρ`'s salt (the deposit struct's `salt`); `ρ` itself
/// stays in the crate (the deposit builders, Task 16).
pub struct SealedDelivery {
    pub delivery: Delivery,
    pub leaf: Word,
    pub salt: [u8; 16],
    #[allow(dead_code)] // the withdraws' in-pool transfer (Task 17)
    pub(crate) rho: Zeroizing<Word>,
}

/// An opened delivery's public outputs (ZAP-0074: never `ρ`) and the kept entry of its `ρ` (mark reopenable).
#[derive(Debug)]
pub struct Opened {
    pub position: u64,
    pub v: u64,
    pub label: Word,
    pub passed: bool,
    pub k: u32,
    pub entry: String,
}

/// A note's opening.
pub(super) struct Note {
    pub(super) v: u64,
    pub(super) label: Word,
    pub(super) rho: Zeroizing<Word>,
    pub(super) passed: bool,
    pub(super) k: u32,
}

impl Note {
    fn plain(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &self.v.to_be_bytes()[..],
                &self.label,
                &*self.rho,
                &[u8::from(self.passed)],
                &self.k.to_be_bytes(),
            ]
            .concat(),
        )
    }

    /// The 77 opened bytes; a `passed` byte other than 0 or 1 is no note (`LeafMismatch`).
    fn of(p: &[u8]) -> Result<Note> {
        if p.len() != NOTE {
            return Err(Error::LeafMismatch);
        }
        let mut r = Rd(p);
        let v = u64::from_be_bytes(r.take()?);
        let label = r.take()?;
        let rho = Zeroizing::new(r.take()?);
        let [passed] = r.take()?;
        let k = u32::from_be_bytes(r.take()?);
        if passed > 1 {
            return Err(Error::LeafMismatch);
        }
        Ok(Note {
            v,
            label,
            rho,
            passed: passed == 1,
            k,
        })
    }

    /// The leaf of this note owned by `owner`.
    pub(super) fn leaf(&self, owner: &Word) -> Result<Word> {
        let mut v = [0u8; 32];
        v[24..].copy_from_slice(&self.v.to_be_bytes());
        let left = h2(tag::PAIR, &v, &self.label)?;
        h2(tag::LEAF, &left, &self.right(owner)?)
    }

    /// The right pair `hash2(passed ? PASSED : PAIR, owner, ρ)` (ZAP-0033).
    pub(super) fn right(&self, owner: &Word) -> Result<Word> {
        h2(right_tag(self.passed), owner, &self.rho)
    }
}

/// The right pair's tag: `PASSED` for a passed-on note, else `PAIR` (ZAP-0033).
pub(super) fn right_tag(passed: bool) -> u64 {
    if passed {
        tag::PASSED
    } else {
        tag::PAIR
    }
}

/// A deposit's `passed` (ZAP-0059's wallet rule, ZAP-0033): 1 for a `CREATOR` deposit for another owner (`payee`), so
/// the label's depositor keeps the ragequit of every note of the line (ARCH-POS-0031 ruling 11); 0 otherwise.
pub(super) fn deposit_passed(creator: bool, payee: bool) -> bool {
    creator && payee
}

impl Note {}

/// Fixed fields read off the front of a slice: `Argument` when it runs short.
pub(super) struct Rd<'a>(pub(super) &'a [u8]);

impl Rd<'_> {
    pub(super) fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (h, t) = self.0.split_first_chunk::<N>().ok_or(Error::Argument)?;
        self.0 = t;
        Ok(*h)
    }
}

fn delivery_key(
    ss: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    anchor: &Word,
) -> Result<Zeroizing<[u8; 32]>> {
    let k = hkdf_sha256(
        ss,
        &[],
        &[DELIVERY_LABEL, &[1], chain_uid, token, anchor].concat(),
        32,
    )?;
    Ok(Zeroizing::new(
        k.as_slice().try_into().map_err(|_| Error::Argument)?,
    ))
}

fn delivery_aad(chain_uid: &Word, token: &[u8; 20], anchor: &Word) -> Vec<u8> {
    [&[1u8][..], chain_uid, token, anchor].concat()
}

/// `(kemCt, sealedNote)` of `plain` to `kem_pk` for the anchor leaf.
fn seal_plain(
    kem_pk: &[u8],
    m: &[u8; 32],
    e: &[u8; 32],
    chain_uid: &Word,
    token: &[u8; 20],
    anchor: &Word,
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (ct, eph, ss) = encaps(kem_pk, m, e)?;
    let key = delivery_key(&*ss, chain_uid, token, anchor)?;
    let sealed = aead_seal(
        Alg::Aes256GcmSiv,
        &key,
        &NONCE,
        &delivery_aad(chain_uid, token, anchor),
        plain,
    )?;
    Ok(([ct, eph.to_vec()].concat(), sealed))
}

/// The 77 opened bytes of a delivery for the anchor leaf, `decaps` the opener's key: `Aead` when the tag does not verify.
fn open_plain(
    decaps: impl FnOnce(&[u8], &[u8; 32]) -> Result<Zeroizing<[u8; 32]>>,
    kem_ct: &[u8],
    sealed_note: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    anchor: &Word,
) -> Result<Zeroizing<Vec<u8>>> {
    let (mlkem_ct, eph) = kem_ct.split_at_checked(MLKEM_CT).ok_or(Error::Argument)?;
    let ss = decaps(mlkem_ct, eph.try_into().map_err(|_| Error::Argument)?)?;
    let key = delivery_key(&*ss, chain_uid, token, anchor)?;
    aead_open(
        Alg::Aes256GcmSiv,
        &key,
        &NONCE,
        &delivery_aad(chain_uid, token, anchor),
        sealed_note,
    )
}

/// The note a delivery opens for `leaf` and its owner `owner_of(k)` of the sealed `k`: `LeafMismatch` unless the note
/// rebuilds `leaf` (the note dropped), and for a sealed `k = 0` (review F-4, ZAP-0053: `d_0` is the own-note address,
/// a receiving address has `k ≥ 1`).
pub(super) fn open_note(
    decaps: impl FnOnce(&[u8], &[u8; 32]) -> Result<Zeroizing<[u8; 32]>>,
    kem_ct: &[u8],
    sealed_note: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    leaf: &Word,
    owner_of: impl FnOnce(u32) -> Result<Word>,
) -> Result<(Note, Word)> {
    let p = open_plain(decaps, kem_ct, sealed_note, chain_uid, token, leaf)?;
    let note = Note::of(&p)?;
    if note.k == 0 {
        return Err(Error::LeafMismatch);
    }
    let owner = owner_of(note.k)?;
    if note.leaf(&owner).ok() != Some(*leaf) {
        return Err(Error::LeafMismatch);
    }
    Ok((note, owner))
}

/// The lengths of an opening's inputs and the leaf `< r`, before any key is used (`Argument`).
pub(super) fn opening_inputs(kem_ct: &[u8], sealed_note: &[u8], leaf: &Word) -> Result<()> {
    if kem_ct.len() != KEM_CT || sealed_note.len() != SEALED_NOTE {
        return Err(Error::Argument);
    }
    canonical(leaf)
}

fn memo_aad(chain_uid: &Word, token: &[u8; 20], leaf: &Word) -> Vec<u8> {
    [&chain_uid[..], token, leaf].concat()
}

fn memo_seal(
    key: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    leaf: &Word,
    a: &Word,
    passed: bool,
) -> Result<Vec<u8>> {
    let key: &[u8; 32] = key.try_into().map_err(|_| Error::Argument)?;
    let plain = Zeroizing::new([&a[..], &[u8::from(passed)]].concat());
    aead_seal(
        Alg::Aes256GcmSiv,
        key,
        &NONCE,
        &memo_aad(chain_uid, token, leaf),
        &plain,
    )
}

/// The creator memo of `leaf`: `(a, passed)`; one refusal (`Aead`) for every memo that is not this leaf's.
pub(super) fn memo_open(
    key: &[u8],
    chain_uid: &Word,
    token: &[u8; 20],
    leaf: &Word,
    memo: &[u8],
) -> Result<(Word, bool)> {
    if memo.len() != CREATOR_MEMO {
        return Err(Error::Argument);
    }
    let key: &[u8; 32] = key.try_into().map_err(|_| Error::Argument)?;
    let p = aead_open(
        Alg::Aes256GcmSiv,
        key,
        &NONCE,
        &memo_aad(chain_uid, token, leaf),
        memo,
    )?;
    let mut r = Rd(&p);
    let (a, [passed]) = (r.take()?, r.take()?);
    if passed > 1 {
        return Err(Error::Aead);
    }
    Ok((a, passed == 1))
}

impl ZetherPoolSpend {
    /// `AnonRequestForeign` unless the request was checked for this handle's pool.
    pub(super) fn paid_by(&self, req: &PaymentRequest) -> Result<()> {
        if req.chain_uid != self.chain_uid || req.token != self.token {
            return Err(Error::AnonRequestForeign);
        }
        Ok(())
    }

    fn memo(&self, leaf: &Word, a: &Word, passed: bool) -> Result<Vec<u8>> {
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use
        let _lease = self.secret.lease();
        let key = self.with_seed(|ps| self.creator_memo_key(ps, leaf))?;
        crate::wallet::store::copied();
        memo_seal(&key, &self.chain_uid, &self.token, leaf, a, passed)
    }

    pub(super) fn seal_with(
        &self,
        req: &PaymentRequest,
        note: Note,
        m: &[u8; 32],
        e: &[u8; 32],
        creator: bool,
        salt: [u8; 16],
    ) -> Result<SealedDelivery> {
        let leaf = note.leaf(&req.a_k)?;
        let (kem_ct, sealed_note) = seal_plain(
            &req.kem_pk,
            m,
            e,
            &self.chain_uid,
            &self.token,
            &leaf,
            &note.plain(),
        )?;
        let creator_memo = if creator {
            self.memo(&leaf, &req.a_k, note.passed)?
        } else {
            Vec::new()
        };
        Ok(SealedDelivery {
            delivery: Delivery {
                kem_ct,
                sealed_note,
                creator_memo,
            },
            leaf,
            salt,
            rho: note.rho,
        })
    }

    /// The payer's delivery of a note of `v` and `label` to the checked request `req` (its `k` and `a_k`), `ρ` drawn for
    /// the request's address from `(source, nonce)` and a fresh salt (ZAP-0053), the encapsulation's `m` and `e` from the
    /// OS generator; under `CREATOR` (`creator`) the creator memo of the leaf. `AnonRequestForeign` for a request checked
    /// for another pool, `Argument` for a label `≥ r`, `KemCheck` for a key the encapsulation refuses.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_delivery(
        &self,
        req: &PaymentRequest,
        v: u64,
        label: &Word,
        passed: bool,
        source: u8,
        nonce: u64,
        creator: bool,
    ) -> Result<SealedDelivery> {
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use
        let _lease = self.secret.lease();
        self.paid_by(req)?;
        canonical(label)?;
        let (salt, rho) = self.fresh_rho(source, nonce, &req.a_k)?;
        crate::wallet::store::copied();
        let (mut m, mut e) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
        OsRng.try_fill_bytes(&mut m[..]).map_err(|_| Error::Rng)?;
        OsRng.try_fill_bytes(&mut e[..]).map_err(|_| Error::Rng)?;
        let note = Note {
            v,
            label: *label,
            rho,
            passed,
            k: req.k,
        };
        self.seal_with(req, note, &m, &e, creator, salt)
    }

    /// The payee's open of a delivery at `leaf_index` whose leaf the pages give as `leaf`, with this handle's own
    /// family-1 payment KEM key of `version`: `Argument` for a `kemCt` other than 1,600 bytes, a `sealedNote` other than
    /// 93, a leaf `≥ r` (before the key); `Aead` when the delivery does not open; `LeafMismatch` when the note does not
    /// rebuild `leaf` with `a_k` of its sealed `k` (the note dropped). The public outputs and the kept entry of `ρ`.
    pub fn open_delivery(
        &self,
        version: u64,
        leaf_index: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<Opened> {
        // review cx-F-6 (T21 L82): the opened note (its `ρ`) is a copy used after the key's guard, through its keep
        let _lease = self.secret.lease();
        let (note, owner) = self.open_raw(version, leaf, kem_ct, sealed_note)?;
        crate::wallet::store::copied();
        let entry = self.keep(super::kept::POOL_MARK_REOPENABLE, leaf_index, &note, &owner)?;
        Ok(Opened {
            position: leaf_index,
            v: note.v,
            label: note.label,
            passed: note.passed,
            k: note.k,
            entry,
        })
    }

    /// [`ZetherPoolSpend::open_delivery`]'s open: the note and its owner, nothing kept.
    pub(super) fn open_raw(
        &self,
        version: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<(Note, Word)> {
        opening_inputs(kem_ct, sealed_note, leaf)?;
        // review cx-F-6: the decapsulation's shared secret and the note are copies after the key's guard
        let _lease = self.secret.lease();
        self.open_kem(version, leaf, kem_ct, sealed_note)
    }

    /// The open of a checked delivery with this handle's family-1 payment KEM key of `version` (review A-6, ZAP-0076: a
    /// version another party names): a key the store does not hold is derived for the call and stored only once its
    /// note rebuilt `leaf`.
    pub(super) fn open_kem(
        &self,
        version: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<(Note, Word)> {
        let (key, stored) = payment_kem_open_key(&self.secret, self.ua, 1, version)?;
        key_used();
        let opened = open_note(
            |c, e| key.decaps(c, e),
            kem_ct,
            sealed_note,
            &self.chain_uid,
            &self.token,
            leaf,
            |k| self.address(version, k),
        )?;
        if !stored {
            payment_kem_key_of(&self.secret, self.ua, 1, version)?;
        }
        Ok(opened)
    }

    /// A self-deposit's dummy delivery record for `leaf` (ZAP-0074): sealed to a scheme-1 key pair drawn from the OS
    /// generator for this call and kept nowhere (never an own version), 77 fresh random bytes; under `CREATOR` the leaf's
    /// real creator memo (`a_0`, unpassed). The drawn seed and the encapsulation's secrets are wiped before it returns.
    pub fn dummy_delivery(&self, leaf: &Word, creator: bool) -> Result<Delivery> {
        self.dummy_delivery_from(leaf, creator, &mut OsRng)
    }

    /// [`ZetherPoolSpend::dummy_delivery`] with its draws from `rng`.
    pub(super) fn dummy_delivery_from(
        &self,
        leaf: &Word,
        creator: bool,
        rng: &mut impl RngCore,
    ) -> Result<Delivery> {
        let mut d = Zeroizing::new([0u8; POOL_DUMMY_DRAWS]);
        rng.try_fill_bytes(&mut d[..]).map_err(|_| Error::Rng)?;
        Ok(self.dummy_with(leaf, creator, &d)?.0)
    }

    /// The dummy from its draws: the record, the hash of the key it was sealed to, the 77 bytes it sealed.
    fn dummy_with(
        &self,
        leaf: &Word,
        creator: bool,
        d: &[u8; POOL_DUMMY_DRAWS],
    ) -> Result<(Delivery, Word, Zeroizing<Vec<u8>>)> {
        canonical(leaf)?;
        let mut r = Rd(d.as_slice());
        let seed = Zeroizing::new(r.take::<96>()?);
        let m = Zeroizing::new(r.take::<32>()?);
        let e = Zeroizing::new(r.take::<32>()?);
        let plain = Zeroizing::new(r.take::<NOTE>()?.to_vec());
        let kem_pk = kem_pk_of(&*seed)?;
        let (kem_ct, sealed_note) =
            seal_plain(&kem_pk, &m, &e, &self.chain_uid, &self.token, leaf, &plain)?;
        let creator_memo = if creator {
            self.memo(leaf, &self.address(0, 0)?, false)?
        } else {
            Vec::new()
        };
        let delivery = Delivery {
            kem_ct,
            sealed_note,
            creator_memo,
        };
        Ok((delivery, crate::keccak256(&kem_pk), plain))
    }
}

/// Test-only entry points (feature `vectors`, never in a release build): fixed randomness, fixed keys, `ρ` returned.
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::memo_key;
    use super::*;
    use crate::wallet::KemKeyPair;

    /// `(kemCt, sealedNote, leaf)` of the note `(v, label, ρ, passed, k)` owned by `owner`, sealed to `kem_pk` at `m`, `e`.
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_seal_to(
        kem_pk: &[u8],
        m: &[u8; 32],
        e: &[u8; 32],
        chain_uid: &Word,
        token: &[u8; 20],
        v: u64,
        label: &Word,
        rho: &Word,
        passed: bool,
        k: u32,
        owner: &Word,
    ) -> Result<(Vec<u8>, Vec<u8>, Word)> {
        let note = Note {
            v,
            label: *label,
            rho: Zeroizing::new(*rho),
            passed,
            k,
        };
        let leaf = note.leaf(owner)?;
        let (ct, sn) = seal_plain(kem_pk, m, e, chain_uid, token, &leaf, &note.plain())?;
        Ok((ct, sn, leaf))
    }

    /// The opening with the fixed KEM key of `kem_seed`, the leaf rebuilt with `owner`: `(v, label, ρ, passed, k)`.
    pub fn vectors_open_with(
        kem_seed: &[u8; 96],
        kem_ct: &[u8],
        sealed_note: &[u8],
        chain_uid: &Word,
        token: &[u8; 20],
        leaf: &Word,
        owner: &Word,
    ) -> Result<(u64, Word, Word, bool, u32)> {
        opening_inputs(kem_ct, sealed_note, leaf)?;
        let kp = KemKeyPair::ephemeral(kem_seed)?;
        let (n, _) = open_note(
            |c, e| kp.decaps(c, e),
            kem_ct,
            sealed_note,
            chain_uid,
            token,
            leaf,
            |_| Ok(*owner),
        )?;
        Ok((n.v, n.label, *n.rho, n.passed, n.k))
    }

    pub fn vectors_delivery_key(
        ss: &Word,
        chain_uid: &Word,
        token: &[u8; 20],
        anchor: &Word,
    ) -> Result<Word> {
        Ok(*delivery_key(ss, chain_uid, token, anchor)?)
    }

    pub fn vectors_delivery_aad(chain_uid: &Word, token: &[u8; 20], anchor: &Word) -> Vec<u8> {
        delivery_aad(chain_uid, token, anchor)
    }

    /// The creator memo of `(a, passed)` for `leaf` under the creator memo key of `fvk`.
    pub fn vectors_creator_memo_seal(
        fvk: &Word,
        chain_uid: &Word,
        token: &[u8; 20],
        leaf: &Word,
        a: &Word,
        passed: bool,
    ) -> Result<Vec<u8>> {
        memo_seal(
            &memo_key(fvk, chain_uid, token, leaf)?,
            chain_uid,
            token,
            leaf,
            a,
            passed,
        )
    }

    pub fn vectors_creator_memo_open(
        fvk: &Word,
        chain_uid: &Word,
        token: &[u8; 20],
        leaf: &Word,
        memo: &[u8],
    ) -> Result<(Word, bool)> {
        memo_open(
            &memo_key(fvk, chain_uid, token, leaf)?,
            chain_uid,
            token,
            leaf,
            memo,
        )
    }

    impl ZetherPoolSpend {
        /// [`ZetherPoolSpend::seal_delivery`] with `ρ`, `m` and `e` given (a zero salt).
        #[allow(clippy::too_many_arguments)]
        pub fn vectors_seal_delivery(
            &self,
            req: &PaymentRequest,
            v: u64,
            label: &Word,
            rho: &Word,
            passed: bool,
            m: &[u8; 32],
            e: &[u8; 32],
            creator: bool,
        ) -> Result<SealedDelivery> {
            self.paid_by(req)?;
            canonical(label)?;
            let note = Note {
                v,
                label: *label,
                rho: Zeroizing::new(*rho),
                passed,
                k: req.k,
            };
            self.seal_with(req, note, m, e, creator, [0; 16])
        }

        /// [`ZetherPoolSpend::dummy_delivery`] from the test's draws: the record, the hash of the key it was sealed to and
        /// the 77 bytes it sealed.
        pub fn vectors_dummy(
            &self,
            leaf: &Word,
            creator: bool,
            draws: &[u8; POOL_DUMMY_DRAWS],
        ) -> Result<(Delivery, Word, Vec<u8>)> {
            let (d, h, p) = self.dummy_with(leaf, creator, draws)?;
            Ok((d, h, p.to_vec()))
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{
    vectors_creator_memo_open, vectors_creator_memo_seal, vectors_delivery_aad,
    vectors_delivery_key, vectors_open_with, vectors_seal_to,
};
