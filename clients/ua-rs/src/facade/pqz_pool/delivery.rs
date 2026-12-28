// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's delivery: the payer's seal, the payee's open and the creator memo (pqz-pool L3 Task 8; contract spec
//! PQP-0081, ZAP-0054's KDF and AAD with family 2; clientkeys `src/pqz-pool.js` `poolSealDelivery`, rows
//! `smartcontracts/vectors/pqz-pool/<set>/delivery.json`):
//!
//! ```text
//! anchor      = 8 × be8 (64 B): the deposit record's `commitment` for a record a deposit wrote (depositNo ≠ 2^64 − 1),
//!               else leaves[leafIndex]
//! plain       = be64(v) ‖ u8(β) ‖ ρ (8 × be8) ‖ be64(depositNo) ‖ be32(k) ‖ seedLeg (32)                   (117 B)
//! kemCt       = mlkemCt (1,568) ‖ x25519Eph (32)                                                          (1,600 B)
//! sealedNote  = AES-256-GCM-SIV(deliveryKey(2, kemSecret, chainUid, token, anchor), nonce 0,
//!                               AAD u8(2) ‖ chainUid ‖ token ‖ anchor, plain)                               (133 B)
//! creatorMemo = AES-256-GCM-SIV(creator memo key (PQP-0090, the payer's fvkSeed, its `id`), nonce 0,
//!                               AAD chainUid ‖ token ‖ id, a (8 × be8) ‖ u8(β))                             (81 B)
//! ```
//!
//! The KDF and the AEAD are ZAP-0054's one rule for both pool designs (`wallet/pool/delivery_kdf.rs`, controller call 6);
//! the plaintext, the anchor and the lengths are PQZ's own. The payer's seal ([`PqzPoolSpend`](super::PqzPoolSpend)) runs the payer's checks
//! on the request (a note payout) and seals a creator memo on every non-empty delivery; its encapsulation randomness
//! comes from the OS generator (given only under feature `vectors`). The payee's open, on every tier, takes the
//! delivery's location and raw words ([`PqzPoolDeliveryAt`]), checks the lengths and the anchor's words before the key,
//! decapsulates with the handle's own family-2 version and answers the public outputs ([`PqzPoolOpened`]): never `ρ`
//! and never `seedLeg`. Every refusal of the open is `Argument` (`KeyRevoked` aside), before the key where the input
//! shows it (CLI-UAL-0023, RFP-0009). The leaf rebuild and the kept entry are `poolScan`'s (Task 16). Zether ≠ PQZ:
//! nothing here calls the Zether pool's code. UNAUDITED.

use super::derive::{q_of, Derived, Elem, Line, MemoId};
use super::request::{PqzPoolPayout, PqzPoolToken};
use super::slot::{Leased, PqzPoolUse, Slot};
use super::wire::{pool_set, PqzPoolRequest, PqzPoolResend};
use crate::wallet::delivery_kdf as kdf;
use crate::wallet::{aead_open, aead_seal, Alg, Error, Result};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// `|kemCt|`, `|sealedNote|`, `|creatorMemo|` of a non-empty delivery (PQP-0081).
pub const POOL_KEM_CT: usize = 1_600;
pub const POOL_SEALED_NOTE: usize = 133;
pub const POOL_CREATOR_MEMO: usize = 81;
/// A delivery record's `depositNo` of a withdraw's change, and the number a deposit's payer seals.
pub const POOL_NO_DEPOSIT: u64 = u64::MAX;
const PLAIN: usize = 117;
const FAMILY: u8 = 2;
const NONCE: [u8; 12] = [0; 12];

thread_local! {
    static KEM_USES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many decapsulations this thread's delivery opens ran (a refusal before the key
/// leaves it).
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_kem_uses() -> usize {
    KEM_USES.with(|n| n.get())
}

/// 8 × `be8`, in a buffer that is cleared on drop and never regrown (it carries `ρ`).
fn be(e: &Elem) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(Vec::with_capacity(64));
    e.iter().for_each(|w| b.extend_from_slice(&w.to_be_bytes()));
    b
}

/// Fixed fields read off the front of a slice: `Argument` when it runs short.
struct Rd<'a>(&'a [u8]);

impl Rd<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (h, t) = self.0.split_first_chunk::<N>().ok_or(Error::Argument)?;
        self.0 = t;
        Ok(*h)
    }
    fn elem(&mut self) -> Result<Elem> {
        let b = self.take::<64>()?;
        Ok(core::array::from_fn(|i| {
            u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"))
        }))
    }
}

/// `Argument` unless every word is `< q` of the build's set.
fn canonical(e: &Elem) -> Result<()> {
    let q = q_of(pool_set()?);
    e.iter()
        .all(|w| *w < q)
        .then_some(())
        .ok_or(Error::Argument)
}

/// The note a delivery seals.
pub(crate) struct Note {
    pub(crate) v: u64,
    pub(crate) beta: bool,
    pub(crate) rho: Zeroizing<Elem>,
    pub(crate) deposit_no: u64,
    pub(crate) k: u32,
    pub(crate) seed_leg: Zeroizing<[u8; 32]>,
}

impl Note {
    fn plain(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &self.v.to_be_bytes()[..],
                &[u8::from(self.beta)],
                &be(&self.rho),
                &self.deposit_no.to_be_bytes(),
                &self.k.to_be_bytes(),
                &*self.seed_leg,
            ]
            .concat(),
        )
    }

    /// The 117 opened bytes: `Argument` for a `β` other than 0 or 1, for a sealed `k = 0` (`d_0` is the own-note
    /// address, a receiving address has `k ≥ 1`; P-10) and for a word of `ρ` that is `≥ q`: anyone can seal one to a
    /// request, no leaf is of it, and past this line the hash would refuse the whole call, not this record.
    fn of(p: &[u8]) -> Result<Note> {
        if p.len() != PLAIN {
            return Err(Error::Argument);
        }
        let mut r = Rd(p);
        let v = u64::from_be_bytes(r.take()?);
        let [beta] = r.take()?;
        let rho = Zeroizing::new(r.elem()?);
        let deposit_no = u64::from_be_bytes(r.take()?);
        let k = u32::from_be_bytes(r.take()?);
        let seed_leg = Zeroizing::new(r.take()?);
        if beta > 1 || k == 0 {
            return Err(Error::Argument);
        }
        canonical(&rho)?;
        Ok(Note {
            v,
            beta: beta == 1,
            rho,
            deposit_no,
            k,
            seed_leg,
        })
    }
}

/// A delivery record's three byte fields (`kemScheme` 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolDelivery {
    pub kem_ct: Vec<u8>,
    pub sealed_note: Vec<u8>,
    pub creator_memo: Vec<u8>,
}

/// A delivery as read: its location (`chainUid`, `token`, the record's `depositNo`), the payment KEM version to open it
/// with, its two sealed fields and the raw words its anchor is read from: the deposit record's `commitment` at
/// `depositNo` for a record a deposit wrote (`depositNo ≠ 2^64 − 1`), else `leaves[leafIndex]` (PQP-0081). The facade
/// picks the anchor from `deposit_no`; a word it needs and was not given is `Argument`.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolDeliveryAt {
    pub chain_uid: [u8; 32],
    pub token: [u8; 20],
    pub deposit_no: u64,
    pub kem_version: u64,
    pub kem_ct: Vec<u8>,
    pub sealed_note: Vec<u8>,
    pub commitment: Option<Elem>,
    pub leaf: Option<Elem>,
}

name_alone!(PqzPoolDeliveryAt);

impl PqzPoolDeliveryAt {
    /// The anchor's words (PQP-0081), each `< q`: else `Argument`.
    fn anchor(&self) -> Result<Elem> {
        let a = if self.deposit_no != POOL_NO_DEPOSIT {
            self.commitment
        } else {
            self.leaf
        };
        let a = a.ok_or(Error::Argument)?;
        canonical(&a)?;
        Ok(a)
    }
}

impl PqzPoolResend {
    /// The resend as a delivery to open (PQP-0039: its own KEM version and sealed fields at its position), with the
    /// words of its anchor as the caller read them there.
    pub fn at(&self, commitment: Option<Elem>, leaf: Option<Elem>) -> PqzPoolDeliveryAt {
        PqzPoolDeliveryAt {
            chain_uid: self.chain_uid,
            token: self.token,
            deposit_no: self.deposit_no,
            kem_version: self.kem_version,
            kem_ct: self.kem_ct.clone(),
            sealed_note: self.sealed_note.clone(),
            commitment,
            leaf,
        }
    }
}

/// An opened delivery's public outputs: never `ρ`, never `seedLeg`. **Unverified:** they are what the payer sealed, and
/// anyone can seal any amount to a published address. `v` is not a received amount until the scan (Task 16) has rebuilt
/// the note's leaf and matched it to the chain's: a caller must neither credit nor act on it before that.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolOpened {
    pub v: u64,
    pub beta: bool,
    pub deposit_no: u64,
    pub k: u32,
}

/// Prints its name alone: a log line that holds a wallet's answer must not tell what it was paid (Codex P3-6, P5-2).
impl core::fmt::Debug for PqzPoolOpened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzPoolOpened").finish_non_exhaustive()
    }
}

/// The open's one code: `KeyRevoked` stays, every other refusal is `Argument`.
fn one_code(e: Error) -> Error {
    match e {
        Error::KeyRevoked => e,
        _ => Error::Argument,
    }
}

fn memo_aad(chain_uid: &[u8; 32], token: &[u8; 20], id: &MemoId) -> Vec<u8> {
    [&chain_uid[..], token, &id.bytes()].concat()
}

/// An encapsulation's `m` and `e` from the OS generator.
#[allow(clippy::type_complexity)]
fn drawn() -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
    let (mut m, mut e) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
    OsRng.try_fill_bytes(&mut m[..]).map_err(|_| Error::Rng)?;
    OsRng.try_fill_bytes(&mut e[..]).map_err(|_| Error::Rng)?;
    Ok((m, e))
}

impl Leased<'_> {
    /// The creator memo key of `id` (PQP-0090's line, on `fvkSeed`: `Argument` on an incoming slot).
    fn memo_key(
        &self,
        chain_uid: &[u8; 32],
        token: &[u8; 20],
        id: &MemoId,
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.of_chain(chain_uid)?;
        let line = Line::CreatorMemoKey {
            chain_uid: *chain_uid,
            token: *token,
            id: id.clone(),
        };
        match self.derive(pool_set()?, &line)? {
            Derived::Bytes(b) => Ok(Zeroizing::new(
                b[..].try_into().map_err(|_| Error::Argument)?,
            )),
            Derived::W(_) => Err(Error::Argument),
        }
    }

    fn memo_seal(
        &self,
        chain_uid: &[u8; 32],
        token: &[u8; 20],
        id: &MemoId,
        a: &Elem,
        beta: bool,
    ) -> Result<Vec<u8>> {
        let key = self.memo_key(chain_uid, token, id)?;
        let plain = Zeroizing::new([&be(a)[..], &[u8::from(beta)]].concat());
        aead_seal(
            Alg::Aes256GcmSiv,
            &key,
            &NONCE,
            &memo_aad(chain_uid, token, id),
            &plain,
        )
    }

    /// The creator memo of `id`: `(a, β)`; one refusal (`Argument`) for every memo that is not this slot's for `id`.
    pub(crate) fn memo_open(
        &self,
        chain_uid: &[u8; 32],
        token: &[u8; 20],
        id: &MemoId,
        memo: &[u8],
    ) -> Result<(Elem, bool)> {
        pool_set()?;
        if memo.len() != POOL_CREATOR_MEMO {
            return Err(Error::Argument);
        }
        let key = self.memo_key(chain_uid, token, id).map_err(one_code)?;
        let p = aead_open(
            Alg::Aes256GcmSiv,
            &key,
            &NONCE,
            &memo_aad(chain_uid, token, id),
            memo,
        )
        .map_err(one_code)?;
        let mut r = Rd(&p);
        let (a, [beta]) = (r.elem()?, r.take()?);
        if beta > 1 {
            return Err(Error::Argument);
        }
        Ok((a, beta == 1))
    }

    /// The payer's seal of `note` (its `k` the request's) to the checked request `req` for the anchor `anchor`, with the
    /// creator memo of `(a_k, β)` under `id`, at the encapsulation's `m`, `e`.
    #[allow(clippy::too_many_arguments)]
    fn seal_with(
        &self,
        req: &PqzPoolRequest,
        t: &PqzPoolToken,
        note: Note,
        anchor: &Elem,
        id: &MemoId,
        m: &[u8; 32],
        e: &[u8; 32],
    ) -> Result<PqzPoolDelivery> {
        let beta = note.beta;
        let (kem_ct, sealed_note) = self.seal_note(req, t, note, anchor, m, e)?;
        let creator_memo = self.memo_seal(&t.chain_uid, &t.token, id, &req.a_k, beta)?;
        Ok(PqzPoolDelivery {
            kem_ct,
            sealed_note,
            creator_memo,
        })
    }

    /// `note` sealed to the checked request `req` for the anchor `anchor`: `(kemCt, sealedNote)`.
    fn seal_note(
        &self,
        req: &PqzPoolRequest,
        t: &PqzPoolToken,
        note: Note,
        anchor: &Elem,
        m: &[u8; 32],
        e: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        req.payer_check(t, &PqzPoolPayout::Note)?;
        canonical(anchor)?;
        let note = Note { k: req.k, ..note };
        let sealed = kdf::seal(
            FAMILY,
            &req.kem_pk,
            m,
            e,
            &t.chain_uid,
            &t.token,
            &be(anchor),
            &note.plain(),
        )?;
        self.at(PqzPoolUse::Seal);
        Ok(sealed)
    }

    /// The payer's resend ([`super::resend`]): [`Leased::seal`]'s first two fields for a note already on chain, no creator memo.
    pub(super) fn seal_again(
        &self,
        req: &PqzPoolRequest,
        t: &PqzPoolToken,
        note: Note,
        anchor: &Elem,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (m, e) = drawn()?;
        self.seal_note(req, t, note, anchor, &m, &e)
    }

    /// The payee's open (module doc): the note. Nothing kept, the version's KEM key neither: the record names the version, and
    /// only a scan that rebuilt the note's leaf may keep a key for it (Task 16).
    pub(crate) fn open_note(&self, at: &PqzPoolDeliveryAt) -> Result<Note> {
        pool_set()?;
        if at.kem_ct.len() != POOL_KEM_CT || at.sealed_note.len() != POOL_SEALED_NOTE {
            return Err(Error::Argument);
        }
        self.of_chain(&at.chain_uid)?;
        let anchor = be(&at.anchor()?);
        let key = self.payment_kem_open(at.kem_version).map_err(one_code)?;
        let decaps = |c: &[u8], e: &[u8; 32]| {
            KEM_USES.with(|n| n.set(n.get() + 1));
            key.decaps(c, e)
        };
        let p = kdf::open(
            FAMILY,
            decaps,
            &at.kem_ct,
            &at.sealed_note,
            &at.chain_uid,
            &at.token,
            &anchor,
        )
        .map_err(one_code)?;
        Note::of(&p)
    }

    /// The payer's delivery of `note` (its `k` taken from `req`) to `req` for the token `t`, sealed for the record's
    /// `anchor` (module doc), with the creator memo under `id` (a deposit's salt, or a passed change's `nf ‖ salt`):
    /// the payer's checks first (`PqzSetMismatch`, `AnonRequestForeign`, `KemHashMismatch`), `Argument` for an anchor
    /// word `≥ q`, `KemCheck` for a key the encapsulation refuses. `m` and `e` from the OS generator. The spend handle's
    /// calls are its only callers.
    ///
    /// **The caller owes `id` a fresh salt.** The memo is sealed under nonce 0, so its key must seal once, and only the
    /// salt in `id` makes the key new: the deposit's own, or the withdraw's, drawn again for every rebuild (PQP-0090).
    /// Nothing here can see a repeat.
    pub(crate) fn seal(
        &self,
        req: &PqzPoolRequest,
        t: &PqzPoolToken,
        note: Note,
        anchor: &Elem,
        id: &MemoId,
    ) -> Result<PqzPoolDelivery> {
        let (m, e) = drawn()?;
        self.seal_with(req, t, note, anchor, id, &m, &e)
    }
}

// Internal: its amount is what a payer sealed, no note is rebuilt, and PQP-0115's surface has no such call; `poolScan` (Task 16)
// is the public reading call. Feature `vectors` exports it for the tests.
impl Slot {
    #[cfg_attr(not(feature = "vectors"), allow(dead_code))]
    fn open_delivery(&self, at: &PqzPoolDeliveryAt) -> Result<PqzPoolOpened> {
        self.leased(|l| {
            let note = l.open_note(at)?;
            l.at(PqzPoolUse::Open);
            Ok(PqzPoolOpened {
                v: note.v,
                beta: note.beta,
                deposit_no: note.deposit_no,
                k: note.k,
            })
        })
    }
}

/// Test-only entry points (feature `vectors`, never in a release build): fixed randomness, the note's secrets given,
/// the creator memo opened.
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::{PqzPoolFull, PqzPoolIncoming, PqzPoolSpend};
    use super::*;

    /// A note's fields as the rows hold them.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PqzPoolNote {
        pub v: u64,
        pub beta: bool,
        pub rho: Elem,
        pub deposit_no: u64,
        pub seed_leg: [u8; 32],
    }

    impl PqzPoolNote {
        /// The note to seal (its `k` is the request's).
        fn note(&self) -> Note {
            Note {
                v: self.v,
                beta: self.beta,
                rho: Zeroizing::new(self.rho),
                deposit_no: self.deposit_no,
                k: 0,
                seed_leg: Zeroizing::new(self.seed_leg),
            }
        }
    }

    impl PqzPoolSpend {
        /// The whole note of a delivery sealed to this UA: what the payee's wallet keeps.
        pub fn vectors_open_note(&self, at: &PqzPoolDeliveryAt) -> Result<PqzPoolNote> {
            self.0.leased(|l| {
                let n = l.open_note(at)?;
                Ok(PqzPoolNote {
                    v: n.v,
                    beta: n.beta,
                    rho: *n.rho,
                    deposit_no: n.deposit_no,
                    seed_leg: *n.seed_leg,
                })
            })
        }

        /// The product's `seal` itself, its randomness from the OS generator.
        pub fn vectors_seal_os(
            &self,
            req: &PqzPoolRequest,
            t: &PqzPoolToken,
            note: &PqzPoolNote,
            anchor: &Elem,
            id: &MemoId,
        ) -> Result<PqzPoolDelivery> {
            self.0.leased(|l| l.seal(req, t, note.note(), anchor, id))
        }

        /// The product's `seal` for a request of another `k`, 0 included (which no request read here names), and with any byte in `β`'s
        /// place, which anyone may seal and no note has.
        #[allow(clippy::too_many_arguments)]
        pub fn vectors_seal_k(
            &self,
            req: &PqzPoolRequest,
            t: &PqzPoolToken,
            note: &PqzPoolNote,
            (k, beta): (u32, u8),
            anchor: &Elem,
            id: &MemoId,
        ) -> Result<PqzPoolDelivery> {
            let req = PqzPoolRequest { k, ..req.clone() };
            self.0.leased(|l| {
                let mut d = l.seal(&req, t, note.note(), anchor, id)?;
                if beta != u8::from(note.beta) {
                    let mut plain = Note { k, ..note.note() }.plain();
                    plain[8] = beta;
                    (d.kem_ct, d.sealed_note) = kdf::seal(
                        FAMILY,
                        &req.kem_pk,
                        &[3; 32],
                        &[5; 32],
                        &t.chain_uid,
                        &t.token,
                        &be(anchor),
                        &plain,
                    )?;
                }
                Ok(d)
            })
        }

        /// The product's `seal` at the given `m`, `e`.
        #[allow(clippy::too_many_arguments)]
        pub fn vectors_seal(
            &self,
            req: &PqzPoolRequest,
            t: &PqzPoolToken,
            note: &PqzPoolNote,
            anchor: &Elem,
            id: &MemoId,
            m: &[u8; 32],
            e: &[u8; 32],
        ) -> Result<PqzPoolDelivery> {
            self.0
                .leased(|l| l.seal_with(req, t, note.note(), anchor, id, m, e))
        }
    }

    macro_rules! open {
        ($($t:ty),*) => {$(
            impl $t {
                /// The open of a delivery sealed to this UA (module doc), with this handle's KEM part (a per-version handle: its
                /// own version only).
                pub fn vectors_open_delivery(
                    &self,
                    at: &PqzPoolDeliveryAt,
                ) -> Result<PqzPoolOpened> {
                    self.0.open_delivery(at)
                }
            }
        )*};
    }
    open!(PqzPoolSpend, PqzPoolFull, PqzPoolIncoming);

    macro_rules! memo {
        ($($t:ty),*) => {$(
            impl $t {
                /// The creator memo of `id` opened under this handle's creator memo key: `(a, β)`.
                pub fn vectors_memo_open(
                    &self,
                    chain_uid: &[u8; 32],
                    token: &[u8; 20],
                    id: &MemoId,
                    memo: &[u8],
                ) -> Result<(Elem, bool)> {
                    self.0.leased(|l| l.memo_open(chain_uid, token, id, memo))
                }
            }
        )*};
    }
    memo!(PqzPoolSpend, PqzPoolFull);
}
#[cfg(feature = "vectors")]
pub use vectors::PqzPoolNote;
