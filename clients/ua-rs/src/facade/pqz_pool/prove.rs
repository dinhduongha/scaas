// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The proving side's randomness (pqz-pool L3 Task 12; ua-rs spec PQP-0112 "the salt", PQP-0064, PQP-0090; controller
//! call 13): when a build's salt is drawn, a hidden payout's encryption and openings from `seed_out`, and the one way to
//! L0's prover. The proving commands themselves are Tasks 13 to 15's.
//!
//! ```text
//! salt      fresh from the OS generator for every deposit, withdraw, step A and ragequit; a step B's is its record's;
//!           a caller's only under feature `vectors`
//! seed_out  = HKDF(fvkSeed, label ‖ chainUid ‖ token ‖ nf ‖ salt ‖ recipient ‖ keccak256(pk_R) ‖ u64be(kv_R)
//!                  ‖ keccak256(pk_a) ‖ u64be(kv_a)                       without the auditor copy: pk_a empty, kv_a 0
//!                  [step B: ‖ auditor's UA ‖ keccak256(openKem_R) ‖ keccak256(openKem_a)])   zero UA, empty keys where none
//! seed_leg  = leg_seed(seed_out, recipient, pk_R)
//! (u, v_R, v_a; r, e1, e2) = Enc([pk_R, (pk_a)], [w, (w)], seed_leg)
//! openings  = Sealer::seal_leg(seed_out, role, credit, u_f = 0, v_f = 0)      an opening token's
//! ```
//!
//! **Reuse.** One `seed_out` encrypts one amount: two amounts under one `(r, e1, e2)` publish their difference. A fresh
//! salt makes the seed new. A step B has no fresh salt: its keys and versions are in the seed, its amount is not, so it takes
//! a [`CheckedStepA`], the salt and the amount one record's `cw` fixes, and nothing else makes one (Task 14).
//! On an opening token the process's one [`Sealer`] also refuses a second credit of a seed (`PqzSeedReused`, nothing
//! returned) and answers an identical retry with the same openings; a token without openings has no such guard. The guard's
//! credit holds both readers' opening keys, so every key is checked before the first seal: a refused key leaves no entry.
//! A well-formed key that is not the reader's receives the leg seed, so the amount: **the caller authenticates both opening
//! keys against their records first.** (A step B's seed names both opening keys since PQP-0064's Change of 2026-12-23, so
//! a rebuild under the right key is another seed, not refused.)
//!
//! **The witness.** L0's witness types (`pqz_ffi::pool`) wipe themselves when dropped and print their names only. A field
//! read out of one is a plain `Copy` word: neither wiped nor guarded against `Debug`. So a command keeps its source words in
//! `Zeroizing`, copies them into the witness at the call of [`prove`] and nowhere else, and formats no field of one.
//!
//! A generator that fails, or that reports success and leaves the buffer zero, is `Rng` and no output, for every draw made
//! here. The proof's own bytes are L0's draw on a native target, which refuses a failure and does not look for zeros; the
//! facade's draw before it is a check of the same generator, not of those bytes. UNAUDITED.
#![cfg_attr(not(feature = "vectors"), allow(dead_code))]

use super::derive::{Derived, Elem, Line, Spent, StepBKeys};
use super::request::{instance, PqzPoolToken};
use super::slot::{Leased, PqzPoolUse};
use super::wire::{arr, field, lengths, pool_set, KEM_PK};
use super::withdraw::CheckedStepA;
use crate::facade::pqz::sender_amount;
use crate::facade::pqz_pack::unpack;
use crate::wallet::{kem_pk_check, Error, Result};
use pqz_ffi::opening::{leg_seed, Credit, Party, Role, SealError, Sealer};
use pqz_ffi::pqzl::{try_enc_win, Enc, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::ProveError;
use rand_core::{OsRng, RngCore};
use serde_json::Value;
use std::sync::{LazyLock, Mutex, MutexGuard};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A caller's `salt` is a field of a build under feature `vectors` only (CLI-UAL-0025); elsewhere it is an unknown field.
const CALLER_SALT: bool = cfg!(feature = "vectors");

/// The process's one sealer (its caller rule: kept for the process's life, used for every opening built here). At its
/// cap it refuses for good; it never forgets a seed.
static SEALER: LazyLock<Mutex<Sealer>> = LazyLock::new(Mutex::default);

/// The target's one randomness source: the OS generator (wasm32: the host's, through `getrandom`).
fn source(b: &mut [u8]) -> core::result::Result<(), ()> {
    #[cfg(feature = "vectors")]
    match vectors::RNG.with(core::cell::Cell::get) {
        vectors::PqzPoolRng::Os => {}
        vectors::PqzPoolRng::Fails => {
            b.fill(0x5A);
            return Err(());
        }
        vectors::PqzPoolRng::LeavesZero => return Ok(()),
    }
    OsRng.try_fill_bytes(b).map_err(|_| ())
}

/// `N` fresh bytes; `Rng` when the source fails or leaves them all zero.
fn draw<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0u8; N]);
    source(&mut b[..]).map_err(|()| Error::Rng)?;
    // every byte read: the one branch tells only "all zero"
    if b.iter().fold(0, |a, x| a | x) == 0 {
        return Err(Error::Rng);
    }
    Ok(b)
}

/// The salt of a new build (a deposit, a withdraw, a step A, a ragequit), a public output of it: fresh, or the caller's
/// that [`PqzPoolPayoutKeys::read`] let through. Outside feature `vectors` a caller's is `Argument`, whatever read it.
pub(super) fn fresh_salt(given: Option<[u8; 16]>) -> Result<[u8; 16]> {
    match given {
        Some(s) if CALLER_SALT => Ok(s),
        Some(_) => Err(Error::Argument),
        None => Ok(*draw()?),
    }
}

const TO: [(&str, usize); 3] = [("recipient", 32), ("keyVersion", 8), ("pqzKey", PK_BYTES)];
/// `salt` last: outside feature `vectors` it is left off the list.
const MORE: [(&str, usize); 6] = [
    ("openKem", KEM_PK),
    ("auditor", 32),
    ("auditorKeyVersion", 8),
    ("auditorKey", PK_BYTES),
    ("auditorOpenKem", KEM_PK),
    ("salt", 16),
];

/// One reader of a payout: its UA, the version of its PQZ key, the key, its opening KEM key on an opening token.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reader {
    ua: [u8; 32],
    version: u64,
    key: Vec<u8>,
    open_kem: Option<Vec<u8>>,
}

impl Reader {
    fn pk(&self) -> Result<&[u8; PK_BYTES]> {
        self.key[..].try_into().map_err(|_| Error::Argument)
    }

    fn party<'a>(&'a self, v: &'a [u8; 128]) -> Result<Party<'a>> {
        Ok(Party {
            ua: &self.ua,
            key_version: self.version,
            pk: self.pk()?,
            kem_pk: self.open_kem.as_deref().unwrap_or_default(),
            v,
            opening: &[],
        })
    }
}

/// Whom a hidden payout is encrypted to, as a proving command's named fields give it: the recipient and, with the auditor
/// copy, the auditor. Public data only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolPayoutKeys {
    to: Reader,
    auditor: Option<Reader>,
    /// `None` outside feature `vectors`
    salt: Option<[u8; 16]>,
}

impl PqzPoolPayoutKeys {
    /// The recipient `ua` alone, at `version` of its key; `Argument` for a key of another length.
    pub(super) fn one(
        ua: [u8; 32],
        version: u64,
        key: &[u8],
        open_kem: Option<&[u8]>,
    ) -> Result<Self> {
        let to = Reader {
            ua,
            version,
            key: key.to_vec(),
            open_kem: open_kem.map(<[u8]>::to_vec),
        };
        to.pk()?;
        Ok(PqzPoolPayoutKeys {
            to,
            auditor: None,
            salt: None,
        })
    }

    /// These with the reader of `a` as the auditor; `Argument` for the recipient as its own auditor.
    pub(super) fn with_auditor(mut self, a: Option<Self>) -> Result<Self> {
        self.auditor = a.map(|a| a.to);
        if self.auditor.as_ref().is_some_and(|a| a.ua == self.to.ua) {
            return Err(Error::Argument);
        }
        Ok(self)
    }

    pub(super) fn recipient(&self) -> [u8; 32] {
        self.to.ua
    }

    /// `(the recipient's key version, its key, the auditor's)`, as a statement and its struct hold them.
    pub(super) fn stated(&self) -> (u64, &[u8], Option<&[u8]>) {
        let a = self.auditor.as_ref().map(|a| &a.key[..]);
        (self.to.version, &self.to.key, a)
    }

    /// `{recipient, keyVersion, pqzKey, openKem?, auditor?, auditorKeyVersion?, auditorKey?, auditorOpenKem?}`, each `0x`
    /// hex of its fixed length (PQP-0115's form). `Argument` for any other field (`salt` among them outside feature
    /// `vectors`), for an auditor with a field missing, and for openings given for one of the two readers only.
    pub fn read(f: &Value) -> Result<Self> {
        pool_set()?;
        let o = lengths(
            f,
            &TO,
            &MORE[..MORE.len() - usize::from(!CALLER_SALT)],
            None,
        )?;
        let some = |k: &str| o.contains_key(k).then(|| field(o, k)).transpose();
        let version = |b: Vec<u8>| u64::from_be_bytes(arr(&b));
        let [ua, v, key] = TO.map(|(n, _)| field(o, n));
        let to = Reader {
            ua: arr(&ua?),
            version: version(v?),
            key: key?,
            open_kem: some("openKem")?,
        };
        let open_kem = some("auditorOpenKem")?;
        let auditor = match (
            some("auditor")?,
            some("auditorKeyVersion")?,
            some("auditorKey")?,
        ) {
            (Some(ua), Some(v), Some(key)) => Some(Reader {
                ua: arr(&ua),
                version: version(v),
                key,
                open_kem,
            }),
            (None, None, None) if open_kem.is_none() => None,
            _ => return Err(Error::Argument),
        };
        if auditor
            .as_ref()
            .is_some_and(|a| a.open_kem.is_some() != to.open_kem.is_some())
        {
            return Err(Error::Argument);
        }
        Ok(PqzPoolPayoutKeys {
            to,
            auditor,
            salt: some("salt")?.map(|s| arr(&s)),
        })
    }
}

/// The build a hidden payout belongs to: `seed_out`'s label, its salt and its amount together.
pub(super) enum PayoutOp {
    /// the merged hidden withdraw (op 10): the build's fresh `salt`, which its nullifier's other lines take too
    Withdraw { salt: [u8; 16], amount: u64 },
    /// step B (op 11): the salt and the amount its step-A record fixes, checked together
    StepB(CheckedStepA),
    /// a ragequit's hidden payout (op 12): the build's fresh `salt`, its own label
    Ragequit { salt: [u8; 16], amount: u64 },
}

impl PayoutOp {
    fn salt_amount(&self) -> ([u8; 16], u64) {
        match self {
            PayoutOp::StepB(r) => (r.salt(), r.amount()),
            PayoutOp::Withdraw { salt, amount } | PayoutOp::Ragequit { salt, amount } => {
                (*salt, *amount)
            }
        }
    }
}

thread_local! {
    static PAYOUTS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many encryptions (payouts and links) this thread made.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_payouts() -> usize {
    PAYOUTS.with(core::cell::Cell::get)
}

/// A hidden payout: `salt`, `enc.u` and `enc.vs` (the recipient's, then the auditor's) and the openings are public;
/// `enc`'s `r`, `e1`, `e2` are the proof's witness, never an answer (cleared on drop).
pub struct Payout {
    pub salt: [u8; 16],
    pub enc: Enc,
    pub opening_to: Option<Vec<u8>>,
    pub opening_auditor: Option<Vec<u8>>,
}

type Seed = Zeroizing<[u8; 32]>;

impl Leased<'_> {
    /// `(seed_out, seed_leg)` of a payout, for the encryption, the openings and the recovery alike (the full view branch).
    pub(super) fn payout_seeds(
        &self,
        t: &PqzPoolToken,
        op: &PayoutOp,
        nf: &Elem,
        keys: &PqzPoolPayoutKeys,
    ) -> Result<(Seed, Seed)> {
        let (salt, _) = op.salt_amount();
        let (set, _) = instance(t)?;
        self.of_chain(&t.chain_uid)?;
        let spent = Spent {
            chain_uid: t.chain_uid,
            token: t.token,
            nf: *nf,
            salt,
        };
        // a step B's seed also names the auditor and the opening keys it seals to (PQP-0064's Change of 2026-12-23)
        let open_hash = |r: Option<&Reader>| {
            crate::keccak256(r.and_then(|r| r.open_kem.as_deref()).unwrap_or_default())
        };
        let step_b = matches!(op, PayoutOp::StepB(_)).then(|| StepBKeys {
            auditor: keys.auditor.as_ref().map_or([0; 32], |a| a.ua),
            open_r_hash: open_hash(Some(&keys.to)),
            open_a_hash: open_hash(keys.auditor.as_ref()),
        });
        let line = Line::seed_out(
            matches!(op, PayoutOp::Ragequit { .. }),
            spent,
            keys.to.ua,
            (&keys.to.key, keys.to.version),
            keys.auditor.as_ref().map(|a| (&a.key[..], a.version)),
            step_b,
        );
        let Derived::Bytes(b) = self.derive(set, &line)? else {
            return Err(Error::Argument);
        };
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(b.get(..32).ok_or(Error::Argument)?);
        let leg = Zeroizing::new(leg_seed(&out, &keys.to.ua, keys.to.pk()?));
        Ok((out, leg))
    }

    /// The payout of `amount` (module doc), for the spend handle's calls alone: a view handle reads one, it builds none. Its
    /// randomness is a witness: used under this same lease. `KemCheck`
    /// for an opening key no encapsulation takes, before anything is sealed; `Rng` when no salt can be drawn; `Argument` for
    /// a step-A record without a salt and for keys the encryption refuses (not canonical, the two equal); `PqzSeedReused`
    /// for a seed already sealed for another credit; `PqzSealerUnusable` when the process's sealer is full or was left
    /// broken by a panic (only a restart helps); `InternalFault` for a fault of this process. Nothing is returned on any.
    /// The caller authenticates both opening keys first (module doc).
    pub(super) fn payout(
        &self,
        t: &PqzPoolToken,
        op: &PayoutOp,
        nf: &Elem,
        keys: &PqzPoolPayoutKeys,
    ) -> Result<Payout> {
        let (salt, amount) = op.salt_amount();
        let readers = || std::iter::once(&keys.to).chain(&keys.auditor);
        for k in readers().filter_map(|r| r.open_kem.as_deref()) {
            kem_pk_check(k)?;
        }
        let (seed_out, leg) = self.payout_seeds(t, op, nf, keys)?;
        let pks = readers().map(Reader::pk).collect::<Result<Vec<_>>>()?;
        let enc = encrypt(&pks, amount, &leg)?;
        self.at(PqzPoolUse::Payout);
        let (mut opening_to, mut opening_auditor) = (None, None);
        if keys.to.open_kem.is_some() {
            let parties = readers()
                .zip(&enc.vs)
                .map(|(r, v)| r.party(v))
                .collect::<Result<Vec<_>>>()?;
            let c = Credit {
                chain_uid: &t.chain_uid,
                token: &t.token,
                u: &enc.u,
                to: *parties.first().ok_or(Error::Argument)?,
                auditor: parties.get(1).copied(),
            };
            let mut sealer = sealer(&SEALER)?;
            let mut open = |role| {
                sealer
                    .seal_leg(&seed_out, role, &c, &[0; PK_BYTES], &[0; 128])
                    .map_err(seal_error)
            };
            opening_to = Some(open(Role::Recipient)?);
            opening_auditor = c.auditor.map(|_| open(Role::Auditor)).transpose()?;
        }
        Ok(Payout {
            salt,
            enc,
            opening_to,
            opening_auditor,
        })
    }

    /// The amount of this seed's own merged hidden payout (`u`, `v_r` in the stored form) to `keys` as they were at its
    /// versions, by re-encryption (PQP-0091; nothing decrypted); `None` when it is not that encryption byte for byte.
    pub(super) fn payout_amount(
        &self,
        t: &PqzPoolToken,
        (nf, salt): (&Elem, [u8; 16]),
        keys: &PqzPoolPayoutKeys,
        (u, v_r): (&[u8], &[u8]),
    ) -> Result<Option<u64>> {
        let (Some(u), Some(v_r)) = (unpack(u), unpack(v_r)) else {
            return Ok(None);
        };
        // the seed takes no amount
        let (_, leg) = self.payout_seeds(t, &PayoutOp::Withdraw { salt, amount: 0 }, nf, keys)?;
        let pks = std::iter::once(&keys.to)
            .chain(&keys.auditor)
            .map(Reader::pk);
        let zero = encrypt(&pks.collect::<Result<Vec<_>>>()?, 0, &leg)?;
        let (amount, same) = sender_amount(&v_r, zero.vs.first().ok_or(Error::InternalFault)?);
        Ok(bool::from(zero.u[..].ct_eq(&u[..]) & same).then_some(amount))
    }

    /// [`prove`], the witness this lease's.
    #[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
    pub(super) fn prove(&self, op: u8, stmt: &[u8], wit: &pqz_ffi::pool::Wit) -> Result<Vec<u8>> {
        self.at(PqzPoolUse::Prove);
        prove(op, stmt, wit)
    }
}

/// `amount` encrypted to each key of `pks` from `seed` (`Argument` for keys the encryption refuses): every payout's and link's,
/// counted under feature `vectors`. Its `r`, `e1`, `e2` are a witness.
pub(super) fn encrypt(pks: &[&[u8; PK_BYTES]], amount: u64, seed: &[u8; 32]) -> Result<Enc> {
    PAYOUTS.with(|n| n.set(n.get() + 1));
    let msgs = Zeroizing::new(vec![digits(amount); pks.len()]);
    try_enc_win(pks, None, &msgs, seed)
        .map_err(|_| Error::InternalFault)?
        .ok_or(Error::Argument)
}

/// The sealer, for one payout; `PqzSealerUnusable` when a panic left it locked (what it had recorded is not known).
fn sealer(m: &Mutex<Sealer>) -> Result<MutexGuard<'_, Sealer>> {
    m.lock().map_err(|_| Error::PqzSealerUnusable)
}

/// The sealer's refusal, once every reader's opening key passed [`kem_pk_check`].
fn seal_error(e: SealError) -> Error {
    match e {
        SealError::SeedReused => Error::PqzSeedReused,
        SealError::Full => Error::PqzSealerUnusable,
        // the core did not run (its worker); and the refusal no input can cause here: the keys are good, the auditor is there
        // and the seed gives this `u`
        SealError::NodeFault | SealError::Refused => Error::InternalFault,
    }
}

/// L0's prover's refusal: `Argument` for the inputs' (the statement, the witness), `Rng` for its native draw, which has a
/// text and no constant (`tests/pqz_pool_payout.rs` holds the text to L0's source), `InternalFault` for anything else (a
/// panic, a proof over its length bound). On wasm32 the host entry's two refusals cannot come: [`proved`] hands it bytes.
fn prove_error(e: ProveError) -> Error {
    match e {
        ProveError::Statement(_) | ProveError::Pqzh("witness") => Error::Argument,
        ProveError::Pqzh("OS randomness") => Error::Rng,
        _ => Error::InternalFault,
    }
}

/// `run` (L0's prover) behind the facade's own draw, on every target: a source that fails or leaves zeros is `Rng` and
/// `run` is not called. On wasm32 the 32 bytes are the proof's. Natively these are dropped and L0 draws its own, refusing a
/// failure but not an all-zero buffer.
fn proved(
    run: impl FnOnce(&[u8; 32]) -> core::result::Result<Vec<u8>, ProveError>,
) -> Result<Vec<u8>> {
    let rnd = draw::<32>()?;
    run(&rnd).map_err(prove_error)
}

/// A proof of the pool statement `stmt` with the witness `wit` (PQP-0112): the only call of L0's pool prover. A build
/// without a pool has none (controller call 8).
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
fn prove(op: u8, stmt: &[u8], wit: &pqz_ffi::pool::Wit) -> Result<Vec<u8>> {
    super::keys::count_prove();
    #[cfg(target_arch = "wasm32")]
    return proved(|rnd| {
        pqz_ffi::pool::prove_with_host_randomness(op, stmt, wit, |b| {
            b.copy_from_slice(rnd);
            Ok::<(), ()>(())
        })
    });
    #[cfg(not(target_arch = "wasm32"))]
    proved(|_| pqz_ffi::pool::prove(op, stmt, wit))
}

/// Test-only entry points (feature `vectors`, never in a release build): a payout with its witness, its leg seed, the
/// randomness source's faults.
#[cfg(feature = "vectors")]
pub(super) mod vectors {
    use super::super::{PqzPoolFull, PqzPoolSpend};
    use super::*;

    /// A payout's build, as Task 12's tests name it: the product's [`PayoutOp`] with a salt drawn here (or the caller's); a step
    /// B's with no record checked.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PqzPoolPayoutOp {
        Withdraw,
        StepB { record_salt: [u8; 16] },
        Ragequit,
    }

    /// What this thread's randomness source does.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PqzPoolRng {
        /// the OS generator
        Os,
        /// writes and then reports a failure
        Fails,
        /// reports success and never writes
        LeavesZero,
    }

    thread_local! {
        pub(super) static RNG: core::cell::Cell<PqzPoolRng> = const { core::cell::Cell::new(PqzPoolRng::Os) };
    }

    /// Sets this thread's randomness source.
    pub fn vectors_pqz_pool_rng(mode: PqzPoolRng) {
        RNG.with(|r| r.set(mode));
    }

    /// [`proved`] over the prover given.
    pub fn vectors_pqz_pool_proved(
        run: impl FnOnce(&[u8; 32]) -> core::result::Result<Vec<u8>, ProveError>,
    ) -> Result<Vec<u8>> {
        proved(run)
    }

    /// [`prove`] itself: the facade's draw, then L0's prover.
    #[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
    pub fn vectors_pqz_pool_prove(
        op: u8,
        stmt: &[u8],
        wit: &pqz_ffi::pool::Wit,
    ) -> Result<Vec<u8>> {
        prove(op, stmt, wit)
    }

    impl PqzPoolSpend {
        /// The product's `payout`. A full view handle has none:
        /// ```compile_fail,E0599
        /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::vectors_payout;
        /// ```
        /// The spend handle has it (the control):
        /// ```no_run
        /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::vectors_payout;
        /// ```
        pub fn vectors_payout(
            &self,
            t: &PqzPoolToken,
            op: PqzPoolPayoutOp,
            nf: &Elem,
            keys: &PqzPoolPayoutKeys,
            amount: u64,
        ) -> Result<Payout> {
            let op = match op {
                PqzPoolPayoutOp::Withdraw => PayoutOp::Withdraw {
                    salt: fresh_salt(keys.salt)?,
                    amount,
                },
                PqzPoolPayoutOp::StepB { record_salt } => {
                    PayoutOp::StepB(CheckedStepA::of(record_salt, amount)?)
                }
                PqzPoolPayoutOp::Ragequit => PayoutOp::Ragequit {
                    salt: fresh_salt(keys.salt)?,
                    amount,
                },
            };
            self.0.leased(|l| l.payout(t, &op, nf, keys))
        }
    }

    macro_rules! leg {
        ($($t:ty),*) => {$(
            impl $t {
                /// A payout's leg seed, rebuilt from its record's salt and the keys at its blob's versions.
                pub fn vectors_payout_leg_seed(
                    &self,
                    t: &PqzPoolToken,
                    ragequit: bool,
                    nf: &Elem,
                    salt: [u8; 16],
                    keys: &PqzPoolPayoutKeys,
                ) -> Result<[u8; 32]> {
                    // a merged withdraw's or a ragequit's: a step B's `w` comes from `wMemo`
                    let amount = 0;
                    let op = if ragequit {
                        PayoutOp::Ragequit { salt, amount }
                    } else {
                        PayoutOp::Withdraw { salt, amount }
                    };
                    self.0.leased(|l| Ok(*l.payout_seeds(t, &op, nf, keys)?.1))
                }
            }
        )*};
    }
    leg!(PqzPoolSpend, PqzPoolFull);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A salt handed in is refused in a build without feature `vectors`, whatever read it.
    #[test]
    fn a_given_salt_is_refused_outside_vectors() {
        assert!(fresh_salt(None).is_ok(), "control");
        let want = if cfg!(feature = "vectors") {
            Ok([7; 16])
        } else {
            Err(Error::Argument)
        };
        assert_eq!(fresh_salt(Some([7; 16])), want, "a given salt");
    }

    /// The sealer's three refusals are three errors; its fault is a fault of this process.
    #[test]
    fn sealer_refusals_are_told_apart() {
        for (e, want) in [
            (SealError::SeedReused, "PqzSeedReused"),
            (SealError::Full, "PqzSealerUnusable"),
            (SealError::Refused, "InternalFault"),
            (SealError::NodeFault, "InternalFault"),
        ] {
            assert_eq!(seal_error(e).code(), want, "{e:?}");
        }
    }

    /// L0's prover: the inputs' refusals, its draw's and the faults of this process.
    #[test]
    fn prover_errors_are_told_apart() {
        use pqz_ffi::Reject;
        for (e, want) in [
            (ProveError::Statement(Reject::Length), "Argument"),
            (ProveError::Pqzh("witness"), "Argument"),
            (ProveError::Pqzh("OS randomness"), "Rng"),
            (ProveError::Pqzh("proof length"), "InternalFault"),
            (ProveError::Panic, "InternalFault"),
        ] {
            assert_eq!(prove_error(e.clone()).code(), want, "{e:?}");
        }
    }

    /// A sealer left locked by a panic is its own error.
    #[test]
    fn a_poisoned_sealer_is_unusable() {
        let m = Mutex::new(Sealer::new());
        assert!(sealer(&m).is_ok(), "control");
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _g = m.lock();
                panic!("a panic under the lock");
            })
            .join()
        });
        assert_eq!(sealer(&m).err(), Some(Error::PqzSealerUnusable));
    }
}
