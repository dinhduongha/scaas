// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wallet's handle of one PQZ key with the opening (feature `pqz`; T21 O5 (b), owner 2026-11-16; design
//! docs/superpowers/specs/2026-11-16-pqz3k-handle-store.md; CLI-SGN-0051, spec 2026-11-13-pqz-three-keys §6, §14.1, §14.18):
//! `offchain-shared` (class 2) or `offchain-token` of a token with the opening, at one key version. [`Wallet::pqz_scoped_key`]
//! derives its PQZ seed and its opening KEM seed inside the wallet's `SecretStore` (one arena slot, `seed32 ‖ openKemSeed`):
//! `lock()` revokes the handle for good. Every entry that needs a secret holds a read lease of the store (T21 L82) for the copy's
//! whole use, so `lock()` waits for it. No method of a release build returns either secret or hands it to caller code (the
//! review of the branch, owner decision (a)): [`PqzKeyHandle::check`] runs K3-0007 through pqz-ffi `opening::check_recipient`
//! itself; [`PqzKeyHandle::open_debit`] builds the debit's `T` from its gated parts only and decrypts it inside;
//! [`PqzKeyHandle::prove_reg`] runs the `R_REG` proof of the handle's own scoped record. The closures that take the seed are
//! `vectors` only. UNAUDITED.
//!
//! [`Wallet::pqz_scoped_key`]: crate::wallet::Wallet::pqz_scoped_key
use super::{
    entry_hash, open_kem_seed, opening_blob, own_tag, scoped_key_seed, slot_marked, slot_trivial,
    Layout, OpeningBlob, Origin,
};
use crate::facade::pqz_pack::{unpack, B};
use crate::keccak;
use crate::wallet::{self, Error, Handle, KeyId, SecretStore};
use pqz_ffi::opening::{self as op, Party};
use pqz_ffi::pqzl::{self, CT_BYTES};
use pqz_ffi::stmt::{DELTA, K_MAX, N, PK_BYTES, Q};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

mod audit;
mod debit;
mod held;
mod kept;
mod propose;
mod propose_debit;
mod propose_record;
mod roll;
mod second;
mod shield;
mod sign;
mod tax;
pub use debit::{Action, DebitShown, DebitTerms, ProvenDebit, Unwrap};
pub(crate) use held::{draw as draw_held, held, install as install_held, may_credit, with_seed32};
pub use held::{GroupRecord, GroupWrite, HeldOpeningKey};
pub use kept::{
    drop_followed_debits, drop_stored_record, AccountRead, DebitProof, KeptProposal, OwnByProof,
};
pub use propose::{
    RollAsked, RollProposal, RollProposalShown, RollRead, MARKS_ARE_PERMANENT,
    OUTCOMES_NOT_CHECKED_HERE, PURPOSE_ROLL_OVER,
};
pub use propose_debit::{
    DebitAsked, DebitProposal, DebitProposalShown, DebitRead, MIGRATION_EMPTIES_ON_WORD,
    NEW_KEY_ON_WORD, PURPOSE_DEBIT,
};
pub use propose_record::{
    RecordProposal, RecordRead, RecordShown, RotationRisk, PURPOSE_RECORD, RECORD_KEYS_ON_WORD,
};
pub use roll::{RollEntry, RollOver, RollShown};
pub use second::{
    PqzSecondOpened, SecondAudited, SecondChecked, SecondCredit, SecondGroup, SecondKeys,
    VersionedKeys,
};
pub use shield::{GroupShield, SHIELD_KEY_ON_WORD};
pub(crate) use sign::single_key_of;
pub use tax::{LandingAuditor, LegKeys, TaxAudited, TaxChecked, TaxCredit};

/// This build's set (spec §10.2: one set per build): `P(u)` and `P(v)` sizes of the stored form.
pub const LAYOUT: Layout = Layout::of(N, B);
/// The slot: `seed32` (32) ‖ `openKemSeed` (96, ML-KEM `d ‖ z`, then the X25519 secret).
const SEED: core::ops::Range<usize> = 0..32;
const OPEN_KEM: core::ops::Range<usize> = 32..128;
/// An op 1 credit's offsets in its blob's data, as the contract writes them (`PqzCore._credit(.., 16, 16 + PKP, ..)`).
const U_OFF: usize = 16;
const V_OFF: usize = 16 + LAYOUT.pkp;

/// A PQZ key class with the opening (CTR-PQZ-0037): `offchain-shared` (class 2) or `offchain-token` on a token with the opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyClass {
    OffchainShared,
    OffchainToken,
}

/// The scope of a handle, by name: the derivation `account` / `index`, the holder's UA and its kind, the chain, the token (`None`:
/// `offchain-shared`; `Some`: `offchain-token` of a token with the opening) and the key version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub account: u32,
    pub index: u32,
    pub ua: [u8; 32],
    /// The UA's kind. An `msig`'s is refused: its opening record has a held key (MOK-0014).
    pub kind: u16,
    pub chain_uid: [u8; 32],
    pub token: Option<[u8; 20]>,
    pub version: u64,
}

/// Why the handle refused: before the PQZ seed was used, but for [`Self::OwnTag`], [`Self::OwnPartUnproven`], [`Self::Balance`] and [`Self::Wallet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A credit, debit or blob of another token (class 3), recipient or key version than the handle's.
    NotThisHandle,
    /// The inputs are missing or malformed locally (a blob of another length, a slot whose offsets are not an op 1 credit's, a
    /// TRIVIAL entry, no auditor keys for an audited leg, an own part on an account that never debited, a proof
    /// system of another build): an error before the check, never a skip (Fable P2-1).
    Input(&'static str),
    /// A window entry of another token, out of strictly ascending order, more entries than `K_MAX − 2`, or not accepted by this
    /// handle for that token, index and bytes and neither TRIVIAL nor skip-marked (spec §6, §14.18).
    Window,
    /// The `ownTag` of the holder's own ciphertext does not verify under this handle's key.
    OwnTag,
    /// `PQZ_OWN_PART_UNPROVEN` (MOK-0017): the `ownTag` of a group's own part does not verify under this handle's key, and no proof of the
    /// debit that wrote it was verified. Nothing decrypted, no debit built; the group's credits are still checked.
    OwnPartUnproven,
    /// `lastDebit > 0` and no own part: the debit's `T` holds the last debit's own ciphertext, which only its tag admits (T21 L43).
    OwnRequired,
    /// No own part, no window entry and no `shieldIn`: the debit names nothing (owner 2026-11-16: a first debit of
    /// `Trivial(shieldIn)` alone passes with `shield_in > 0`).
    EmptyDebit,
    /// A skip that is not reproduced at a finalized block with strict-majority reads (Fable P2-1): no mark. An `msig` reader's
    /// record without strict-majority reads: no keys of it.
    Unconfirmed,
    /// A credited party of a taxed payment is an `msig`: no wallet can open what is sealed to it there yet (owner 2026-12-23).
    MsigRecipient,
    /// The amount with its fees is above the balance of the debit's `T`. Nothing drawn, nothing sealed.
    Balance,
    /// What the wallet showed its user is not what would be signed. Nothing signed.
    NotShown,
    /// An `msig`'s key asked to sign: a single key signs here. A group's debit, rollover and record are proposed by its operator and
    /// signed slot by slot by its cosigners (`propose_debit`, `propose_roll_over`, `propose_record`).
    MsigSigner,
    /// The signing key is not a single key of the handle's own UA.
    NotThisUa,
    /// The token has no sealed opening: it takes no signed rollover (CTR-PQZ-0041).
    NoOpening,
    /// The proposed debit is not what this wallet rebuilds from its own reads, its proof does not verify, or its leg seed is missing or
    /// not the leg's: one refusal for all (MOK-0010). Nothing signed.
    Proposal,
    /// The record is not the next version of its scope: 0 in an empty one, else the one after the last registered.
    NotNextVersion,
    /// What the group's current version holds could not move to the new one, for this cause, and the person did not confirm it
    /// (MOK-0013). Nothing proposed, nothing signed.
    Rotation(RotationRisk),
    /// The group's record read is not its current one: no value of the group goes under it.
    NotCurrent,
    /// The registration proof of the group's current version is not stored: no value of the group goes under it.
    ProofNotStored,
    /// A later record of the group is registered: a shield could land under it.
    LaterRecord,
    /// The index has no outcome of this handle's check that lets it be rolled, or marked.
    Unaccounted(u64),
    /// The wallet's own refusal, by its name.
    Wallet(Error),
    /// The wallet was locked (or freed) after the handle was made (spec §8.2); every entry answers it first.
    KeyRevoked,
}

/// [`Refused::Input`]'s text when the holder check did not run (a fault of this process, not of the credit; retry).
pub const NOT_CHECKED: &str = "the check did not run (a local fault): retry";
/// Its text when this build's set has no pool key: a fault of the build, no word of the credit either.
pub const NO_SINK_KEY: &str = "no pool of this build's set";

/// How the wallet read the state a check used (ARCH-POS-0015).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reads {
    pub block: u64,
    pub finalized: bool,
    pub strict_majority: bool,
}

/// The auditor's public inputs of an audited leg, read by the wallet from the registry: its UA, its PQZ key at the leg's version
/// (`kv[1]`, `PK_BYTES`) and its opening KEM key of that version.
#[derive(Clone, Copy, Debug)]
pub struct AuditorKeys<'a> {
    pub ua: [u8; 32],
    pub pk: &'a [u8],
    pub kem_pk: &'a [u8],
}

/// What the wallet read to name the auditor of a pending credit's entry (MOK-0006), at the credit's block.
#[derive(Clone, Copy, Debug)]
pub struct EntryAuditor<'a> {
    /// The token's auditor epoch.
    pub epoch: u64,
    /// The token's current auditor: every entry's while the epoch is 0.
    pub current: [u8; 32],
    /// `pqzEntryBlob(ref)` and `auditorUAOf(ref)`, `ref` the reference of the origin in the credit's own blob
    /// ([`OpeningBlob::origin`], `Origin::entry_ref`), never one a log or a node names; `None`: not read.
    pub entry: Option<(&'a [u8], [u8; 32])>,
    /// The version and the keys of that auditor's record.
    pub version: u64,
    pub keys: AuditorKeys<'a>,
}

/// A pending credit as the wallet read it: the token, its index, the slot word and the blob's code (`STOP ‖ data`).
#[derive(Clone, Copy, Debug)]
pub struct Credit<'a> {
    pub token: [u8; 20],
    pub index: u64,
    pub slot: [u8; 32],
    pub code: &'a [u8],
    /// The auditor of the landing, at the version the blob's tail names; of another one the check is [`NOT_CHECKED`], no skip.
    pub auditor: Option<LandingAuditor<'a>>,
    pub reads: Reads,
}

/// An accepted credit, made by [`PqzKeyHandle::check`] only: bound to the handle (its keys and scope), the token, the index and
/// `h(i)` (slot and blob bytes; T21 L47: the token named).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    handle: [u8; 32],
    token: [u8; 20],
    index: u64,
    content: [u8; 32],
}
impl Accepted {
    pub fn token(&self) -> [u8; 20] {
        self.token
    }
    pub fn index(&self) -> u64 {
        self.index
    }
    /// `h(i)` of the accepted bytes.
    pub fn entry_hash(&self) -> [u8; 32] {
        self.content
    }
}

/// A credit the check refused: the one outcome, with how its inputs were read. Made by [`PqzKeyHandle::check`] only and bound
/// as [`Accepted`] is: a mark is permanent, so no caller makes a skip.
/// ```
/// let _ = |s: &scaas_ua::pqz3k::Skip| (s.index(), s.entry_hash(), s.reads());
/// ```
/// ```compile_fail,E0616
/// let _ = |s: &mut scaas_ua::pqz3k::Skip, r| s.reads = r;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skip {
    handle: [u8; 32],
    token: [u8; 20],
    index: u64,
    content: [u8; 32],
    reads: Reads,
}
impl Skip {
    pub fn index(&self) -> u64 {
        self.index
    }
    /// `h(i)` of the refused bytes.
    pub fn entry_hash(&self) -> [u8; 32] {
        self.content
    }
    pub fn reads(&self) -> Reads {
        self.reads
    }
}

/// The check's outcome: accepted with its amount (`Σ dᵢ·16ⁱ`), or skip.
#[derive(Debug, PartialEq, Eq)]
pub enum Checked {
    Accepted(Accepted, u64),
    Skip(Skip),
}

/// One entry of a debit's window `[p_last, p)`: the token, the slot as read, the blob's code for a credit, and its acceptance.
#[derive(Clone, Copy, Debug)]
pub struct WindowEntry<'a> {
    pub token: [u8; 20],
    pub index: u64,
    pub slot: [u8; 32],
    pub code: Option<&'a [u8]>,
    pub accepted: Option<&'a Accepted>,
}

/// The last own debit's ciphertext `(u_f, v_f)` (or a burn's `(u′, v_f)`) in the stored form (`P(u)`, `P(v)` of this build's
/// set), with its `ownTag`. Its counter is the account's: the last own debit is `(ua, lastDebit − 1)`.
#[derive(Clone, Copy, Debug)]
pub struct Own<'a> {
    pub pu: &'a [u8],
    pub pvf: &'a [u8],
    pub own_tag: [u8; 32],
    /// A group's own part whose tag fails, taken by its debit's proof ([`PqzKeyHandle::own_by_proof`]); `None`: the tag decides.
    pub by_proof: Option<&'a OwnByProof>,
}

/// A debit's parts (CTR-PQZ-0033: `T = own (u_f, v_f) + Σ pending[p_last, p) + Trivial(shieldIn)`): the token, the account's
/// `lastDebit`, the own part (exactly when `lastDebit > 0`), the window and the public `shieldIn` amount.
#[derive(Clone, Copy, Debug)]
pub struct Debit<'a> {
    pub token: [u8; 20],
    pub last_debit: u64,
    pub own: Option<Own<'a>>,
    pub window: &'a [WindowEntry<'a>],
    pub shield_in: u64,
}

/// A debit opened by [`PqzKeyHandle::open_debit`]: `T` as the handle built it from the gated parts (`u ‖ v`, 64-bit lanes,
/// reduced mod q: the debit statement's `T`) and its balance.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedDebit {
    pub t: Vec<u8>,
    pub balance: u64,
}

/// Prints `t` and never the balance (row 16's class).
impl core::fmt::Debug for OpenedDebit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedDebit")
            .field("t", &self.t)
            .finish_non_exhaustive()
    }
}

/// The `R_REG` proof of the handle's own scoped key ([`PqzKeyHandle::prove_reg`]): `pqzKeyHash` of its `pk`, the message
/// `uaMessage(0x0142, PURPOSE_PQZ_SCOPED_KEY, typed(UAPqzScopedKey))` it proves over, the statement and the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub pqz_key_hash: [u8; 32],
    pub message: [u8; 32],
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
}

/// See the module. Made by [`crate::wallet::Wallet::pqz_scoped_key`] (and, under `vectors`, by its test constructors).
#[cfg_attr(
    not(feature = "vectors"),
    doc = r#"
A release build names no raw-seed entry point and no closure that takes the seed (T21 O5; positive control first):
```
let s = scaas_ua::pqz3k::Scope { account: 0, index: 0, ua: [0; 32], kind: 0x0130, chain_uid: [0; 32], token: None, version: 0 };
let _ = (s, scaas_ua::pqz3k::LAYOUT);
let _ = scaas_ua::pqz3k::PqzKeyHandle::open_debit;
let _ = scaas_ua::pqz3k::PqzKeyHandle::prove_reg;
```
```compile_fail,E0599
let s = scaas_ua::pqz3k::Scope { account: 0, index: 0, ua: [0; 32], kind: 0x0130, chain_uid: [0; 32], token: None, version: 0 };
let _ = scaas_ua::pqz3k::PqzKeyHandle::vectors_from_seed(&[0; 64], &s);
```
```compile_fail,E0599
let s = scaas_ua::pqz3k::Scope { account: 0, index: 0, ua: [0; 32], kind: 0x0130, chain_uid: [0; 32], token: None, version: 0 };
let _ = scaas_ua::pqz3k::PqzKeyHandle::vectors_from_secrets(&[0; 32], &[0; 96], &s);
```
```compile_fail,E0599
let _ = scaas_ua::pqz3k::PqzKeyHandle::with_secret_debit::<()>;
```
```compile_fail,E0599
let _ = scaas_ua::pqz3k::PqzKeyHandle::with_secret_keygen::<()>;
```
```compile_fail,E0603
let _ = scaas_ua::pqz3k::open_kem_seed(&[0; 64], &[0; 32], &[0; 32], None, 0);
```
```compile_fail,E0603
let _ = scaas_ua::pqz3k::held_open_kem_seed(&[0; 32], &[0; 32], &[0; 32], None, 0);
```
```compile_fail,E0603
let _ = scaas_ua::pqz3k::pqz_token_key_seed_without_opening(&[0; 64], 0, 0, &[0; 32], &[0; 20], 0);
```
"#
)]
pub struct PqzKeyHandle {
    class: KeyClass,
    scope: [u8; 20],
    ua: [u8; 32],
    /// The holder is an `msig`: this handle proposes, the group's threshold signs.
    group: bool,
    chain_uid: [u8; 32],
    version: u64,
    id: [u8; 32],
    pk: Box<[u8; PK_BYTES]>,
    kem_pk: Vec<u8>,
    secret: Handle,
    loads: AtomicU32,
    keygens: AtomicU32,
}

/// `seed32 ‖ openKemSeed` of `s` from the BIP-39 seed (K3-0002, K3-0006b).
fn secrets(seed: &[u8; 64], s: &Scope) -> Zeroizing<Vec<u8>> {
    let t = s.token.as_ref();
    let p = scoped_key_seed(seed, s.account, s.index, &s.chain_uid, t, s.version);
    let k = open_kem_seed(seed, &s.ua, &s.chain_uid, t, s.version);
    Zeroizing::new([&p[..], &k[..]].concat())
}

/// `pk ‖ kemPk` of a slot's secrets (public).
fn publics(secret: &[u8]) -> wallet::Result<Vec<u8>> {
    let seed32: &[u8; 32] = secret
        .get(SEED)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Argument)?;
    let ok: &[u8; 96] = secret
        .get(OPEN_KEM)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Argument)?;
    let key = pqzl::try_keygen(seed32)
        .map_err(|_| Error::InternalFault)?
        .ok_or(Error::Argument)?;
    Ok([&key.pk[..], &op::open_kem_pk(ok)].concat())
}

/// [`crate::wallet::Wallet::pqz_scoped_key`].
pub(crate) fn derive(store: &Arc<SecretStore>, s: &Scope) -> wallet::Result<PqzKeyHandle> {
    crate::facade::release_or_unlocked()?;
    if s.kind == sign::MSIG {
        return Err(Error::Argument);
    }
    let id = KeyId::PqzScoped(s.account, s.index, s.ua, s.chain_uid, s.token, s.version);
    let (secret, public) = store.key(id, |seed| {
        let sec = secrets(seed, s);
        let public = publics(&sec)?;
        Ok((sec, public))
    })?;
    PqzKeyHandle::of(secret, &public, s)
}

fn amount(d: &[u8; 16]) -> u64 {
    d.iter()
        .enumerate()
        .map(|(i, x)| u64::from(*x) << (4 * i))
        .sum()
}

/// The amount `t` encrypts to the key of `seed`; the noise wiped. A local fault is [`NOT_CHECKED`], never a claim about `t`.
fn decrypted(seed: &[u8; 32], t: &[u8]) -> Result<u64, Refused> {
    let none = Refused::Input("T does not decrypt to an amount");
    let key = pqzl::try_keygen(seed)
        .map_err(|_| Refused::Input(NOT_CHECKED))?
        .ok_or(Refused::Input("the key"))?;
    let ct: &[u8; CT_BYTES] = t.try_into().map_err(|_| Refused::Input("T"))?;
    let (m, mut noise) = pqzl::try_dec_win(&key.s, ct, 0)
        .map_err(|_| Refused::Input(NOT_CHECKED))?
        .ok_or(none)?;
    noise.zeroize();
    m.iter()
        .rev()
        .try_fold(0i128, |a, &x| a.checked_mul(16)?.checked_add(i128::from(x)))
        .and_then(|v| u64::try_from(v).ok())
        .ok_or(none)
}

/// The 64-bit lanes of a stored part, exactly `L` bytes of them.
pub(crate) fn lanes<const L: usize>(p: &[u8], what: &'static str) -> Result<Box<[u8; L]>, Refused> {
    unpack(p)
        .and_then(|v| v.into_boxed_slice().try_into().ok())
        .ok_or(Refused::Input(what))
}

/// The op 1 blob of a hidden deposit's sink credit (PQP-0020): `word` the slot `sinkCredit[n]` as read, `code` the blob's code.
/// `Input` for words that are none; whom it pays is the caller's to check.
pub(crate) fn sink_blob<'a>(word: &[u8; 32], code: &'a [u8]) -> Result<OpeningBlob<'a>, Refused> {
    // `PqzPoolStore.SinkCredit`, lowest first: blob(160) ‖ uOff(16) ‖ vOff(16) ‖ consumed(8)
    let off = |at: usize| usize::from(u16::from_be_bytes([word[at], word[at + 1]]));
    if (off(10), off(8)) != (U_OFF, V_OFF) {
        return Err(Refused::Input("the slot is not a sink credit's"));
    }
    let Some((&0, data)) = code.split_first() else {
        return Err(Refused::Input("the blob's code starts with STOP"));
    };
    // the sink is credited from a balance alone
    opening_blob(data, LAYOUT)
        .filter(|b| matches!(b.origin, Origin::Balance { .. }))
        .ok_or(Refused::Input("not an opening op 1 blob of this set"))
}

/// `(uOff, vOff)` of a pending slot word `blob(160) ‖ uOff(16) ‖ vOff(16) ‖ block(64)`.
fn offsets(slot: &[u8; 32]) -> (usize, usize) {
    (
        usize::from(u16::from_be_bytes([slot[20], slot[21]])),
        usize::from(u16::from_be_bytes([slot[22], slot[23]])),
    )
}

/// `c += x` lane-wise mod q (`x` 64-bit lanes, `< 2^B`).
fn add(c: &mut [u64], x: &[u8]) {
    c.iter_mut()
        .zip(x.as_chunks::<8>().0)
        .for_each(|(a, b)| *a = (*a + u64::from_be_bytes(*b)) % Q);
}
/// `c += Trivial(digits(amount))`: `v[i] += Δ·digit_i` mod q (`PqzCt.addTrivial`).
fn add_trivial(c: &mut [u64], amount: u64) {
    let delta = DELTA.unsigned_abs();
    c.iter_mut()
        .skip(PK_BYTES / 8)
        .take(16)
        .enumerate()
        .for_each(|(i, a)| *a = (*a + delta * ((amount >> (4 * i)) & 15)) % Q);
}

impl PqzKeyHandle {
    fn of(secret: Handle, public: &[u8], s: &Scope) -> wallet::Result<Self> {
        let (pk, kem_pk) = public.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        let (class, scope) = match s.token {
            Some(t) => (KeyClass::OffchainToken, t),
            None => (KeyClass::OffchainShared, [0u8; 20]),
        };
        // the review's Codex 1 / Fable F7: the id binds the keys (pk, kemPk), the derivation path and the class, so an
        // acceptance of one handle is no acceptance of another key's
        let class_byte = [u8::from(class == KeyClass::OffchainToken) + 2];
        let id = keccak(&[
            b"scaas.pqz3k.handle.v2",
            &class_byte,
            &s.account.to_be_bytes(),
            &s.index.to_be_bytes(),
            &s.chain_uid,
            &scope,
            &s.ua,
            &s.version.to_be_bytes(),
            &keccak(&[pk]),
            &keccak(&[kem_pk]),
        ]);
        Ok(Self {
            class,
            scope,
            ua: s.ua,
            group: s.kind == sign::MSIG,
            chain_uid: s.chain_uid,
            version: s.version,
            id,
            pk: Box::new(pk.try_into().map_err(|_| Error::Argument)?),
            kem_pk: kem_pk.to_vec(),
            secret,
            loads: AtomicU32::new(0),
            keygens: AtomicU32::new(0),
        })
    }

    pub fn class(&self) -> KeyClass {
        self.class
    }
    pub fn scope(&self) -> [u8; 20] {
        self.scope
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    /// This key's PQZ public key `pk = A·s + e` (`PK_BYTES`), computed at derivation.
    pub fn pk(&self) -> Vec<u8> {
        self.pk.to_vec()
    }
    /// This record's opening KEM key `0x01 ‖ ek ‖ X25519 pk` (CTR-UA-0032 scheme 1).
    pub fn open_kem_pk(&self) -> Vec<u8> {
        self.kem_pk.clone()
    }
    /// How many times the PQZ seed was used for a debit ([`Self::open_debit`]; `vectors`: `with_secret_debit`).
    pub fn secret_loads(&self) -> u32 {
        self.loads.load(Ordering::SeqCst)
    }
    /// How many times it was used for registration ([`Self::prove_reg`]; `vectors`: `with_secret_keygen`).
    pub fn keygens(&self) -> u32 {
        self.keygens.load(Ordering::SeqCst)
    }

    /// `KeyRevoked` once the wallet was locked: every entry asks this first, before any input is read (the review, P3).
    fn live(&self) -> Result<(), Refused> {
        self.secret.with(|_| ()).map_err(|_| Refused::KeyRevoked)
    }

    /// `f` over a copy of `at` of the slot, under a read lease of the store for the copy's whole use (T21 L82): `lock()` waits
    /// for it; the copy is wiped, then the lease ends. `KeyRevoked` once the wallet was locked. `f` must not lock this wallet
    /// (it would wait for its own lease).
    fn leased<R>(
        &self,
        at: core::ops::Range<usize>,
        f: impl FnOnce(&[u8]) -> Result<R, Refused>,
    ) -> Result<R, Refused> {
        let _lease = self.secret.lease();
        let copy = self
            .secret
            .with(|s| s.get(at).map(|b| Zeroizing::new(b.to_vec())))
            .ok()
            .flatten()
            .ok_or(Refused::KeyRevoked)?;
        wallet::copied();
        f(&copy)
    }

    /// `keccak256(seed32)`: the KAT's view of the derivation, never the seed.
    pub fn seed_commitment(&self) -> Result<[u8; 32], Refused> {
        self.live()?;
        self.leased(SEED, |s| Ok(keccak(&[s])))
    }

    pub fn ua(&self) -> [u8; 32] {
        self.ua
    }
    pub fn chain_uid(&self) -> [u8; 32] {
        self.chain_uid
    }
    /// Whether the holder is an `msig`.
    pub(crate) fn is_group(&self) -> bool {
        self.group
    }
    /// Whether this is the key of the chain's scope `token` (`None`: the shared one) on `chain_uid` (public words).
    pub(crate) fn is_in(&self, chain_uid: &[u8; 32], token: Option<&[u8; 20]>) -> bool {
        let scope = match self.class {
            KeyClass::OffchainShared => None,
            KeyClass::OffchainToken => Some(&self.scope),
        };
        (&self.chain_uid, scope) == (chain_uid, token)
    }
    /// The key's store, as an identity.
    pub(crate) fn store_id(&self) -> wallet::StoreId {
        self.secret.store_id()
    }

    /// A read lease of the key's store.
    pub(crate) fn lease(&self) -> wallet::Lease<'_> {
        self.secret.lease()
    }

    /// `f` over the PQZ seed, counted, under a lease its caller holds: for the re-encryption of what this key's holder encrypted
    /// itself, never for a decryption.
    pub(crate) fn reencrypting<R>(
        &self,
        f: impl FnOnce(&[u8; 32]) -> wallet::Result<R>,
    ) -> wallet::Result<R> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.secret.with(|s| {
            let seed = s.get(SEED).and_then(|s| s.try_into().ok());
            f(seed.ok_or(Error::Argument)?)
        })?
    }

    fn token_ok(&self, token: &[u8; 20]) -> bool {
        self.class == KeyClass::OffchainShared || *token == self.scope
    }

    /// K3-0007 for `c`: the handle parses the blob, refuses a credit that is not this handle's (token, recipient, the recipient's
    /// key version `kv[0]`), a slot whose offsets are not an op 1 credit's (`uOff = 16`, `vOff = 16 + P(u)`, the review's F1:
    /// the acceptance vouches for exactly the bytes checked) or incomplete inputs, then runs pqz-ffi
    /// `opening::check_recipient` with its opening KEM seed on the blob's own bytes, its own `pk` and `kemPk` and the auditor's
    /// keys as given. Every failure of the check is one outcome, skip; an acceptance is bound to the handle, the token, the index
    /// and `h(i)`. A check that did not run (a fault of this process, pqz-ffi's `NodeFault`) is `Refused::Input` with
    /// [`NOT_CHECKED`], never a skip (early audit 2026-12-02, PQH-1).
    ///
    /// A group's handle takes no auditor from its caller: an audited credit is [`Self::check_entry`]'s.
    pub fn check(&self, c: &Credit) -> Result<Checked, Refused> {
        if self.group && c.auditor.is_some() {
            return Err(Refused::Input("a group's audited credit: check_entry"));
        }
        self.check_with(c)
    }

    /// [`Self::check`] of the pending credit `c` with the auditor in force for its entry, from this wallet's own reads (MOK-0006):
    /// `c.auditor` is not read. An audited credit needs `a`, `c.reads` of a finalized block by a strict majority, and the
    /// auditor established: at epoch 0 the token's current one, else that of the entry whose blob is the credit's own bytes; its
    /// record at the version the blob's tail names. Else [`NOT_CHECKED`]: neither accepted nor skipped.
    pub fn check_entry(&self, c: &Credit, a: Option<&EntryAuditor>) -> Result<Checked, Refused> {
        let data = c.code.get(1..).unwrap_or_default();
        let audited = opening_blob(data, LAYOUT).filter(|b| b.o_a.is_some());
        let auditor = match audited {
            None => None,
            Some(b) => {
                let a = a
                    .filter(|_| c.reads.finalized && c.reads.strict_majority)
                    .ok_or(Refused::Input(NOT_CHECKED))?;
                let ua = match a.entry {
                    _ if a.epoch == 0 => Some(a.current),
                    Some((blob, ua)) if blob == data => Some(ua),
                    _ => None,
                };
                if ua != Some(a.keys.ua) || b.kv.get(1) != Some(&a.version) {
                    return Err(Refused::Input(NOT_CHECKED));
                }
                Some(LandingAuditor {
                    version: a.version,
                    keys: a.keys,
                })
            }
        };
        self.check_with(&Credit { auditor, ..*c })
    }

    fn check_with(&self, c: &Credit) -> Result<Checked, Refused> {
        self.live()?;
        if slot_trivial(&c.slot) {
            return Err(Refused::Input("a TRIVIAL entry: accepted without a check"));
        }
        if offsets(&c.slot) != (U_OFF, V_OFF) {
            return Err(Refused::Input(
                "the slot's offsets are not an op 1 credit's (16, 16 + P(u))",
            ));
        }
        let Some((&0, data)) = c.code.split_first() else {
            return Err(Refused::Input("the blob's code starts with STOP"));
        };
        let blob = opening_blob(data, LAYOUT)
            .ok_or(Refused::Input("not an opening op 1 blob of this set"))?;
        if !self.token_ok(&c.token) || blob.to_ua != self.ua || blob.kv[0] != self.version {
            return Err(Refused::NotThisHandle);
        }
        let u = lanes::<PK_BYTES>(blob.pu, "P(u)")?;
        let v_t = lanes::<128>(blob.pvt, "P(v_t)")?;
        let auditor = match (blob.pva, blob.o_a, c.auditor) {
            (Some(pva), Some(o_a), Some(LandingAuditor { version, keys: a })) => {
                // with the keys of another version a good credit would be a skip, which a group's mark makes permanent (MOK-0006)
                if blob.kv.get(1) != Some(&version) {
                    return Err(Refused::Input(NOT_CHECKED));
                }
                // core-l0 CPZ-2: the auditor's opening KEM key is checked for its shape before the check (1,601 bytes,
                // scheme byte 1), else `Input`: a skip on a malformed local input could become a mark
                if a.kem_pk.len() != crate::ua_portable::KEM_PK_LENGTH
                    || a.kem_pk.first() != Some(&1)
                {
                    return Err(Refused::Input("the auditor's opening KEM key"));
                }
                let pk: Box<[u8; PK_BYTES]> =
                    a.pk.to_vec()
                        .into_boxed_slice()
                        .try_into()
                        .map_err(|_| Refused::Input("the auditor's PQZ key length"))?;
                Some((a, pk, lanes::<128>(pva, "P(v_a)")?, o_a))
            }
            (Some(_), _, None) => {
                return Err(Refused::Input("an audited leg without the auditor's keys"))
            }
            _ => None,
        };
        let content = entry_hash(c.index, &c.slot, Some(c.code));
        let digits = self.leased(OPEN_KEM, |ok| {
            let ok: &[u8; 96] = ok.try_into().map_err(|_| Refused::KeyRevoked)?;
            let to = Party {
                ua: &self.ua,
                key_version: self.version,
                pk: &self.pk,
                kem_pk: &self.kem_pk,
                v: &v_t,
                opening: blob.o_t,
            };
            let aud = auditor.as_ref().map(|(a, pk, v_a, o_a)| Party {
                ua: &a.ua,
                key_version: blob.kv[1],
                pk,
                kem_pk: a.kem_pk,
                v: v_a,
                opening: o_a,
            });
            // a check that did not run (pqz-ffi `NodeFault`) is a refusal, never a skip (early audit 2026-12-02, PQH-1)
            op::check_recipient(
                ok,
                &op::Credit {
                    chain_uid: &self.chain_uid,
                    token: &c.token,
                    u: &u,
                    to,
                    auditor: aud,
                },
            )
            .map_err(|_| Refused::Input(NOT_CHECKED))
        })?;
        Ok(self.outcome(c.token, c.index, content, c.reads, digits))
    }

    /// The one outcome of a check that ran: accepted with its amount, or skip.
    fn outcome(
        &self,
        token: [u8; 20],
        index: u64,
        content: [u8; 32],
        reads: Reads,
        digits: Option<[u8; 16]>,
    ) -> Checked {
        match digits {
            Some(d) => Checked::Accepted(
                Accepted {
                    handle: self.id,
                    token,
                    index,
                    content,
                },
                amount(&d),
            ),
            None => Checked::Skip(Skip {
                handle: self.id,
                token,
                index,
                content,
                reads,
            }),
        }
    }

    /// The skip marks a wallet may sign (Fable P2-1): every skip reproduced with reads at a finalized block from the node list in
    /// strict-majority mode, ascending; else `Unconfirmed` and no mark. `NotThisHandle`: a skip of another handle, or skips of
    /// two tokens.
    pub fn marks(&self, skips: &[Skip]) -> Result<Vec<u64>, Refused> {
        if skips
            .iter()
            .zip(skips.iter().skip(1).chain(skips.last()))
            .any(|(s, next)| s.handle != self.id || s.token != next.token)
        {
            return Err(Refused::NotThisHandle);
        }
        if skips
            .iter()
            .any(|s| !(s.reads.finalized && s.reads.strict_majority))
        {
            return Err(Refused::Unconfirmed);
        }
        let mut m: Vec<u64> = skips.iter().map(|s| s.index).collect();
        m.sort_unstable();
        m.dedup();
        Ok(m)
    }

    /// The debit's gates on its public inputs (spec §6, §14.18, T21 L43; the review's F1, F2), in this order: revoked
    /// (`KeyRevoked`); another token than the handle's (`NotThisHandle`); `lastDebit > 0` without the own part (`OwnRequired`);
    /// an own part at `lastDebit = 0` (`Input`); no own part, no window entry and `shield_in = 0` (`EmptyDebit`); the own
    /// part's parts not of this set's lengths (`Input`: decided with the own part, before any entry; the counter has no bound,
    /// owner 2026-12-02); more than `K_MAX − 2` window entries (the own and the `shieldIn` units beside them), an entry of
    /// another token, indexes not strictly ascending, or an entry neither skip-marked, TRIVIAL nor accepted by this handle with
    /// the same token, index and bytes (`Window`). The `ownTag` is checked after these, with the seed. Returns the own counter.
    fn gate(&self, d: &Debit) -> Result<Option<u64>, Refused> {
        self.live()?;
        if !self.token_ok(&d.token) {
            return Err(Refused::NotThisHandle);
        }
        let counter = match (d.last_debit, &d.own) {
            (0, Some(_)) => {
                return Err(Refused::Input(
                    "an own part on an account that never debited",
                ))
            }
            (0, None) if d.window.is_empty() && d.shield_in == 0 => {
                return Err(Refused::EmptyDebit)
            }
            (0, None) => None,
            (_, None) => return Err(Refused::OwnRequired),
            (n, Some(o)) => {
                if o.pu.len() != LAYOUT.pkp || o.pvf.len() != LAYOUT.vp {
                    return Err(Refused::Input("the own part's P(u), P(v_f) lengths"));
                }
                Some(n - 1)
            }
        };
        if d.window.len() + 2 > K_MAX {
            return Err(Refused::Window);
        }
        let mut last: Option<u64> = None;
        for e in d.window {
            if e.token != d.token || last.is_some_and(|l| e.index <= l) {
                return Err(Refused::Window);
            }
            last = Some(e.index);
            if slot_marked(&e.slot) || slot_trivial(&e.slot) {
                continue;
            }
            let ok = matches!(e.accepted, Some(a) if a.handle == self.id && a.token == e.token && a.index == e.index
                && e.code.is_some() && a.content == entry_hash(e.index, &e.slot, e.code));
            if !ok {
                return Err(Refused::Window);
            }
        }
        Ok(counter)
    }

    /// `T` of a gated debit: the own part, each window entry (a mark adds zero, a TRIVIAL entry its amount, an accepted credit its
    /// `(u, v_t)` at the offsets `check` bound), `Trivial(shieldIn)`; 64-bit lanes mod q.
    pub(crate) fn total(d: &Debit) -> Result<Vec<u8>, Refused> {
        let mut c = vec![0u64; CT_BYTES / 8];
        if let Some(o) = &d.own {
            add(
                &mut c,
                &[
                    &lanes::<PK_BYTES>(o.pu, "P(u_f)")?[..],
                    &lanes::<128>(o.pvf, "P(v_f)")?[..],
                ]
                .concat(),
            );
        }
        for e in d.window {
            if slot_marked(&e.slot) {
                continue;
            }
            if slot_trivial(&e.slot) {
                add_trivial(
                    &mut c,
                    u64::from_be_bytes(e.slot[12..20].try_into().expect("8 bytes")),
                );
                continue;
            }
            let data = e.code.and_then(|c| c.get(1..)).ok_or(Refused::Window)?;
            let part = |at: usize, n: usize| data.get(at..at + n).ok_or(Refused::Window);
            // the offsets the check of the accepted entry bound: an op 1 credit's, or its own leg's of a taxed payment
            let (u, v) = offsets(&e.slot);
            add(
                &mut c,
                &[
                    &lanes::<PK_BYTES>(part(u, LAYOUT.pkp)?, "P(u)")?[..],
                    &lanes::<128>(part(v, LAYOUT.vp)?, "P(v_t)")?[..],
                ]
                .concat(),
            );
        }
        add_trivial(&mut c, d.shield_in);
        Ok(c.iter().flat_map(|x| x.to_be_bytes()).collect())
    }

    /// The gates, `T`, then under the lease the own part's `ownTag` (constant time, T21 L42) and `f(seed32, T)`, counted.
    fn debit<R>(
        &self,
        d: &Debit,
        f: impl FnOnce(&[u8; 32], &[u8]) -> Result<R, Refused>,
    ) -> Result<R, Refused> {
        let counter = self.gate(d)?;
        let t = Self::total(d)?;
        self.leased(SEED, |s| {
            let seed: &[u8; 32] = s.try_into().map_err(|_| Refused::KeyRevoked)?;
            if let (Some(own), Some(ctr)) = (&d.own, counter) {
                let want = own_tag(
                    seed,
                    &self.chain_uid,
                    &d.token,
                    &self.ua,
                    ctr,
                    own.pu,
                    own.pvf,
                );
                let tagged = bool::from(want.ct_eq(&own.own_tag));
                if !tagged && !self.proven_own(&d.token, d.last_debit, own) {
                    return Err(if self.group {
                        Refused::OwnPartUnproven
                    } else {
                        Refused::OwnTag
                    });
                }
            }
            self.loads.fetch_add(1, Ordering::SeqCst);
            f(seed, &t)
        })
    }

    /// Spec §6, §14.18 (T21 O5 (b), owner decision (a)): one debit, its own part and window together, opened inside the handle:
    /// refused as [`Self::gate`] says, then `ownTag`; `T` built from exactly the gated parts and `shieldIn`, decrypted with the
    /// PQZ seed inside the lease. No caller code sees the seed or chooses the ciphertext. `Input` if `T` does not decrypt to an
    /// amount (not reachable from gated parts within `K_MAX` units).
    pub fn open_debit(&self, d: &Debit) -> Result<OpenedDebit, Refused> {
        self.sender(d, |s| {
            Ok(OpenedDebit {
                t: s.t().to_vec(),
                balance: s.balance(),
            })
        })
    }

    /// The number an auditor link's ciphertext encrypts to this key (PQP-0036). **Only for a ciphertext whose op-14 proof under
    /// this handle's `pk` was verified by this process** (`facade::pqz_pool`'s `link`, its one caller). Counted in
    /// [`Self::secret_loads`].
    pub(crate) fn proven_link(&self, ct: &[u8]) -> Result<u64, Refused> {
        self.leased(SEED, |s| {
            let seed: &[u8; 32] = s.try_into().map_err(|_| Refused::KeyRevoked)?;
            self.loads.fetch_add(1, Ordering::SeqCst);
            decrypted(seed, ct)
        })
    }

    /// Whether this is the auditor key of `ua` at `version` for `token` of the chain (public words).
    pub(crate) fn is_of(
        &self,
        ua: &[u8; 32],
        chain_uid: &[u8; 32],
        token: &[u8; 20],
        version: u64,
    ) -> bool {
        (&self.ua, &self.chain_uid, self.version) == (ua, chain_uid, version)
            && self.token_ok(token)
    }

    /// The auditor's read of a hidden deposit's sink credit on an opening token (PQP-0020, PQP-0112): `word` the slot
    /// `sinkCredit[n]` as read (consumed or not), `code` the op blob's code. This handle is the auditor's, at the key version the
    /// blob records. The amount, or `None`, **unreadable**: one answer for `O_a` that does not open or is not the leg's, a `v_t`
    /// or `v_a` that is not the leg's re-encryption under `pk_pool` or this key, a recipient slot that holds bytes, and every
    /// credit whose recipient is not the sink (its own opening is the holder's to check, CLI-SGN-0051). `O_a` alone is opened,
    /// the ciphertexts compared and never decrypted, the PQZ key unused (ARCH-POS-0013). No verdict: `NotThisHandle` for another
    /// token or key version, `Input` for words that are not a sink credit's with an auditor copy, and [`NOT_CHECKED`].
    ///
    /// **The caller holds the auditor's epoch**: it asks only for a credit whose entry was recorded under the epoch this key is
    /// the auditor's of. Two epochs' auditors can hold equal versions and no word given here tells them apart: another epoch's
    /// good credit answers `None`, which is no verdict on it.
    pub fn read_sink_credit(
        &self,
        token: &[u8; 20],
        word: &[u8; 32],
        code: &[u8],
    ) -> Result<Option<u64>, Refused> {
        self.live()?;
        self.audited_sink(token, &sink_blob(word, code)?)
    }

    /// [`Self::read_sink_credit`] of its blob.
    fn audited_sink(&self, token: &[u8; 20], blob: &OpeningBlob) -> Result<Option<u64>, Refused> {
        let (Some(pva), Some(o_a), Some(&version)) = (blob.pva, blob.o_a, blob.kv.get(1)) else {
            return Err(Refused::Input("a credit without an auditor copy"));
        };
        if !self.token_ok(token) || version != self.version {
            return Err(Refused::NotThisHandle);
        }
        let sink = crate::pqz_pool_sink();
        if blob.to_ua != sink {
            return Ok(None);
        }
        let pk_pool: Box<[u8; PK_BYTES]> =
            crate::facade::pqz_pool::tree::sink_key_of(&self.chain_uid)
                .ok()
                .and_then(|k| k.into_boxed_slice().try_into().ok())
                .ok_or(Refused::Input(NO_SINK_KEY))?;
        let u = lanes::<PK_BYTES>(blob.pu, "P(u)")?;
        let (v_t, v_a) = (
            lanes::<128>(blob.pvt, "P(v_t)")?,
            lanes::<128>(pva, "P(v_a)")?,
        );
        self.leased(OPEN_KEM, |ok| {
            let ok: &[u8; 96] = ok.try_into().map_err(|_| Refused::KeyRevoked)?;
            let c = op::Credit {
                chain_uid: &self.chain_uid,
                token,
                u: &u,
                to: Party {
                    ua: &sink,
                    key_version: blob.kv[0],
                    pk: &pk_pool,
                    kem_pk: &[], // the sink has no opening key
                    v: &v_t,
                    opening: blob.o_t,
                },
                auditor: Some(Party {
                    ua: &self.ua,
                    key_version: version,
                    pk: &self.pk,
                    kem_pk: &self.kem_pk,
                    v: &v_a,
                    opening: o_a,
                }),
            };
            // a check that did not run is a refusal, never unreadable: an issuer may exclude an unreadable credit's deposit
            op::check_auditor_sink(ok, &c).map_err(|_| Refused::Input(NOT_CHECKED))
        })
        .map(|d| d.map(|d| amount(&d)))
    }

    /// The `R_REG` proof of this handle's own scoped key record (T21 O5 (b), owner decision (a)): `pqzKeyHash` of its `pk`, the
    /// message `uaMessage(0x0142, PURPOSE_PQZ_SCOPED_KEY, typed(UAPqzScopedKey(ua, class, chainUid, token, version,
    /// pqzKeyHash)))` built from the handle's own fields, proved under `proof_system_id`, the build's PQZL id only (CTR-UA-0043,
    /// core-l0 CPZ-5: another id, the PQZH one included, is `Input`), with randomness from the OS RNG. Counted in
    /// [`Self::keygens`].
    pub fn prove_reg(&self, proof_system_id: &[u8; 32]) -> Result<Registration, Refused> {
        self.live()?;
        let rnd = crate::facade::pqz::os32()
            .map_err(|_| Refused::Input("the OS random number generator"))?;
        self.reg(proof_system_id, &rnd)
    }

    fn reg(&self, id: &[u8; 32], rnd: &[u8; 32]) -> Result<Registration, Refused> {
        self.live()?;
        if *id != pqz_ffi::PQZL_ID {
            return Err(Refused::Input(
                "R_REG is proved under the build's PQZL id only",
            ));
        }
        let pqz_key_hash = crate::key_hash_of(crate::PQZ_SCHEME, &self.pk[..])
            .ok()
            .flatten()
            .ok_or(Refused::Input("the PQZ key"))?;
        let class = if self.class == KeyClass::OffchainToken {
            3
        } else {
            2
        };
        let message = super::scoped_reg_message(
            &self.ua,
            class,
            &self.chain_uid,
            &self.scope,
            self.version,
            &pqz_key_hash,
        )
        .map_err(|_| Refused::Input("the message"))?;
        self.leased(SEED, |s| {
            let (stmt, proof) = crate::facade::pqz::register_proof(s, id, &message, rnd)
                .map_err(|_| Refused::Input("a proof system of another build"))?;
            self.keygens.fetch_add(1, Ordering::SeqCst);
            Ok(Registration {
                pqz_key_hash,
                message,
                stmt,
                proof,
            })
        })
    }
}

/// Test-only (feature `vectors`): handles in a store of their own (spec §8.2's ephemeral store), from the raw BIP-39 seed (the
/// same derivation as [`crate::wallet::Wallet::pqz_scoped_key`]) or from the two secrets (the rows of `opening.json` key by
/// KeyGen seed); the seed-taking closures (the gates of [`PqzKeyHandle::open_debit`], then `f(seed32, T)`; keygen ungated);
/// `prove_reg` at given randomness. A release build has none (the `compile_fail` checks above). A closure must not lock the
/// wallet (it would wait for its own lease).
#[cfg(feature = "vectors")]
impl PqzKeyHandle {
    pub fn vectors_from_seed(seed: &[u8; 64], s: &Scope) -> wallet::Result<Self> {
        Self::vectors_of(secrets(seed, s), s)
    }
    pub fn vectors_from_secrets(
        seed32: &[u8; 32],
        open_kem_seed: &[u8; 96],
        s: &Scope,
    ) -> wallet::Result<Self> {
        Self::vectors_of(
            Zeroizing::new([&seed32[..], &open_kem_seed[..]].concat()),
            s,
        )
    }
    fn vectors_of(sec: Zeroizing<Vec<u8>>, s: &Scope) -> wallet::Result<Self> {
        let public = publics(&sec)?;
        Self::of(SecretStore::single(&sec)?, &public, s)
    }
    pub fn with_secret_debit<R>(
        &self,
        d: &Debit,
        f: impl FnOnce(&[u8; 32], &[u8]) -> R,
    ) -> Result<R, Refused> {
        self.debit(d, |s, t| Ok(f(s, t)))
    }
    pub fn with_secret_keygen<R>(&self, f: impl FnOnce(&[u8; 32]) -> R) -> Result<R, Refused> {
        self.live()?;
        self.leased(SEED, |s| {
            let seed: &[u8; 32] = s.try_into().map_err(|_| Refused::KeyRevoked)?;
            self.keygens.fetch_add(1, Ordering::SeqCst);
            Ok(f(seed))
        })
    }
    pub fn vectors_prove_reg(
        &self,
        proof_system_id: &[u8; 32],
        rnd32: &[u8; 32],
    ) -> Result<Registration, Refused> {
        self.reg(proof_system_id, rnd32)
    }
}

impl core::fmt::Debug for PqzKeyHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzKeyHandle")
            .field("class", &self.class)
            .field("scope", &self.scope)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}
