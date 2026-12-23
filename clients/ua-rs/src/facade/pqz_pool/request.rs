// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payment request's issuance check and the payer's checks (pqz-pool L3 Task 6; ua-rs spec PQP-0090's issuance,
//! bundle and published-request paragraphs, PQP-0092's payer checks, PQP-0115; ZAP-0054's `kemPkHash` word, owner
//! 2026-12-13).
//!
//! **One rule for both families** (controller call 6): the same-seed check, the request form, the published record's
//! check (its `kemPkHash` the rebuilt key's hash or zero, nothing else; its `seq` the token's current
//! `paymentRequestCount`) and the `msig` cosigner's check are `crate::wallet::issue`'s (the Zether round's), called here with family 2
//! through [`Issuing`]. Written here, PQZ only: `a_k` at the hash instance the token's `poolPsid` word names (a set and
//! `hashMatrix` the caller names that are not that instance's: `PqzSetMismatch`, before any derivation; Codex ALL-1),
//! the payout-key bundle against the issuer's own canonical record at the token's scope (`pqzKeyHash` as the registry
//! computes it, `keyHashOf(0x0142, pqzKey)`; `openKemHash` the opening key's `keccak256`, zero without one), and the
//! payer's checks of a request form.
//!
//! **Issuance** ([`PqzPoolSpend::issue_request`], also on the view tiers): the caller's statement that its registry
//! reads agreed (ARCH-POS-0015's decryption-read rule, which it meets) first, else `Argument`; then the instance; then
//! a bundle's checks (`Argument`); then the shared check: the family-2 KEM key of `(ua, version)` this slot rebuilds
//! hashes to the registered `kemPkHash` (`KemHashMismatch`), `k ≥ 1`. Nothing is issued on any refusal. **The
//! published record** ([`PqzPoolSpend::sign_payment_request`]): the agreement, the instance, then the shared check at
//! the read `paymentRequestCount`. **The payer** ([`PqzPoolRequest::payer_check`]), on a form PQP-0115's reader passed
//! (lengths, family 2, `k ≥ 1`, every `a_k` word `< q`, the bundle's form): the instance; the chain word and the token
//! paid (`AnonRequestForeign`); `kemPk` against `kemPkHash` (`KemHashMismatch`); for a hidden PQZ-account payout the
//! bundle (a note-only request refused), its scope the token's, its two hashes from its bytes, and the key the caller
//! already holds for its `(ua, version)` (`Argument`). Each refusal comes before any proving call. Public data only.
//!
//! **The published request** ([`PqzPoolRequest::published`], Task 7; PQP-0115, ZAP-0054's payer rule, controller calls
//! 79, 93, 94, 102, 105 and 106 of the overview): the check over the registry's storage words is
//! `crate::wallet::published`'s, one for both families (controller call 6), called with family 2; written here, PQZ only:
//! the request form built from what it read (`a_k` the record's two words, the key record's `kemPkHash`), read as a
//! published form (PQP-0115's reader: family 2, `k ≥ 1`, every `a_k` word `< q`) and passed through the payer's checks
//! above (a note payout), then the request's own non-zero `kemPkHash` word against the key read (`KemHashMismatch`).
//! PQZ ≠ Zether: no Zether pool code is called. UNAUDITED.
use super::slot::Slot;
use super::wire::{pool_set, read_bundle, PqzPoolBundle, PqzPoolRequest, PqzPoolRequestOrigin};
use super::{PqzPoolFull, PqzPoolIncoming, PqzPoolSpend};
use crate::ua_portable::PaymentRequestRecord;
use crate::wallet::issue::{Issuer, RequestShown};
pub use crate::wallet::published::PublishedCarry;
use crate::wallet::published::{kem_pieces_max, published_step, PublishedStep};
use crate::wallet::{kem_pk_check, to_hex};
use crate::wallet::{Error, Result, Signer, UaKey};
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use pqz_ffi::stmt::pool::{PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
use serde_json::Value;

/// The PQZ pool's payment KEM family (PQP-0080).
const FAMILY: u8 = 2;
/// The registry's kind of a PQZ key in `keyHashOf` (the PQ holder's PQZ key attribute).
const PQZ_KEY_KIND: u16 = 0x0142;

/// The token a request is issued for or paid to: its chain word and address, the set and `hashMatrix` the caller
/// names, and the token's `poolPsid()` word as read (PQP-0051's pool id of one set and matrix). The three say one thing, so
/// a wrong read that agrees with itself passes [`instance`]: every address, commitment and leaf is then of the other hash, and
/// what is paid to it is lost. A call that makes one takes the caller's `reads_agreed` for these words too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolToken {
    pub chain_uid: [u8; 32],
    pub token: [u8; 20],
    pub set: PoolSet,
    pub matrix: PoolMatrix,
    pub pool_psid: [u8; 32],
}

/// The issuer's own current canonical PQZ key record at the token's scope, as read (PQP-0092): its scope (1
/// `registry`, 2 `offchain-shared`, 3 `offchain-token`), version, `pqzKeyHash` and `openKemHash` (zero without an
/// opening key, and for `registry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolKeyRecord {
    pub scope: u8,
    pub version: u64,
    pub pqz_key_hash: [u8; 32],
    pub open_kem_hash: [u8; 32],
}

/// What an issuance reads: the registered `kemPkHash` of `(ua, 2, version)`, for a bundle the issuer's own record
/// ([`PqzPoolKeyRecord`]), and the caller's statement that the reads agreed, the token's `poolPsid`, set and
/// `hashMatrix` ([`PqzPoolToken`]) among them (without it: `Argument`, nothing issued).
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolIssueRead {
    pub kem_pk_hash: [u8; 32],
    pub record: Option<PqzPoolKeyRecord>,
    pub reads_agreed: bool,
}

/// What a published record's signature reads: the registered `kemPkHash` of `(ua, 2, kemVersion)`, the token's
/// `paymentRequestCount(ua, 2, token)`, and the caller's statement that the reads agreed, those of
/// [`PqzPoolToken`] among them (without it: `Argument`).
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolPublishRead {
    pub kem_pk_hash: [u8; 32],
    pub request_count: u32,
    pub reads_agreed: bool,
}

/// What the payer pays on a request: a pool note (a deposit or a pass, delivered through the family-2 KEM and `a_k`),
/// or a hidden PQZ-account payout (a merged hidden withdraw, or a step A naming it), which takes the request's bundle,
/// of the scope the token paid takes, and, when the caller already holds the key from the pages for the bundle's
/// `(ua, version)`, that key; `opening`, the token's `pqzOpening` as the caller read it, which a scope-3 bundle's opening key
/// must follow (present exactly when the token has openings; Codex P2-3).
#[derive(Clone, Copy, Debug)]
pub enum PqzPoolPayout<'a> {
    Note,
    HiddenAccount {
        scope: u8,
        held: Option<&'a [u8]>,
        opening: bool,
    },
}

/// `pqzKeyHash` as the registry computes it: `keyHashOf(0x0142, pqzKey)` (never the key's plain `keccak256`).
pub fn pqz_key_hash(pqz_key: &[u8]) -> Result<[u8; 32]> {
    crate::key_hash_of(PQZ_KEY_KIND, pqz_key)
        .ok()
        .flatten()
        .ok_or(Error::Argument)
}

/// The hash instance the token's `poolPsid` names, at the build's set: the caller's set and matrix must be it
/// (`PqzSetMismatch`; a word that names no pool of the build's set too).
pub(super) fn instance(t: &PqzPoolToken) -> Result<(PoolSet, PoolMatrix)> {
    let set = pool_set()?;
    let m = if t.pool_psid == PQZH_POOL_ID_MDS {
        PoolMatrix::Mds
    } else if t.pool_psid == PQZH_POOL_ID_P2 {
        PoolMatrix::P2
    } else {
        return Err(Error::PqzSetMismatch);
    };
    if (t.set, t.matrix) != (set, m) {
        return Err(Error::PqzSetMismatch);
    }
    Ok((set, m))
}

/// `Argument` unless the caller states that its reads agreed.
pub(super) fn agreed(reads_agreed: bool) -> Result<()> {
    reads_agreed.then_some(()).ok_or(Error::Argument)
}

/// The bundle's two hashes recomputed from its bytes: `pqzKeyHash` from `pqzKey`, and on an `offchain` scope
/// `openKemHash` from `openKem` (zero without one, never the hash of empty bytes). `Argument`.
fn bundle_hashes(b: &PqzPoolBundle) -> Result<()> {
    if b.pqz_key_hash != pqz_key_hash(&b.pqz_key)? {
        return Err(Error::Argument);
    }
    let open = b.open_kem.as_deref().map_or([0; 32], crate::keccak256);
    if b.scope != 1 && b.open_kem_hash != Some(open) {
        return Err(Error::Argument);
    }
    Ok(())
}

/// The bundle equal to the issuer's record: its hashes from its bytes, then the scope, the version, `pqzKeyHash` and,
/// on an `offchain` scope, `openKemHash` (`Argument`).
fn on_record(b: &PqzPoolBundle, r: &PqzPoolKeyRecord) -> Result<()> {
    bundle_hashes(b)?;
    if (b.scope, b.version, b.pqz_key_hash) != (r.scope, r.version, r.pqz_key_hash) {
        return Err(Error::Argument);
    }
    if b.scope != 1 && b.open_kem_hash != Some(r.open_kem_hash) {
        return Err(Error::Argument);
    }
    Ok(())
}

/// A reader's PQZ key and opening key held to its registry record `r` at the token's `scope`, as a bundle is ([`on_record`]).
pub(super) fn key_on_record(
    scope: u8,
    key: &[u8],
    open_kem: Option<&[u8]>,
    r: &PqzPoolKeyRecord,
) -> Result<()> {
    if !(1..=3).contains(&scope) || (scope == 1 && open_kem.is_some()) {
        return Err(Error::Argument);
    }
    let b = PqzPoolBundle {
        scope,
        version: r.version,
        pqz_key: key.to_vec(),
        pqz_key_hash: r.pqz_key_hash,
        open_kem: open_kem.map(<[u8]>::to_vec),
        open_kem_hash: (scope != 1).then_some(r.open_kem_hash),
    };
    on_record(&b, r)
}

/// A slot issuing for one token at the instance its `poolPsid` names: the shared check's family-2 issuer. Each of its two
/// reads of the seed is leased by itself and gives a public value, so the shared check signs with no lease held.
pub(super) struct Issuing<'a> {
    slot: &'a Slot,
    t: &'a PqzPoolToken,
    set: PoolSet,
    m: PoolMatrix,
}

impl<'a> Issuing<'a> {
    pub(super) fn at(slot: &'a Slot, t: &'a PqzPoolToken) -> Result<Self> {
        let (set, m) = instance(t)?;
        slot.of_chain(&t.chain_uid)?;
        Ok(Issuing { slot, t, set, m })
    }
}

impl Issuer for Issuing<'_> {
    fn one_wallet(&self, key: &UaKey) -> Result<()> {
        self.slot.one_wallet(key.wallet_store())
    }
    /// The address `key`'s own wallet derives for this UA and token (owner ruling 2026-12-23): one store being this
    /// slot's (`one_wallet`, first), the spend handle's own; `None` for a store with no seed. On a PQZ spend handle the two
    /// derivations are of the same seed, so the statement never arises here; it arises on the Zether path only (review F-2).
    fn own_seed_address(&self, key: &UaKey, version: u64, k: u32) -> Result<Option<Vec<u8>>> {
        // a wallet locked meanwhile: the key's own refusal
        let revoked = |e| match e {
            Error::WalletLocked => Error::KeyRevoked,
            e => e,
        };
        let store = key.secret_store();
        if !store.has_seed().map_err(revoked)? {
            return Ok(None);
        }
        let h = super::spend(store, self.slot.ua).map_err(revoked)?;
        let a = h.address(self.set, self.m, version, k)?;
        Ok(Some(a.iter().flat_map(|w| w.to_be_bytes()).collect()))
    }
    fn pool(&self) -> ([u8; 32], [u8; 32], [u8; 20]) {
        (self.slot.ua, self.t.chain_uid, self.t.token)
    }
    fn family(&self) -> u8 {
        FAMILY
    }
    fn kem_pk(&self, version: u64) -> Result<Vec<u8>> {
        self.slot.leased(|l| l.payment_kem_pk(version))
    }
    fn addr(&self, version: u64, k: u32) -> Result<Vec<u8>> {
        let a = self
            .slot
            .leased(|l| l.address(self.set, self.m, version, k))?;
        Ok(a.iter().flat_map(|w| w.to_be_bytes()).collect())
    }
}

impl Slot {
    fn issue_request(
        &self,
        t: &PqzPoolToken,
        version: u64,
        k: u32,
        read: &PqzPoolIssueRead,
        bundle: Option<&Value>,
    ) -> Result<Value> {
        agreed(read.reads_agreed)?;
        let i = Issuing::at(self, t)?;
        if let Some(b) = bundle {
            on_record(
                &read_bundle(b)?,
                read.record.as_ref().ok_or(Error::Argument)?,
            )?;
        }
        let mut f = i.issue(version, k, &read.kem_pk_hash)?;
        if let Some(b) = bundle {
            f["bundle"] = b.clone();
        }
        Ok(f)
    }
}

impl PqzPoolSpend {
    /// A payment request of this handle's UA for the token `t`, under payment KEM `version` at `k ≥ 1`, in PQP-0115's
    /// named fields (module doc): issued only when the reads agreed, `t`'s instance is its `poolPsid`'s, this seed's
    /// family-2 key of `version` hashes to `read.kem_pk_hash`, and a `bundle` (the request's `bundle` field, from the
    /// UA's own record) equals `read.record`. A request without a bundle is note-only.
    pub fn issue_request(
        &self,
        t: &PqzPoolToken,
        version: u64,
        k: u32,
        read: &PqzPoolIssueRead,
        bundle: Option<&Value>,
    ) -> Result<Value> {
        self.0.issue_request(t, version, k, read, bundle)
    }

    /// `key`'s signature of the published request `r` (`setPaymentRequest`; ZAP-0054: note-only) after the check: the
    /// reads agreed (`Argument`), `t`'s instance its `poolPsid`'s (`PqzSetMismatch`), `r` of this UA, family 2 and
    /// `t`'s pool, its `seq` `read.request_count`, its `a_k` this seed's of `(kemVersion, k)` (`Argument`), the key's
    /// hash `read.kem_pk_hash` and `r.kem_pk_hash` that hash or zero (`KemHashMismatch`), then `shown` equal to `r`
    /// (`Argument`). The UA's own key signs under `PURPOSE_PAYMENT_KEM`; another key as a member of the `msig` `r.ua`.
    /// `key` is of this handle's wallet store, else `Argument` before any key use: another wallet's would publish, under its UA, an
    /// address only this handle's seed can spend from. One store is not one seed: a key imported into this wallet passes.
    pub fn sign_payment_request(
        &self,
        key: &UaKey,
        t: &PqzPoolToken,
        r: &PaymentRequestRecord,
        read: &PqzPoolPublishRead,
        shown: &RequestShown,
    ) -> Result<Vec<u8>> {
        agreed(read.reads_agreed)?;
        Issuing::at(&self.0, t)?.sign_current(key, r, &read.kem_pk_hash, shown, read.request_count)
    }
}

impl PqzPoolFull {
    /// [`PqzPoolSpend::issue_request`] from this handle's KEM root and `fvkSeed`, `ak`.
    pub fn issue_request(
        &self,
        t: &PqzPoolToken,
        version: u64,
        k: u32,
        read: &PqzPoolIssueRead,
        bundle: Option<&Value>,
    ) -> Result<Value> {
        self.0.issue_request(t, version, k, read, bundle)
    }
}

impl PqzPoolIncoming {
    /// [`PqzPoolSpend::issue_request`] from this handle's KEM part and `o` (a per-version handle: its own version only,
    /// another `Argument`). Which pools it may issue for is the SDK's (PQP-0126's Changes of 2026-12-14).
    pub fn issue_request(
        &self,
        t: &PqzPoolToken,
        version: u64,
        k: u32,
        read: &PqzPoolIssueRead,
        bundle: Option<&Value>,
    ) -> Result<Value> {
        self.0.issue_request(t, version, k, read, bundle)
    }
}

impl PqzPoolRequest {
    /// The payer's checks (module doc) of this request for the token `t` and the payout `payout`: `PqzSetMismatch`,
    /// `AnonRequestForeign`, `KemHashMismatch`, for a note `KemCheck` (a `kemPk` no encapsulation takes), else `Argument` (a hidden payout on a note-only request, the bundle's
    /// scope, hashes or held key). Nothing is decrypted; the caller proves only after `Ok`.
    pub fn payer_check(&self, t: &PqzPoolToken, payout: &PqzPoolPayout<'_>) -> Result<()> {
        instance(t)?;
        if self.chain_uid != t.chain_uid {
            return Err(Error::AnonRequestForeign);
        }
        if self.token != t.token {
            return Err(Error::AnonRequestForeign);
        }
        if crate::keccak256(&self.kem_pk) != self.kem_pk_hash {
            return Err(Error::KemHashMismatch);
        }
        let PqzPoolPayout::HiddenAccount {
            scope,
            held,
            opening,
        } = payout
        else {
            // the note is sealed to this key: one no encapsulation takes is refused with the public inputs
            return kem_pk_check(&self.kem_pk);
        };
        let b = self.bundle.as_ref().ok_or(Error::Argument)?;
        if b.scope != *scope || (b.scope == 3 && b.open_kem.is_some() != *opening) {
            return Err(Error::Argument);
        }
        bundle_hashes(b)?;
        if held.is_some_and(|k| k != b.pqz_key.as_slice()) {
            return Err(Error::Argument);
        }
        Ok(())
    }
}

/// The most pieces the payment KEM record of a payee of `kind` can take, its pointer list's length word bounded by it
/// before any piece is read (ZAP-0054 "The record's read", controller call 106; one constant of `ua-rs` for both
/// families, handed on to L4): 1 for every single-key kind, 67 for an `msig` (256 members on two levels, each signature
/// SLH-DSA-128s's 7,856 B).
pub fn published_kem_pieces_max(kind: u16) -> u64 {
    kem_pieces_max(kind)
}

/// Test-only (feature `vectors`): how many payment KEM record pieces this thread read in published-request checks.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_published_pieces() -> usize {
    crate::wallet::published::kem_pieces_read()
}

/// A step of [`PqzPoolRequest::published_step`]: the request, or where the walk over an `msig`'s updates stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqzPoolPublishedStep {
    Done(Box<PqzPoolRequest>),
    More(PublishedCarry),
}

impl PqzPoolRequest {
    /// `payee`'s published request `seq` for the token `t` (family 2), from the registry's storage words and pointer code
    /// (`words`: `[slot, value]`; `code`: `[address, runtime code]`) as `registrationOf` (an `msig`: `msigStateOf`,
    /// `msigAt`, `memberAccepted`), `paymentKemAt(payee, 2, v)` and `paymentRequests(payee, 2, token, seq, 1)` read
    /// them on `t`'s registry, `agreed` whether those reads agreed under ARCH-POS-0015's majority option with at least
    /// three nodes (module doc). `PqzSetMismatch` first: `t`'s instance not its `poolPsid`'s (a build without a pool
    /// too). `Argument`: more reads than the bounds, a slot given twice with two values, or a form
    /// PQP-0115's reader refuses (`k = 0`); `AnonRequestUnverified`: the check, nothing built; then the payer's checks
    /// (`PqzSetMismatch`, `AnonRequestForeign`, `KemHashMismatch`, for a note `KemCheck`) and the request's own word
    /// (`KemHashMismatch`).
    pub fn published(
        words: &[([u8; 32], [u8; 32])],
        code: &[([u8; 20], Vec<u8>)],
        t: &PqzPoolToken,
        payee: &[u8; 32],
        seq: u32,
        agreed: bool,
    ) -> Result<Self> {
        match Self::published_step(words, code, t, payee, seq, agreed, None)? {
            PqzPoolPublishedStep::Done(q) => Ok(*q),
            PqzPoolPublishedStep::More(_) => Err(Error::AnonRequestUnverified),
        }
    }

    /// [`PqzPoolRequest::published`] in resumable steps (Codex P2-2): an `msig` payee updated more often than one call's
    /// reads hold is read from its current version down to the lowest version its stored tags name, a step at a time, each
    /// with the bounds of one call; `carry` the last step's [`PqzPoolPublishedStep::More`] (`None` for the first). What
    /// the caller owes between steps: reads of one block, each step's holding the registration, the current blob, the
    /// request and its key record again (`wallet::published`'s `published_step` lists them). `Argument` for a carry whose
    /// state is not this step's reads'. [`PqzPoolRequest::published`] is the one step of a walk that needs one.
    pub fn published_step(
        words: &[([u8; 32], [u8; 32])],
        code: &[([u8; 20], Vec<u8>)],
        t: &PqzPoolToken,
        payee: &[u8; 32],
        seq: u32,
        agreed: bool,
        carry: Option<&PublishedCarry>,
    ) -> Result<PqzPoolPublishedStep> {
        instance(t)?;
        let p = match published_step(
            words,
            code,
            &t.chain_uid,
            payee,
            FAMILY,
            &t.token,
            seq,
            agreed,
            carry,
        )? {
            PublishedStep::Done(p) => p,
            PublishedStep::More(c) => return Ok(PqzPoolPublishedStep::More(c)),
        };
        let form = serde_json::json!({
            "recipient": to_hex(payee),
            "family": "0x02",
            "kemVersion": to_hex(&p.kem_version.to_be_bytes()),
            "kemPkHash": to_hex(&p.key_hash),
            "chainUid": to_hex(&t.chain_uid),
            "token": to_hex(&t.token),
            "k": to_hex(&p.k.to_be_bytes()),
            "aK": to_hex(&p.a_k),
            "kemPk": to_hex(&p.kem_pk),
        });
        let q = Self::read(&form, PqzPoolRequestOrigin::Published)?;
        q.payer_check(t, &PqzPoolPayout::Note)?;
        p.request_word_check()?;
        Ok(PqzPoolPublishedStep::Done(Box::new(q)))
    }
}
