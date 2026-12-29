// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Path (B), the PQZ proof path of release 3h (no-oracle spec §4.14; ua-rs-sign T20d4, C-PP-2): `provenOpen`, `provenAdd`,
//! `provenCancel`, `balanceProven`. Every part of the sum is checked before the key is used: a credit by its sender's debit proof
//! P over a statement the facade rebuilds (§4.14.4) with the handle's own `pk` at the leg the credit names, the holder's own
//! `v_f` by its `ownTag` (a seed-keyed MAC, independent of `s`), a migration credit by re-encryption from the debited version's
//! seed (3g KV-11; its P when the store holds no such seed), a TRIVIAL entry from its public amount. A tag proves authorship,
//! not inclusion: a source can omit a credit or replay an older own debit, and the result is then wrong, never a key leak
//! (§4.14.1). One session per handle, in the handle's memory: the running sum mod `q` of the checked parts, their kinds and the
//! accepted indexes, never a checked ciphertext.
//!
//! **A tag proves authorship, not inclusion** (§4.14.7): no command takes a tag match for the latest state; the latest own debit
//! is the record at `lastDebit − 1` of the session's source. **Sealing** (C-PP-5): `unsealed = pendingCount − p_last` counts the
//! entries no own debit has folded into a tagged `v_f`, each of which needs its P from history (or path (A)) after a reinstall;
//! `sealAdvised` is `unsealed > 0` (a refresh seals them; a wallet may advise one before it goes cold, never requires one; a
//! rollover seals nothing). After a reinstall (research §15A):
//!
//! | After a reinstall | Commands |
//! |---|---|
//! | no entry since the last own debit | `provenOpen` (`need` empty), `balanceProven`: the tag alone, nothing from history |
//! | new credits, every P in history | `provenOpen`, `provenAdd`, `balanceProven`; a `proveRefreshProven` seals |
//! | new credits, a P lost, a source under R1–R6 | path (A): `balance`, then `proveRefresh` seals |
//! | new credits, a P lost, no trusted source | refused; the funds stay until a trusted source exists |
//!
//! The library does not choose between the rows: `provenAdd` refuses a credit it cannot check, and the caller then takes path
//! (A) under R1–R6 or stops; the choice depends on availability, never on a decryption (research §8). UNAUDITED.
use super::*;
use crate::facade::pqz_path::{bundle_shape, record, tail, Record, Tail};
use pqz_ffi::stmt::{H_ID, H_OPTAG, OP_TAG_TRANSFER_MULTI};
use std::collections::{BTreeMap, BTreeSet};

/// The most key records of one credit (op 7: 8 legs and the auditor, and the sender's).
const KEY_RECORDS_MAX: usize = 10;
/// `ZetherTypes.TransferMode` (`HASH` 0, `BUNDLE` 1) as `PqzCore._bindMode` encodes it.
/// A request's SSTORE2 codes `(address, code)`, each address once.
pub(super) type Codes = Vec<([u8; 20], Vec<u8>)>;

/// A part's kind in `balanceProven`'s `parts` (never a value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Own,
    Credit,
    Migration,
    Trivial,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Own => "own",
            Kind::Credit => "credit",
            Kind::Migration => "migration",
            Kind::Trivial => "trivial",
        }
    }
}

/// A pending slot of the window that is not TRIVIAL: its op blob and the offsets of the `(u, v)` it sums.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Slot {
    ptr: [u8; 20],
    u_off: usize,
    v_off: usize,
}

/// `provenOpen`'s words, parsed and checked (public data only): the location, the window `[p_last, p)`, the own `v_f` with its
/// tag (checked with the seed at the open), the TRIVIAL entries and the slots each credit must match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Open {
    id: Word,
    chain_id: u64,
    registry: [u8; 20],
    chain_uid: Word,
    token: [u8; 20],
    ua: Word,
    v: u64,
    auditor_ua: Word,
    p: u64,
    p_last: u64,
    rolled: u64,
    /// `pendingCount`: `unsealed = pendingCount − p_last` (§4.14.7).
    count: u64,
    send_counter: u64,
    /// Group 3g: the version is below the registry's `current` (KV-8: it only migrates or refreshes); `forOp7` (its `p`).
    stale: bool,
    op7: bool,
    /// the token's `pqzVerifyMode` is `OFFCHAIN`: a stored key need not be proven (`PqzCore._usable`)
    offchain: bool,
    /// `accBlob` (the last own debit's op blob) and that debit's record (`lastRecord`).
    acc_blob: [u8; 20],
    last: Option<Record>,
    /// `(counter, ownTag, u ‖ v_f)` of the last own debit (`lastDebit > 0`): the tag as stored, the ciphertext in 64-bit lanes.
    own: Option<(u64, Word, Vec<u8>)>,
    trivial: Vec<(u64, u64)>,
    need: BTreeMap<u64, Slot>,
    /// The materialised `acc` (`flags & MAT`), unpacked and checked against `accHash`: the proven debits' cross-check (T20d5).
    acc: Option<Vec<u8>>,
}

/// A credit of `provenAdd` (§4.14.4), its fields typed; the words are checked by [`PqzKey::check_credit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Credit {
    index: u64,
    from_ua: Word,
    k: u64,
    multi: bool,
    record: (Word, Word),
    sender_pending: Option<Vec<(u64, Word)>>,
    key_records: Option<Vec<(Word, u64, Word)>>,
    proof: Option<Vec<u8>>,
    header: Option<[Word; 20]>,
    call: Option<Call>,
    /// The entry's auditor (CTR-PQZ-0043), resolved from the record's `auditor` words by [`entry_auditor`]; none: the open's
    /// `auditorUA` (the current epoch's).
    auditor: Option<Word>,
}

/// A record's `auditor` words (`auditorMode`, `entryAuditorEpoch`, `auditorUASlot`, `auditorUA`): the entry's auditor at its
/// epoch's slot, checked as the R6 reader checks it (Fable C1: an entry audited before a replacement keeps its own auditor).
fn record_auditor(f: &Fields<'_>) -> Result<Option<Word>> {
    f.has("auditor")
        .then(|| {
            entry_auditor(&Fields::new(
                f.get("auditor")?.as_object().ok_or(Error::Argument)?,
                &[
                    "auditorMode",
                    "entryAuditorEpoch",
                    "auditorUASlot",
                    "auditorUA",
                ],
            )?)
        })
        .transpose()
}

/// The token's part of a NONE debit's fee word (PFS-0016): none on `PRECOMPILE`; on `OFFCHAIN` the verifier's fees to try, in this
/// order (the rows of the token's state, 0 where no row precedes), and the statement hash of the call's verdict, which decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum CallFee {
    Precompile,
    Offchain {
        verifier_fees: Vec<u64>,
        statement_hash: Word,
    },
}

/// The most fees of a call: a version is 16 bits (PFS-0015), and 0 before the first.
const VERIFIER_FEES_MAX: usize = 1 << 16;

impl CallFee {
    /// `verificationMode`, and on `OFFCHAIN` `verifierFees` and `statementHash`; on `PRECOMPILE` neither is taken.
    fn of(c: &Fields<'_>) -> Result<Self> {
        let named = [c.has("verifierFees"), c.has("statementHash")];
        match (c.get("verificationMode")?.as_str(), named) {
            (Some("PRECOMPILE"), [false, false]) => Ok(CallFee::Precompile),
            (Some("OFFCHAIN"), [true, true]) => {
                let fees = c.list("verifierFees")?;
                if fees.is_empty() || fees.len() > VERIFIER_FEES_MAX {
                    return Err(Error::Argument);
                }
                Ok(CallFee::Offchain {
                    verifier_fees: fees
                        .iter()
                        .map(|f| f.as_u64().ok_or(Error::Argument))
                        .collect::<Result<_>>()?,
                    statement_hash: c.word("statementHash")?,
                })
            }
            _ => Err(Error::Argument),
        }
    }
    /// The verifications the statement may have been built under, in the order given.
    fn each(&self) -> Vec<Verification> {
        match self {
            CallFee::Precompile => vec![Verification::Precompile],
            CallFee::Offchain { verifier_fees, .. } => verifier_fees
                .iter()
                .map(|f| Verification::Offchain { verifier_fee: *f })
                .collect(),
        }
    }
}

/// PFS-0016: the header words a try sets, `(fee, envelopeBinding)`, and the hash that decides between them.
struct Tries {
    words: Vec<(Word, Word)>,
    hash: Word,
}

impl Tries {
    /// `None` on `PRECOMPILE`: its one header is the statement's, and nothing is tried.
    fn of(
        verifier: &CallFee,
        words: impl Fn(Verification) -> Result<(Word, Word)>,
    ) -> Result<Option<Tries>> {
        let CallFee::Offchain { statement_hash, .. } = verifier else {
            return Ok(None);
        };
        Ok(Some(Tries {
            words: verifier
                .each()
                .into_iter()
                .map(words)
                .collect::<Result<_>>()?,
            hash: *statement_hash,
        }))
    }
    /// `stmt` with the words of the first try whose statement hashes to the verdict's: one hash a try, no verification; none
    /// matching is `PqzFeeUnmatched`.
    fn decide(&self, stmt: &mut [u8]) -> Result<()> {
        for (fee, env) in &self.words {
            for (i, w) in [(H_FEE, fee), (H_ENVELOPE, env)] {
                stmt.get_mut(32 * i..32 * i + 32)
                    .ok_or(Error::Argument)?
                    .copy_from_slice(w);
            }
            if crate::keccak256(stmt) == self.hash {
                return Ok(());
            }
        }
        Err(Error::PqzFeeUnmatched)
    }
}

/// `fee ‖ verifierFee`'s sum, a debit's fee word (`PqzCore._common`).
fn fee_word(fee: u64, v: Verification) -> Result<u64> {
    match v {
        Verification::Precompile => Ok(fee),
        Verification::Offchain { verifier_fee } => {
            fee.checked_add(verifier_fee).ok_or(Error::Argument)
        }
    }
}

/// A NONE debit's call fields (§4.14.4 step 4: op 1, op 7); `fee` without the verifier's part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Call {
    beneficiary_ua: Word,
    fee: u64,
    valid_until_block: u64,
    mode: Mode,
    sealed_memo: Option<Vec<u8>>,
    binding: Word,
    verifier: CallFee,
}

impl Call {
    /// The words `(fee, envelopeBinding)` of the header under `v`.
    fn words(&self, v: Verification) -> Result<(Word, Word)> {
        Ok((
            u64_word(fee_word(self.fee, v)?),
            bind_mode(&self.binding, self.mode, v),
        ))
    }
    fn tries(&self) -> Result<Option<Tries>> {
        Tries::of(&self.verifier, |v| self.words(v))
    }
}

/// The handle's one session (§4.14.2): what `PqzCore` keeps while it sums.
pub(super) struct Session {
    id: [u8; 16],
    open: Open,
    sum: Vec<u64>,
    /// The own `v_f` and the parts below `rolled`: a debit's cross-check with the materialised `acc` (§4.14.3).
    below: Vec<u64>,
    accepted: BTreeSet<u64>,
    parts: Vec<(Option<u64>, Kind)>,
}

/// `c = (c + x) mod q` lane-wise (`x` 64-bit lanes, each below `2^B`).
fn add_mod(c: &mut [u64], x: &[u8]) {
    c.iter_mut()
        .zip(x.as_chunks::<8>().0)
        .for_each(|(a, b)| *a = (*a + b.iter().fold(0u64, |s, y| s << 8 | u64::from(*y))) % Q);
}

/// `c += Trivial(digits(amount))` mod `q`.
fn add_trivial_mod(c: &mut [u64], amount: u64) {
    add_trivial(c, amount);
    c.iter_mut().for_each(|a| *a %= Q);
}

/// `n` stored bytes at `off` of `d`, unpacked to 64-bit lanes.
fn part(d: &[u8], off: usize, n: usize) -> Result<Vec<u8>> {
    d.get(off..off.checked_add(n).ok_or(Error::Argument)?)
        .and_then(unpack)
        .ok_or(Error::Argument)
}

/// `(u, v_f)` offsets of an own debit's op blob (`PqzCore._uv`, `e2e.py` `acc_of`): a burn, refresh or unwrap has `R = P(u′)`,
/// `u` at 0; a transfer `salt ‖ u_0 ‖ …`, `u` at 16; `v_f` follows `R`.
fn uv_of(d: &[u8]) -> Result<(usize, usize, Tail)> {
    let t = tail(d)?;
    Ok((if t.r_len == PKP { 0 } else { 16 }, t.r_len, t))
}

/// A pending word: TRIVIAL (`vOff == 0`, its amount in the low 64 bits of the blob field) or a slot.
fn entry_of(e: &Word) -> Result<std::result::Result<u64, Slot>> {
    if *e == [0; 32] {
        return Err(Error::Argument);
    }
    let v_off = lo_u64(e, 8, 2)? as usize;
    Ok(if v_off == 0 {
        Ok(lo_u64(e, 12, 8)?)
    } else {
        Err(Slot {
            ptr: lo_addr(e, 12)?,
            u_off: lo_u64(e, 10, 2)? as usize,
            v_off,
        })
    })
}

/// `{index, word}` entries, exactly `[from, to)` in order, at most `K_MAX`.
fn window(list: &[Value], from: u64, to: u64) -> Result<Vec<(u64, Word)>> {
    if to.checked_sub(from).ok_or(Error::Argument)? != list.len() as u64 || list.len() > K_MAX {
        return Err(Error::Argument);
    }
    list.iter()
        .enumerate()
        .map(|(k, e)| {
            let e = Fields::new(e.as_object().ok_or(Error::Argument)?, &["index", "word"])?;
            let (i, w) = (e.u64("index")?, e.word("word")?);
            if i != from + k as u64 {
                return Err(Error::Argument);
            }
            Ok((i, w))
        })
        .collect()
}

/// `provenOpen` (§4.14.2): the account of key version `keyVersion` of `ua`, its last record and the window `[p_last, p)`; the
/// registered key the handle must hold.
pub(super) fn open(f: &Fields<'_>) -> Result<(Open, Vec<u8>)> {
    let mut blobs = Blobs::new(f)?;
    let key = registered_key(&f.word("keyRecord")?, &mut blobs, offchain(f)?)?;
    let o = open_words(f, &mut blobs)?;
    blobs.done()?;
    Ok((o, key))
}

/// [`open`]'s words without the key: the account, `lastRecord`, the window (the quorum's check reads them too, with no key
/// word of the quorum).
fn open_words(f: &Fields<'_>, blobs: &mut Blobs) -> Result<Open> {
    let id = system(&f.word("psid")?)?;
    let is_stale = stale(f)?;
    let a = acct(&f.words("account")?, &f.word("sendCounterWord")?)?;
    if !(a.cleared <= a.floor && a.floor <= a.rolled && a.rolled <= a.count) {
        return Err(Error::Argument);
    }
    let (chain_uid, token) = (f.word("chainUid")?, f.arr("token")?);
    // the last own debit: its record gives `p_last`, `accBlob` its `(u, v_f)` and tag (rollovers keep `accBlob`)
    let (p_last, own, last) = match (a.last_debit, f.has("lastRecord")) {
        (0, false) if a.acc_blob == [0; 20] => (0, None, None),
        (n, true) if n > 0 => {
            let lr = Fields::new(
                f.get("lastRecord")?.as_object().ok_or(Error::Argument)?,
                &["w0", "w1"],
            )?;
            let rec = record(&lr.word("w0")?, &lr.word("w1")?, n - 1)?;
            let d = blobs.data(&a.acc_blob)?;
            let (u_at, v_at, t) = uv_of(d)?;
            if (a.acc_u, a.acc_v) != (u_at, v_at) || rec.p > a.rolled {
                return Err(Error::Argument);
            }
            let ct = [part(d, u_at, PKP)?, part(d, v_at, VP)?].concat();
            if !coeffs_ok(&ct) {
                return Err(Error::Argument);
            }
            (rec.p, Some((n - 1, t.own_tag, ct)), Some(rec))
        }
        _ => return Err(Error::Argument),
    };
    // `p` as path (A) chooses it (CTR-PQZ-0006); the parts: the own `v_f` and every entry of `[p_last, p)`, with `Trivial(shieldIn)`
    // at most `K_MAX` units
    let room = (K_MAX as u64)
        .checked_sub(a.units + 1)
        .ok_or(Error::Argument)?;
    let op7 = f.get("forOp7")?.as_bool().ok_or(Error::Argument)?;
    let inline = if op7 && id == PQZH_ID {
        INLINE_MAX_PQZH
    } else {
        INLINE_MAX
    };
    let p = a.count.min(a.rolled.saturating_add(inline.min(room)));
    if (p - p_last) + u64::from(own.is_some()) + 1 > K_MAX as u64 {
        return Err(Error::Argument);
    }
    let acc_words = f.words("accWords")?;
    let acc = if a.flags & MAT != 0 {
        let stream: Vec<u8> = acc_words
            .iter()
            .flat_map(|w| w.map(|b| !b))
            .take(CTP)
            .collect();
        if acc_words.len() != ACC_WORDS || crate::keccak256(&stream) != a.acc_hash {
            return Err(Error::Argument);
        }
        Some(unpack(&stream).ok_or(Error::Argument)?)
    } else if acc_words.is_empty() {
        None
    } else {
        return Err(Error::Argument);
    };
    let (mut trivial, mut need) = (Vec::new(), BTreeMap::new());
    for (i, e) in window(f.list("pending")?, p_last, p)? {
        match entry_of(&e)? {
            Ok(amount) => trivial.push((i, amount)),
            Err(slot) => {
                need.insert(i, slot);
            }
        }
    }
    Ok(Open {
        id,
        offchain: offchain(f)?,
        chain_id: f.u64("chainId")?,
        registry: f.arr("registry")?,
        chain_uid,
        token,
        ua: f.word("ua")?,
        v: f.u64("keyVersion")?,
        auditor_ua: f.word("auditorUA")?,
        p,
        p_last,
        rolled: a.rolled,
        count: a.count,
        send_counter: a.send_counter,
        stale: is_stale,
        op7,
        acc_blob: a.acc_blob,
        last,
        own,
        trivial,
        need,
        acc,
    })
}

/// `provenAdd`'s `blobs` (each address once) and `credits` (at most `K_MAX`), typed; a field missing or of another type is
/// `Argument` for the whole call.
pub(super) fn credits(f: &Fields<'_>) -> Result<(Codes, Vec<Credit>)> {
    let blobs = Blobs::new(f)?
        .0
        .into_iter()
        .map(|(a, c, _)| (a, c))
        .collect();
    let list = f.list("credits")?;
    if list.len() > K_MAX {
        return Err(Error::Argument);
    }
    let credits = list
        .iter()
        .map(|c| {
            let c = Fields::new(
                c.as_object().ok_or(Error::Argument)?,
                &[
                    "index",
                    "fromUA",
                    "sendCounter",
                    "form",
                    "record",
                    "senderPending",
                    "keyRecords",
                    "proof",
                    "header",
                    "call",
                    "auditor",
                ],
            )?;
            let r = Fields::new(
                c.get("record")?.as_object().ok_or(Error::Argument)?,
                &["w0", "w1"],
            )?;
            let multi = match c.get("form")?.as_str() {
                Some("transfer") => false,
                Some("transferMulti") => true,
                _ => return Err(Error::Argument),
            };
            let sender_pending = c
                .has("senderPending")
                .then(|| {
                    let l = c.list("senderPending")?;
                    if l.len() > K_MAX {
                        return Err(Error::Argument);
                    }
                    l.iter()
                        .map(|e| {
                            let e = Fields::new(
                                e.as_object().ok_or(Error::Argument)?,
                                &["index", "word"],
                            )?;
                            Ok((e.u64("index")?, e.word("word")?))
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?;
            let key_records = c
                .has("keyRecords")
                .then(|| {
                    let l = c.list("keyRecords")?;
                    if l.len() > KEY_RECORDS_MAX {
                        return Err(Error::Argument);
                    }
                    l.iter()
                        .map(|e| {
                            let e = Fields::new(
                                e.as_object().ok_or(Error::Argument)?,
                                &["ua", "version", "word"],
                            )?;
                            Ok((e.word("ua")?, e.u64("version")?, e.word("word")?))
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?;
            let header = c
                .has("header")
                .then(|| c.words("header")?.try_into().map_err(|_| Error::Argument))
                .transpose()?;
            let call = c.has("call").then(|| call(c.get("call")?)).transpose()?;
            if header.is_some() && call.is_some() {
                return Err(Error::Argument);
            }
            Ok(Credit {
                index: c.u64("index")?,
                from_ua: c.word("fromUA")?,
                k: c.u64("sendCounter")?,
                multi,
                record: (r.word("w0")?, r.word("w1")?),
                sender_pending,
                key_records,
                proof: c.has("proof").then(|| c.bytes("proof")).transpose()?,
                header,
                call,
                auditor: record_auditor(&c)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok((blobs, credits))
}

/// A NONE transfer's call fields: `beneficiaryUA?`, `fee` (without the verifier's part), `validUntilBlock`, `mode`, `sealedMemo`
/// (on `HASH` only), `binding`, and the token's verification (T21 L83): `verificationMode` `PRECOMPILE` or `OFFCHAIN`, never a
/// default (a missing or other value is `Argument`), with [`CallFee::of`]'s fields on `OFFCHAIN` alone.
fn call(v: &Value) -> Result<Call> {
    let c = Fields::new(
        v.as_object().ok_or(Error::Argument)?,
        &[
            "beneficiaryUA",
            "fee",
            "validUntilBlock",
            "mode",
            "sealedMemo",
            "binding",
            "verificationMode",
            "verifierFees",
            "statementHash",
        ],
    )?;
    let mode = c.mode()?;
    if c.has("sealedMemo") != (mode == Mode::Hash) {
        return Err(Error::Argument);
    }
    Ok(Call {
        beneficiary_ua: c.opt_word("beneficiaryUA")?,
        fee: c.u64("fee")?,
        valid_until_block: c.u64("validUntilBlock")?,
        mode,
        sealed_memo: c
            .has("sealedMemo")
            .then(|| c.bytes("sealedMemo"))
            .transpose()?,
        binding: c.word("binding")?,
        verifier: CallFee::of(&c)?,
    })
}

/// A credit's op blob as the check reads it: `R`, its shape, the leg `j` to the holder and the offsets of `(u_{g(j)}, v_j)`.
struct Leg {
    t: Tail,
    e: Entry,
    j: usize,
    u_off: usize,
    v_off: usize,
}

/// Step 1 of §4.14.4: the tail, the origin `of` (the payment whose record and proof are read with it), the one shape, the leg to `(ua, v)` (op 1 `toUA` and `kv[0]`; op 7 the one `j` with `UA_j == ua`
/// and `kv[j] == v`) and the pairing `(u_{g(j)}, v_j)` the relation defines, derived from `j`; the slot's offsets must be those.
fn leg(d: &[u8], c: &Credit, ua: &Word, v: u64, slot: &Slot) -> Result<Leg> {
    let (t, e) = shape(d)?;
    let (m, aud) = (e.m, e.aud);
    let of = Origin::Balance {
        from_ua: c.from_ua,
        send_counter: c.k,
    };
    if t.origin != Some(of) || !c.multi && m != 1 {
        return Err(Error::Argument);
    }
    let mut js = (0..m).filter(|j| e.owner(*j).is_ok_and(|w| w == *ua) && t.kv.get(*j) == Some(&v));
    let j = js.next().ok_or(Error::Argument)?;
    if js.next().is_some() {
        return Err(Error::Argument);
    }
    let (u_off, v_off) = (16 + PKP * (j / legs_per_group(aud)), e.leg_at(j));
    if (slot.u_off, slot.v_off) != (u_off, v_off) {
        return Err(Error::Argument);
    }
    Ok(Leg {
        t,
        e,
        j,
        u_off,
        v_off,
    })
}

/// A transfer op blob's tail and `R` with its one shape (`n = M + auditorOn`).
fn shape(d: &[u8]) -> Result<(Tail, Entry)> {
    let t = tail(d)?;
    let r = d.get(..t.r_len).ok_or(Error::Argument)?.to_vec();
    let (g, m, aud) = bundle_shape(r.len(), PKP, VP)?;
    if t.kv.len() != m + aud as usize {
        return Err(Error::Argument);
    }
    let kv_a = if aud { t.kv.last().copied() } else { None };
    Ok((
        t,
        Entry {
            r,
            g,
            m,
            aud,
            entry_ref: [0; 32],
            kv_a,
            epoch: None,
        },
    ))
}

/// `T_k` by the proof-path spec §2.3: `prevBlob`'s `(u, v_f)` (zero without one) `+ Σ` the sender's window `[p − Δp, p)` `+
/// Trivial(digits(shieldIn))`, reduced.
fn t_k(rec: &Record, window: &[(u64, Word)], blobs: &mut Blobs) -> Result<Vec<u8>> {
    let mut c = vec![0u64; CT_BYTES / 8];
    if rec.has_prev {
        let d = blobs.data(&rec.prev_blob)?;
        let (u_at, v_at, _) = uv_of(d)?;
        add_mod(&mut c, &[part(d, u_at, PKP)?, part(d, v_at, VP)?].concat());
    }
    let start = rec.p.checked_sub(rec.delta_p).ok_or(Error::Argument)?;
    if window.len() as u64 != rec.delta_p || rec.delta_p + 2 > K_MAX as u64 {
        return Err(Error::Argument);
    }
    for (k, (i, e)) in window.iter().enumerate() {
        if *i != start + k as u64 {
            return Err(Error::Argument);
        }
        match entry_of(e)? {
            Ok(amount) => add_trivial_mod(&mut c, amount),
            Err(s) => add_mod(&mut c, &load(blobs.data(&s.ptr)?, s.u_off, s.v_off)?),
        }
    }
    add_trivial_mod(&mut c, rec.shield_in);
    Ok(c.iter().flat_map(|x| x.to_be_bytes()).collect())
}

impl PqzKey {
    /// The session state after a command: the handle's one session, dropped once the handle is revoked (a lock).
    fn session(&self) -> Result<std::sync::MutexGuard<'_, Option<Session>>> {
        let mut g = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(e) = self.secret.with(|_| ()) {
            *g = None;
            return Err(e);
        }
        Ok(g)
    }

    /// `provenOpen`: the own `v_f`'s tag checked with `K_v` (from the seed, never `s`), the session opened (a second replaces the
    /// first): `{session, p, sendCounter, need}`.
    pub(super) fn proven_open(&self, o: &Open) -> Result<Value> {
        let mut g = self.session()?;
        let (mut sum, mut below) = (vec![0u64; CT_BYTES / 8], vec![0u64; CT_BYTES / 8]);
        let mut parts = Vec::new();
        if let Some((counter, tag, ct)) = &o.own {
            let mut hd = [[0u8; 32]; 20];
            for (i, w) in [
                (H_CHAIN_UID, o.chain_uid),
                (H_TOKEN, addr(&o.token)),
                (H_FROM, o.ua),
                (H_SEND_COUNTER, u64_word(*counter)),
            ] {
                *hd.get_mut(i).ok_or(Error::Argument)? = w;
            }
            let (u, v_f) = ct.split_at(PK_BYTES);
            let want = self.secret.with(|seed32| own_tag(seed32, &hd, u, v_f))??;
            if !bool::from(want.ct_eq(tag)) {
                return Err(Error::Argument);
            }
            add_mod(&mut sum, ct);
            add_mod(&mut below, ct);
            parts.push((None, Kind::Own));
        }
        for (i, amount) in &o.trivial {
            add_trivial_mod(&mut sum, *amount);
            if *i < o.rolled {
                add_trivial_mod(&mut below, *amount);
            }
            parts.push((Some(*i), Kind::Trivial));
        }
        let id = os16()?;
        *g = Some(Session {
            id,
            open: o.clone(),
            sum,
            below,
            accepted: BTreeSet::new(),
            parts,
        });
        let unsealed = o.count - o.p_last;
        Ok(
            json!({"session": to_hex(&id), "p": o.p, "sendCounter": o.send_counter, "need": o.need.keys().collect::<Vec<_>>(),
            "unsealed": unsealed}),
        )
    }

    /// `provenAdd`: each credit checked on its own (keyless), `{accepted, refused}`; a refused one leaves the session as it was
    /// (owner ruling 2026-11-09, no-oracle spec §7 item 11). A check that did not run is not a refusal: `InternalFault` for the
    /// whole call, the session as it was (controller 2026-12-23). `feeUnmatched`, only where there are any: the refused credits
    /// whose verdict's statement hash fits none of the verifier's fees given (PFS-0016; public words, no key).
    pub(super) fn proven_add(
        &self,
        sid: &[u8; 16],
        codes: &Codes,
        credits: &[Credit],
    ) -> Result<Value> {
        let mut g = self.session()?;
        let s = g.as_mut().filter(|s| s.id == *sid).ok_or(Error::Argument)?;
        // every verdict first: a call that is `Argument` as a whole leaves the session as it was
        let mut blobs = Blobs(codes.iter().map(|(a, d)| (*a, d.clone(), false)).collect());
        let mut unmatched = Vec::new();
        let verdicts = credits
            .iter()
            .map(
                |c| match self.check_credit(&s.open, &s.accepted, c, &mut blobs) {
                    Err(Error::PqzFeeUnmatched) => {
                        unmatched.push(c.index);
                        Ok(None)
                    }
                    r => r,
                },
            )
            .collect::<Result<Vec<_>>>()?;
        let (mut accepted, mut refused) = (Vec::new(), Vec::new());
        for (c, v) in credits.iter().zip(verdicts) {
            match v {
                // an index accepted once (in this call too) is not summed twice
                Some((ct, kind)) if s.accepted.insert(c.index) => {
                    add_mod(&mut s.sum, &ct);
                    if c.index < s.open.rolled {
                        add_mod(&mut s.below, &ct);
                    }
                    s.parts.push((Some(c.index), kind));
                    accepted.push(c.index);
                }
                _ => refused.push(c.index),
            }
        }
        let mut out = json!({"accepted": accepted, "refused": refused});
        if let (false, Some(o)) = (unmatched.is_empty(), out.as_object_mut()) {
            o.insert("feeUnmatched".into(), json!(unmatched));
        }
        Ok(out)
    }

    /// `provenCancel`: the session dropped.
    pub(super) fn proven_cancel(&self, sid: &[u8; 16]) -> Result<Value> {
        let mut g = self.session()?;
        if g.as_ref().is_none_or(|s| s.id != *sid) {
            return Err(Error::Argument);
        }
        *g = None;
        Ok(json!({}))
    }

    /// `balanceProven`: once every `need` index is accepted (the slot range `provenOpen` fixed, never the set accepted so far),
    /// the key decrypts the sum: `{value, p, sendCounter, parts}`; the session closes.
    pub(super) fn balance_proven(&self, sid: &[u8; 16]) -> Result<Value> {
        let mut g = self.session()?;
        let s = g.as_ref().filter(|s| s.id == *sid).ok_or(Error::Argument)?;
        if !s.open.need.keys().all(|i| s.accepted.contains(i)) {
            return Err(Error::Argument);
        }
        let t: Vec<u8> = s.sum.iter().flat_map(|x| x.to_be_bytes()).collect();
        let t: &[u8; CT_BYTES] = t.as_slice().try_into().map_err(|_| Error::Argument)?;
        let value = self.with_sk(|_, sk| value(pqzl::try_dec_win(&sk.0.s, t, 0)))?;
        let parts: Vec<Value> = s
            .parts
            .iter()
            .map(|(i, k)| json!({"index": i, "kind": k.name()}))
            .collect();
        let unsealed = s.open.count - s.open.p_last;
        let out = json!({"value": value, "p": s.open.p, "sendCounter": s.open.send_counter, "parts": parts, "unsealed": unsealed,
            "sealAdvised": unsealed > 0});
        *g = None;
        Ok(out)
    }

    /// One credit (§4.14.3, §4.14.4): `Some((u ‖ v, kind))` when it passes, `None` refused (the session unchanged); `Argument` for
    /// the whole call when a credit that needs its P lacks the fields of one, `InternalFault` when its check did not run.
    fn check_credit(
        &self,
        o: &Open,
        accepted: &BTreeSet<u64>,
        c: &Credit,
        blobs: &mut Blobs,
    ) -> Result<Option<(Vec<u8>, Kind)>> {
        let Some(slot) = o
            .need
            .get(&c.index)
            .filter(|_| !accepted.contains(&c.index))
        else {
            return Ok(None);
        };
        let Ok(rec) = record(&c.record.0, &c.record.1, c.k) else {
            return Ok(None);
        };
        // a migration credit (3g KV-11): the holder's own UA from a version below the handle's, re-encrypted from that seed
        if c.from_ua == o.ua && rec.key_version < o.v && !c.multi {
            let _lease = self.secret.lease(); // the old seed's copy, through the re-encryption (T21 L82)
            match self.old_seed(o, &rec, c, blobs)? {
                Some(seed) => {
                    return verdict(self.reencrypted(o, c, slot, &seed, blobs))
                        .map(|r| r.map(|ct| (ct, Kind::Migration)))
                }
                None => {
                    return by_proof(&self.pk, o, &rec, c, slot, blobs)
                        .map(|r| r.map(|ct| (ct, Kind::Migration)))
                }
            }
        }
        by_proof(&self.pk, o, &rec, c, slot, blobs).map(|r| r.map(|ct| (ct, Kind::Credit)))
    }

    /// The seed of the debited version `rec.keyVersion` from the handle's own store: a derived handle's `(account, index, v_old)`,
    /// an installed one's by the old key's hash (its record in `keyRecords`); `None` when the store holds none, `InternalFault` when
    /// deriving it did not run.
    fn old_seed(
        &self,
        o: &Open,
        rec: &Record,
        c: &Credit,
        blobs: &mut Blobs,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let h = if self.account != u32::MAX {
            let (account, index, v) = (self.account, self.index, rec.key_version);
            self.secret.derive(KeyId::Pqz(account, index, v), |seed| {
                let seed32 =
                    crate::wallet::derive::hkdf_pq_version(seed, TAG, account, index, v, 32)?;
                let pk = keygen(&seed32)?.0.pk.to_vec();
                Ok((seed32, pk))
            })
        } else {
            let of = |(u, x, _): &&(Word, u64, Word)| *u == o.ua && *x == rec.key_version;
            let Some((_, _, w)) = c.key_records.iter().flatten().find(of) else {
                return Ok(None);
            };
            let Ok(pk) = registered_key(w, blobs, o.offchain) else {
                return Ok(None);
            };
            let Ok(Some(kh)) = crate::key_hash_of(crate::PQZ_SCHEME, &pk) else {
                return Ok(None);
            };
            self.secret
                .derive(KeyId::PqzHeld(kh), |_| Err(Error::Argument))
        };
        let Some(h) = verdict(h)? else {
            return Ok(None);
        };
        verdict(h.0.with(|s| Zeroizing::new(s.to_vec())))
    }

    /// A migration credit by re-encryption: CTR-PQZ-0019's `seed_enc` of the debit `(ua, k)` from `seed32` of the debited version,
    /// then `u == Aᵀr + e1` and `v − pkᵀr − e2 ∈ Δ·[0, 16)^16` in constant time, `pk` the handle's (op 1 to its own UA).
    fn reencrypted(
        &self,
        o: &Open,
        c: &Credit,
        slot: &Slot,
        seed32: &[u8],
        blobs: &mut Blobs,
    ) -> Result<Vec<u8>> {
        let d = blobs.data(&slot.ptr)?.to_vec();
        let l = leg(&d, c, &o.ua, o.v, slot)?;
        let ct = load(&d, l.u_off, l.v_off)?;
        let salt: [u8; 16] = d
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(Error::Argument)?;
        let seed = Zeroizing::new(seed_enc(
            seed32,
            &o.chain_uid,
            &o.token,
            &o.ua,
            &u64_word(c.k),
            &salt,
        )?);
        let mut words = [[0u8; 32]; DISC_WORDS];
        *words.get_mut(1).ok_or(Error::Argument)? = o.id;
        let (enc, i) = self.sender_enc(&seed, &self.pk, l.e.aud, None, &words, [0; 16])?;
        let (u, v) = ct.split_at(PK_BYTES);
        let (_, v_eq) = sender_amount(v, enc.0.vs.get(i).ok_or(Error::Argument)?);
        if bool::from(enc.0.u[..].ct_eq(u) & v_eq) && coeffs_ok(&ct) {
            Ok(ct)
        } else {
            Err(Error::Argument)
        }
    }
}

/// A credit by its sender's P (§4.14.4 steps 1–6), `holder` the key at the holder's leg (the handle's `pk`, or a quorum member's
/// record of the quorum's): `Some(u_{g(j)} ‖ v_j)` when `pqz_ffi::precompile` accepts the rebuilt statement, `None` when a check
/// fails; `Argument` when the credit lacks P's fields, `InternalFault` when the check did not run.
fn by_proof(
    holder: &[u8],
    o: &Open,
    rec: &Record,
    c: &Credit,
    slot: &Slot,
    blobs: &mut Blobs,
) -> Result<Option<Vec<u8>>> {
    let (Some(window), Some(keys), Some(proof)) = (&c.sender_pending, &c.key_records, &c.proof)
    else {
        return Err(Error::Argument);
    };
    if c.header.is_none() && c.call.is_none() {
        return Err(Error::Argument);
    }
    verdict(verified(
        holder, o, rec, c, slot, window, keys, proof, blobs,
    ))
}

/// A check's outcome: `None`, whatever refused the credit; a fault of this process is no outcome and goes to the caller, and so
/// does `PqzFeeUnmatched`, which `provenAdd` and `checkProven` say by name (PFS-0016).
fn verdict<T>(r: Result<T>) -> Result<Option<T>> {
    match r {
        Err(e @ (Error::InternalFault | Error::PqzFeeUnmatched)) => Err(e),
        r => Ok(r.ok()),
    }
}

/// The key of `(ua, v)` from a credit's `keyRecords` (its code in the request's blobs).
fn key_of(
    keys: &[(Word, u64, Word)],
    blobs: &mut Blobs,
    ua: &Word,
    v: u64,
    offchain: bool,
) -> Result<Vec<u8>> {
    let (_, _, w) = keys
        .iter()
        .find(|(u, x, _)| u == ua && *x == v)
        .ok_or(Error::Argument)?;
    registered_key(w, blobs, offchain)
}

#[allow(clippy::too_many_arguments)]
fn verified(
    holder: &[u8],
    o: &Open,
    rec: &Record,
    c: &Credit,
    slot: &Slot,
    window: &[(u64, Word)],
    keys: &[(Word, u64, Word)],
    proof: &[u8],
    blobs: &mut Blobs,
) -> Result<Vec<u8>> {
    // the record's mode names where P is: LOG an event's header, NONE the call
    if (rec.proof_store == 1) != c.header.is_some() {
        return Err(Error::Argument);
    }
    let d = blobs.data(&slot.ptr)?.to_vec();
    let l = leg(&d, c, &o.ua, o.v, slot)?;
    let ct = load(&d, l.u_off, l.v_off)?;
    if !coeffs_ok(&ct) {
        return Err(Error::Argument);
    }
    // step 2: `T_k`
    let t = t_k(rec, window, blobs)?;
    // step 3: the keys, the holder's leg its own `pk`, never a source's
    let pk_f = key_of(keys, blobs, &c.from_ua, rec.key_version, o.offchain)?;
    let (m, aud) = (l.e.m, l.e.aud);
    let mut pks = Vec::with_capacity(m);
    for j in 0..m {
        pks.push(if j == l.j {
            holder.to_vec()
        } else {
            key_of(
                keys,
                blobs,
                &l.e.owner(j)?,
                *l.t.kv.get(j).ok_or(Error::Argument)?,
                o.offchain,
            )?
        });
    }
    let a = c.auditor.unwrap_or(o.auditor_ua);
    let pk_a = if aud {
        Some(key_of(
            keys,
            blobs,
            &a,
            *l.t.kv.get(m).ok_or(Error::Argument)?,
            o.offchain,
        )?)
    } else {
        None
    };
    // step 4: the header, the event's (LOG) or built from the call (NONE)
    let (hd, tries) = match (&c.header, &c.call) {
        (Some(h), _) => (*h, None),
        (None, Some(call)) => (
            transfer_header(o, rec, &c.from_ua, c.k, c.multi, call, &l.t, &l.e)?,
            call.tries()?,
        ),
        _ => return Err(Error::Argument),
    };
    // steps 5 and 6
    transfer_proven(
        o,
        rec,
        &c.from_ua,
        c.k,
        c.multi,
        hd,
        &pk_f,
        &pks,
        pk_a.as_deref(),
        &t,
        &d,
        &l.t,
        &l.e,
        proof,
        tries.as_ref(),
    )?;
    Ok(ct)
}

/// A transfer debit's statement (op 1 / op 7, §4.14.4 steps 4–6) from its header `hd`, keys, `T_k` and op blob `d`, verified: the
/// words the facade knows must be the header's, the keys pairwise distinct (`KeyReused`), `pqz_ffi::precompile` must accept it;
/// `tries` (PFS-0016) sets the fee words by the verdict's hash first, so one full verification runs whatever their number.
#[allow(clippy::too_many_arguments)]
fn transfer_proven(
    o: &Open,
    rec: &Record,
    from: &Word,
    k: u64,
    multi: bool,
    hd: [Word; 20],
    pk_f: &[u8],
    pks: &[Vec<u8>],
    pk_a: Option<&[u8]>,
    t: &[u8],
    d: &[u8],
    tl: &Tail,
    e: &Entry,
    proof: &[u8],
    tries: Option<&Tries>,
) -> Result<()> {
    let (m, aud, r) = (e.m, e.aud, &e.r);
    distinct(
        &std::iter::once(pk_f)
            .chain(pks.iter().map(|k| &k[..]))
            .chain(pk_a)
            .collect::<Vec<_>>(),
    )?;
    let op_tag = if multi {
        OP_TAG_TRANSFER_MULTI
    } else if aud {
        Form::Transfer.op_tag()
    } else {
        Form::Transfer0.op_tag()
    };
    known(o, &hd, &op_tag, from, k, rec)?;
    let v_f = part(d, tl.r_len, VP)?;
    let mut stmt = if multi {
        let us = (0..e.g)
            .map(|g| part(r, 16 + PKP * g, PKP))
            .collect::<Result<Vec<_>>>()?
            .concat();
        let vs = (0..m)
            .map(|j| part(r, e.leg_at(j), VP))
            .collect::<Result<Vec<_>>>()?
            .concat();
        let v_as = if aud {
            Some(
                (0..m)
                    .map(|j| part(r, e.leg_at(j) + VP, VP))
                    .collect::<Result<Vec<_>>>()?
                    .concat(),
            )
        } else {
            None
        };
        let pks = pks.concat();
        Multi {
            header: hd,
            m,
            pk_f,
            pks: &pks,
            pk_a,
            t,
            us: &us,
            vs: &vs,
            v_f: &v_f,
            v_as: v_as.as_deref(),
        }
        .encode()
    } else {
        let (u, v_t) = (part(r, 16, PKP)?, part(r, 16 + PKP, VP)?);
        let v_a = if aud {
            Some(part(r, 16 + PKP + VP, VP)?)
        } else {
            None
        };
        let form = if aud { Form::Transfer } else { Form::Transfer0 };
        let pk_t = pks.first().ok_or(Error::Argument)?;
        Stmt::Debit(Debit {
            form,
            header: hd,
            pk_f,
            pk_t: Some(pk_t),
            pk_a,
            t,
            u: &u,
            v_t: Some(&v_t),
            v_f: &v_f,
            v_a: v_a.as_deref(),
            u_f: None,
        })
        .encode()
    }
    .map_err(|_| Error::Argument)?;
    if let Some(t) = tries {
        t.decide(&mut stmt)?;
    }
    verify_p(
        if multi {
            pqz_ffi::stmt::OP_TRANSFER_MULTI
        } else {
            Form::Transfer.op()
        },
        &stmt,
        proof,
    )
}

/// The header words the facade knows (§4.14.4 step 4): opTag, the build's id, the token's words, `fromUA`, `k`, the record's `p`
/// and `shieldIn`.
fn known(
    o: &Open,
    hd: &[Word; 20],
    op_tag: &Word,
    from: &Word,
    k: u64,
    rec: &Record,
) -> Result<()> {
    for (i, w) in [
        (H_OPTAG, *op_tag),
        (H_ID, o.id),
        (H_CHAIN_ID, u64_word(o.chain_id)),
        (H_TOKEN, addr(&o.token)),
        (H_REGISTRY, addr(&o.registry)),
        (H_FROM, *from),
        (H_SEND_COUNTER, u64_word(k)),
        (H_P, u64_word(rec.p)),
        (H_SHIELD_IN, u64_word(rec.shield_in)),
        (H_CHAIN_UID, o.chain_uid),
    ] {
        if hd.get(i) != Some(&w) {
            return Err(Error::Argument);
        }
    }
    Ok(())
}

/// `pqz_ffi::precompile` (the chain's own function, panics caught) over `op ‖ statement ‖ proof` answers `…01`;
/// `InternalFault` when it gives no verdict.
pub(super) fn verify_p(op: u8, stmt: &[u8], proof: &[u8]) -> Result<()> {
    #[cfg(feature = "vectors")]
    VERIFIES.with(|n| n.set(n.get() + 1));
    match pqz_ffi::precompile(&pqz_ffi::stmt::input(op, stmt, proof)) {
        Ok(pqz_ffi::VALID) => Ok(()),
        Err(pqz_ffi::Error::NodeFault) => Err(Error::InternalFault),
        _ => Err(Error::Argument),
    }
}

/// The first verification a call's header is built under. The call names the token's `pqzVerifyMode`: on a `PRECOMPILE` token
/// no fee is tried, on an `OFFCHAIN` one the verdict's hash decides.
fn call_verification(o: &Open, f: &CallFee) -> Result<Verification> {
    if o.offchain != matches!(f, CallFee::Offchain { .. }) {
        return Err(Error::Argument);
    }
    f.each().first().copied().ok_or(Error::Argument)
}

/// A NONE transfer's header (§4.14.4 step 4, op 1 and op 7): the call's words, the record's `p` and `shieldIn`, the debit's
/// `fromUA` and `k`, the token's words, the blob's `salt`, `toUA` or `recipientsHash`, `M` and `auditorOn`; the envelope
/// binding of the call's mode and `memoHash = keccak256(memo ‖ ownTag_s)`.
#[allow(clippy::too_many_arguments)]
fn transfer_header(
    o: &Open,
    rec: &Record,
    from: &Word,
    k: u64,
    multi: bool,
    call: &Call,
    tl: &Tail,
    e: &Entry,
) -> Result<[Word; 20]> {
    let (r, m, aud) = (&e.r, e.m, e.aud);
    let salt = r.get(..16).ok_or(Error::Argument)?;
    let memo = match (&call.sealed_memo, call.mode) {
        (Some(s), Mode::Hash) if s.len() + 16 == pqz_ffi::memo::memo_len(m) => [salt, s].concat(),
        (None, Mode::Bundle) => Vec::new(),
        _ => return Err(Error::Argument),
    };
    let v = call_verification(o, &call.verifier)?;
    let mut hd = header_of(
        o,
        rec,
        from,
        k,
        call.beneficiary_ua,
        fee_word(call.fee, v)?,
        call.valid_until_block,
        // the token's verification as the call names it (T21 L77, L83)
        bind_mode(&call.binding, call.mode, v),
    )
    .fill(if multi {
        Multi::header(&o.id, m, aud)
    } else {
        Debit::header(if aud { Form::Transfer } else { Form::Transfer0 }, &o.id)
    });
    let to = if multi {
        crate::keccak256(
            &(0..m)
                .map(|j| e.owner(j))
                .collect::<Result<Vec<_>>>()?
                .concat(),
        )
    } else {
        e.owner(0)?
    };
    *hd.get_mut(H_TO).ok_or(Error::Argument)? = to;
    hd.get_mut(H_SALT)
        .ok_or(Error::Argument)?
        .iter_mut()
        .skip(16)
        .zip(salt)
        .for_each(|(x, b)| *x = *b);
    *hd.get_mut(H_MEMO_HASH).ok_or(Error::Argument)? =
        crate::keccak256(&[&memo[..], &tl.own_tag[..]].concat());
    Ok(hd)
}

/// The header words a NONE debit's call and record give, before the form's.
#[allow(clippy::too_many_arguments)]
fn header_of(
    o: &Open,
    rec: &Record,
    from: &Word,
    k: u64,
    beneficiary_ua: Word,
    fee: u64,
    valid_until_block: u64,
    env: Word,
) -> Header {
    Header {
        chain_id: o.chain_id,
        token: o.token,
        registry: o.registry,
        from_ua: *from,
        beneficiary_ua,
        fee,
        send_counter: k,
        p: rec.p,
        valid_until_block,
        shield_in: rec.shield_in,
        chain_uid: o.chain_uid,
        envelope_binding: env,
    }
}

name_alone!(DebitForm);

/// A proof-path debit's form fields (§4.14.2: those of `proveTransfer`, `proveTransferMulti`, `proveBurn`, `proveRefresh`).
#[derive(Clone, PartialEq, Eq)]
pub(super) enum DebitForm {
    Transfer {
        to_ua: Word,
        pk_t: Vec<u8>,
        pk_a: Option<Vec<u8>>,
        amount: u64,
        mode: Mode,
    },
    Multi {
        legs: Vec<(Vec<u8>, Word, u64)>,
        pk_a: Option<Vec<u8>>,
        mode: Mode,
    },
    Burn {
        amount: u64,
        recipient: Word,
    },
    Refresh,
}

/// A proof-path debit's caller fields; `T`, `p`, `sendCounter` and the location come from the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DebitArgs {
    form: DebitForm,
    chain_id: u64,
    registry: [u8; 20],
    beneficiary_ua: Word,
    fee: u64,
    valid_until_block: u64,
    shield_in: u64,
    envelope_binding: Word,
}

/// The fields of `prove*Proven` (`cmd`), typed.
pub(super) fn debit_args(cmd: &str, f: &Fields<'_>) -> Result<DebitArgs> {
    let form = match cmd {
        "proveTransferProven" => DebitForm::Transfer {
            to_ua: f.word("toUA")?,
            pk_t: f.pk("pkT")?,
            pk_a: f.opt_pk("pkA")?,
            amount: f.u64("amount")?,
            mode: f.mode()?,
        },
        "proveTransferMultiProven" => DebitForm::Multi {
            legs: f.legs()?,
            pk_a: f.opt_pk("pkA")?,
            mode: f.mode()?,
        },
        "proveBurnProven" => DebitForm::Burn {
            amount: f.u64("amount")?,
            recipient: f.word("recipient")?,
        },
        "proveRefreshProven" => DebitForm::Refresh,
        _ => return Err(Error::Argument),
    };
    Ok(DebitArgs {
        form,
        chain_id: f.u64("chainId")?,
        registry: f.arr("registry")?,
        beneficiary_ua: f.opt_word("beneficiaryUA")?,
        fee: f.u64("fee")?,
        valid_until_block: f.u64("validUntilBlock")?,
        shield_in: f.u64("shieldIn")?,
        envelope_binding: f.word("envelopeBinding")?,
    })
}

impl PqzKey {
    /// `prove*Proven` (§4.14.2, T20d5, C-PP-3): the debit of path (A)'s builder over the session's `T` (every `need` index
    /// accepted, plus `Trivial(shieldIn)`), its `p`, `sendCounter` and location; the materialised `acc` cross-checked against
    /// the parts below `rolled` (without one, `rolled == p_last`); group 3g's rules and the distinct keys as path (A). Path (A)'s
    /// output with `ownTag`; the session closes.
    pub(super) fn proven_debit(&self, sid: &[u8; 16], a: &DebitArgs, d: &Draw) -> Result<Value> {
        let mut g = self.session()?;
        let out = {
            let s = g.as_ref().filter(|s| s.id == *sid).ok_or(Error::Argument)?;
            let o = &s.open;
            let multi = matches!(a.form, DebitForm::Multi { .. });
            if !o.need.keys().all(|i| s.accepted.contains(i))
                || o.op7 != multi
                || (a.chain_id, a.registry) != (o.chain_id, o.registry)
            {
                return Err(Error::Argument);
            }
            let cached = match &o.acc {
                Some(acc) => acc
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|c| c.iter().fold(0u64, |x, y| x << 8 | u64::from(*y)))
                    .eq(s.below.iter().copied()),
                None => o.rolled == o.p_last,
            };
            if !cached {
                return Err(Error::Argument);
            }
            let mut t = s.sum.clone();
            add_trivial_mod(&mut t, a.shield_in);
            let t: Vec<u8> = t.iter().flat_map(|x| x.to_be_bytes()).collect();
            let h = Header {
                chain_id: o.chain_id,
                token: o.token,
                registry: o.registry,
                from_ua: o.ua,
                beneficiary_ua: a.beneficiary_ua,
                fee: a.fee,
                send_counter: o.send_counter,
                p: o.p,
                valid_until_block: a.valid_until_block,
                shield_in: a.shield_in,
                chain_uid: o.chain_uid,
                envelope_binding: a.envelope_binding,
            };
            let id = &o.id;
            let v = match &a.form {
                // KV-8 / KV-9: a stale version only migrates to its own UA, the current one never pays itself
                DebitForm::Transfer {
                    to_ua,
                    pk_t,
                    pk_a,
                    amount,
                    mode,
                } => {
                    if o.stale != (*to_ua == o.ua) {
                        return Err(Error::Argument);
                    }
                    distinct(
                        &[Some(&self.pk[..]), Some(&pk_t[..]), pk_a.as_deref()]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>(),
                    )?;
                    self.with_sk(|seed32, sk| {
                        self.transfer(
                            seed32,
                            sk,
                            d,
                            id,
                            &h,
                            to_ua,
                            pk_t,
                            pk_a.as_deref(),
                            &t,
                            *amount,
                            &Memo::Mode(*mode),
                        )
                    })?
                }
                DebitForm::Multi { legs, pk_a, mode } => {
                    if o.stale {
                        return Err(Error::Argument);
                    }
                    let keys = std::iter::once(&self.pk[..])
                        .chain(legs.iter().map(|l| &l.0[..]))
                        .chain(pk_a.as_deref());
                    distinct(&keys.collect::<Vec<_>>())?;
                    self.with_sk(|seed32, sk| {
                        self.multi(
                            seed32,
                            sk,
                            d,
                            id,
                            &h,
                            legs,
                            pk_a.as_deref(),
                            &t,
                            *mode,
                            None,
                        )
                    })?
                }
                DebitForm::Burn { amount, recipient } => {
                    if o.stale {
                        return Err(Error::Argument); // KV-8: a stale version burns nothing (its refresh is `proveRefreshProven`)
                    }
                    let mut hd = h.fill(Debit::header(Form::Burn, id));
                    *hd.get_mut(H_AMOUNT).ok_or(Error::Argument)? = u64_word(*amount);
                    *hd.get_mut(H_RECIPIENT).ok_or(Error::Argument)? = *recipient;
                    self.with_sk(|seed32, sk| {
                        self.debit_own(
                            seed32,
                            sk,
                            d,
                            Form::Burn,
                            hd,
                            &t,
                            amount.checked_add(h.fee),
                            None,
                        )
                    })?
                }
                DebitForm::Refresh => self.with_sk(|seed32, sk| {
                    self.debit_own(
                        seed32,
                        sk,
                        d,
                        Form::Refresh,
                        h.fill(Debit::header(Form::Refresh, id)),
                        &t,
                        Some(h.fee),
                        None,
                    )
                })?,
            };
            with_p(v, &h)
        };
        *g = None;
        Ok(out)
    }
}

// ------------------------------------------------------------------------------------------------------------------------------
// The MPC quorum's check (no-oracle spec §4.14.8; T20d7, C-PP-6): keyless, no handle. A member runs it before any partial
// decryption: the quorum's own last debit and every credit since, each by its P, at the quorum's leg the member's own record
// of the quorum's key (its DKG record), never a source's.
// ------------------------------------------------------------------------------------------------------------------------------

/// The forms of the quorum's own last debit (§4.14.4's `form`, its `own` field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnForm {
    Transfer,
    Multi,
    Burn,
    Refresh,
    Unwrap,
}

/// A NONE burn, refresh or unwrap call (§4.14.4 step 4): `fee` without the verifier's part, `binding` 0 direct, else the relayed
/// envelope's; an unwrap's `underlying` and `minOut`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BurnCall {
    beneficiary_ua: Word,
    fee: u64,
    amount: u64,
    recipient: Word,
    valid_until_block: u64,
    binding: Word,
    unwrap: Option<([u8; 20], u64)>,
    verifier: CallFee,
}

/// The quorum's own last debit (`own`): `(fromUA, k)` is `(ua, lastDebit − 1)` and its record `lastRecord`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OwnDebit {
    form: OwnForm,
    sender_pending: Vec<(u64, Word)>,
    key_records: Vec<(Word, u64, Word)>,
    proof: Vec<u8>,
    header: Option<[Word; 20]>,
    call: Option<Call>,
    burn_call: Option<BurnCall>,
    /// The debit entry's auditor, as [`Credit`]'s.
    auditor: Option<Word>,
}

/// `checkProven`'s request: the account's words (no key word of the quorum), `pk`, `own`, the codes and the credits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Check {
    open: Open,
    pk: Vec<u8>,
    own: Option<OwnDebit>,
    codes: Codes,
    credits: Vec<Credit>,
}

/// `{index, word}` entries.
fn entries(l: &[Value]) -> Result<Vec<(u64, Word)>> {
    if l.len() > K_MAX {
        return Err(Error::Argument);
    }
    l.iter()
        .map(|e| {
            let e = Fields::new(e.as_object().ok_or(Error::Argument)?, &["index", "word"])?;
            Ok((e.u64("index")?, e.word("word")?))
        })
        .collect()
}

/// `{ua, version, word}` entries.
fn key_records(l: &[Value]) -> Result<Vec<(Word, u64, Word)>> {
    if l.len() > KEY_RECORDS_MAX {
        return Err(Error::Argument);
    }
    l.iter()
        .map(|e| {
            let e = Fields::new(
                e.as_object().ok_or(Error::Argument)?,
                &["ua", "version", "word"],
            )?;
            Ok((e.word("ua")?, e.u64("version")?, e.word("word")?))
        })
        .collect()
}

/// `own`'s fields: `{form, senderPending, keyRecords, proof, header | call}`.
fn own_debit(v: &Value) -> Result<OwnDebit> {
    let f = Fields::new(
        v.as_object().ok_or(Error::Argument)?,
        &[
            "form",
            "senderPending",
            "keyRecords",
            "proof",
            "header",
            "call",
            "auditor",
        ],
    )?;
    let form = match f.get("form")?.as_str() {
        Some("transfer") => OwnForm::Transfer,
        Some("transferMulti") => OwnForm::Multi,
        Some("burn") => OwnForm::Burn,
        Some("refresh") => OwnForm::Refresh,
        Some("unwrap") => OwnForm::Unwrap,
        _ => return Err(Error::Argument),
    };
    let header: Option<[Word; 20]> = f
        .has("header")
        .then(|| f.words("header")?.try_into().map_err(|_| Error::Argument))
        .transpose()?;
    let (call, burn_call) = match (f.has("call"), form) {
        (false, _) => (None, None),
        (true, OwnForm::Transfer | OwnForm::Multi) => (Some(call(f.get("call")?)?), None),
        (true, _) => (
            None,
            Some(burn_call(f.get("call")?, form == OwnForm::Unwrap)?),
        ),
    };
    if header.is_some() == f.has("call") {
        return Err(Error::Argument);
    }
    Ok(OwnDebit {
        form,
        sender_pending: entries(f.list("senderPending")?)?,
        key_records: key_records(f.list("keyRecords")?)?,
        proof: f.bytes("proof")?,
        header,
        call,
        burn_call,
        auditor: record_auditor(&f)?,
    })
}

/// A burn, refresh or unwrap call: `{beneficiaryUA?, fee, amount, recipient, validUntilBlock, binding, verificationMode}`, on
/// `OFFCHAIN` `verifierFees` and `statementHash`, an unwrap's `underlying` and `minOut` too.
fn burn_call(v: &Value, unwrap: bool) -> Result<BurnCall> {
    let mut list = vec![
        "beneficiaryUA",
        "fee",
        "amount",
        "recipient",
        "validUntilBlock",
        "binding",
        "verificationMode",
        "verifierFees",
        "statementHash",
    ];
    if unwrap {
        list.extend(["underlying", "minOut"]);
    }
    let c = Fields::new(v.as_object().ok_or(Error::Argument)?, &list)?;
    Ok(BurnCall {
        beneficiary_ua: c.opt_word("beneficiaryUA")?,
        fee: c.u64("fee")?,
        amount: c.u64("amount")?,
        recipient: c.word("recipient")?,
        valid_until_block: c.u64("validUntilBlock")?,
        binding: c.word("binding")?,
        unwrap: if unwrap {
            Some((c.arr("underlying")?, c.u64("minOut")?))
        } else {
            None
        },
        verifier: CallFee::of(&c)?,
    })
}

/// `checkProven`'s request, typed (no key word of the quorum: the allow-list has no `keyRecord`; `pk` the member's record).
pub(super) fn check_request(f: &Fields<'_>) -> Result<Check> {
    let mut blobs = Blobs::new(f)?;
    let open = open_words(f, &mut blobs)?;
    let pk = f.pk("pk")?;
    let own = match (open.own.is_some(), f.has("own")) {
        (true, true) => Some(own_debit(f.get("own")?)?),
        (false, false) => None,
        _ => return Err(Error::Argument),
    };
    let (codes, credits) = credits(f)?;
    Ok(Check {
        open,
        pk,
        own,
        codes,
        credits,
    })
}

/// `checkProven` (§4.14.8): every part by its P with the member's `pk` at the quorum's leg and as its own debit's `pk_f`; any
/// failure, a key word of the quorum at the version checked among the `keyRecords`, or a credit outside the window or given twice
/// is `Argument` (no parts). `{parts, sum}`: the parts' indexes and kinds and the stored form of their sum mod `q`, which the
/// member's MPC step (later) opens; TRIVIAL entries are public amounts and not in it. It decrypts nothing and uses no key.
pub(super) fn check(c: &Check) -> Result<Value> {
    let o = &c.open;
    let mut blobs = Blobs(
        c.codes
            .iter()
            .map(|(a, d)| (*a, d.clone(), false))
            .collect(),
    );
    // Fable P1-1: the source names no key the check certifies against
    let ours = |k: &[(Word, u64, Word)]| k.iter().any(|(u, v, _)| *u == o.ua && *v == o.v);
    if c.own.as_ref().is_some_and(|w| ours(&w.key_records))
        || c.credits
            .iter()
            .any(|x| x.key_records.as_deref().is_some_and(ours))
    {
        return Err(Error::Argument);
    }
    let mut sum = vec![0u64; CT_BYTES / 8];
    let mut parts = Vec::new();
    if let (Some(w), Some((k, _, ct)), Some(rec)) = (&c.own, &o.own, &o.last) {
        own_proven(&c.pk, o, rec, *k, w, &mut blobs)?;
        add_mod(&mut sum, ct);
        parts.push(json!({"index": null, "kind": Kind::Own.name()}));
    }
    let mut seen = BTreeSet::new();
    for x in &c.credits {
        let slot = o
            .need
            .get(&x.index)
            .filter(|_| seen.insert(x.index))
            .ok_or(Error::Argument)?;
        let rec = record(&x.record.0, &x.record.1, x.k)?;
        let ct = by_proof(&c.pk, o, &rec, x, slot, &mut blobs)?.ok_or(Error::Argument)?;
        add_mod(&mut sum, &ct);
        let kind = if x.from_ua == o.ua && rec.key_version < o.v {
            Kind::Migration
        } else {
            Kind::Credit
        };
        parts.push(json!({"index": x.index, "kind": kind.name()}));
    }
    let lanes: Vec<u8> = sum.iter().flat_map(|x| x.to_be_bytes()).collect();
    let packed = crate::facade::pqz_pack::pack(&lanes).ok_or(Error::Argument)?;
    Ok(json!({"parts": parts, "sum": to_hex(&packed)}))
}

/// The quorum's own last debit `(ua, k)` by its P (§4.14.8): its statement rebuilt as §4.14.4 with `pk_f` the member's `pk`,
/// `T` by §2.3; no tag (no seed). A transfer's keys from `keyRecords` by the tail's `kv`; a burn, refresh or unwrap has none.
fn own_proven(
    pk: &[u8],
    o: &Open,
    rec: &Record,
    k: u64,
    w: &OwnDebit,
    blobs: &mut Blobs,
) -> Result<()> {
    if (rec.proof_store == 1) != w.header.is_some() {
        return Err(Error::Argument);
    }
    let d = blobs.data(&o.acc_blob)?.to_vec();
    let t = t_k(rec, &w.sender_pending, blobs)?;
    match w.form {
        OwnForm::Transfer | OwnForm::Multi => {
            let multi = w.form == OwnForm::Multi;
            let (tl, e) = shape(&d)?;
            if !multi && e.m != 1 {
                return Err(Error::Argument);
            }
            let pks = (0..e.m)
                .map(|j| {
                    key_of(
                        &w.key_records,
                        blobs,
                        &e.owner(j)?,
                        *tl.kv.get(j).ok_or(Error::Argument)?,
                        o.offchain,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let a = w.auditor.unwrap_or(o.auditor_ua);
            let pk_a = if e.aud {
                Some(key_of(
                    &w.key_records,
                    blobs,
                    &a,
                    *tl.kv.get(e.m).ok_or(Error::Argument)?,
                    o.offchain,
                )?)
            } else {
                None
            };
            let (hd, tries) = match (&w.header, &w.call) {
                (Some(h), _) => (*h, None),
                (None, Some(call)) => (
                    transfer_header(o, rec, &o.ua, k, multi, call, &tl, &e)?,
                    call.tries()?,
                ),
                _ => return Err(Error::Argument),
            };
            transfer_proven(
                o,
                rec,
                &o.ua,
                k,
                multi,
                hd,
                pk,
                &pks,
                pk_a.as_deref(),
                &t,
                &d,
                &tl,
                &e,
                &w.proof,
                tries.as_ref(),
            )
        }
        OwnForm::Burn | OwnForm::Refresh | OwnForm::Unwrap => {
            let tl = tail(&d)?;
            if tl.r_len != PKP || !tl.kv.is_empty() {
                return Err(Error::Argument);
            }
            let form = if w.form == OwnForm::Refresh {
                Form::Refresh
            } else {
                Form::Burn
            };
            let (hd, tries) = match (&w.header, &w.burn_call) {
                (Some(h), _) => (*h, None),
                (None, Some(bc)) => {
                    let hd = burn_header(o, rec, k, w.form, bc, &tl)?;
                    // the binding word of an op 2 names no fee: a try sets the fee word alone
                    let env = *hd.get(H_ENVELOPE).ok_or(Error::Argument)?;
                    let tries =
                        Tries::of(&bc.verifier, |v| Ok((u64_word(fee_word(bc.fee, v)?), env)))?;
                    (hd, tries)
                }
                _ => return Err(Error::Argument),
            };
            known(o, &hd, &form.op_tag(), &o.ua, k, rec)?;
            let (u, v_f) = (part(&d, 0, PKP)?, part(&d, PKP, VP)?);
            let mut stmt = Stmt::Debit(Debit {
                form,
                header: hd,
                pk_f: pk,
                pk_t: None,
                pk_a: None,
                t: &t,
                u: &u,
                v_t: None,
                v_f: &v_f,
                v_a: None,
                u_f: None,
            })
            .encode()
            .map_err(|_| Error::Argument)?;
            if let Some(t) = &tries {
                t.decide(&mut stmt)?;
            }
            verify_p(form.op(), &stmt, &w.proof)
        }
    }
}

/// A NONE burn, refresh or unwrap header (§4.14.4 step 4, `PqzCore.prepareBurn`, `WrappedPqzToken._envUnwrap`): opTag REFRESH
/// when `amount = 0`, else BURN (a refresh's amount is 0, a burn's and an unwrap's not); `envelopeBinding` the call's `binding`
/// (burn, refresh) or `unwrapBinding(underlying, minOut)`, relayed `keccak256(abi.encode(binding, unwrapBinding))`; `memoHash
/// = keccak256(ownTag)`.
fn burn_header(
    o: &Open,
    rec: &Record,
    k: u64,
    form: OwnForm,
    bc: &BurnCall,
    tl: &Tail,
) -> Result<[Word; 20]> {
    let env = match (form, &bc.unwrap) {
        (OwnForm::Unwrap, Some((underlying, min_out))) => {
            super::unwrap_envelope(&bc.binding, underlying, *min_out)
        }
        (OwnForm::Burn | OwnForm::Refresh, None) => bc.binding,
        _ => return Err(Error::Argument),
    };
    if (form == OwnForm::Refresh) != (bc.amount == 0) {
        return Err(Error::Argument);
    }
    let f = if bc.amount == 0 {
        Form::Refresh
    } else {
        Form::Burn
    };
    let mut hd = header_of(
        o,
        rec,
        &o.ua,
        k,
        bc.beneficiary_ua,
        fee_word(bc.fee, call_verification(o, &bc.verifier)?)?,
        bc.valid_until_block,
        env,
    )
    .fill(Debit::header(f, &o.id));
    *hd.get_mut(H_AMOUNT).ok_or(Error::Argument)? = u64_word(bc.amount);
    *hd.get_mut(H_RECIPIENT).ok_or(Error::Argument)? = bc.recipient;
    *hd.get_mut(H_MEMO_HASH).ok_or(Error::Argument)? = crate::keccak256(&tl.own_tag);
    Ok(hd)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use pqz_ffi::stmt as st;

    /// The forge rows of this build's set (`PqzStateVectors.t.sol`), if the set has them.
    fn rows() -> Option<Value> {
        let file = match st::SET {
            "n2304-kmax4096" => "n2304-kmax4096/state.json",
            "n2048-kmax1024" => "state.json",
            _ => return None,
        };
        let path = format!(
            "{}/../../smartcontracts/vectors/pqz/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        Some(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap())
    }
    fn h(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }
    fn w(v: &Value) -> Word {
        h(v).try_into().unwrap()
    }
    fn n(v: &Value) -> u64 {
        v.as_u64().unwrap_or(0)
    }

    /// `ua-mtx-merge` T62a (owner ruling 3 of T20d; Fable P3-5): `state.json` `noneHeaders` at the build's set, every NONE
    /// debit form direct and relayed. Each row's header rebuilt by path (B)'s own call shapes from the row's named fields
    /// (`transfer_header` for op 1 and op 7 over a blob holding the row's salt and legs, `burn_header` for burn, refresh and
    /// unwrap), the transfer's `binding` `PqzCore._bindMode` of its `envelopeBinding`; the `fee` word as the reader gives it
    /// (`pqz-read` `call_fee`: the token's `confidentialFee` with a beneficiary, plus `M · decoyFee`). Until this sync path (B)'s
    /// NONE shapes were checked against the `pqz_chain` model only.
    #[test]
    fn none_headers_are_the_contracts() {
        let Some(s) = rows() else { return };
        let rows = s["noneHeaders"].as_array().unwrap();
        let vf = vf_binding();
        let mut offchain = 0;
        let mut seen = BTreeSet::new();
        for r in rows {
            let name = r["name"].as_str().unwrap();
            let form = r["form"].as_str().unwrap();
            let o = Open {
                offchain: false,
                id: w(&r["psid"]),
                chain_id: n(&r["chainId"]),
                registry: h(&r["registry"]).try_into().unwrap(),
                chain_uid: w(&r["chainUid"]),
                token: h(&r["token"]).try_into().unwrap(),
                ua: w(&r["fromUA"]),
                v: 0,
                auditor_ua: [0; 32],
                p: 0,
                p_last: 0,
                rolled: 0,
                count: 0,
                send_counter: 0,
                stale: false,
                op7: false,
                acc_blob: [0; 20],
                last: None,
                own: None,
                trivial: vec![],
                need: BTreeMap::new(),
                acc: None,
            };
            let rec = Record {
                prev_blob: [0; 20],
                p: n(&r["p"]),
                delta_p: 0,
                proof_store: 0,
                shield_in: n(&r["shieldIn"]),
                key_version: 0,
                prev_counter: 0,
                has_prev: false,
            };
            let tl = Tail {
                r_len: 0,
                own_tag: w(&r["ownTag"]),
                kv: vec![],
                origin: None,
            };
            let k = n(&r["sendCounter"]);
            let fee = |m: u64| {
                (if w(&r["beneficiaryUA"]) == [0; 32] {
                    0
                } else {
                    n(&r["confidentialFee"])
                }) + m * n(&r["decoyFee"])
            };
            let got = match form {
                "op1" | "op7" => {
                    let legs: Vec<Word> = match form {
                        "op7" => r["legs"].as_array().unwrap().iter().map(w).collect(),
                        _ => vec![w(&r["toUA"])],
                    };
                    let (m, aud) = (legs.len(), r["auditorOn"].as_bool().unwrap());
                    let g = m.div_ceil(legs_per_group(aud));
                    let mut e = Entry {
                        r: vec![0; 16 + PKP * g + (32 + VP * (1 + aud as usize)) * m],
                        g,
                        m,
                        aud,
                        entry_ref: [0; 32],
                        epoch: None,
                        kv_a: None,
                    };
                    e.r[..16].copy_from_slice(&h(&r["salt"]));
                    for (j, ua) in legs.iter().enumerate() {
                        let end = e.leg_at(j + 1);
                        e.r[end - 32..end].copy_from_slice(ua);
                    }
                    let mode = if n(&r["transferMode"]) == 0 {
                        Mode::Hash
                    } else {
                        Mode::Bundle
                    };
                    let call = Call {
                        beneficiary_ua: w(&r["beneficiaryUA"]),
                        fee: fee(m as u64),
                        valid_until_block: n(&r["validUntilBlock"]),
                        mode,
                        sealed_memo: (mode == Mode::Hash).then(|| h(&r["sealedMemo"])),
                        binding: w(&r["envelopeBinding"]),
                        verifier: CallFee::Precompile,
                    };
                    assert_eq!(
                        bind_mode(&call.binding, mode, Verification::Precompile),
                        w(&r["binding"]),
                        "{name}: the binding"
                    );
                    // T21 L83: the same direct debit on an `OFFCHAIN` token at each forge-written verifier fee: the header is
                    // this row's with the fee word raised by `vf` and word 17 the contract's direct word 544 of (mode, `vf`)
                    for b in vf.iter().filter(|b| {
                        r["path"] != "relayed"
                            && b["pqzVerifyMode"] == "OFFCHAIN"
                            && n(&b["modeByte"]) == n(&r["transferMode"])
                    }) {
                        let fee_vf = n(&b["verifierFee"]);
                        let off = Call {
                            verifier: CallFee::Offchain {
                                verifier_fees: vec![fee_vf],
                                statement_hash: [0; 32],
                            },
                            ..call.clone()
                        };
                        let o = Open {
                            offchain: true,
                            ..o.clone()
                        };
                        let mut want = h(&r["header"]);
                        want[32 * H_FEE..32 * H_FEE + 32]
                            .copy_from_slice(&u64_word(call.fee + fee_vf));
                        want[32 * H_ENVELOPE..32 * H_ENVELOPE + 32].copy_from_slice(&w(&b[if form
                            == "op7"
                        {
                            "op7Word544"
                        } else {
                            "op1Word544"
                        }]));
                        let got = transfer_header(
                            &o,
                            &rec,
                            &w(&r["fromUA"]),
                            k,
                            form == "op7",
                            &off,
                            &tl,
                            &e,
                        )
                        .unwrap();
                        assert_eq!(got.concat(), want, "{name}: OFFCHAIN vf {fee_vf}");
                        offchain += 1;
                    }
                    transfer_header(&o, &rec, &w(&r["fromUA"]), k, form == "op7", &call, &tl, &e)
                        .unwrap()
                }
                _ => {
                    let f = match form {
                        "burn" => OwnForm::Burn,
                        "refresh" => OwnForm::Refresh,
                        "unwrap" => OwnForm::Unwrap,
                        _ => panic!("{name}: form {form}"),
                    };
                    let bc = BurnCall {
                        beneficiary_ua: w(&r["beneficiaryUA"]),
                        fee: fee(0),
                        amount: n(&r["amount"]),
                        recipient: w(&r["recipient"]),
                        valid_until_block: n(&r["validUntilBlock"]),
                        binding: w(&r["envelopeBinding"]),
                        unwrap: (f == OwnForm::Unwrap)
                            .then(|| (h(&r["underlying"]).try_into().unwrap(), n(&r["minOut"]))),
                        verifier: CallFee::Precompile,
                    };
                    // one change from the row: a refresh moves no amount, a burn or an unwrap one
                    let wrong = BurnCall {
                        amount: if f == OwnForm::Refresh { 1 } else { 0 },
                        ..bc.clone()
                    };
                    assert_eq!(
                        burn_header(&o, &rec, k, f, &wrong, &tl),
                        Err(Error::Argument),
                        "{name}: the amount of its form"
                    );
                    burn_header(&o, &rec, k, f, &bc, &tl).unwrap()
                }
            };
            assert_eq!(got.concat(), h(&r["header"]), "{name}");
            seen.insert((form.to_string(), r["path"].as_str().unwrap().to_string()));
        }
        assert_eq!(seen.len(), 10, "every form, direct and relayed: {seen:?}");
        if !vf.is_empty() {
            assert_eq!(
                offchain, 8,
                "op 1 and op 7 direct at OFFCHAIN vf 0, 1, 7, 10"
            );
        }
    }

    /// The forge `binding` rows of `verifier_fee.json` (`PqzVerifierFeeVectors.t.sol`), at the one set that has the file.
    fn vf_binding() -> Vec<Value> {
        if st::SET != "n2304-kmax4096" {
            return vec![];
        }
        let path = format!(
            "{}/../../smartcontracts/vectors/pqz/n2304-kmax4096/verifier_fee.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        v["binding"].as_array().unwrap().clone()
    }

    /// T21 L83: the call names the token's verification, never a default: `verificationMode` missing or of another spelling,
    /// `verifierFees` or `statementHash` missing, or either on `PRECOMPILE`: `Argument`. Controls: both modes parse.
    #[test]
    fn call_names_its_verification() {
        let base = json!({"fee": 7, "validUntilBlock": 9, "mode": "BUNDLE", "binding": format!("0x{}", "00".repeat(32))});
        let hash = json!(format!("0x{}", "11".repeat(32)));
        let with = |m: Value, f: Value, h: &Value| {
            let mut c = base.clone();
            for (k, v) in [
                ("verificationMode", m),
                ("verifierFees", f),
                ("statementHash", h.clone()),
            ] {
                if !v.is_null() {
                    c[k] = v;
                }
            }
            call(&c).map(|c| c.verifier)
        };
        let (no, off) = (Value::Null, json!("OFFCHAIN"));
        assert_eq!(
            with(json!("PRECOMPILE"), no.clone(), &no),
            Ok(CallFee::Precompile)
        );
        assert_eq!(
            with(off.clone(), json!([7, 0]), &hash),
            Ok(CallFee::Offchain {
                verifier_fees: vec![7, 0],
                statement_hash: [0x11; 32]
            })
        );
        for (what, r) in [
            ("no mode", with(no.clone(), json!([0]), &hash)),
            ("no fees", with(off.clone(), no.clone(), &hash)),
            ("an empty list", with(off.clone(), json!([]), &hash)),
            ("one fee, not a list", with(off.clone(), json!(7), &hash)),
            ("no statement hash", with(off.clone(), json!([7]), &no)),
            ("neither on OFFCHAIN", with(off, no.clone(), &no)),
            (
                "another spelling",
                with(json!("offchain"), json!([7]), &hash),
            ),
            ("a number", with(json!(1), json!([7]), &hash)),
            (
                "a fee on PRECOMPILE",
                with(json!("PRECOMPILE"), json!([1]), &no),
            ),
            (
                "a hash on PRECOMPILE",
                with(json!("PRECOMPILE"), no.clone(), &hash),
            ),
            (
                "both on PRECOMPILE",
                with(json!("PRECOMPILE"), json!([7, 0]), &hash),
            ),
        ] {
            assert_eq!(r, Err(Error::Argument), "{what}");
        }
    }
}
