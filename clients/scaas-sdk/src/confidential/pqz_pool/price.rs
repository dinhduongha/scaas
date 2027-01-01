// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a hidden deposit, a withdraw and a ragequit cost to finish, decided before their first transaction (spec §10, PQP-0098):
//! every transaction still to come is priced at its relation's longest proof and at the dearest verdict the token's verifier may
//! give, against the chain's cap on regular gas and its block limit, and only signers this configuration can reach are counted. The
//! figures are the chain's rows ([`super::gas`]); pure functions, the reads are the caller's. UNAUDITED.
use super::gas::{Entry, Modes, Tables};
use crate::op::gas;
use crate::SdkError;
use std::cell::Cell;
use std::collections::BTreeMap;

/// VS-0034: the longest result a signer returns.
pub(crate) const RESULT_MAX: usize = 65_536;
/// VS-0005: the least `sig_max` a signer sets, the one taken where the configuration names none.
pub(crate) const SIG_MAX_FLOOR: usize = 7_856;
/// The longest `webauthn-p256` assertion whose result fits [`RESULT_MAX`], as an `msig` member's part and as a single key's verdict.
const WEBAUTHN_PART: usize = 64_512;
const WEBAUTHN_VERDICT: usize = 64_416;
const WEBAUTHN: u16 = 0x0100;
/// An `msig` has at most 16 slots (CTR-UA-0044).
const SLOTS: usize = 16;

/// The set's `max_len_exact` per relation, flags and matrix, which `pqz-core` writes beside its vectors.
const MAX_PROOF: &str = if cfg!(feature = "pqz-set-n2048-kmax1024") {
    include_str!("../../../../../smartcontracts/vectors/pqz-pool/n2048-kmax1024/max-proof-len.json")
} else if cfg!(feature = "pqz-set-n2560-kmax16384") {
    include_str!(
        "../../../../../smartcontracts/vectors/pqz-pool/n2560-kmax16384/max-proof-len.json"
    )
} else if cfg!(feature = "pqz-set-n2816-kmax65536") {
    // no pool at this set
    r#"{"rows": []}"#
} else {
    include_str!("../../../../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/max-proof-len.json")
};

/// The longest proof the verifier takes for `e` under `m`; `None`: an entry without a pool proof, or a set without a pool.
pub(crate) fn max_proof(e: Entry, m: &Modes) -> Option<usize> {
    let n = u8::from;
    // no row of a relation with a second auditor's copy there: the longest proof the verifier takes of any. A step A is its twin's
    let copied = matches!(
        e,
        Entry::WithdrawHidden { .. } | Entry::StepB | Entry::PayWithTax
    );
    if m.second && copied {
        return Some(scaas_ua::facade::pqz::lengths::MAX_PROOF_PQZL);
    }
    // the flags a relation has; the others are 0 in its rows
    let (relation, [a, c, l, u]) = match e {
        Entry::DepositComplete => ("NOTE-IN", [0, n(m.creator), 0, 0]),
        Entry::Withdraw { .. } => ("WITHDRAW", [n(m.association), n(m.creator), n(m.link), 0]),
        Entry::StepA { .. } => (
            "WITHDRAW-COMMIT",
            [n(m.association), n(m.creator), n(m.link), 0],
        ),
        Entry::WithdrawHidden { .. } => ("WITHDRAW-HIDDEN", [0, n(m.creator), 0, n(m.audited)]),
        Entry::StepB => ("NOTE-OUT", [0, 0, 0, n(m.audited)]),
        // its longest form: a hidden fee in randomness of its own
        Entry::PayWithTax => ("NOTE-OUT-TAX-FEE2", [0, 0, 0, n(m.audited)]),
        Entry::Link => ("LINK", [0; 4]),
        Entry::Ragequit { hidden: false } => ("RAGEQUIT-PUB", [0, n(m.creator), 0, 0]),
        Entry::Ragequit { hidden: true } => ("RAGEQUIT-HID", [0, n(m.creator), 0, n(m.audited)]),
        _ => return None,
    };
    let table: serde_json::Value = serde_json::from_str(MAX_PROOF).ok()?;
    let flags = format!("A{a}C{c}L{l}U{u}");
    let matrix = if m.poseidon2 { "p2" } else { "mds" };
    let row = table.get("rows")?.as_array()?.iter().find(|r| {
        let is = |k: &str, v: &str| r.get(k).and_then(serde_json::Value::as_str) == Some(v);
        is("relation", relation) && is("flags", &flags) && is("matrix", matrix)
    })?;
    row.get("maxProofLen")?.as_u64()?.try_into().ok()
}

/// A signature's longest length for a verifier's or a member's kind, and whether every signature of the kind has it; `None`: a kind
/// no verdict takes (CTR-PQZ-0028).
pub(super) fn signature_len(kind: u16, member: bool) -> Option<(usize, bool)> {
    Some(match kind {
        // an EOA: a native id's kind in a structure is 0x0001, a record's absence 0
        0 | 0x0001 | 0x0108 => (65, true),
        0x0101 => (64, true),
        WEBAUTHN => (
            if member {
                WEBAUTHN_PART
            } else {
                WEBAUTHN_VERDICT
            },
            false,
        ),
        0x0130 => (2_420, true),
        0x0131 => (3_309, true),
        0x0132 => (666, true),
        0x0133 => (SIG_MAX_FLOOR, true),
        0x0134 => (4_627, true),
        0x0135 => (1_280, true),
        _ => return None,
    })
}

/// A single key's `keyData` in its verdict: `x ‖ y ‖ rpIdHash`, `x ‖ y`, or none for a stored or a native key.
pub(super) fn key_data_len(kind: u16) -> usize {
    match kind {
        WEBAUTHN => 96,
        0x0101 | 0x0108 => 64,
        _ => 0,
    }
}

/// What a `MemberSig` takes of an `msig`'s calldata beside its signature's own bytes.
pub(super) const MEMBER_WORDS: usize = 192;

pub(super) fn pad32(n: usize) -> usize {
    n.next_multiple_of(32)
}

/// A signer of the token's verifier: the verifier itself, or an enabled and accepted slot of its `msig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Signer {
    /// its slot; 0 for a single key
    pub index: u16,
    pub ua: [u8; 32],
    pub kind: u16,
    pub weight: u64,
}

/// The token's verifier as the chain gives it at one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verifier {
    Single(Signer),
    /// `slots`: the enabled and accepted ones, by index
    Msig {
        version: u64,
        threshold: u64,
        slots: Vec<Signer>,
    },
}

impl Verifier {
    /// The weight a list of [`Verifier::signers`] must reach; a single key's is its own.
    pub(crate) fn threshold(&self) -> u64 {
        match self {
            Verifier::Single(s) => s.weight,
            Verifier::Msig { threshold, .. } => *threshold,
        }
    }

    /// Whether the signers [`counted`] reach the threshold: some list of them is one the token accepts.
    pub(crate) fn reached(&self, reach: &[Reach], a: &Asked) -> bool {
        let member = matches!(self, Verifier::Msig { .. });
        let it = self.signers().iter();
        let it = it.filter(|s| counted(s, member, reach, a).is_some());
        let weight = it.fold(0u64, |w, s| w.saturating_add(s.weight));
        weight > 0 && weight >= self.threshold()
    }

    pub(crate) fn signers(&self) -> &[Signer] {
        match self {
            Verifier::Single(s) => std::slice::from_ref(s),
            Verifier::Msig { slots, .. } => slots,
        }
    }
}

/// What this configuration knows of a signer (PQP-0098).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reach {
    pub ua: [u8; 32],
    /// an endpoint or a store of it is configured
    pub path: bool,
    pub sig_max: usize,
    pub request_max_secs: u64,
    pub valid_max_secs: u64,
}

/// VS-0007's encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Encoding {
    Json,
    Abi,
}

/// The values of a request its result repeats, and what its authentication carries.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Asked<'a> {
    pub chain_id: u64,
    pub epoch: u64,
    pub valid_until: u64,
    /// the length of every leaf signature of the request's authentication
    pub auth: &'a [usize],
    /// `Limits::verdict_margin_secs`
    pub margin: u64,
}

/// The bytes of a signer's result (VS-0010's fixed JSON form, VS-0007's ABI form) at a signature of `sig` bytes.
pub(crate) fn result_len(
    member: Option<u16>,
    sig: usize,
    key: usize,
    a: &Asked,
    e: Encoding,
) -> usize {
    if e == Encoding::Abi {
        return ABI_RESULT + pad32(key) + pad32(sig);
    }
    let w = "0".repeat(64);
    let zero = "0".repeat(40);
    let outcome = if member.is_some() { "part" } else { "verdict" };
    let head = format!(
        r#"{{"v": 1, "requestId": "0x{w}", "writer": "0x{w}", "outcome": "{outcome}", "pqzVerdict": {{"token": "0x{zero}", "chainId": {}, "proofSystemId": "0x{w}", "statementHash": "0x{w}", "proofHash": "0x{w}", "pqzVerifierEpoch": {}, "validUntil": "{}"}}, "#,
        a.chain_id, a.epoch, a.valid_until
    );
    let tail = match member {
        Some(i) => format!(r#""part": {{"index": {i}, "members": [], "sig": "0x"}}}}"#),
        None => r#""pqzVerdictSig": {"keyData": "0x", "signature": "0x", "members": []}}"#.into(),
    };
    head.len() + tail.len() + 2 * (key + sig)
}
/// `abi.encode(PqzVerifyResultWire)` with every `bytes` empty.
const ABI_RESULT: usize = 32 * 32;

/// PQP-0098: the encoding `s` is asked in, or `None` where it is not counted: (a) no path, (b) its result over [`RESULT_MAX`] in both
/// encodings, (c) a leaf signature of the request over its `sig_max`, (d) caps that leave no time to ask at some second of a minute.
pub(crate) fn counted(s: &Signer, member: bool, reach: &[Reach], a: &Asked) -> Option<Encoding> {
    let r = reach.iter().find(|r| r.ua == s.ua && r.path)?;
    let (sig, _) = signature_len(s.kind, member)?;
    let key = if member { 0 } else { key_data_len(s.kind) };
    let index = member.then_some(s.index);
    let fits = |e: &Encoding| result_len(index, sig, key, a, *e) <= RESULT_MAX;
    // 60 s of use and up to 59 s to the next multiple of 60 (PQP-0105)
    let timed = r.valid_max_secs >= a.margin.saturating_add(120) && r.request_max_secs >= 120;
    if a.auth.iter().any(|n| *n > r.sig_max) || !timed {
        return None;
    }
    [Encoding::Json, Encoding::Abi].into_iter().find(fits)
}

/// The chain's figures a transaction is priced by, and its two limits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Chain {
    pub intrinsic: u64,
    /// a calldata byte at the floor (EIP-7976) and on the standard side
    pub floor_byte: u64,
    pub standard_byte: u64,
    /// the state gas of a new storage slot
    pub slot: u64,
    /// the regular cap (`op::quote::regular_cap`); `None`: the chain names none
    pub cap: Option<u64>,
    /// the total cap: the block gas limit, or a lower `Limits::max_gas`
    pub block: u64,
}

impl Chain {
    /// `None`: a table without the transaction's rows.
    pub(crate) fn of(t: &Tables, cap: Option<u64>, block: u64) -> Option<Self> {
        let tx = gas::tx_gas(t.rows, t.opt_in, t.tables)?;
        let slot = gas::tx_slot(t.rows, t.opt_in, t.tables)?;
        Some(Chain {
            intrinsic: tx.intrinsic,
            floor_byte: tx.per_byte,
            standard_byte: tx.standard_byte,
            slot,
            cap,
            block,
        })
    }

    /// Whether a transaction whose floor is `floor`, its standard side `standard` and its state gas `state` is one the chain takes
    /// (EIP-7976, EIP-7825, EIP-8037).
    fn takes(&self, (floor, standard): (u64, u64), state: u64) -> bool {
        let regular = floor.max(standard);
        self.cap.is_none_or(|c| regular <= c) && regular.saturating_add(state) <= self.block
    }
}

/// A transaction with its longest proof and without the verdict's signatures: the bytes of its calldata, its execution's regular and
/// state gas, the new slots its landing may create beyond them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tx {
    pub bytes: u64,
    pub regular: u64,
    pub state: u64,
    pub slots: u64,
}

impl Tx {
    /// `(floor, standard)` with `(bytes, verify)` of a list's signatures.
    fn sides(&self, c: &Chain, (bytes, verify): (u64, u64)) -> (u64, u64) {
        let n = self.bytes.saturating_add(bytes);
        let side = |byte: u64| c.intrinsic.saturating_add(n.saturating_mul(byte));
        let standard = side(c.standard_byte);
        (
            side(c.floor_byte),
            standard.saturating_add(self.regular).saturating_add(verify),
        )
    }

    fn state(&self, c: &Chain) -> u64 {
        self.state.saturating_add(self.slots.saturating_mul(c.slot))
    }

    /// The regular and the whole gas of it, with the dearest verdict where it carries one.
    pub(crate) fn gas(&self, c: &Chain, worst: Option<&Worst>) -> (u64, u64) {
        let own = || self.sides(c, (0, 0));
        let (floor, standard) = worst.map_or_else(own, |w| (w.floor, w.standard));
        let regular = floor.max(standard);
        (regular, regular.saturating_add(self.state(c)))
    }

    /// Whether the chain takes it as it is, no verdict in it.
    pub(crate) fn fits(&self, c: &Chain) -> bool {
        c.takes(self.sides(c, (0, 0)), self.state(c))
    }
}

/// Which transaction of the pool comes later, for the slots it may create wherever it lands (contract spec §10, "Fresh slots at landing"
/// and "Admission counts what the known state allows").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Later {
    /// step 2. `terminal`: step 1 takes the last reservation, none outstanding; `excluded`: the pending deposit is excluded already;
    /// `rooted`: the association root's words stay written through the landing
    Complete {
        assoc_step: u8,
        terminal: bool,
        excluded: bool,
        rooted: bool,
    },
    /// step B. `auditor`: it writes `entryAuditorMeta`, for a payout with the auditor's copy on a token created with bit 32, whatever
    /// the epoch step A records (ABS-0008)
    StepB { fee: bool, auditor: bool },
    /// the link; `after_step_a`, else after a public withdraw
    Link {
        after_step_a: bool,
        fee: bool,
        link_fee: bool,
    },
    /// a ragequit, priced before it is sent: other entries can still land ahead of it
    Ragequit { hidden: bool },
}

// ponytail: a row's measured run was its tree's first and created some of these slots itself, so they count twice (step 2: at most
// three); a row at a steady index takes that out.
pub(crate) fn fresh_slots(l: Later) -> u64 {
    match l {
        Later::Complete {
            assoc_step,
            terminal,
            excluded,
            rooted,
        } => {
            let frontier = if terminal { 0 } else { 2 };
            let association = match (assoc_step, excluded) {
                // the stored path (33 nodes of two words) and the ring
                (2, false) => 2 + if rooted { 64 } else { 66 },
                _ => 0,
            };
            // and the completion log
            frontier + association + 1
        }
        // the spend log and the recipient's queue header; a fee's recipient and the pool account's balance
        Later::StepB { fee, auditor } => 2 + 2 * u64::from(fee) + u64::from(auditor),
        Later::Link {
            after_step_a,
            fee,
            link_fee,
        } => {
            let paid = u64::from(fee) + u64::from(link_fee) + u64::from(!after_step_a);
            1 + paid + u64::from(paid > 0)
        }
        // the spend log, with the depositor's queue header or its public balance and the pool account's
        Later::Ragequit { hidden } => {
            if hidden {
                2
            } else {
                3
            }
        }
    }
}

/// A member with what its signature adds to a transaction's calldata: the bytes of its `MemberSig`. Its check is priced with its list's.
#[derive(Clone, Copy, Debug)]
pub(super) struct Cost {
    pub(super) index: u16,
    kind: u16,
    weight: u64,
    pub(super) bytes: u64,
    fixed: bool,
}

impl Cost {
    /// A part in hand, by the bytes it adds alone.
    pub(super) fn of_part(index: u16, weight: u64, bytes: u64) -> Self {
        Cost {
            index,
            kind: 0,
            weight,
            bytes,
            fixed: true,
        }
    }
}

/// Every list `UARegistry._msig` accepts over `m`, which is in slot order: the weight below the threshold before its last member and at
/// least the threshold with it, no minimality (CTR-UA-0007).
pub(super) fn lists(m: &[Cost], threshold: u64, take: &mut impl FnMut(&[Cost])) {
    fn go(m: &[Cost], threshold: u64, acc: u64, l: &mut Vec<Cost>, take: &mut impl FnMut(&[Cost])) {
        for (i, x) in m.iter().enumerate() {
            l.push(*x);
            match acc.saturating_add(x.weight) {
                w if w >= threshold => take(l),
                w => go(m.get(i + 1..).unwrap_or_default(), threshold, w, l, take),
            }
            l.pop();
        }
    }
    if m.len() <= SLOTS {
        go(m, threshold, 0, &mut vec![], take);
    }
}

/// The dearest verdict of a verifier over a transaction, each side by its own list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Worst {
    pub lists: u32,
    pub floor: u64,
    pub standard: u64,
    /// the most a list's signatures add: their checks' gas, their calldata's bytes
    pub gas: u64,
    pub bytes: u64,
}

/// §10's one predicate for a continuation, kept for its requests and its assembly: the signers asked, by index, and in which encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub signers: Vec<(u16, Encoding)>,
    pub worst: Worst,
}

/// Why a verdict's transaction is not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unfit {
    /// no list of the signers this configuration reaches is one the token accepts
    NoPath,
    /// a list the token accepts is one the chain does not take; the largest quorum of the verifier's dearest kind it does
    Over { quorum: u16 },
    /// no verify row for a signer's kind
    Unquoted,
}

/// Whether `tx` lands with any verdict `v` may give (§10, PQP-0098): the signers that are counted, less a member of no fixed length some
/// list with which the chain does not take, then every list over the rest. `verify`: what the checks of a list's signatures add, by
/// their kinds: an `msig`'s with its own ([`super::gas::Tables::msig`]).
pub(crate) fn admit(
    v: &Verifier,
    reach: &[Reach],
    a: &Asked,
    tx: &Tx,
    c: &Chain,
    verify: impl Fn(&[u16]) -> Option<u64>,
) -> Result<Admission, Unfit> {
    let member = matches!(v, Verifier::Msig { .. });
    let mut asked = vec![];
    let mut costs = vec![];
    for s in v.signers() {
        let Some(e) = counted(s, member, reach, a) else {
            continue;
        };
        let (sig, fixed) = signature_len(s.kind, member).ok_or(Unfit::NoPath)?;
        // a `MemberSig`: its offset, its three words of head and two lengths; a single key's head is the empty verdict's own
        let bytes = if member {
            MEMBER_WORDS
        } else {
            pad32(key_data_len(s.kind))
        } + pad32(sig);
        verify(&[s.kind]).ok_or(Unfit::Unquoted)?;
        costs.push(Cost {
            index: s.index,
            kind: s.kind,
            weight: s.weight,
            bytes: bytes as u64,
            fixed,
        });
        asked.push((s.index, e));
    }
    let threshold = v.threshold();
    let state = tx.state(c);
    // many lists are of the same kinds
    let (mut checks, unquoted) = (BTreeMap::new(), Cell::new(false));
    let mut sum = |l: &[Cost]| {
        let mut kinds: Vec<u16> = l.iter().map(|m| m.kind).collect();
        kinds.sort_unstable();
        let gas = *checks.entry(kinds).or_insert_with_key(|k| verify(k));
        if gas.is_none() {
            unquoted.set(true);
        }
        let bytes = l.iter().fold(0u64, |b, m| b.saturating_add(m.bytes));
        (bytes, gas.unwrap_or(u64::MAX))
    };
    let over = |s| !c.takes(tx.sides(c, s), state);
    let mut out = std::collections::BTreeSet::new();
    if member {
        lists(&costs, threshold, &mut |l| {
            if over(sum(l)) {
                out.extend(l.iter().filter(|m| !m.fixed).map(|m| m.index));
            }
        });
    }
    costs.retain(|m| !out.contains(&m.index));
    asked.retain(|(i, _)| !out.contains(i));
    let (mut worst, mut fits) = (Worst::default(), true);
    lists(&costs, threshold, &mut |l| {
        let (bytes, gas) = sum(l);
        let (floor, standard) = tx.sides(c, (bytes, gas));
        fits &= !over((bytes, gas));
        worst = Worst {
            lists: worst.lists + 1,
            floor: worst.floor.max(floor),
            standard: worst.standard.max(standard),
            gas: worst.gas.max(gas),
            bytes: worst.bytes.max(bytes),
        };
    });
    if worst.lists == 0 {
        return Err(Unfit::NoPath);
    }
    if unquoted.get() {
        return Err(Unfit::Unquoted);
    }
    // the two maxima may be of two lists; each is held to the limits on its own
    if fits && c.takes((worst.floor, worst.standard), state) {
        return Ok(Admission {
            signers: asked,
            worst,
        });
    }
    let dearest = costs.iter().max_by_key(|m| (m.bytes, sum(&[**m]).1));
    let quorum = dearest.copied().map_or(0, |m| {
        (1..=SLOTS as u16)
            .take_while(|k| !over(sum(&vec![m; usize::from(*k)])))
            .last()
            .unwrap_or(0)
    });
    Err(Unfit::Over { quorum })
}

/// A transaction the operation must still send, once it is decided to start: its name, its price, and whether a verdict is in it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Continuation {
    pub entry: Entry,
    pub tx: Tx,
    pub verdict: bool,
}

/// What the wallet shows before a deposit is funded, and what the deposit decides by (`pqz_anon_availability`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Availability {
    Available(Vec<Option<Admission>>),
    /// the first continuation that is not admitted, and why (`None`: it carries no verdict and is itself over)
    Unavailable {
        entry: &'static str,
        why: Option<Unfit>,
    },
}

/// Prices every continuation, in order.
pub(crate) fn continuations(
    all: &[Continuation],
    v: Option<&Verifier>,
    reach: &[Reach],
    a: &Asked,
    c: &Chain,
    verify: impl Fn(&[u16]) -> Option<u64> + Copy,
) -> Availability {
    let mut out = vec![];
    for k in all {
        let entry = k.entry.name();
        out.push(match (k.verdict, v) {
            (false, _) if k.tx.fits(c) => None,
            (false, _) => return Availability::Unavailable { entry, why: None },
            (true, None) => {
                return Availability::Unavailable {
                    entry,
                    why: Some(Unfit::NoPath),
                }
            }
            (true, Some(v)) => match admit(v, reach, a, &k.tx, c, verify) {
                Ok(x) => Some(x),
                // over without any verdict: the operation's own size, not the verifier's
                Err(Unfit::Over { .. }) if !k.tx.fits(c) => {
                    return Availability::Unavailable { entry, why: None }
                }
                Err(why) => {
                    return Availability::Unavailable {
                        entry,
                        why: Some(why),
                    }
                }
            },
        });
    }
    Availability::Available(out)
}

/// The first transaction itself, assembled, before it is sent; `for_other`: a deposit whose delivery is another owner's (Q7).
pub(crate) fn first_fits(tx: &Tx, c: &Chain, for_other: bool) -> Result<(), SdkError> {
    if tx.fits(c) {
        return Ok(());
    }
    let (floor, standard) = tx.sides(c, (0, 0));
    let regular = floor.max(standard);
    Err(if c.cap.is_some_and(|cap| regular > cap) {
        if for_other {
            SdkError::AnonPayeeDepositUnfit
        } else {
            SdkError::GasAboveTxCap
        }
    } else {
        SdkError::AnonBlockTooSmall
    })
}

/// A deposit's decision: step 1 as it is assembled, then its step 2 at its bound. Nothing is sent before it.
pub(crate) fn deposit(
    step1: &Tx,
    for_other: bool,
    later: &Availability,
    c: &Chain,
) -> Result<(), SdkError> {
    if matches!(later, Availability::Unavailable { .. }) {
        return Err(SdkError::AnonDepositUnavailable);
    }
    first_fits(step1, c, for_other)
}

/// PQP-0098: a verdict's transaction that no list of the verifier's reached signers gives a verdict the chain takes. An operation over
/// by itself has a name of its own.
pub(crate) fn listed(it: &Availability) -> Result<(), SdkError> {
    match it {
        Availability::Unavailable {
            why: Some(Unfit::NoPath | Unfit::Over { .. }),
            ..
        } => Err(SdkError::NoFittingPath),
        _ => Ok(()),
    }
}

/// A withdraw's decision before its first spend.
pub(crate) fn withdraw(later: &Availability) -> Result<(), SdkError> {
    listed(later)?;
    match later {
        Availability::Available(_) => Ok(()),
        Availability::Unavailable { .. } => Err(SdkError::AnonContinuationUnfit),
    }
}

/// A ragequit, one transaction at its bound (`all` is it alone).
pub(crate) fn ragequit(it: &Availability) -> Result<(), SdkError> {
    listed(it)?;
    match it {
        Availability::Available(_) => Ok(()),
        Availability::Unavailable { .. } => Err(SdkError::AnonExitUnfit),
    }
}

#[cfg(test)]
#[path = "price_tests.rs"]
mod tests;
