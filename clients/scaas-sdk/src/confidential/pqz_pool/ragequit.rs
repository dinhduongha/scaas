// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The ragequit and the cooperative exit (PQZ anonymity L4 Task 32; PQP-0116's ragequit row, PQP-0030): what ends a ragequit, and
//! what the depositor's wallet holds the owner's handoff to before it signs. The two wallets share no private state: everything is
//! judged by the handoff, the token's state in the pages of a scan and the two terms the depositor confirmed; the proof by `scaas-ua`,
//! over the statement rebuilt from the operation and the stored leaf. The depositor signs at `submit`, once it saw the review.
//! UNAUDITED.
use super::auth::verdict;
use super::availability::Fit;
use super::door::{bytes, set, Handle, Pool, Tier, W};
use super::gas::Entry;
use super::kept::Kept;
use super::lines::{number, End, Words};
use super::ops::{Class, Ends};
use super::pages::{Reader, State};
use super::price;
use super::public::{finish, line, ua_key, At, Built, By, Place};
use super::scan::{line_of, scan, spend_handle, On, PqzAnonNoteId, PqzAnonScanRequest};
use super::spend::{modes_of, origin, prove, reader, units, word};
use super::tip::Tip;
use crate::confidential::pqz_debit::no_verdict;
use crate::confidential::Confidential;
use crate::op::gas::Check;
use crate::op::pool_door::{chosen, reviewed, routed, ConfirmPayerLink, Way};
use crate::op::{addr20, evm, final_block, hex, KeyRef, Op, Prepared};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz_pool::{
    check_ragequit_handoff, PqzPoolDomain, PqzPoolHandoffArgs, PqzPoolToken,
};
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use std::sync::Arc;

/// `pqz_anon_ragequit`: a note's whole live value back to the account that deposited it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRagequit {
    /// the depositor's pool; its `asp` stays empty
    pub scan: PqzAnonScanRequest,
    /// the depositor's key: it signs the operation; an `msig`'s slots do, and its members on other devices take
    /// [`Confidential::pqz_anon_ragequit_prove`]'s handoff instead
    pub key: KeyRef,
    pub note: PqzAnonNoteId,
    /// the note's value the person confirmed
    pub value: String,
    /// a credit of the depositor's own PQZ account, else public units
    pub hidden: bool,
    /// the blocks from the head to its `validUntilBlock`
    pub valid_blocks: u64,
    /// the user's own native account that sends it, in place of a gateway (PQP-0093 "The own account"): the chain shows it beside the
    /// depositor and this exit for good
    #[serde(default)]
    pub own_account: Option<String>,
    /// the confirmation that names that account
    #[serde(default)]
    pub own_link: Option<ConfirmPayerLink>,
}

/// What each side of a cooperative exit is shown and confirms (PQP-0114).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRagequitTerms {
    /// the deposit's depositor, `0x` + 64 hex: the whole note goes to it
    pub depositor: String,
    /// the note's value
    pub value: String,
}

/// `pqz_anon_ragequit_prove`: the owner's half of a cooperative exit.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRagequitProve {
    pub scan: PqzAnonScanRequest,
    pub note: PqzAnonNoteId,
    pub confirmed: PqzAnonRagequitTerms,
    pub valid_blocks: u64,
}

/// What the owner hands to the depositor: the `PqzPoolRagequit` it proved over, every field, and the proof (PQP-0116).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRagequitHandoff {
    pub chain_uid: String,
    pub token: String,
    pub depositor: String,
    pub deposit_no: u64,
    pub leaf_index: u32,
    /// `0x` + 128 hex
    pub nullifier: String,
    /// 1, the public one
    pub payout: u8,
    pub amount: String,
    pub key_version: u64,
    pub salt: String,
    pub openings_hash: String,
    pub valid_until_block: u64,
    pub proof: String,
}

/// `pqz_anon_ragequit_sign`: the depositor's half.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonRagequitSign {
    /// the depositor's own pool
    pub scan: PqzAnonScanRequest,
    pub key: KeyRef,
    pub handoff: PqzAnonRagequitHandoff,
    /// the value the depositor confirmed
    pub value: String,
    /// as [`PqzAnonRagequit::own_account`]
    #[serde(default)]
    pub own_account: Option<String>,
    #[serde(default)]
    pub own_link: Option<ConfirmPayerLink>,
}

crate::text::name_only!(
    PqzAnonRagequit,
    PqzAnonRagequitTerms,
    PqzAnonRagequitProve,
    PqzAnonRagequitHandoff,
    PqzAnonRagequitSign
);

/// The handoff: the complete `PqzPoolRagequit` the owner proved over, and the proof.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Handoff {
    pub op: Value,
    /// `0x` hex
    pub proof: String,
}

crate::text::name_only!(Handoff);

/// What the depositor's wallet knows and reads itself, at one final block.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Judge {
    pub pool: Pool,
    /// the UA that signs
    pub signer: W,
    /// the value the depositor confirmed
    pub value: u64,
    /// the record under the handoff's `depositNo`: its depositor and `status`; `None`: no such deposit
    pub record: Option<(W, u8)>,
    pub next_index: u64,
    /// whether the handoff's nullifier has a record
    pub spent: bool,
    pub block: u64,
    /// the most bytes a proof of op 12's relation at the token's set takes
    pub proof_max: usize,
}

crate::text::name_only!(Judge);

/// The fields a `PqzPoolRagequit` has.
const FIELDS: [&str; 12] = [
    "chainUid",
    "token",
    "depositor",
    "depositNo",
    "leafIndex",
    "nullifier",
    "payout",
    "amount",
    "keyVersion",
    "salt",
    "openingsHash",
    "validUntilBlock",
];

impl Handoff {
    fn word(&self, k: &str) -> Result<Vec<u8>, SdkError> {
        let s = self.op.get(k).and_then(Value::as_str);
        crate::text::unhex(s.ok_or(SdkError::HandoffMismatch)?)
            .map_err(|_| SdkError::HandoffMismatch)
    }

    fn number(&self, k: &str) -> Result<u64, SdkError> {
        let v = self.op.get(k).ok_or(SdkError::HandoffMismatch)?;
        let n = crate::op::dec(v).map_err(|_| SdkError::HandoffMismatch)?;
        n.try_into().map_err(|_| SdkError::HandoffMismatch)
    }

    /// `HandoffMismatch`, before any signature: another chain, token or depositor than the pool's and the signer's; a deposit of
    /// another depositor, or not in the tree; a leaf the tree does not have; a spent note; a payout that is not the public
    /// one; another amount than the confirmed one; a block that has passed; a proof of no byte or above the bound; a field missing,
    /// unknown or out of form.
    pub(crate) fn check(&self, j: &Judge) -> Result<(), SdkError> {
        let o = self.op.as_object().ok_or(SdkError::HandoffMismatch)?;
        let named = o.len() == FIELDS.len() && FIELDS.iter().all(|k| o.contains_key(*k));
        let proof = crate::text::unhex(&self.proof).map_err(|_| SdkError::HandoffMismatch)?;
        let ok = named
            && self.word("chainUid")? == j.pool.0
            && self.word("token")? == j.pool.1
            && self.word("depositor")? == j.signer
            && j.record == Some((j.signer, 2))
            && self.number("leafIndex")? < j.next_index
            && !j.spent
            && self.number("payout")? == 1
            && self.number("amount")? == j.value
            && self.number("validUntilBlock")? >= j.block
            && (1..=j.proof_max).contains(&proof.len());
        ok.then_some(()).ok_or(SdkError::HandoffMismatch)
    }
}

/// What ends the ragequit built as `op`.
pub(crate) fn ends(op: &Value) -> Result<Ends, SdkError> {
    let of = |v: Option<&Value>| {
        let s = v.and_then(Value::as_str).ok_or(SdkError::Internal)?;
        crate::text::unhex(s)
    };
    let nf = op.get("nullifier").ok_or(SdkError::Internal)?;
    let nf = [of(nf.get("w0"))?, of(nf.get("w1"))?].concat();
    let salt = of(op.get("salt"))?;
    Ok(Ends::Ragequit {
        key: super::withdraw::nullifier_key(&nf),
        salt: salt.try_into().map_err(|_| SdkError::Internal)?,
    })
}

impl PqzAnonRagequitHandoff {
    fn of(op: &Value, proof: &Value) -> Result<Self, SdkError> {
        let text = |k: &str| -> Result<String, SdkError> {
            let b = super::withdraw::field(op, k)?;
            Ok(hex(&b))
        };
        let n = |k: &str| super::withdraw::units(op, k);
        Ok(PqzAnonRagequitHandoff {
            chain_uid: text("chainUid")?,
            token: text("token")?,
            depositor: text("depositor")?,
            deposit_no: n("depositNo")?,
            leaf_index: n("leafIndex")?.try_into().map_err(|_| SdkError::Internal)?,
            nullifier: text("nullifier")?,
            payout: n("payout")?.try_into().map_err(|_| SdkError::Internal)?,
            amount: n("amount")?.to_string(),
            key_version: n("keyVersion")?,
            salt: text("salt")?,
            openings_hash: text("openingsHash")?,
            valid_until_block: n("validUntilBlock")?,
            proof: proof.as_str().ok_or(SdkError::Internal)?.into(),
        })
    }

    /// The struct of the signed operation and its proof. `HandoffMismatch`: a nullifier of another length.
    fn parts(&self) -> Result<Handoff, SdkError> {
        let low = |s: &String| s.to_ascii_lowercase();
        let nf = crate::text::unhex(&low(&self.nullifier));
        let nf: [u8; 64] = nf
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(SdkError::HandoffMismatch)?;
        let (w0, w1) = nf.split_at(32);
        let op = json!({"chainUid": low(&self.chain_uid), "token": low(&self.token),
            "depositor": low(&self.depositor), "depositNo": self.deposit_no, "leafIndex": self.leaf_index,
            "nullifier": {"w0": hex(w0), "w1": hex(w1)}, "payout": self.payout, "amount": self.amount,
            "keyVersion": self.key_version, "salt": low(&self.salt), "openingsHash": low(&self.openings_hash),
            "validUntilBlock": self.valid_until_block});
        Ok(Handoff {
            op,
            proof: low(&self.proof),
        })
    }
}

/// What every call of this file reads before a note is named: the same whatever the note (CLI-SDK-0010).
struct Front<'a> {
    at: At<'a>,
    t: super::public::Terms,
    tip: Tip,
    from: super::facts::From,
    pages: Kept<'a>,
    st: State,
    /// what the verdict of the exit adds to it
    check: Check,
}

/// `by`: the depositor, who signs the exit and with whose signature a verdict is asked; none: the owner's half, whose depositor the pages
/// name. The gas check is before the pages (CLI-SDK-0042).
async fn front<'a>(
    sdk: &'a Arc<Sdk>,
    r: &'a PqzAnonScanRequest,
    on: &'a On<'a>,
    (hidden, by): (bool, Option<&By>),
) -> Result<Front<'a>, SdkError> {
    if r.asp.is_some() {
        return Err(SdkError::Argument);
    }
    let at = At::of(sdk, &r.chain, &r.token)?;
    let (chain_profile, _, pool) = evm(sdk, &r.chain)?;
    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let any = By::any_holder();
    let fit = Fit::read(sdk, &r.chain, at.token, Some(by.unwrap_or(&any))).await?;
    if let Some(by) = by {
        let longest = || vec![price::SIG_MAX_FLOOR];
        let sigs = by.lens().unwrap_or_else(longest);
        super::ask::listed(sdk, &r.chain, fit.side.as_ref(), &sigs)?;
    }
    fit.exits((sdk, &chain_profile), &modes_of(&t), hidden, by)?;
    scan(on, r, None).await?;
    let (pages, st) = Kept::load(&on.at, &pool, false).await?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let reads = Reader {
        pool: &pool,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let tip = reads.tip(st.held.leaves.len(), hidden).await?;
    Ok(Front {
        at,
        t,
        tip,
        from,
        pages,
        st,
        check: fit.check((sdk, &chain_profile))?,
    })
}

/// Whom a ragequit pays.
enum To<'a> {
    /// its confirmed value
    Own {
        value: u64,
        hidden: bool,
    },
    Cooperative(&'a PqzAnonRagequitTerms),
}

/// The proving call's body for the note `id`. `Argument`: no such live note, its deposit or its value another than confirmed, a value
/// of 0 or unknown to this wallet, a depositor or an auditor without a key a credit needs.
async fn body(
    on: &On<'_>,
    f: &Front<'_>,
    id: &PqzAnonNoteId,
    to: To<'_>,
    until: u64,
) -> Result<Value, SdkError> {
    let seen = f.pages.seen.clone().ok_or(SdkError::Internal)?;
    let token = json!(f.t.token.json());
    let w = Words::new(&on.who, (&f.pages, &f.st.held, &seen.facts), token.clone());
    let l = line_of(&w, id).await?;
    let d = w.deposit(l.deposit_no).ok_or(SdkError::Argument)?;
    let own = d.depositor.0 == on.who.ua;
    // under `CREATOR` a note passed on goes back to its depositor alone
    let passed = l.end == End::Outgoing && own && f.tip.creator;
    if l.end != End::Live && !passed {
        return Err(SdkError::Argument);
    }
    let n = l.notes.last().ok_or(SdkError::Argument)?;
    if n.passed != passed {
        return Err(SdkError::Argument);
    }
    let v = number(n.v.as_deref().ok_or(SdkError::Argument)?)?;
    let (at, entry) = (n.position, l.entry.clone());
    let (at, entry) = at.zip(entry).ok_or(SdkError::Argument)?;
    let leaf =
        f.st.held
            .leaves
            .get(at as usize)
            .ok_or(SdkError::Internal)?;
    let to = match to {
        To::Own { value, .. } if !own || value != v => return Err(SdkError::Argument),
        To::Own { hidden: false, .. } => json!({"public": {}}),
        To::Own { value, .. } => {
            let k = f.tip.own.as_ref().ok_or(SdkError::Argument)?;
            // the confirmed one, which the proving call holds to the note it opens
            let mut c = json!({"value": value, "reader": reader(&on.who.ua, k)?});
            if f.tip.auditor {
                let (ua, k) = f.tip.reader.as_ref().ok_or(SdkError::Argument)?;
                set(&mut c, "auditor", reader(ua, k)?)?;
            }
            json!({"credit": c})
        }
        To::Cooperative(t) => {
            if word(&t.depositor)? != d.depositor.0 || units(&t.value)? != v {
                return Err(SdkError::Argument);
            }
            json!({"cooperative": {"depositor": hex(&d.depositor.0), "value": v}})
        }
    };
    let mut b = json!({
        "token": token,
        "domain": domain(&f.at),
        "rules": f.tip.rules(),
        "depositor": hex(&d.depositor.0), "depositNo": l.deposit_no,
        "leaf": hex(leaf.as_slice()), "leafIndex": at, "leafCount": f.st.held.leaves.len() as u64,
        "opening": {"kept": entry},
        "to": to,
        "validUntilBlock": until,
    });
    if let Some(s) = origin(&w, &f.tip, &l).await? {
        set(&mut b, "line", s)?;
    }
    Ok(b)
}

fn domain(at: &At<'_>) -> Value {
    json!({"contract": hex(&at.token), "chainId": at.chain_id, "chainUid": hex(&at.chain_uid)})
}

/// Shown where the note is what a withdraw to a hidden payout left.
const HIDDEN_CHANGE: &str =
    "this note is the change of a hidden payment: the exit shows which deposit that payment came from";

/// The operation the depositor signs at `submit`.
struct Exit<'a> {
    f: Front<'a>,
    key: KeyRef,
    /// the depositor, the key's own UA and kind
    by: (W, u16),
    reads: crate::op::Reads,
    op: Value,
    out: Value,
    /// what the proof is of: the proving call's own, or rebuilt here from the stored leaf; never a handed one
    stmt: Value,
    proof: Value,
    /// the note's value
    value: u64,
    /// made by the note's owner
    handed: bool,
    /// the user's own account that sends it
    own: Option<Address>,
}

fn exit(x: Exit<'_>) -> Result<Arc<Prepared>, SdkError> {
    let of = |k: &str| x.op.get(k).cloned().ok_or(SdkError::Internal);
    let hidden = super::withdraw::units(&x.op, "payout")? == 2;
    let payout = match hidden {
        true => json!({"credit": {"keyVersion": of("keyVersion")?}}),
        false => json!({"public": {"value": x.value}}),
    };
    let shown = json!({"token": hex(&x.f.at.token), "chainId": x.f.at.chain_id, "chainUid": hex(&x.f.at.chain_uid),
        "depositor": of("depositor")?, "depositNo": of("depositNo")?, "payout": payout,
        "validUntilBlock": of("validUntilBlock")?});
    let mut body = json!({"domain": domain(&x.f.at), "op": x.op, "proof": x.proof, "shown": shown, "by": {"ua": 0}});
    let call = match x.handed {
        false => "poolSignRagequit",
        // the owner's proof is checked again where the key is used
        true => {
            let i = super::withdraw::units(&x.op, "leafIndex")?;
            let i = usize::try_from(i).map_err(|_| SdkError::Internal)?;
            let leaf = x.f.st.held.leaves.get(i).ok_or(SdkError::Internal)?;
            for (k, v) in [
                ("token", x.f.t.token.json()),
                ("creator", x.f.tip.creator.into()),
                ("leaf", hex(leaf.as_slice()).into()),
                ("readsAgreed", true.into()),
            ] {
                set(&mut body, k, v)?;
            }
            "poolSignRagequitHandoff"
        }
    };
    let proof = x.proof.as_str().ok_or(SdkError::Internal)?;
    let proof_hash = scaas_ua::keccak256(&crate::text::unhex(proof)?);
    let mut review = vec![
        line("value", &x.value.to_string()),
        line(
            "payout",
            match hidden {
                true => "a credit of the depositor's own PQZ account",
                false => "public units of the depositor's own account",
            },
        ),
        line(
            "reveals",
            match hidden {
                true => "the depositor, the deposit, the note and the time; by public data the withdraw that made a change note; earlier steps may be inferred",
                false => "the depositor, the deposit, the note, its value and the time; by public data the withdraw that made a change note; earlier steps may be inferred",
            },
        ),
    ];
    // PPX-0050 "Before a ragequit": the exit names the depositor and the deposit, and the log which spend made this leaf
    let leaf = super::withdraw::units(&x.op, "leafIndex")?;
    let made = |s: &super::pages::Spend| {
        let n = &s.nullifier;
        let hidden = super::pages::step_a(s) || (n.kind != 2 && !n.outBlob.is_zero());
        hidden && u64::from(n.changeIndex) == leaf
    };
    if x.f.st.held.spends.iter().any(made) {
        review.push(line("warning.change", HIDDEN_CHANGE));
    }
    if let Some(a) = x.own {
        review.extend(Way::Own(a).lines(
            "this account sends it: the chain shows it beside the depositor and this exit for good",
        ));
    }
    if x.handed {
        review.push(line(
            "proof",
            "made by the note's owner, checked on this device",
        ));
    }
    let until = super::withdraw::units(&x.op, "validUntilBlock")?;
    let empty = json!({"keyData": "0x", "signature": "0x", "members": []});
    let args = json!({"r": x.op, "out": x.out, "proof": x.proof, "poolAuth": empty, "pqzVerdict": no_verdict()});
    // its own `poolAuth` authenticates the request and each renewal (VS-0003): no other party signs one
    let entry = Entry::Ragequit { hidden };
    let built = json!({"stmt": x.stmt, "proof": x.proof});
    let verdict = verdict(
        (&x.f.at, &x.f.t),
        (entry.name(), &args),
        &built,
        (&x.by.0, None),
        None,
    )?;
    let p = finish(Built {
        at: &x.f.at,
        name: "PqzPoolRagequit",
        class: Class::Ragequit,
        args,
        message: json!({"op": x.op, "proofHash": hex(&proof_hash)}),
        signer: x.key,
        kind: x.by.1,
        reads: x.reads,
        hash_carry: x.f.t.hash_carry,
        review,
        ends: ends(&x.op)?,
        until,
        from: x.f.from,
        entry,
        modes: modes_of(&x.f.t),
        place: Place::default(),
        verdict,
    })?;
    let kept = p.t.signs.set((call, bytes(&body)?)).is_ok();
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// A payout with no hidden part, as the entry takes it.
fn no_output() -> Value {
    let none = json!({"mlkemCt": "0x", "x25519Eph": hex(&[0; 32]), "sealedSeed": "0x"});
    json!({"u": "0x", "vRecipient": "0x", "vAuditor": "0x", "openingTo": none, "openingAuditor": none})
}

/// The last reads of an exit, own or handed over, before anything of the wallet's is opened.
async fn reads_of(
    sdk: &Arc<Sdk>,
    chain: &str,
    key: &KeyRef,
    (token, check): ([u8; 20], Check),
    own: Option<Address>,
) -> Result<crate::op::Reads, SdkError> {
    let r = Op::reads(sdk, chain, "pqz", key, None).await?;
    let r = r.with_quote(sdk, chain, key, token).await?;
    let r = r.checked(check)?;
    routed(sdk, r, (chain, &token, "mtxPoolRagequit"), own).await
}

async fn ragequit(sdk: &Arc<Sdk>, r: PqzAnonRagequit) -> Result<Arc<Prepared>, SdkError> {
    let own = chosen(r.own_account.as_ref(), r.own_link.as_ref())?;
    let by = ua_key(sdk, &r.scan.chain, &r.key).await?;
    let (ua, kind) = (by.ua, by.kind);
    if ua != word(&r.scan.ua)? || r.valid_blocks == 0 {
        return Err(SdkError::Argument);
    }
    let value = units(&r.value)?;
    let h = spend_handle(sdk, &r.scan)?;
    let on = On::of(sdk, &r.scan, &h, Tier::Spend)?;
    let f = front(sdk, &r.scan, &on, (r.hidden, Some(&by))).await?;
    let reads = reads_of(sdk, &r.scan.chain, &r.key, (f.at.token, f.check), own).await?;
    // --- no read from here (CLI-SDK-0010) ---
    let until = f.tip.head.number.checked_add(r.valid_blocks);
    let until = until.ok_or(SdkError::Argument)?;
    let to = To::Own {
        value,
        hidden: r.hidden,
    };
    let b = body(&on, &f, &r.note, to, until).await?;
    super::public::room(sdk, 1).await?;
    let built = prove(sdk, spend_handle(sdk, &r.scan)?, "poolRagequit", b).await?;
    let of = |k: &str| built.get(k).cloned().ok_or(SdkError::Internal);
    exit(Exit {
        f,
        key: r.key,
        by: (ua, kind),
        reads,
        stmt: of("stmt")?,
        op: of("op")?,
        out: Some(of("out")?)
            .filter(|o| !o.is_null())
            .unwrap_or_else(no_output),
        proof: of("proof")?,
        value,
        handed: false,
        own,
    })
}

async fn ragequit_prove(
    sdk: &Arc<Sdk>,
    r: PqzAnonRagequitProve,
) -> Result<PqzAnonRagequitHandoff, SdkError> {
    if r.valid_blocks == 0 {
        return Err(SdkError::Argument);
    }
    let h: Handle = spend_handle(sdk, &r.scan)?;
    let on = On::of(sdk, &r.scan, &h, Tier::Spend)?;
    let f = front(sdk, &r.scan, &on, (false, None)).await?;
    // --- no read from here (CLI-SDK-0010) ---
    let until = f.tip.head.number.checked_add(r.valid_blocks);
    let until = until.ok_or(SdkError::Argument)?;
    let to = To::Cooperative(&r.confirmed);
    let b = body(&on, &f, &r.note, to, until).await?;
    let built = prove(sdk, spend_handle(sdk, &r.scan)?, "poolRagequit", b).await?;
    let of = |k: &str| built.get(k).ok_or(SdkError::Internal);
    PqzAnonRagequitHandoff::of(of("op")?, of("proof")?)
}

async fn ragequit_sign(sdk: &Arc<Sdk>, r: PqzAnonRagequitSign) -> Result<Arc<Prepared>, SdkError> {
    let own = chosen(r.own_account.as_ref(), r.own_link.as_ref())?;
    let by = ua_key(sdk, &r.scan.chain, &r.key).await?;
    let (ua, kind) = (by.ua, by.kind);
    if ua != word(&r.scan.ua)? {
        return Err(SdkError::Argument);
    }
    let value = units(&r.value)?;
    let h = spend_handle(sdk, &r.scan)?;
    let on = On::of(sdk, &r.scan, &h, Tier::Spend)?;
    let f = front(sdk, &r.scan, &on, (false, Some(&by))).await?;
    let reads = reads_of(sdk, &r.scan.chain, &r.key, (f.at.token, f.check), own).await?;
    // --- no read from here: nothing of the handoff was asked of a node ---
    let modes = modes_of(&f.t);
    let handoff = r.handoff.parts()?;
    let seen = f.pages.seen.clone().ok_or(SdkError::Internal)?;
    let token = f.t.token.json();
    let w = Words::new(&on.who, (&f.pages, &f.st.held, &seen.facts), token.clone());
    let judge = Judge {
        pool: (f.at.chain_uid, f.at.token),
        signer: ua,
        value,
        record: w
            .deposit(r.handoff.deposit_no)
            .map(|d| (d.depositor.0, d.status)),
        next_index: f.st.held.leaves.len() as u64,
        spent: w
            .spend(&r.handoff.nullifier)
            .map_err(|_| SdkError::HandoffMismatch)?
            .is_some(),
        block: f.tip.head.number,
        proof_max: price::max_proof(Entry::Ragequit { hidden: false }, &modes)
            .ok_or(SdkError::GasUnquoted)?,
    };
    handoff.check(&judge)?;
    let leaf = f.st.held.leaves.get(r.handoff.leaf_index as usize);
    let leaf = *leaf.ok_or(SdkError::HandoffMismatch)?;
    let mut words = [0u64; 8];
    for (w, b) in words.iter_mut().zip(leaf.as_slice().as_chunks::<8>().0) {
        *w = u64::from_be_bytes(*b);
    }
    let (domain, creator) = (
        PqzPoolDomain {
            contract: f.at.token,
            chain_id: f.at.chain_id,
            chain_uid: f.at.chain_uid,
        },
        f.tip.creator,
    );
    let op = handoff.op.clone();
    let proof = crate::text::unhex(&handoff.proof)?;
    let checked = sdk.heavy(move || {
        let a = PqzPoolHandoffArgs {
            token: &PqzPoolToken::read(&token)?,
            domain: &domain,
            creator,
            leaf: words,
            reads_agreed: true,
            op: &op,
            proof: &proof,
        };
        match check_ragequit_handoff(&a) {
            Ok(stmt) => Ok(stmt),
            // the handoff's fault; a verifier that could not run says nothing of it
            Err(Error::Argument) => Err(SdkError::HandoffMismatch),
            Err(e) => Err(e.into()),
        }
    });
    let stmt = hex(&checked.await?).into();
    drop(w);
    exit(Exit {
        f,
        key: r.key,
        by: (ua, kind),
        reads,
        stmt,
        op: handoff.op,
        out: no_output(),
        proof: handoff.proof.into(),
        value,
        handed: true,
        own,
    })
}

impl Confidential {
    /// Prepares the ragequit of an own note (PQP-0030, PQP-0116), its whole live value to the account that deposited it, public or as a
    /// credit; proved here once the scan is done and signed at `submit`. Under `CREATOR` a note passed on too. `Argument`: no such live
    /// note, one another deposited (its exit is the cooperative one), another `value` than the note's, a key that is not the scan's UA's;
    /// `UAPqzHolder`: an `msig` that may hold no PQZ key as it stands; `GasAboveTxCap`, on an `OFFCHAIN` token `AnonExitUnfit`: this
    /// payout does not fit a transaction for this key, told before the pages are read; the public one is a call of its own that nothing starts; `SignerPathUnconfigured`,
    /// `NoFittingPath`: no verdict of an `OFFCHAIN` token's verifier can be asked, or the chain takes none; a hidden one refused so may
    /// still go as the public one; `GasUnquoted`: no figure prices a hidden one. `SubmitPathNone`, nothing proved: no gateway lists the
    /// entry and `own_account` names no account; `ConfirmationMissing`, nothing read: `own_link` does not name that account.
    pub async fn pqz_anon_ragequit(&self, req: PqzAnonRagequit) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, ragequit(&sdk, req).await?).await })
            .await
    }

    /// The owner's half of a cooperative exit: the proof that gives the whole note, publicly, to the depositor it came from, for that
    /// depositor to sign. `confirmed` is what the owner was shown; any other terms are `Argument`, nothing proved.
    pub async fn pqz_anon_ragequit_prove(
        &self,
        req: PqzAnonRagequitProve,
    ) -> Result<PqzAnonRagequitHandoff, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { ragequit_prove(&sdk, req).await })
            .await
    }

    /// The depositor's half: the owner's handoff, held to the token's state, the depositor's own terms and its proof before a key is
    /// used, as an operation the depositor signs at `submit`. `HandoffMismatch`: any of them differs.
    pub async fn pqz_anon_ragequit_sign(
        &self,
        req: PqzAnonRagequitSign,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, ragequit_sign(&sdk, req).await?).await })
            .await
    }
}

#[cfg(test)]
#[path = "ragequit_tests.rs"]
mod tests;

#[cfg(all(test, feature = "vectors"))]
#[path = "ragequit_world_tests.rs"]
mod world_tests;
