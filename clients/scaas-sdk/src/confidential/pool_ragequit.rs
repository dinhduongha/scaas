// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The ragequit and the cooperative exit (Zether anonymity L4 Task 24; ZAP-0077's ragequit row, ZAP-0022, ZAP-0075).
//!
//! What a node is asked is asked before the wallet's own notes are opened, by the token alone, and the scan's pages are
//! everyone's (ARCH-POS-0013, ZAP-0056 "Building an entry reads nothing keyed"): the depositor, the payout source, the leaf
//! and its position come from the scanned pages and the locally rebuilt line, a change note at its own position and never at
//! its deposit record's. After the scan nothing is asked until `submit`.
//!
//! The cooperative exit has two halves on two wallets that share nothing: the note's owner proves
//! ([`super::Confidential::zether_anon_ragequit_prove`]) and hands over public fields and the proof; the label's depositor
//! checks each against the chain's pages and signs ([`super::Confidential::zether_anon_ragequit_sign`]). A group's deposit
//! exits through the same two (L6 Task 24b; ZAP-0053): each signer of an `msig` or a `bls12381-multi` group prepares from the
//! one handoff on its own device, after its own checks, and the group signs as it signs any operation. UNAUDITED.
use super::pool::{free, json_bytes, Door as _};
use super::pool_deposit::{group_of, At, Depositor};
use super::pool_gas::PoolEntry;
use super::pool_notes::{scanned, Now, ZetherAnonNoteRef, ZetherAnonScanRequest};
use super::pool_read::{terms, Terms, HIDDEN};
use super::words::{be, W};
use crate::op::pool_door::{fee0_gateways, own, reviewed, Way};
use crate::op::row::{Ends, PoolRow};
use crate::op::{
    dec, evm, field, final_block, hex, unhex, Draft, KeyRef, Op, Prepared, Reads, Source,
};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::facade::zether_pool::typed::PoolDomain;
#[cfg(feature = "account")]
use scaas_ua::ua_portable::{Inner, MemberSig, MsigAt};
use scaas_ua::wallet::{
    sign_ragequit, DepositSignature, DepositSigner, LabelRecord, RagequitShown, Signer,
    ZetherPoolSpend,
};
#[cfg(feature = "account")]
use scaas_ua::wallet::{CustodyAttestation, Slot};
use serde_json::{json, Value};
use std::sync::Arc;

const ENTRY: &str = "mtxPoolRagequit";
pub(crate) const STRUCT: &str = "ZetherPoolRagequit";

// CLI-SDK-0002: until the exit lands, the note's value is its owner's and the depositor's alone
crate::text::name_only!(
    ZetherAnonRagequit,
    ZetherAnonRagequitTerms,
    ZetherAnonRagequitHandoff,
    ZetherAnonRagequitSign
);

/// `zether_anon_ragequit`: the label's depositor takes a note of its own back to the account the deposit came from.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonRagequit {
    /// the pool, the UA whose note it is and how it is scanned
    pub scan: ZetherAnonScanRequest,
    /// that UA's key: a UA's, a native EVM one or, for a hidden deposit, the Zether account's
    pub key: KeyRef,
    pub note: ZetherAnonNoteRef,
    /// the note's value the person confirmed
    pub value: String,
    /// the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
    /// asked, and `submit` takes that account's path alone
    #[serde(default)]
    pub own_account: Option<String>,
    pub valid_until_block: u64,
}

/// The two terms the owner confirms before its proof (ZAP-0075): the payee of the whole note and its value.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonRagequitTerms {
    /// the label's depositor, `0x` + 64 hex
    pub depositor: String,
    pub value: String,
}

/// `zether_anon_ragequit_prove`: the owner's half of the cooperative exit.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonRagequitProve {
    pub scan: ZetherAnonScanRequest,
    pub note: ZetherAnonNoteRef,
    pub confirmed: ZetherAnonRagequitTerms,
    pub valid_until_block: u64,
}

/// What the owner hands to the depositor: the public ragequit fields it proved over, and the proof.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ZetherAnonRagequitHandoff {
    pub label: String,
    pub leaf_index: u64,
    pub amount: u64,
    pub nullifier: String,
    pub valid_until_block: u64,
    /// `0x` + hex
    pub proof: String,
}

/// `zether_anon_ragequit_sign`: the depositor's half.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonRagequitSign {
    /// the pool and the depositor's UA
    pub scan: ZetherAnonScanRequest,
    pub key: KeyRef,
    pub handoff: ZetherAnonRagequitHandoff,
    /// the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
    /// asked, and `submit` takes that account's path alone
    #[serde(default)]
    pub own_account: Option<String>,
    /// the value the depositor confirmed
    pub value: String,
}

impl ZetherAnonRagequitHandoff {
    /// The fields as `ua-rs` names them.
    fn fields(&self) -> Result<Value, SdkError> {
        serde_json::to_value(self).map_err(|_| SdkError::Internal)
    }
}

/// What a fee-0 entry's signing call reads before anything of the wallet's is opened: the pool's constants, the gateways that list the
/// entry, none asked where the user's `own` account sends it, and the quote's own inputs.
pub(crate) async fn front(
    at: &At<'_>,
    key: &KeyRef,
    entry: &str,
    own: Option<Address>,
) -> Result<(Terms, Reads), SdkError> {
    let (sdk, chain) = (at.sdk, at.chain);
    let (chain_profile, _, _) = evm(sdk, chain)?;
    // the zero UA: a depositor's own counter is not this entry's
    let t = terms(sdk, chain, at.token, &[0; 32], final_block(&chain_profile)).await?;
    let to = match own {
        Some(_) => vec![],
        None => fee0_gateways(sdk, chain, &at.token, "zether", entry).await?,
    };
    let reads = Op::reads(sdk, chain, "zether", key, None).await?;
    let reads = reads.with_quote(sdk, chain, key, at.token).await?;
    let reads = match own {
        Some(a) => reads.by(Way::Own(a)),
        None => reads.with_listing(to),
    };
    Ok((t, reads))
}

/// `{depositor, source, nonce}` of the label's deposit record.
fn record(at: &At<'_>, now: &Now, depositor: W, label: W) -> Result<(u8, Value), SdkError> {
    let made = now.label_source(&at.chain_uid, &at.token, &label);
    // a record whose label its depositor cannot have made
    let (source, nonce) = made.ok_or_else(super::pool_read::node_fault)?;
    let v = json!({"depositor": hex(&depositor), "source": source, "nonce": nonce});
    Ok((source, v))
}

/// The proof of the live note `note` under the terms the person confirmed, its depositor and `value`; `ua-rs` compares them with what it
/// opens and proves only then.
/// `Argument`: no such live note, one whose nullifier a scanned spend already has, other terms than the note's.
async fn prove(
    at: &At<'_>,
    creator: bool,
    (h, now): (ZetherPoolSpend, Arc<Now>),
    (label, note): (W, &ZetherAnonNoteRef),
    record: Value,
    (depositor, value): (W, u64),
    until: u64,
) -> Result<ZetherAnonRagequitHandoff, SdkError> {
    let live = now.live(note)?;
    let (_, from, pages) = now.page(live.position).ok_or(SdkError::Internal)?;
    let domain = at.domain();
    let of = now.clone();
    let out = at.sdk.heavy(move || {
        let mut last = SdkError::Argument;
        let shown = json!({"depositor": hex(&depositor), "value": value});
        for (opening, _) in live.openings {
            let args = json!({"domain": domain, "creator": creator, "index": live.position, "from": from,
                "pages": pages, "opening": opening, "record": record, "validUntilBlock": until});
            let body = json_bytes(&json!({"args": args, "shown": shown}))?;
            match h.door("poolRagequit", &body, &PoolHandles::default()) {
                Ok(s) => return Ok(s),
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    });
    let out: Value = serde_json::from_str(&out.await?).map_err(|_| SdkError::Internal)?;
    #[cfg(test)]
    at.sdk
        .proofs
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let fields = out.get("fields").cloned().ok_or(SdkError::Internal)?;
    let f: ZetherAnonRagequitHandoff =
        serde_json::from_value(fields).map_err(|_| SdkError::Internal)?;
    let nf: W = word(&f.nullifier)?;
    if of.spent(&nf) || word(&f.label)? != label {
        return Err(SdkError::Argument);
    }
    // the bytes that leave are held to the contract's own checks, their fixed length first (ZAP-0036)
    verify(at, creator, &of, &f).await?;
    Ok(f)
}

fn word(h: &str) -> Result<W, SdkError> {
    unhex(&h.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

/// The proof of `f` against the statement rebuilt from its fields and the stored leaf, by the strict local verifier.
async fn verify(
    at: &At<'_>,
    creator: bool,
    now: &Now,
    f: &ZetherAnonRagequitHandoff,
) -> Result<(), SdkError> {
    let (leaf, _, _) = now.page(f.leaf_index).ok_or(SdkError::Argument)?;
    let typed = free(
        "poolTypedRagequit",
        &json!({"domain": at.domain(), "fields": f.fields()?}),
    )?;
    let ctx = typed.get("ctx").and_then(Value::as_str);
    let public = [
        leaf,
        be(f.leaf_index),
        word(&f.label)?,
        be(f.amount),
        word(&f.nullifier)?,
        zether_prover::pool::pool_id(&at.chain_uid, &at.token),
        word(ctx.ok_or(SdkError::Internal)?)?,
    ]
    .concat();
    let body =
        json!({"circuitId": 16 + u8::from(creator), "public": hex(&public), "proof": f.proof});
    let run = at.sdk.heavy(move || free("poolVerifyRagequit", &body));
    run.await.map(|_| ())
}

/// The depositor's signature over `f` and the prepared operation, offline.
struct Exit<'a> {
    at: &'a At<'a>,
    ua: W,
    /// `ua-rs`'s `by` and the key's kind; none of a group, whose signers sign through [`Cosign`]
    by: Option<(&'a Value, u16)>,
    key: KeyRef,
    front: (Terms, Reads),
    now: &'a Now,
    record: (u8, Value),
    f: ZetherAnonRagequitHandoff,
    /// as the person confirmed it
    value: u64,
    /// the head read, where the owner's proof came from another wallet
    handed: Option<u64>,
    own: Option<Address>,
}

fn exit(x: Exit<'_>) -> Result<Arc<Prepared>, SdkError> {
    let (t, reads) = x.front;
    let domain = x.at.domain();
    let fields = x.f.fields()?;
    let shown = json!({"depositor": hex(&x.ua), "value": x.value});
    let body = json_bytes(
        &json!({"domain": domain, "ragequit": fields, "record": x.record.1, "shown": shown,
        "by": x.by.map(|b| b.0)}),
    )?;
    let typed = free(
        "poolTypedRagequit",
        &json!({"domain": domain, "fields": fields}),
    )?;
    let message = typed.pointer("/signed/message").cloned();
    let hidden = x.record.0 == HIDDEN;
    let line = |n: &str, v: &str| field(n, v, v, Source::Derived);
    let mut review = vec![
        line("label", &x.f.label),
        line("value", &x.f.amount.to_string()),
        line(
            "payout",
            match (hidden, x.by) {
                (true, _) => "a credit of the depositor's own Zether account",
                (_, Some(_)) => "public units of the depositor's own account",
                (_, None) => "the whole note, as public units to the account the deposit came from: the group's own",
            },
        ),
        line("depositor", &hex(&x.ua)),
        line(
            "reveals",
            "the deposit and the note, this value, and by public data the withdraw that made a change note; earlier steps may be inferred",
        ),
    ];
    if let Some(a) = x.own {
        review.extend(Way::Own(a).lines(
            "this account sends it: the chain shows it beside the label's depositor and this exit for good",
        ));
    }
    if let Some(head) = x.handed {
        review.push(line(
            "proof",
            "made by the note's owner, checked on this device",
        ));
        let until = x.f.valid_until_block;
        let left = format!(
            "until block {until}: {} left at block {head}",
            until.saturating_sub(head)
        );
        review.push(field("bound", &until.to_string(), &left, Source::Derived));
    }
    let d = Draft {
        chain: x.at.chain.to_owned(),
        name: STRUCT,
        kind: "zether",
        contract: x.at.token,
        message: message.ok_or(SdkError::Internal)?,
        extra: json!({"proof": x.f.proof}),
        signer: x.key,
        expect: None,
        review,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    // signed at `submit`, once these terms are confirmed; a group's slots or parts make the signature themselves
    let unsigned = x.by.map(|(_, kind)| (Value::Null, kind));
    let p = Op::build(x.at.sdk, d, unsigned, reads, None)?;
    let digest = typed.get("signedDigest").and_then(Value::as_str);
    if Some(p.id().as_str()) != digest {
        return Err(SdkError::Internal);
    }
    let variants = PoolEntry::Ragequit { hidden }.variants(&t.facts())?;
    let row = PoolRow {
        paid: None,
        ends: Ends::Ragequit {
            nf: x.f.nullifier.clone(),
        },
        from: (
            x.now.kept.deposits.len() as u64,
            x.now.kept.spends.len() as u64,
        ),
        until: x.f.valid_until_block,
        attempt: None,
        signer: Some(hex(&x.ua)),
        variants: variants.clone(),
    };
    let kept = p.t.gas_variants.set(variants).is_ok()
        && p.t.pool.set(row).is_ok()
        && p.t.signs.set(("poolSignRagequit", body)).is_ok();
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// A group's ragequit as each of its signers signs it: what it prepared and was shown, checked again by `ua-rs`.
pub(crate) struct Cosign {
    domain: PoolDomain,
    ragequit: Value,
    record: LabelRecord,
    shown: RagequitShown,
}

impl Cosign {
    /// Of the prepared `p`, which asks nothing.
    pub(crate) fn of(sdk: &Sdk, p: &Prepared) -> Result<Cosign, SdkError> {
        let (chain_profile, chain_id, _) = evm(sdk, &p.chain())?;
        let (_, body) = p.t.signs.get().ok_or(SdkError::Internal)?;
        let v: Value = serde_json::from_slice(body).map_err(|_| SdkError::Internal)?;
        let of = |k: &str| v.pointer(k).ok_or(SdkError::Internal);
        let n = |k: &str| of(k)?.as_u64().ok_or(SdkError::Internal);
        let w = |k: &str| word(of(k)?.as_str().ok_or(SdkError::Internal)?);
        Ok(Cosign {
            domain: PoolDomain {
                contract: p.t.contract,
                chain_id,
                chain_uid: word(&chain_profile.chain_uid)?,
            },
            ragequit: of("/ragequit")?.clone(),
            record: LabelRecord {
                depositor: w("/record/depositor")?,
                source: u8::try_from(n("/record/source")?).map_err(|_| SdkError::Internal)?,
                nonce: n("/record/nonce")?,
            },
            shown: RagequitShown {
                depositor: w("/shown/depositor")?,
                value: n("/shown/value")?,
            },
        })
    }

    fn sign(&self, by: &DepositSigner<'_>) -> Result<DepositSignature, SdkError> {
        Ok(sign_ragequit(
            &self.domain,
            &self.ragequit,
            &self.record,
            &self.shown,
            by,
        )?)
    }

    /// The partial of the participant `key` of the group `key_data`.
    pub(crate) fn partial(&self, key: &dyn Signer, key_data: &[u8]) -> Result<Vec<u8>, SdkError> {
        match self.sign(&DepositSigner::Group { key, key_data })? {
            DepositSignature::Partial(s) => Ok(s),
            _ => Err(SdkError::Internal),
        }
    }

    /// The `MemberSig` of `slot` of the `msig` whose first structure is `first`.
    #[cfg(feature = "account")]
    pub(crate) fn sign_slot(
        &self,
        first: &[u8],
        current: &MsigAt<'_>,
        inner: &Inner<'_>,
        registry: Option<&scaas_ua::Domain>,
        slot: &Slot<'_>,
    ) -> Result<MemberSig, SdkError> {
        // a ragequit has no custody record: `ua-rs` reads neither of the two
        let none = CustodyAttestation {
            msig: [0; 32],
            member: [0; 32],
            role: 0,
            record_digest: [0; 32],
            signature: vec![],
        };
        let by = DepositSigner::Msig {
            first,
            current,
            inner,
            slot,
            registry,
            attestation: &none,
            members: &[],
        };
        match self.sign(&by)? {
            DepositSignature::Member(m) => Ok(m),
            _ => Err(SdkError::Internal),
        }
    }
}

async fn ragequit(sdk: &Arc<Sdk>, r: ZetherAnonRagequit) -> Result<Arc<Prepared>, SdkError> {
    let own = own(r.own_account.as_ref(), false)?;
    super::pool_srs::ready()?;
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    let by = Depositor::of(&at, &r.key).await?;
    if by.ua != word(&r.scan.ua)? {
        return Err(SdkError::Argument);
    }
    let value = units(&r.value)?;
    let front = front(&at, &r.key, ENTRY, own).await?;
    // CLI-SDK-0042, before the scan opens anything: which source the note's deposit has is not known yet, so both must be above
    let (t, reads) = &front;
    let fits = |hidden| {
        let variants = PoolEntry::Ragequit { hidden }.variants(&t.facts())?;
        let op = (STRUCT, "zether");
        reads.fits(sdk, at.chain, op, &r.key, &Value::Null, &variants)
    };
    fits(false).or_else(|_| fits(true))?;
    let (h, now) = scanned(sdk, &r.scan).await?;
    let now = Arc::new(now);
    let label = now.live(&r.note)?.label;
    // a note another deposited: its exit is the cooperative one (ZAP-0046)
    let depositor = now.depositor(&label).filter(|d| *d == by.ua);
    let depositor = depositor.ok_or(SdkError::Argument)?;
    let record = record(&at, &now, depositor, label)?;
    super::pool::room(sdk, &r.scan.seed).await?;
    let f = prove(
        &at,
        front.0.creator,
        (h, now.clone()),
        (label, &r.note),
        record.1.clone(),
        (depositor, value),
        r.valid_until_block,
    )
    .await?;
    exit(Exit {
        at: &at,
        ua: by.ua,
        by: Some((&by.by, by.kind)),
        key: r.key,
        front,
        now: &now,
        record,
        f,
        value,
        handed: None,
        own,
    })
}

async fn ragequit_prove(
    sdk: &Arc<Sdk>,
    r: ZetherAnonRagequitProve,
) -> Result<ZetherAnonRagequitHandoff, SdkError> {
    super::pool_srs::ready()?;
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    let depositor = word(&r.confirmed.depositor)?;
    let value = units(&r.confirmed.value)?;
    let (chain_profile, _, _) = evm(sdk, at.chain)?;
    let t = terms(
        sdk,
        at.chain,
        at.token,
        &[0; 32],
        final_block(&chain_profile),
    )
    .await?;
    let (h, now) = scanned(sdk, &r.scan).await?;
    let label = now.live(&r.note)?.label;
    if now.depositor(&label) != Some(depositor) {
        return Err(SdkError::Argument);
    }
    let (_, record) = record(&at, &now, depositor, label)?;
    prove(
        &at,
        t.creator,
        (h, Arc::new(now)),
        (label, &r.note),
        record,
        (depositor, value),
        r.valid_until_block,
    )
    .await
}

fn units(s: &str) -> Result<u64, SdkError> {
    u64::try_from(dec(&json!(s))?).map_err(|_| SdkError::Argument)
}

async fn ragequit_sign(
    sdk: &Arc<Sdk>,
    r: ZetherAnonRagequitSign,
) -> Result<Arc<Prepared>, SdkError> {
    let own = own(r.own_account.as_ref(), false)?;
    super::pool_srs::ready()?;
    let at = At::of(sdk, &r.scan.chain, &r.scan.token)?;
    // a group's signers sign at `submit`, each through its own slot or part
    let (ua, by) = match group_of(&r.key)? {
        Some((ua, _)) => (ua, None),
        None => {
            let d = Depositor::of(&at, &r.key).await?;
            (d.ua, Some((d.by, d.kind)))
        }
    };
    if ua != word(&r.scan.ua)? {
        return Err(SdkError::Argument);
    }
    let value = units(&r.value)?;
    let front = front(&at, &r.key, ENTRY, own).await?;
    let (_, _, pool) = evm(sdk, at.chain)?;
    let (head, _) = crate::op::head(&pool).await?;
    let (_, now) = scanned(sdk, &r.scan).await?;
    let f = r.handoff;
    let other = |_| SdkError::HandoffMismatch;
    let (label, nf) = (
        word(&f.label).map_err(other)?,
        word(&f.nullifier).map_err(other)?,
    );
    let matches = now.depositor(&label) == Some(ua)
        && f.leaf_index < now.kept.leaves.len() as u64
        && !now.spent(&nf)
        && f.amount == value
        && f.valid_until_block > head;
    if !matches {
        return Err(SdkError::HandoffMismatch);
    }
    // a nullifier at or above `r`, a proof of another length or one that fails: the strict verifier's refusals
    verify(&at, front.0.creator, &now, &f)
        .await
        .map_err(other)?;
    let record = record(&at, &now, ua, label)?;
    exit(Exit {
        at: &at,
        ua,
        by: by.as_ref().map(|(by, kind)| (by, *kind)),
        key: r.key,
        front,
        now: &now,
        record,
        f,
        value,
        handed: Some(head),
        own,
    })
}

impl super::Confidential {
    /// Prepares the ragequit of an own note (ZAP-0077), its whole live value to the account its deposit came from; proved and
    /// signed here once the scan is done; the reference string must be loaded (`PoolTranscript`). A change note is exited at its
    /// own position. `Argument`: no live note by that name, another `value` than its own (nothing proved), several of one label, a note another deposited (its exit is
    /// the cooperative one), a key that is not the UA's; `SubmitPathNone`: no gateway lists the entry and no own account was chosen,
    /// the two ways it has. With `own_account` no gateway is asked, and that account sends it: by `Op::submit_linked` on the
    /// confirmation that names it, by `submit` where the depositor is its native id.
    pub async fn zether_anon_ragequit(
        &self,
        req: ZetherAnonRagequit,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, ragequit(&sdk, req).await?).await })
            .await
    }

    /// The owner's half of the cooperative exit (ZAP-0022): the proof over the public fields, for the label's depositor to
    /// sign ([`Self::zether_anon_ragequit_sign`]). The whole note goes to that depositor: `confirmed` are the terms the owner
    /// was shown, and any others are `Argument`, nothing proved.
    pub async fn zether_anon_ragequit_prove(
        &self,
        req: ZetherAnonRagequitProve,
    ) -> Result<ZetherAnonRagequitHandoff, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { ragequit_prove(&sdk, req).await })
            .await
    }

    /// The depositor's half: prepares the entry from the handoff alone. `HandoffMismatch`, before anything is signed: a label
    /// this UA did not deposit, a leaf the tree does not have, a spent nullifier, another amount than the confirmed one, a
    /// passed `validUntilBlock`, a proof that does not verify on this device. An `msig`'s and a `bls12381-multi` group's
    /// signers each prepare from the one handoff, the same operation, and sign it as any other of the group's
    /// (`Op::member_sign`, `Op::bls_multi_part`). `KindUnavailable`: a MuSig2 or FROST group.
    pub async fn zether_anon_ragequit_sign(
        &self,
        req: ZetherAnonRagequitSign,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, ragequit_sign(&sdk, req).await?).await })
            .await
    }
}

#[cfg(test)]
#[path = "pool_ragequit_tests.rs"]
mod tests;
