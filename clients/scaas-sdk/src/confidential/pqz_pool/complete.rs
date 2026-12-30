// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Step 2 of a hidden deposit as an operation of its own (PQZ anonymity L4 Task 28; PQP-0091 with its Change of 2026-12-08): rebuilt from
//! the seed and the chain's words of the last whole scan, so after a crash or on a new install nothing kept is needed; prepared again at
//! each call of the app until it landed, never by a loop here. Nobody signs it and it pays no relayer: whoever has its bytes may land it
//! (PQP-0025). PQZ != Zether. UNAUDITED.
use super::auth::verdict;
use super::deposit::STEP_TWO;
use super::door::Tier;
use super::gas::Entry;
use super::kept::Kept;
use super::lines::Words;
use super::ops::{Class, Ends, PoolRow};
use super::pages::abi::{poolDepositsCall, PqzPoolDigest};
use super::pages::{page, token_json, whole, Reader, DEPOSIT, HIDDEN, LANDED, SUNK};
use super::public::{finish, line, At, Built, Place};
use super::scan::{spend_handle, On, PqzAnonScanRequest};
use crate::confidential::pqz_debit::no_verdict;
use crate::confidential::Confidential;
use crate::op::pool_door::{chosen, reviewed, routed, ConfirmPayerLink, Way};
use crate::op::state::Row;
use crate::op::{evm, final_block, hex, unhex, KeyRef, Op, Prepared, NATIVE_EVM};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::Purpose;
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use serde_json::json;
use std::sync::Arc;

/// Where an own hidden deposit's step 2 stands, at the app's call.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize))]
pub enum PqzAnonStepTwo {
    /// the note is in the pool at a final block: nothing is owed
    Landed,
    /// not final yet: `op`, an operation of this install that is out, may land: follow it, or send it again by `resend`; none: whoever
    /// sent it, it is at the head alone, and a reorganisation may still take it back
    Waits { op: Option<String> },
    /// to be sent
    Ready {
        #[cfg_attr(
            feature = "wasm",
            serde(serialize_with = "crate::wasm::handle::serialize")
        )]
        prepared: Arc<Prepared>,
    },
}

/// The SDK's own rows of the pool of `on`.
fn own<'r>(rows: &'r [Row], on: &On<'_>) -> impl Iterator<Item = (&'r Row, &'r PoolRow)> {
    let (chain, token) = (on.chain.to_owned(), hex(&on.token));
    let of = move |x: &&Row| x.chain == chain && x.contract.eq_ignore_ascii_case(&token);
    let rows = rows.iter().filter(of);
    rows.filter_map(|x| Some((x, x.pqz_pool.as_ref()?)))
}

fn step_two_of(p: &PoolRow, no: u64) -> bool {
    matches!(p.ends, Ends::StepTwo { deposit_no, .. } if deposit_no == no)
}

/// The live step 2 of the deposit `no`. One whose last block passed, or whose statement the token no longer builds, lands no more,
/// followed or not.
fn out(rows: &[Row], on: &On<'_>, no: u64, block: u64) -> Option<String> {
    let live = |(x, p): &(&Row, &PoolRow)| {
        let lands = x.may_land() && crate::op::submit::moved(x).is_none();
        lands && p.until.is_none_or(|u| block <= u) && step_two_of(p, no)
    };
    own(rows, on).find(live).map(|(x, _)| x.op.clone())
}

/// The operation the step 2 of the deposit `no` belongs to, by its step 1 of this install, whose message names `commitment`, or by an
/// earlier step 2, and how many it has (OPL-0001).
fn place(rows: &[Row], on: &On<'_>, no: u64, commitment: &PqzPoolDigest) -> Place {
    let named = [commitment.w0, commitment.w1].map(|w| w.to_be_bytes::<32>());
    let first = |p: &PoolRow, x: &Row| {
        let of = || super::withdraw::field(&x.message, "commitment");
        p.class == Class::StepOne && of().is_ok_and(|c| c == named.concat())
    };
    let group = own(rows, on).find(|(x, p)| first(p, x) || step_two_of(p, no));
    let n = own(rows, on).filter(|(_, p)| step_two_of(p, no)).count();
    Place {
        group: group.map(|(_, p)| p.group.clone()),
        n: n as u32,
        ..Place::default()
    }
}

/// Whether the deposit `no` is in the pool at `block`. Its record is public and names its depositor, and its step 2 names `no`: the read
/// tells no more. A record that is not there is a node behind the scan's: not yet.
async fn landed(sdk: &Sdk, on: &On<'_>, no: u64, block: BlockChoice) -> Result<bool, SdkError> {
    let (_, _, pool) = evm(sdk, on.chain)?;
    let (pool, token) = (&pool, Address::from(on.token));
    let r = pool.read_at_block(block, Purpose::Plain, |at| async move {
        let c = poolDepositsCall { from: no, count: 1 };
        whole(&at, page(pool, &at, token, c, (1, DEPOSIT)).await?, 1)
    });
    let page = r.await?.value;
    Ok(page.first().is_some_and(|d| d.status == LANDED))
}

async fn complete(
    sdk: &Arc<Sdk>,
    req: PqzAnonScanRequest,
    no: u64,
    until: u64,
    sends: Option<Address>,
) -> Result<PqzAnonStepTwo, SdkError> {
    // the depositor's PQZ key opens its credit; the entry itself nobody signs
    if req.signer.is_none() {
        return Err(SdkError::Argument);
    }
    let signer = KeyRef::Signed {
        signer: req.ua.clone(),
    };
    let h = spend_handle(sdk, &req)?;
    let on = On::of(sdk, &req, &h, Tier::Spend)?;
    let (chain_profile, _, pool) = evm(sdk, &req.chain)?;
    let (kept, st) = Kept::load(&on.at, &pool, false).await?;
    // before a scan of this pool there is no deposit of its own to name
    let seen = kept.seen.clone().ok_or(SdkError::Argument)?;
    let reader = Reader {
        pool: &pool,
        factory: Address::ZERO,
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let token = token_json(&reader, &seen.facts);
    let w = Words::new(&on.who, (&kept, &st.held, &seen.facts), token.clone());
    let own = w
        .deposit(no)
        .filter(|d| d.depositor.0 == on.who.ua && d.source == HIDDEN);
    let own = own.ok_or(SdkError::Argument)?;
    let commitment = own.commitment.clone();
    match own.status {
        LANDED => return Ok(PqzAnonStepTwo::Landed),
        SUNK => {}
        // taken back, or a status this build does not know
        _ => return Err(SdkError::Argument),
    }
    // it ends by a fact at a final block alone (PQP-0116)
    let last = final_block(&chain_profile);
    if landed(sdk, &on, no, last).await? {
        return Ok(PqzAnonStepTwo::Landed);
    }
    let early = landed(sdk, &on, no, BlockChoice::Latest).await?;
    let at = At::of(sdk, &req.chain, &req.token)?;
    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let last = pool.read_at_block(
        final_block(&chain_profile),
        Purpose::Plain,
        |at| async move { Ok(at.number) },
    );
    let last = last.await?.value;
    let rows = crate::op::state::rows(sdk).await?;
    let op = out(&rows, &on, no, last);
    if let Some(op) = op.as_ref().filter(|_| !early) {
        crate::op::submit::renew(sdk, op, last).await?;
    }
    if early || op.is_some() {
        return Ok(PqzAnonStepTwo::Waits { op });
    }
    // the figure step 1's look ahead priced (PQP-0091), before the credit is opened; the deposit waits for a chain that takes it
    let f = super::availability::asked(sdk, &req.chain, at.token).await?;
    let entry = Entry::DepositComplete;
    f.takes((sdk, &chain_profile), &t.modes(false), entry, 0)?;
    let reads = Op::reads(sdk, &req.chain, "pqz", &signer, None)
        .await?
        .with_quote(sdk, &req.chain, &signer, at.token)
        .await?
        .checked(f.check((sdk, &chain_profile))?)?;
    let reads = routed(sdk, reads, (&req.chain, &at.token, STEP_TWO), sends).await?;
    super::public::room(sdk, 1).await?;
    // --- no read from here (CLI-SDK-0010) ---
    let (words, key) = w.step_one(no).await?;
    let mut body = json!({
        "token": token, "domain": {"contract": hex(&at.token), "chainId": at.chain_id, "chainUid": hex(&at.chain_uid)},
        "depositNo": no, "validUntilBlock": until,
    });
    for k in ["creator", "commitment", "credit", "creatorMemo"] {
        if let Some(v) = words.get(k) {
            super::door::set(&mut body, k, v.clone())?;
        }
    }
    drop(w);
    drop((kept, st));
    let own = spend_handle(sdk, &req)?;
    // `scaas-ua` first opens the credit the chain gave and encrypts it again byte for byte: another one is `Argument`, nothing proved;
    // the proof off the runtime's own threads
    let built = sdk
        .heavy(move || {
            let keys = PqzPoolHandles {
                pqz: Some(key.key()),
                ..PqzPoolHandles::default()
            };
            own.call("poolDepositComplete", &body, &keys)
        })
        .await?;
    let of = |k: &str| built.get(k).cloned().ok_or(SdkError::Internal);
    let (note_in, leaf) = (of("noteIn")?, of("leaf")?);
    let leaf = unhex(leaf.as_str().ok_or(SdkError::Internal)?)?;
    let mut review = vec![
        line("deposit", &no.to_string()),
        line(
            "reveals",
            "that the deposit's note is made, never its amount",
        ),
    ];
    if let Some(a) = sends {
        review.extend(Way::Own(a).lines(
            "this account sends it: the chain shows it beside that deposit, and so its depositor, for good",
        ));
    }
    let args = json!({"n": note_in.clone(), "proof": of("proof")?, "pqzVerdict": no_verdict()});
    // the step has no signer of its own: the depositor's request asks its verdict (VS-0003)
    let ua = on.who.ua;
    let verdict = verdict(
        (&at, &t),
        (STEP_TWO, &args),
        &built,
        (&ua, Some(super::auth::By::Key(req.clone()))),
    )?;
    let prepared = finish(Built {
        at: &at,
        name: "PqzPoolNoteIn",
        class: Class::StepTwo,
        args,
        message: note_in,
        signer,
        kind: NATIVE_EVM,
        reads,
        review,
        ends: Ends::StepTwo {
            deposit_no: no,
            leaf,
        },
        until,
        from: (no, from.1),
        entry: Entry::DepositComplete,
        modes: t.modes(false),
        place: place(&rows, &on, no, &commitment),
        verdict,
    })?;
    let prepared = reviewed(sdk, prepared).await?;
    Ok(PqzAnonStepTwo::Ready { prepared })
}

impl Confidential {
    /// Prepares step 2 of the own hidden deposit `deposit_no` (PQP-0091): the transaction that makes the note, by itself, at any later time
    /// and on any install of the wallet. `req` is a scan's, its `signer` the depositor's key; scan first. It is called again until the
    /// answer is `Landed`: a step 2 is never given up, and only its last block or changed terms of the token make a new proof.
    /// `Argument`: no signer, a deposit that is not this UA's hidden one in the last scan, or one whose credit does not open and encrypt
    /// again as its own; `SignerPathUnconfigured`: an `OFFCHAIN` token none of whose verifier's signers the chain profile names an
    /// endpoint for; `NoFittingPath`: those it reaches are below the threshold, or the chain takes no verdict of theirs, both told
    /// before the credit is opened; `GasAboveTxCap`: its transaction is above a cap of the chain, told there too, the step still owed; `PqzOpeningUnsupported`: a token whose step 1 has no such read yet. It goes to the gateways that list
    /// the entry, or from the user's own `own_account` once `own_link` names it (PQP-0093 "The own account"; `ConfirmationMissing`:
    /// nothing read), a choice of this call alone; `SubmitPathNone`, nothing proved: no gateway lists it and no account is named. The
    /// deposit loses nothing by a refusal: a step 2 has no deadline.
    ///
    /// On an `OFFCHAIN` token its verdict is asked with the depositor's signature once it is submitted (PQP-0104), so `req.signer` stays
    /// the operation's; one that waits for its verdict goes on by [`crate::op::Op::resume`]. While an operation of this install is out, each
    /// call asks the gateways it was posted to for its job, and posts the same proof there again, with a new verdict, where the job waits
    /// for one or is gone (PQP-0130).
    pub async fn pqz_anon_deposit_complete(
        &self,
        req: PqzAnonScanRequest,
        deposit_no: u64,
        valid_until_block: u64,
        own_account: Option<String>,
        own_link: Option<ConfirmPayerLink>,
    ) -> Result<PqzAnonStepTwo, SdkError> {
        let own = chosen(own_account.as_ref(), own_link.as_ref())?;
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { complete(&sdk, req, deposit_no, valid_until_block, own).await })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "complete_tests.rs"]
mod tests;
