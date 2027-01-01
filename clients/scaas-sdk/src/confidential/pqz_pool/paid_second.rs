// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payer's second auditor C of a payout of the PQZ pool (spec 2026-12-27-second-auditor: SAU-0005, SAU-0033, SAU-0039, SAU-0040,
//! SAU-0070): its key at the head, what the payer is told of it, and the three proving calls of an untaxed payout that names it. The
//! taxed payout is `tax_pay.rs`. PQZ != Zether. UNAUDITED.
use super::door::{Handle, W};
use super::gas::{Entry, Modes};
use super::keys::Current;
use super::tip::Tip;
use crate::confidential::pqz_second::{
    verdict_form, Form, PqzSecondReview, Second, NO_REFERENCE_STEPS, REFERENCE_STEPS,
};
use crate::confidential::second_shared::{own, Named};
use crate::confidential::tax_read::no_second_key;
use crate::op::{hex, unhex, ReviewField};
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz::TokenKeyClass;
use scaas_ua::facade::pqz_pool::{
    PqzPoolDomain, PqzPoolHandles, PqzPoolKeyRecord, PqzPoolPayTo, PqzPoolReaderKey,
    PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolRules, PqzPoolSecondAuditor, PqzPoolSender,
    PqzPoolSpend, PqzPoolStepARecord, PqzPoolStepASecond, PqzPoolStepBArgs, PqzPoolStepBTo,
    PqzPoolToken, PqzPoolWithdrawBuilt,
};
use serde_json::{json, Value};

/// C of one payout: its UA, the payment's reference (0: none), and its key at the head.
#[derive(Clone)]
pub(super) struct Paid {
    pub ua: W,
    pub pay_id: W,
    pub key: Current,
}

/// The class of the keys a token of `scope` ([`super::keys::KeySpace::number`]) reads.
fn class((scope, opening): (u8, bool)) -> Result<TokenKeyClass, SdkError> {
    Ok(match scope {
        1 => TokenKeyClass::Registry,
        2 => TokenKeyClass::OffchainShared,
        3 => TokenKeyClass::OffchainToken { opening },
        _ => return Err(SdkError::Internal),
    })
}

impl Paid {
    /// C of a payout with `key`, its key at the head. `SecondAuditorKeyMissing`: none of the token's class, by what is missing (SAU-0027).
    pub(super) fn of(
        tip: &Tip,
        (ua, pay_id): (W, W),
        key: Option<Current>,
    ) -> Result<Paid, SdkError> {
        let class = class((tip.scope, tip.opening))?;
        let key = key.filter(|k| !class.opening() || !k.open_kem.0.is_empty());
        let key = key.ok_or_else(|| no_second_key(&ua, class))?;
        Ok(Paid { ua, pay_id, key })
    }

    /// What the payer is told of C before a payout in two `steps`, or in one.
    pub(super) fn told(&self, tip: &Tip, steps: bool) -> Result<Vec<ReviewField>, SdkError> {
        let second = Second {
            ua: self.ua,
            version: self.key.version,
            class: class((tip.scope, tip.opening))?,
            logged: false,
        };
        let form = Form::Pool {
            steps,
            taxed: false,
        };
        let mut out = second.told(form, Some(self.pay_id));
        out.extend(steps.then(|| reference(&self.pay_id)));
        Ok(out)
    }

    /// As step A names it.
    fn step(&self) -> PqzPoolStepASecond {
        PqzPoolStepASecond {
            ua: self.ua,
            pay_id: self.pay_id,
        }
    }
}

/// What step A says of the payment's reference, which nothing adds to it later (SAU-0070).
pub(super) fn reference(pay_id: &W) -> ReviewField {
    let v = match *pay_id == [0; 32] {
        true => NO_REFERENCE_STEPS,
        false => REFERENCE_STEPS,
    };
    own("secondAuditor.reference", v.into())
}

/// C is neither the payout's `recipient` nor the token's auditor (SAU-0004, step 4); the payer is not compared, for the chain shows none.
pub(super) fn apart(ua: &W, recipient: &W, auditor: Option<&W>) -> Result<(), SdkError> {
    match ua == recipient || Some(ua) == auditor {
        true => Err(SdkError::SecondAuditorAsParty(hex(ua))),
        false => Ok(()),
    }
}

/// The modes of a payout that names C. `PoolReleaseUnsupported` on a token whose verdicts are its verifier's ([`verdict_form`]).
pub(super) fn modes(m: Modes) -> Result<Modes, SdkError> {
    verdict_form(m.offchain)?;
    Ok(Modes { second: true, ..m })
}

/// [`PqzSecondReview`] of the payout `payment`, whose lines on C are `told`; of one to build, held to the word the person confirmed.
pub(super) fn reviewed(
    named: &Named,
    payment: Vec<ReviewField>,
    told: &[ReviewField],
) -> Result<PqzSecondReview, SdkError> {
    let fields = [payment, told.to_vec()].concat();
    crate::confidential::pqz_second::reviewed(named, &fields)
}

/// The sentences of the one confirmation where one way out of a step A with C does not fit the chain (SAU-0070).
pub(super) const ONLY_UNTAXED_FITS: &str = "on this chain only the untaxed form finishes this payment, and no payout without the second \
auditor finishes this record; if it is refused after step A the payment waits, and where the token's authority can no longer lift the \
refusal, until the chain's block limit is raised";
pub(super) const ONLY_TAXED_FITS: &str = "on this chain only the taxed form finishes this payment, and no payout without the second auditor \
finishes this record; if it is refused after step A the payment waits, and where the token's authority can no longer lift the refusal, \
until the chain's block limit is raised";

/// The line of a step A with C whose payout the taxed way out cannot finish.
pub(super) fn only_untaxed() -> ReviewField {
    own("secondAuditor.waysOut", ONLY_UNTAXED_FITS.into())
}

fn record(k: &Current) -> PqzPoolKeyRecord {
    PqzPoolKeyRecord {
        scope: k.scope,
        version: k.version,
        pqz_key_hash: k.key.1,
        open_kem_hash: k.open_kem.1,
    }
}

fn reader<'a>(ua: W, k: &'a Current, record: &'a PqzPoolKeyRecord) -> PqzPoolReaderKey<'a> {
    PqzPoolReaderKey {
        ua,
        key: &k.key.0,
        open_kem: (!k.open_kem.0.is_empty()).then_some(&k.open_kem.0),
        record,
    }
}

fn spender(h: Handle) -> Result<PqzPoolSpend, SdkError> {
    match h {
        Handle::Spend(k) => Ok(k),
        _ => Err(SdkError::Internal),
    }
}

/// The payee's request of a proving call's `to`, with the key the wallet holds of it.
fn request(to: &Value) -> Result<(PqzPoolRequest, Option<Vec<u8>>), SdkError> {
    let q = to.get("request").ok_or(SdkError::Internal)?;
    let held = to.get("held").and_then(Value::as_str).map(unhex);
    let q = PqzPoolRequest::read(q, PqzPoolRequestOrigin::OffChain)?;
    Ok((q, held.transpose()?))
}

fn number(body: &Value, k: &str) -> Result<u64, SdkError> {
    body.get(k)
        .and_then(Value::as_u64)
        .ok_or(SdkError::Internal)
}

/// As the door's own answer of a payout, with the entry's `a`.
fn built(b: &PqzPoolWithdrawBuilt) -> Value {
    let out = b.out.as_ref().map(|o| {
        json!({"u": hex(&o.u), "vRecipient": hex(&o.v_recipient), "vAuditor": hex(&o.v_auditor),
            "openingTo": o.opening_to, "openingAuditor": o.opening_auditor})
    });
    json!({"op": b.op, "stmt": hex(&b.stmt), "proof": hex(&b.proof), "out": out, "a": b.second})
}

/// The struct of a payout whose entry takes `args`: its twin's `op`, and with C the words its `a` names C by.
pub(super) fn message(mut op: Value, args: &Value) -> Result<Value, SdkError> {
    for k in ["secondAuditorUA", "secondAuditorKeyVersion", "payId"] {
        if let Some(v) = args.pointer(&format!("/a/{k}")) {
            super::door::set(&mut op, k, v.clone())?;
        }
    }
    Ok(op)
}

/// The first spend of a hidden payout with C, proved from the `body` of its twin's proving call: a step A, or the merged payout.
/// `auditor`: the token's, where it has one.
pub(super) async fn first(
    sdk: &Sdk,
    h: Handle,
    body: Value,
    (entry, c): (Entry, Paid),
    auditor: Option<(W, Current)>,
) -> Result<Value, SdkError> {
    #[cfg(test)]
    sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let k = spender(h)?;
    let made = move || {
        let (q, held) = request(body.get("to").ok_or(SdkError::Internal)?)?;
        let to = PqzPoolPayTo {
            request: &q,
            held: held.as_deref(),
        };
        let amount = number(&body, "amount")?;
        let args = json!({"args": body.get("args").ok_or(SdkError::Internal)?});
        let none = PqzPoolHandles::default();
        let b = match entry {
            Entry::StepA { .. } => {
                let fee_b = number(&body, "feeB")?;
                let auditor = auditor.map(|a| a.0);
                let second = c.step();
                k.with_spend_args(&args, &none, |a| {
                    k.prove_withdraw_step_a_second_auditor(a, &to, auditor, &second, amount, fee_b)
                })
            }
            Entry::WithdrawHidden { .. } => {
                let of = auditor.as_ref().map(|(ua, k)| (*ua, k, record(k)));
                let of = of.as_ref().map(|(ua, k, r)| reader(*ua, k, r));
                let own = record(&c.key);
                let second = PqzPoolSecondAuditor {
                    key: reader(c.ua, &c.key, &own),
                    pay_id: c.pay_id,
                };
                k.with_spend_args(&args, &none, |a| {
                    k.prove_withdraw_hidden_second_auditor(a, &to, of.as_ref(), &second, amount)
                })
            }
            _ => return Err(SdkError::Internal),
        };
        Ok(built(&b??))
    };
    sdk.heavy(made).await
}

/// The token's words as the typed call takes them.
pub(super) fn rules(tip: &Tip) -> PqzPoolRules {
    PqzPoolRules {
        creator: tip.creator,
        association: tip.association != 0,
        auditor_link: tip.link,
        withdraw_form: tip.form,
        auditor: tip.auditor,
        opening: tip.opening,
        key_scope: tip.scope,
        reads_agreed: true,
    }
}

/// The record of a step A as the door's `record` holds it, for the typed call.
pub(super) fn landed(v: &Value) -> Result<PqzPoolStepARecord, SdkError> {
    fn of<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], SdkError> {
        let b = v.get(k).and_then(Value::as_str).map(unhex);
        let b = b.ok_or(SdkError::Internal)??;
        b.try_into().map_err(|_| SdkError::Internal)
    }
    let digest = |k: &str| {
        let b = of::<64>(v, k)?;
        let mut out = [0u64; 8];
        for (o, w) in out.iter_mut().zip(b.as_chunks::<8>().0) {
            *o = u64::from_be_bytes(*w);
        }
        Ok::<_, SdkError>(out)
    };
    Ok(PqzPoolStepARecord {
        nullifier: digest("nullifier")?,
        salt: of(v, "salt")?,
        cw: digest("cw")?,
        w_memo: of(v, "wMemo")?,
        recipient: of(v, "recipient")?,
    })
}

/// What a step B of a step A that named C is built from, every read of it made.
pub(super) struct StepB {
    pub token: PqzPoolToken,
    pub domain: PqzPoolDomain,
    pub rules: PqzPoolRules,
    pub record: PqzPoolStepARecord,
    /// the payee's kept request, or its key record from the pages
    pub to: Result<Value, (W, Current)>,
    pub auditor: Option<(W, Current)>,
    pub sender: PqzPoolSender,
}

/// The step B of a step A that named C, whose UA and reference are that record's.
pub(super) async fn step_b(sdk: &Sdk, h: Handle, b: StepB, c: Paid) -> Result<Value, SdkError> {
    #[cfg(test)]
    sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let k = spender(h)?;
    let made = move || {
        let asked = b.to.as_ref().ok().map(request).transpose()?;
        let (to_record, auditor_record, own) = (
            b.to.as_ref().err().map(|(_, k)| record(k)),
            b.auditor.as_ref().map(|(_, k)| record(k)),
            record(&c.key),
        );
        let to = match (&asked, &b.to, &to_record) {
            (Some((q, held)), ..) => PqzPoolStepBTo::Request(PqzPoolPayTo {
                request: q,
                held: held.as_deref(),
            }),
            (None, Err((ua, k)), Some(r)) => PqzPoolStepBTo::Registered(reader(*ua, k, r)),
            _ => return Err(SdkError::Internal),
        };
        let auditor = b.auditor.as_ref().zip(auditor_record.as_ref());
        let args = PqzPoolStepBArgs {
            token: &b.token,
            domain: &b.domain,
            rules: b.rules,
            record: &b.record,
            amount: None,
            to,
            auditor: auditor.map(|((ua, k), r)| reader(*ua, k, r)),
            sender: b.sender,
        };
        let second = reader(c.ua, &c.key, &own);
        Ok(built(&k.prove_withdraw_step_b_second_auditor(
            &args,
            &c.step(),
            &second,
        )?))
    };
    sdk.heavy(made).await
}

#[cfg(all(test, feature = "vectors"))]
#[path = "paid_second_tests.rs"]
pub(super) mod tests;
