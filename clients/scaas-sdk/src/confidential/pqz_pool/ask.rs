// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The verdict of an operation written ahead Committed (OPL-0005 (b), PQP-0104, PQP-0105): asked of the token's own signers by an
//! authenticated request, at their endpoints and stores, one round a call. What was asked is the caller's to keep on the row before a
//! round, so that a restart asks the same request; the operation's own signature authenticates every renewal. UNAUDITED.
use super::carrier::signed_form;
use super::price::{counted, Admission, Asked, Encoding, Verifier, Worst, SIG_MAX_FLOOR};
use super::verifier::{
    reach, read, renewal, times, About, Action, Life, On, Paths, Phase, Renewal, Side, ENTRIES,
};
use crate::op::{addr20, hex, unhex};
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz_pool::PqzPoolDomain;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

type W = [u8; 32];

/// The caps of a signer the configuration names none of: `(sig_max, request_max_secs, valid_max_secs)`, VS-0005's floor and VS-0004's
/// default, a verdict's time as short; a signer with less answers so, and is asked with shorter ones.
pub(super) const CAPS: (usize, u64, u64) = (SIG_MAX_FLOOR, 600, 600);

/// Where the signers of a chain's tokens are asked, and their operators' caps. The chain profile fills it with the pool's
/// configuration (Task 35); until then no chain has one and every debit is `at-send`.
#[derive(Clone, Default)]
pub(crate) struct Lean {
    pub paths: Paths,
    pub caps: BTreeMap<W, (usize, u64, u64)>,
}

/// The entries whose own signature authenticates their request. The taxed payment's row does not ask here yet: it stays `at-send`.
const AT_REQUEST: [&str; 8] = [
    "mtxConfidentialTransferSingle",
    "mtxConfidentialTransferSingleCompact",
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxUnshield",
    "mtxUnshieldUnwrap",
    "mtxPoolDepositHidden",
    "mtxPoolRagequit",
];

/// The review field `commitment` of an `OFFCHAIN` operation of `entry`, decided by the configuration alone.
pub(crate) fn at_request(sdk: &Sdk, chain: &str, entry: &str) -> bool {
    AT_REQUEST.contains(&entry) && sdk.lean(chain).is_some()
}

/// What was asked and answered, on the row.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// the newest first, while a verdict over one can be used
    lives: Vec<Life>,
    /// the signers this proof or statement is not asked of again
    ended: Vec<W>,
    /// those asked in ABI from now on
    abi: Vec<W>,
    /// how often a signer found the times too long: the caps halved each time
    shorter: u32,
    /// a new request is due before this one's end
    renew: bool,
}

/// What every request over one proof shares: kept once on the row, not in each.
const SHARED: [&str; 3] = ["op", "statement", "proof"];

/// The asking of one row in this call.
pub(crate) struct Ask {
    lean: Arc<Lean>,
    side: Side,
    domain: PqzPoolDomain,
    registry: scaas_ua::Domain,
    head: u64,
    chain: String,
    request: Value,
    kept: Kept,
}

/// The lengths of a `UASig`'s leaf signatures, by its named form.
fn leaves(sig: &Value, out: &mut Vec<usize>) {
    let members = sig.get("members").and_then(Value::as_array);
    match members.filter(|m| !m.is_empty()) {
        Some(m) => m.iter().for_each(|m| leaves(m, out)),
        None => {
            let s = sig.get("signature").or(sig.get("sig"));
            let n = s
                .and_then(Value::as_str)
                .map_or(usize::MAX, |s| (s.len() / 2).saturating_sub(1));
            out.push(n);
        }
    }
}

impl Ask {
    /// The requests of the row whose stored part is `pending` (`{request, sig, extra, asked?}`) and message `message`, a new one among them
    /// where one is due; nothing has left yet: [`Ask::kept`] is written first. `VerdictRefused`: nobody can be asked.
    pub(crate) async fn open(
        sdk: &Sdk,
        chain: &str,
        message: &Value,
        pending: &Value,
    ) -> Result<Self, SdkError> {
        let request = pending.get("request").ok_or(SdkError::Internal)?;
        let text = |k: &str| {
            request
                .get(k)
                .and_then(Value::as_str)
                .ok_or(SdkError::Internal)
        };
        let lean = sdk.lean(chain).ok_or(SdkError::VerdictRefused)?;
        let (side, line) = read(sdk, chain, text("token")?).await?;
        let (chain_profile, chain_id, pool) = crate::op::evm(sdk, chain)?;
        let (_, head) = crate::op::head(&pool).await?;
        let uid: W = unhex(&chain_profile.chain_uid)?
            .try_into()
            .map_err(|_| SdkError::Argument)?;
        let mut kept: Kept = match pending.get("asked") {
            None => Kept::default(),
            Some(k) => serde_json::from_value(k.clone()).map_err(|_| SdkError::Internal)?,
        };
        for l in &mut kept.lives {
            for k in SHARED {
                let of = l.request.as_object_mut().ok_or(SdkError::Internal)?;
                of.insert(k.into(), request.get(k).cloned().unwrap_or_default());
            }
        }
        let margin = sdk.limits.verdict_margin_secs;
        let phase = |l: &Life| l.phase(head, &side.ua, side.epoch, margin);
        kept.lives.retain(|l| phase(l) != Phase::Over);
        let open = kept
            .lives
            .iter()
            .any(|l| phase(l) == Phase::Open && l.goes_on());
        let mut ask = Ask {
            domain: PqzPoolDomain {
                contract: addr20(&text("token")?.to_ascii_lowercase())?,
                chain_id,
                chain_uid: uid,
            },
            registry: line.domain(None, chain_id, uid),
            head,
            chain: chain.into(),
            request: request.clone(),
            lean,
            side,
            kept,
        };
        let held = ask.on().verdict(&ask.kept.lives, None, |_| true)?.is_some();
        if !held && (ask.kept.renew || !open) {
            match ask.renewed(message, pending, margin)? {
                Some(l) => {
                    ask.kept.renew = false;
                    ask.kept.lives.insert(0, l);
                }
                None if ask.kept.lives.is_empty() => return Err(SdkError::VerdictRefused),
                None => {}
            }
        }
        Ok(ask)
    }

    fn on(&self) -> On<'_> {
        On {
            domain: &self.domain,
            registry: &self.registry,
            side: &self.side,
        }
    }

    /// A new request over the row's statement and proof, by its own signature (PQP-0104). `None`: the signers that can be asked now reach no
    /// verdict, their caps leave no time, or the last request ends at the same time, which the same signer would answer as it did.
    fn renewed(
        &self,
        message: &Value,
        pending: &Value,
        margin: u64,
    ) -> Result<Option<Life>, SdkError> {
        let (side, r) = (&self.side, &self.request);
        let text = |k: &str| r.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);
        let op = r.get("op").and_then(Value::as_object);
        let mut named: Map<String, Value> = op.cloned().ok_or(SdkError::Internal)?;
        let entry = named.remove("entry").ok_or(SdkError::Internal)?;
        let entry = ENTRIES.iter().find(|e| entry == **e);
        let entry = *entry.ok_or(SdkError::Internal)?;
        let Renewal::Own(field) = renewal(entry, side)? else {
            return Err(SdkError::Internal);
        };
        let auth = pending.pointer(&format!("/extra/{field}"));
        let auth = auth.ok_or(SdkError::Internal)?;
        let mut lens = vec![];
        leaves(auth, &mut lens);
        let caps = |ua: &W| {
            let (sig, request, valid) = self.lean.caps.get(ua).copied().unwrap_or(CAPS);
            let n = self.kept.shorter.min(63);
            (sig, request >> n, valid >> n)
        };
        let mut reached = reach(side, &self.lean.paths, caps);
        reached.retain(|x| !self.kept.ended.contains(&x.ua));
        let asked = Asked {
            chain_id: self.domain.chain_id,
            epoch: side.epoch.into(),
            valid_until: self.head.saturating_add(3_600),
            auth: &lens,
            margin,
        };
        let (member, threshold) = match &side.verifier {
            Verifier::Single(s) => (false, s.weight),
            Verifier::Msig { threshold, .. } => (true, *threshold),
        };
        let (mut signers, mut weight, mut least) = (vec![], 0u64, (u64::MAX, u64::MAX));
        for s in side.verifier.signers() {
            let Some(mut e) = counted(s, member, &reached, &asked) else {
                continue;
            };
            if self.kept.abi.contains(&s.ua) {
                e = Encoding::Abi;
            }
            let (_, request, valid) = caps(&s.ua);
            least = (least.0.min(request), least.1.min(valid));
            weight = weight.saturating_add(s.weight);
            signers.push((s.index, e));
        }
        if signers.is_empty() || weight < threshold {
            return Ok(None);
        }
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
        let pick = |n: u64| u64::from_le_bytes(b) % n.max(1);
        let Some(t) = times(self.head, least, None, margin, pick) else {
            return Ok(None);
        };
        let last = self.kept.lives.first();
        if last.is_some_and(|l| l.expires_at == t.expires_at) {
            return Ok(None);
        }
        let about = About {
            chain_id: self.domain.chain_id,
            token: self.domain.contract,
            entry,
            args: named.remove("args").ok_or(SdkError::Internal)?,
            named,
            statement: unhex(text("statement")?)?,
            proof: unhex(text("proof")?)?,
            subject: unhex(text("subject")?)?
                .try_into()
                .map_err(|_| SdkError::Internal)?,
        };
        let admitted = Admission {
            signers,
            worst: Worst::default(),
        };
        let mut l = Life::with_auth(&about, side, t, (field, auth.clone()), &admitted)?;
        if field == "pqzAuth" {
            // the operation is committed: whoever reads the store may land it
            let sig = pending.get("sig").ok_or(SdkError::Internal)?;
            l.signed_form = Some(signed_form(entry, message, sig)?);
        }
        Ok(Some(l))
    }

    /// What the row keeps as `asked`.
    pub(crate) fn kept(&self) -> Result<Value, SdkError> {
        let mut k = self.kept.clone();
        for r in k.lives.iter_mut().filter_map(|l| l.request.as_object_mut()) {
            SHARED.iter().for_each(|k| drop(r.remove(*k)));
        }
        serde_json::to_value(k).map_err(|_| SdkError::Internal)
    }

    /// One round, and the verdict once the chain takes it: `{pqzVerdict, sig}`. `None`: none yet.
    pub(crate) async fn round(&mut self, sdk: &Sdk) -> Result<Option<Value>, SdkError> {
        let Ask {
            lean,
            side,
            domain,
            registry,
            head,
            chain,
            kept,
            ..
        } = self;
        let on = On {
            domain,
            registry,
            side,
        };
        let mut said = vec![];
        for (n, l) in kept.lives.iter_mut().enumerate() {
            let out = l.round(&on, (sdk, chain), &lean.paths, *head).await;
            for (ua, a) in out {
                said.push((n, ua, a, l.encoding(&ua)));
            }
        }
        for (n, ua, action, asked) in said {
            let abi = asked == Some(Encoding::Json);
            match action {
                Action::FixRequest | Action::EndStatement | Action::EndProof => kept.ended.push(ua),
                Action::AskInAbi if !abi => kept.ended.push(ua),
                // an older request's answer asks nothing the newest did not
                _ if n > 0 => {}
                Action::AskInAbi => {
                    kept.abi.push(ua);
                    kept.renew = true;
                }
                Action::ShorterTimes => {
                    kept.shorter += 1;
                    kept.renew = true;
                }
                Action::NewRequest | Action::ReadChain => kept.renew = true,
                Action::SameAgain | Action::NextEndpoint => {}
            }
        }
        on.usable(sdk, chain, &kept.lives).await
    }
}

/// The verdict request of an operation written ahead Committed, as its row keeps it.
pub(crate) fn stored(
    (chain, token): (&str, &str),
    op: Value,
    (statement, proof): (&[u8], &str),
    subject: &W,
) -> Value {
    json!({"commitment": "at-request", "chain": chain, "token": token, "op": op, "statement": hex(statement), "proof": proof,
        "subject": hex(subject)})
}
