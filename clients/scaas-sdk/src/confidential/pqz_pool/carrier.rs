// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A debit's or step 1's request on a store for others to land (spec §20, PQP-0096, VS-0032): what the holder puts beside the request,
//! and a carrier's steps over a row anyone may have written: its id recomputed, a result used once its verdict and its signature are
//! checked, the node job built from the named fields and posted, the job followed. The node and the token check everything again, so a
//! wrong row costs its carrier a refusal. A direct form is no node's job: its carrier sends the transaction itself, [`Carried::direct`].
//! A row in ABI, put for a signer whose result fits no JSON, is not read here: a row a carrier cannot decode is skipped.
//! UNAUDITED.
use super::price::{Admission, Encoding, Worst};
use super::verifier::{
    class, sig_field, About, Life, On, Paths, Phase, Renewal, Side, Times, ENTRIES,
};
use crate::op::{addr20, hex, unhex};
use crate::{Sdk, SdkError};
use scaas_rpc::node::NodeClient;
use scaas_ua::facade::pqz_pool::{pqz_direct_calldata, pqz_request_id, PqzPoolDomain};
use scaas_ua::wallet::entries::{entry, entry_rows, Built};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

type W = [u8; 32];

/// More than VS-0005's `body_limit` of any set with a row's own part, read before a parser sees the row; its nesting with it.
const ROW_MAX: usize = 16 << 20;
const ROW_DEPTH: usize = 7;

/// `MetaTxLib.UAEnvelope` by its fields: the four `uint256` decimal strings, `mode` a number.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Envelope {
    from: String,
    batch: String,
    nonce: String,
    valid_until: String,
    mode: u32,
    relayer: String,
    fee: String,
    fee_recipient: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedForm {
    envelope: Envelope,
    auth: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Row {
    v: u8,
    verifier: String,
    expires_at: String,
    request: Value,
    // absent, never `null`
    #[serde(default, deserialize_with = "some")]
    signed_form: Option<SignedForm>,
}

fn some<'d, D: serde::Deserializer<'d>>(d: D) -> Result<Option<SignedForm>, D::Error> {
    SignedForm::deserialize(d).map(Some)
}

/// `signedForm` of the signed operation `message` of `entry` with its `auth` (VS-0032). `Argument`: an entry no `pqzAuth` authenticates,
/// or a hint the envelope signs that is not empty, which the row has no field for.
pub(crate) fn signed_form(entry: &str, message: &Value, auth: &Value) -> Result<Value, SdkError> {
    let hint = message.get("accHint").and_then(Value::as_str);
    if class(entry)? != Renewal::Own("pqzAuth") || hint != Some("0x") {
        return Err(SdkError::Argument);
    }
    let o = message.as_object().ok_or(SdkError::Argument)?;
    let names = [
        "from",
        "batch",
        "nonce",
        "validUntil",
        "mode",
        "relayer",
        "fee",
        "feeRecipient",
    ];
    let of: Map<String, Value> = names
        .iter()
        .filter_map(|k| Some(((*k).to_owned(), o.get(*k)?.clone())))
        .collect();
    // its own form: a field missing or of another type is refused before it is on a store
    let envelope: Envelope =
        serde_json::from_value(Value::Object(of)).map_err(|_| SdkError::Argument)?;
    let form = SignedForm {
        envelope,
        auth: auth.clone(),
    };
    serde_json::to_value(form).map_err(|_| SdkError::Internal)
}

/// A request row as a carrier holds it.
pub(crate) struct Carried {
    life: Life,
    /// a first round was made, which takes the request as sent on every path
    begun: bool,
    form: Option<SignedForm>,
}

crate::text::name_only!(Carried);

impl Carried {
    /// Step 1: `row`'s bytes read, for the token of `domain` whose verifier now is `side`. `Argument`: a row a reader skips; `VerdictRefused`:
    /// one of another verifier or epoch, over which no verdict is good any more.
    pub(crate) fn read(row: &[u8], domain: &PqzPoolDomain, side: &Side) -> Result<Self, SdkError> {
        let bad = || SdkError::Argument;
        if row.len() > ROW_MAX || scaas_ua::json::depth_within(row, ROW_DEPTH).is_err() {
            return Err(bad());
        }
        let r: Row = serde_json::from_slice(row).map_err(|_| bad())?;
        let request = r.request;
        // recomputed from the request, every field of it named; the row's own id is the store's
        let id = pqz_request_id(&request)?;
        let text = |k: &str| request.get(k).and_then(Value::as_str).ok_or_else(bad);
        let word =
            |k: &str| -> Result<W, SdkError> { unhex(text(k)?)?.try_into().map_err(|_| bad()) };
        let secs = |k: &str| text(k)?.parse::<u64>().map_err(|_| bad());
        let copied =
            r.v == 1 && r.verifier == text("verifier")? && r.expires_at == text("expiresAt")?;
        let token = addr20(&text("token")?.to_ascii_lowercase())?;
        let here = token == domain.contract
            && request.get("chainId").and_then(Value::as_u64) == Some(domain.chain_id);
        if !copied || !here {
            return Err(bad());
        }
        let epoch = request.get("pqzVerifierEpoch").and_then(Value::as_u64);
        if word("verifier")? != side.ua || epoch != Some(side.epoch.into()) {
            return Err(SdkError::VerdictRefused);
        }
        let mut named = request.get("op").and_then(Value::as_object).cloned();
        let named = named.as_mut().ok_or_else(bad)?;
        let entry = named.remove("entry").ok_or_else(bad)?;
        let entry = ENTRIES.iter().find(|e| entry == **e).ok_or_else(bad)?;
        if r.signed_form.is_some() && class(entry)? != Renewal::Own("pqzAuth") {
            return Err(bad());
        }
        let field = sig_field(entry)?;
        let about = About {
            chain_id: domain.chain_id,
            token,
            entry,
            args: named.remove("args").ok_or_else(bad)?,
            named: named.clone(),
            statement: unhex(text("statement")?)?,
            proof: unhex(text("proof")?)?,
            subject: word("subject")?,
        };
        let t = Times {
            expires_at: secs("expiresAt")?,
            valid_until: secs("verdictValidUntil")?,
        };
        let auth = request.get(field).cloned().ok_or_else(bad)?;
        // whoever of the verifier's signers answers: a carrier prices nothing
        let all = side.verifier.signers().iter();
        let all = Admission {
            signers: all.map(|s| (s.index, Encoding::Json)).collect(),
            worst: Worst::default(),
        };
        let mut life = Life::with_auth(&about, side, t, (field, auth), &all)?;
        (life.id, life.request) = (id, request);
        Ok(Carried {
            life,
            begun: false,
            form: r.signed_form,
        })
    }

    #[cfg(test)]
    pub(super) fn life(&self) -> &Life {
        &self.life
    }

    /// Step 2: one round over the results under the recomputed id, and the verdict once one holds: expected of the row's own statement and
    /// proof, signed by the token's verifier now, good at the head time `head` with the `margin`. `None`: none yet.
    pub(crate) async fn verdict(
        &mut self,
        on: &On<'_>,
        chain: (&Sdk, &str),
        paths: &Paths,
        (head, margin): (u64, u64),
    ) -> Result<Option<Value>, SdkError> {
        let side = on.side;
        if self.life.phase(head, &side.ua, side.epoch, margin) == Phase::Over {
            return Err(SdkError::VerdictRefused);
        }
        if !std::mem::replace(&mut self.begun, true) {
            self.life.carried(paths);
        }
        self.life.round(on, chain, paths, head).await;
        self.life.put(on, chain, paths).await;
        on.usable(chain.0, chain.1, std::slice::from_ref(&self.life))
            .await
    }

    /// Step 3: the signed operation with `verdict`, its node job in `op`, by the request's named fields and the envelope alone. `Argument`:
    /// no signed form, or an entry with a field the request does not name.
    pub(crate) fn operation(&self, verdict: &Value) -> Result<Built, SdkError> {
        let form = self.form.as_ref().ok_or(SdkError::Argument)?;
        let r = &self.life.request;
        let of = |k: &str| r.get(k).cloned().ok_or(SdkError::Internal);
        let mut op = r
            .get("op")
            .and_then(Value::as_object)
            .cloned()
            .ok_or(SdkError::Internal)?;
        let name = op.remove("entry").ok_or(SdkError::Internal)?;
        let rows = entry_rows();
        let row = rows
            .iter()
            .find(|e| name == e.entry && e.name.starts_with("UA") && e.kinds.contains(&"pqz"))
            .ok_or(SdkError::Argument)?;
        op.remove("binding");
        let mut args = op.remove("args").ok_or(SdkError::Internal)?;
        // step 1: the view's `t` is the job's `args`, its two others the job's of the same names
        if name == "mtxPoolDepositHidden" {
            let o = args.as_object_mut().ok_or(SdkError::Argument)?;
            let t = o.remove("t").ok_or(SdkError::Argument)?;
            op.append(o);
            args = t;
        }
        let mut message = op;
        message.insert("args".into(), args);
        message.insert("proof".into(), of("proof")?);
        message.insert("accHint".into(), "0x".into());
        let envelope = serde_json::to_value(&form.envelope).map_err(|_| SdkError::Internal)?;
        message.extend(envelope.as_object().cloned().unwrap_or_default());
        // CTR-PQZ-0036: the fee word the proof is over, the statement's ninth
        let statement = unhex(of("statement")?.as_str().unwrap_or_default())?;
        let fee = statement.get(8 * 32..9 * 32).ok_or(SdkError::Argument)?;
        let (high, low) = fee.split_at(24);
        if high.iter().any(|b| *b != 0) {
            return Err(SdkError::Argument);
        }
        let fee = low.iter().fold(0u64, |a, b| a << 8 | u64::from(*b));
        let extra =
            json!({"pqzAuth": of("pqzAuth")?, "pqzVerdict": verdict, "pqz_fee": fee.to_string()});
        let to = addr20(
            &of("token")?
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase(),
        )?;
        let message = Value::Object(message);
        Ok(entry(row.name, "pqz", &to, &message, &extra, &form.auth)?)
    }

    /// Step 4: the calldata of a direct form with `verdict`, for the carrier's own transaction to the token (PQP-0096: no node takes it as a
    /// job). `Argument`: a row with a signed form, or a request whose proof is over one.
    pub(crate) fn direct(&self, verdict: &Value) -> Result<Vec<u8>, SdkError> {
        if self.form.is_some() {
            return Err(SdkError::Argument);
        }
        Ok(pqz_direct_calldata(&self.life.request, verdict)?)
    }

    /// Step 3's post, to the node `i` of `node` under the carrier's own namespace `scope`: the `uid` of the job to follow, this one's or that
    /// of the namespace's live job of the same operation.
    pub(crate) async fn post(
        &self,
        (node, i): (&NodeClient, usize),
        scope: &str,
        op: &Built,
    ) -> Result<u64, SdkError> {
        let op = op.op.as_ref().ok_or(SdkError::Internal)?;
        let chain = self.life.request.get("chainId").and_then(Value::as_u64);
        let job = json!({
            "origin": {"scope": scope, "producer": "pqz.carrier", "key": hex(&self.life.id), "generation": 0},
            "client_ref": hex(&self.life.id),
            "chain_key": format!("evm:{}", chain.ok_or(SdkError::Internal)?),
            "kind": "ua_metatx",
            "payload": {"op": op},
        });
        Ok(node.submit_job_at(i, &job).await?)
    }
}
