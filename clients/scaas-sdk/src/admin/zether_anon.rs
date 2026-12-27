// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The issuer's exclusion and the ASP's root post (Zether anonymity L4 Task 26; ZAP-0077's issuer and ASP rows, ZAP-0025,
//! ZAP-0026, CTR-GOV-0034).
//!
//! An exclusion's `siblings` are rebuilt here from the token's deposit pages and checked against its newest association root;
//! the label is in no request. A native holder of `FREEZE` sends `poolExclude` itself; a UA goes through the chain profile's
//! router. A deposit that lands meanwhile makes the path stale: the operation is then `PreparedStale` before anything is
//! signed, by `submit` as by an `msig` member's `Op::member_sign`, and the same call again rebuilds the siblings alone, for a
//! new confirmation; members on several devices then all prepare and sign again. Nothing here signs a second time by itself.
//! UNAUDITED.
use super::{Admin, Row};
use crate::confidential::pool_deposit::{At, Depositor};
use crate::confidential::pool_gas::{PoolEntry, PoolFacts};
use crate::confidential::pool_ragequit::front;
use crate::confidential::pool_read::exclusion_path;
use crate::confidential::ZETHER_KIND;
use crate::op::row::{Ends, PoolRow};
use crate::op::{addr20, dec, evm, field, hex, Draft, KeyRef, Op, Prepared, ReviewField, Source};
use crate::wallet::ops::{id32, Envelope};
use crate::wallet::{NativeQuote, NativeSend};
use crate::{Sdk, SdkError};
use scaas_ua::wallet::{check_exclude, sign_exclude, CheckedExclusion, ExcludeShown, Signer};
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub(crate) const EXCLUDE: &str = "UAZetherPoolExclude";
/// `associationMode` (ZAP-0044).
const NAMED_ASP: u8 = 2;

/// `zether_anon_exclude`: a deposit's label taken out of the association set, for good.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonExclude {
    /// the holder of `FREEZE` on the token: a UA's key or an `msig` UA by its slots, through the router, or a native EVM key,
    /// which sends the call itself. Who may be given the role is the token's level (CTR-GOV-0038: any holder, or an `msig` or a
    /// contract, or a contract alone); the chain refuses a key that does not hold it
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    /// `0x` + 64 hex
    pub label: String,
    /// the issuer's own case reference, `0x` + 64 hex, not zero
    pub reference: String,
    /// the router's lane, decimal; of no use to a native holder, as is `envelope`
    pub batch: String,
    /// no fee: `fee` is 0
    pub envelope: Envelope,
}

/// An exclusion as the holder confirms it; nothing is signed yet.
#[derive(Debug, Clone)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize))]
pub enum ZetherAnonExclusion {
    /// the holder's own transaction: `Wallet::submit_native_send` of `quote`, once `review` is confirmed
    Direct {
        review: Vec<ReviewField>,
        quote: Box<NativeQuote>,
    },
    /// the router's entry: `Op::quote` and `Op::submit`
    #[cfg_attr(
        feature = "wasm",
        serde(serialize_with = "crate::wasm::handle::serialize")
    )]
    Router(Arc<Prepared>),
}

/// `zether_anon_set_asp_root`: the ASP's `seq`-th root.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonSetAspRoot {
    /// the pool's `aspUA`: a UA's key
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    /// `0x` + 64 hex
    pub root: String,
    pub seq: u64,
    pub valid_until_block: u64,
}

fn permanent() -> ReviewField {
    let text = "permanent; it voids every association proof in flight";
    field("effect", text, text, Source::Derived)
}

impl Admin {
    /// Prepares the exclusion of a label (ZAP-0077's issuer row); the 32 siblings are the SDK's, `reference` stays the
    /// caller's. `Argument`: a token whose pool is not `CHAIN_DERIVED`, a label it does not hold or already excluded, a zero
    /// reference, a fee, a key that is neither a native EVM one, a UA's nor an `msig`'s; `SubmitPathNone`: a UA's on a chain profile
    /// without a router.
    pub async fn zether_anon_exclude(
        &self,
        req: ZetherAnonExclude,
    ) -> Result<ZetherAnonExclusion, SdkError> {
        let (label, reference) = (id32(&req.label)?, id32(&req.reference)?);
        let token = addr20(&req.token.to_ascii_lowercase())?;
        if reference == [0; 32] || !dec(&json!(req.envelope.fee))?.is_zero() {
            return Err(SdkError::Argument);
        }
        let native = matches!(req.key, KeyRef::Native { .. } | KeyRef::Imported { .. });
        let ua = matches!(&req.key, KeyRef::Ua { kind, .. } if *kind != ZETHER_KIND)
            || matches!(req.key, KeyRef::Msig { .. });
        if !(native || ua) {
            return Err(SdkError::Argument);
        }
        let (chain_profile, _, _) = evm(&self.sdk, &req.chain)?;
        if ua && chain_profile.router.is_none() {
            return Err(SdkError::SubmitPathNone);
        }
        let (sdk, chain, t) = (self.sdk.clone(), req.chain.clone(), hex(&token));
        let path = self
            .sdk
            .spawn(async move { exclusion_path(&sdk, &chain, &t, &label).await });
        let path = path.await?;
        if ua {
            let mut fields = Map::new();
            fields.insert("target".into(), json!(hex(&token)));
            fields.insert("label".into(), json!(hex(&label)));
            fields.insert("ref".into(), json!(hex(&reference)));
            fields.insert("siblings".into(), json!(path.map(|s| hex(&s))));
            let row = Row {
                name: EXCLUDE,
                signer: req.key,
                chain: req.chain,
                batch: req.batch,
                chain_uid: None,
            };
            let p = Box::pin(self.router(row, fields, Map::new(), req.envelope)).await?;
            p.add_review(permanent());
            return Ok(ZetherAnonExclusion::Router(p));
        }
        let uid = id32(&chain_profile.chain_uid)?;
        let mut data =
            scaas_ua::keccak256(b"poolExclude(bytes32,bytes32,bytes32[32],bytes32)")[..4].to_vec();
        data.extend([label, reference].concat());
        data.extend(path.concat());
        data.extend(uid);
        let line = |n: &str, v: &str| field(n, v, v, Source::Request);
        let review = vec![
            line("target", &hex(&token)),
            line("label", &hex(&label)),
            line("ref", &hex(&reference)),
            line("chainUid", &hex(&uid)),
            permanent(),
        ];
        let send = NativeSend {
            key: req.key,
            chain: req.chain,
            to: hex(&token),
            value: "0".into(),
            data: Some(hex(&data)),
            tx_type: None,
        };
        // the estimate runs the call: a holder without the grant, or a path gone stale since, refuses here
        let quote = crate::wallet::native_evm::native_quote(self.sdk.clone(), send, None).await?;
        Ok(ZetherAnonExclusion::Direct {
            review,
            quote: Box::new(quote),
        })
    }

    /// Prepares the ASP's post of `root` as its `seq`-th (ZAP-0077's ASP row), signed here over the confirmed terms and
    /// released at `submit`, to the gateways that list the entry for this token. `Argument`: a pool that is not `NAMED_ASP`,
    /// a key that is not a UA's; `SubmitPathNone`: no gateway lists it.
    pub async fn zether_anon_set_asp_root(
        &self,
        req: ZetherAnonSetAspRoot,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { asp_root(&sdk, req).await })
            .await
    }
}

/// `submit`'s and `quote`'s check of an exclusion: its siblings are the label's path now. `PreparedStale`: a deposit or an
/// exclusion since.
pub(crate) async fn fresh(sdk: &Sdk, p: &Prepared) -> Result<(), SdkError> {
    let m = &p.t.message;
    let text = |k: &str| m.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);
    let label = id32(text("label")?)?;
    let now = exclusion_path(sdk, &p.chain(), text("target")?, &label).await;
    match now {
        Ok(path) if m.get("siblings") == Some(&json!(path.map(|s| hex(&s)))) => Ok(()),
        Ok(_) | Err(SdkError::Argument) => Err(SdkError::PreparedStale),
        Err(e) => Err(e),
    }
}

/// The router's chain id, its chain word and the terms of the exclusion `p` as its review shows them.
fn shown(sdk: &Sdk, p: &Prepared) -> Result<(u64, [u8; 32], ExcludeShown), SdkError> {
    let review = p.review();
    let term = |n: &str| {
        let f = review.iter().find(|f| f.name == n);
        id32(&f.ok_or(SdkError::Internal)?.value)
    };
    let shown = ExcludeShown {
        label: term("label")?,
        reference: term("ref")?,
        chain_uid: term("chainUid")?,
    };
    let (chain_profile, chain_id, _) = evm(sdk, &p.chain())?;
    Ok((chain_id, id32(&chain_profile.chain_uid)?, shown))
}

/// The `UASig` of the exclusion `p` as its review shows it: `ua-rs` signs this struct by its own checked calls alone.
pub(crate) fn sign(
    sdk: &Sdk,
    p: &Prepared,
    key: &dyn Signer,
) -> Result<(Vec<u8>, Vec<u8>), SdkError> {
    let (id, uid, shown) = shown(sdk, p)?;
    let s = sign_exclude(key, &p.t.contract, id, &uid, &p.t.message, &shown)?;
    Ok((s.key_data, s.signature))
}

/// The exclusion `p` once the same checks have passed: what each member of an `msig` holder signs.
pub(crate) fn checked(sdk: &Sdk, p: &Prepared) -> Result<CheckedExclusion, SdkError> {
    let (id, uid, shown) = shown(sdk, p)?;
    let x = check_exclude(&p.t.contract, id, &uid, &p.t.message, &shown)?;
    // the slots signed elsewhere and the row of the operation are of its id
    if hex(&x.digest()) != p.id() {
        return Err(SdkError::Internal);
    }
    Ok(x)
}

async fn asp_root(sdk: &Arc<Sdk>, r: ZetherAnonSetAspRoot) -> Result<Arc<Prepared>, SdkError> {
    // the first post is 1: a row of 0 would have no slot in the ring to be looked for
    if r.seq == 0 {
        return Err(SdkError::Argument);
    }
    let at = At::of(sdk, &r.chain, &r.token)?;
    let by = Depositor::of(&at, &r.key).await?;
    // the ASP is a registered UA: a native or a Zether key signs no root (`poolSignAspRoot` refuses it, at `submit` only)
    if by.by.get("ua").is_none() {
        return Err(SdkError::Argument);
    }
    let (t, reads) = front(&at, &r.key, "mtxPoolSetAspRoot").await?;
    if t.association != NAMED_ASP {
        return Err(SdkError::Argument);
    }
    let root = hex(&id32(&r.root)?);
    let fields = json!({"root": root, "seq": r.seq, "validUntilBlock": r.valid_until_block});
    let shown = json!({"root": root, "seq": r.seq, "token": hex(&at.token)});
    let ask = |v: Value| crate::confidential::pool::json_bytes(&v);
    let body = ask(json!({"domain": at.domain(), "fields": fields, "shown": shown, "by": by.by}))?;
    let typed = crate::confidential::pool::free(
        "poolTypedAspRoot",
        &json!({"domain": at.domain(), "fields": fields}),
    )?;
    let message = typed.pointer("/signed/message").cloned();
    let d = Draft {
        chain: r.chain.clone(),
        name: "ZetherPoolAspRoot",
        kind: "zether",
        contract: at.token,
        message: message.ok_or(SdkError::Internal)?,
        extra: json!({}),
        signer: r.key,
        expect: None,
        review: vec![],
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    // signed at `submit`, once these terms are confirmed
    let unsigned = Some((Value::Null, by.kind));
    let p = Op::build(sdk, d, unsigned, reads, None)?;
    if typed.get("signedDigest").and_then(Value::as_str) != Some(p.id().as_str()) {
        return Err(SdkError::Internal);
    }
    let variants = PoolEntry::SetAspRoot.variants(&PoolFacts {
        association: t.association,
        creator: t.creator,
        proof_system: t.proof_system,
        compact: t.compact,
        next_index: t.next_index,
        deposit_count: t.deposit_count,
    })?;
    let row = PoolRow {
        paid: None,
        ends: Ends::AspRoot { root, seq: r.seq },
        from: (t.deposit_count, t.spend_count),
        until: r.valid_until_block,
        attempt: None,
    };
    let kept = p.t.gas_variants.set(variants).is_ok()
        && p.t.pool.set(row).is_ok()
        && p.t.signs.set(("poolSignAspRoot", body)).is_ok();
    kept.then_some(p).ok_or(SdkError::Internal)
}

#[cfg(test)]
#[path = "zether_anon_tests.rs"]
mod tests;
