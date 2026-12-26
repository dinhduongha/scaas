// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The issuer's exclusion of a deposit from a pool's association set, as both pools send it (ZAP-0077, PQP-0037, PQP-0116,
//! CTR-GOV-0034): a native holder of `FREEZE` sends the token's own call; a UA goes through the chain profile's router. What is
//! excluded, and its path, is each pool's own. UNAUDITED.
use super::{Admin, Row};
use crate::op::{evm, field, hex, KeyRef, Prepared, ReviewField, Source};
use crate::wallet::ops::{id32, Envelope};
use crate::wallet::{NativeQuote, NativeSend};
use crate::{Sdk, SdkError};
use serde_json::{json, Map, Value};
use std::sync::Arc;

/// An exclusion as the holder confirms it; nothing is signed yet.
#[derive(Debug, Clone)]
pub enum AnonExclusion {
    /// the holder's own transaction: `Wallet::submit_native_send` of `quote`, once `review` is confirmed
    Direct {
        review: Vec<ReviewField>,
        quote: Box<NativeQuote>,
    },
    /// the router's entry: `Op::quote` and `Op::submit`
    Router(Arc<Prepared>),
}

/// What a pool gives of its exclusion.
pub(super) struct Exclusion {
    /// the router's struct
    pub name: &'static str,
    pub key: KeyRef,
    pub chain: String,
    pub token: [u8; 20],
    pub batch: String,
    pub envelope: Envelope,
    /// the names of `fields` a native holder's review shows
    pub shown: &'static [&'static str],
    /// the struct's own fields, without `target` and `chainUid`
    pub fields: Map<String, Value>,
    /// the token's call
    pub data: Vec<u8>,
}

fn permanent() -> ReviewField {
    let text = "permanent; it voids every association proof in flight";
    field("effect", text, text, Source::Derived)
}

/// Whether `key` sends an exclusion by the router. `Argument`: neither a native EVM key, a UA's nor an `msig`'s;
/// `SubmitPathNone`: a UA's on a chain profile without a router.
pub(super) fn holder(sdk: &Sdk, chain: &str, key: &KeyRef) -> Result<bool, SdkError> {
    let ua = match key {
        KeyRef::Native { .. } | KeyRef::Imported { .. } => false,
        KeyRef::Ua { kind, .. } if *kind != crate::confidential::ZETHER_KIND => true,
        KeyRef::Msig { .. } => true,
        _ => return Err(SdkError::Argument),
    };
    let (chain_profile, _, _) = evm(sdk, chain)?;
    if ua && chain_profile.router.is_none() {
        return Err(SdkError::SubmitPathNone);
    }
    Ok(ua)
}

impl Admin {
    pub(super) async fn exclusion(&self, x: Exclusion) -> Result<AnonExclusion, SdkError> {
        let (mut fields, target) = (x.fields, hex(&x.token));
        if holder(&self.sdk, &x.chain, &x.key)? {
            fields.insert("target".into(), json!(target));
            let row = Row {
                name: x.name,
                signer: x.key,
                chain: x.chain,
                batch: x.batch,
                chain_uid: None,
            };
            let p = Box::pin(self.router(row, fields, Map::new(), x.envelope)).await?;
            p.add_review(permanent());
            return Ok(AnonExclusion::Router(p));
        }
        let (chain_profile, _, _) = evm(&self.sdk, &x.chain)?;
        let uid = id32(&chain_profile.chain_uid)?;
        let line = |n: &str, v: &str| field(n, v, v, Source::Request);
        let mut review = vec![line("target", &target)];
        for n in x.shown {
            let v = fields.get(*n).and_then(Value::as_str);
            review.push(line(n, v.ok_or(SdkError::Internal)?));
        }
        review.extend([line("chainUid", &hex(&uid)), permanent()]);
        let send = NativeSend {
            key: x.key,
            chain: x.chain,
            to: target,
            value: "0".into(),
            data: Some(hex(&x.data)),
            tx_type: None,
        };
        // the estimate runs the call: a holder without the grant, or a path gone stale since, refuses here
        let quote = crate::wallet::native_evm::native_quote(self.sdk.clone(), send, None).await?;
        Ok(AnonExclusion::Direct {
            review,
            quote: Box::new(quote),
        })
    }
}
