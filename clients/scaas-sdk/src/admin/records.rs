// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The records an administrative act leaves in state (PFS-0020, PFS-0021), read by the token's own views as one logical read (one
//! endpoint, the chain profile's final block): never from an event. The token must be one the chain profile's factory
//! catalogued. Nothing read here feeds a decryption. UNAUDITED.
use super::Admin;
use crate::line::{read_one, view_at, At};
use crate::op::{addr20, evm, final_block, hex};
use crate::wallet::ops::id32;
use crate::SdkError;
use alloy::primitives::{Address, B256};
use alloy::sol_types::SolCall;
use scaas_rpc::pool::ReadError;
use scaas_rpc::Purpose;

/// The factory's class of a token (`ContractClass.TOKEN`).
const CLASS_TOKEN: u16 = 1;

mod abi {
    alloy::sol! {
        struct Created { address addr; bytes32 creatorId; uint16 contractClass; uint16 kind; uint64 version; uint64 createdBlock;
            uint64 createdAt; }
        function infoOf(address at) external view returns (Created);
        struct OrderRecord { bytes32 subject; bytes32 beneficiary; uint64 freezeUntil; bool revoked; uint256 maxAmount; uint256 executed;
            bytes32 orderId; bytes32 documentHash; bytes32 reasonRef; }
        function order(bytes32 recordId) external view returns (OrderRecord);
    }
}

/// A recorded order as the token keeps it (`order(recordId)`): what it named and what was done under it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct OrderRecord {
    pub subject: String,
    pub beneficiary: String,
    pub freeze_until: u64,
    pub revoked: bool,
    pub max_amount: String,
    pub executed: String,
    pub order_id: String,
    /// the hash of the order's document; `None`: none was given
    pub document_hash: Option<String>,
    /// the reference of its revocation; `None`: not revoked
    pub reason_ref: Option<String>,
}

/// A word that is 0 for none given.
fn given(w: &B256) -> Option<String> {
    (!w.is_zero()).then(|| hex(&w.0))
}

impl Admin {
    /// `out` of the answer of view `c` of `token`, with the factory's word that it is a token (`TokenUncatalogued` else).
    async fn record<C, T>(
        &self,
        (chain, token): (String, String),
        c: C,
        out: fn(&At, C::Return) -> Result<T, ReadError>,
    ) -> Result<T, SdkError>
    where
        C: SolCall + Clone + Send + Sync + 'static,
        C::Return: Send,
        T: Clone + PartialEq + Send + 'static,
    {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let token = Address::from(addr20(&token.to_ascii_lowercase())?);
                let (chain_profile, _, pool) = evm(&sdk, &chain)?;
                let factory = chain_profile.factory.as_deref();
                let factory = factory.ok_or(SdkError::TokenUncatalogued)?;
                let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
                let (p, c) = (&pool, &c);
                let read = |at: At| async move {
                    let info = view_at(p, &at, factory, abi::infoOfCall { at: token }).await?;
                    if info.addr != token || info.contractClass != CLASS_TOKEN {
                        return Ok(None);
                    }
                    let r = view_at(p, &at, token, c.clone()).await?;
                    out(&at, r).map(Some)
                };
                read_one(p, final_block(&chain_profile), Purpose::Plain, read)
                    .await?
                    .ok_or(SdkError::TokenUncatalogued)
            })
            .await
    }

    /// The order `record_id` of a regulated `token` (kinds 8 to 13); `None`: the token recorded none under it.
    pub async fn order_record(
        &self,
        chain: String,
        token: String,
        record_id: String,
    ) -> Result<Option<OrderRecord>, SdkError> {
        let id = B256::from(id32(&record_id)?);
        let c = abi::orderCall { recordId: id };
        self.record((chain, token), c, |_, r| {
            // an order always names its subject
            Ok((!r.subject.is_zero()).then(|| OrderRecord {
                subject: hex(&r.subject.0),
                beneficiary: hex(&r.beneficiary.0),
                freeze_until: r.freezeUntil,
                revoked: r.revoked,
                max_amount: r.maxAmount.to_string(),
                executed: r.executed.to_string(),
                order_id: hex(&r.orderId.0),
                document_hash: given(&r.documentHash),
                reason_ref: given(&r.reasonRef),
            }))
        })
        .await
    }
}
