// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The records an administrative act leaves in state (PFS-0020 to PFS-0024), read by the token's own views as one logical read (one
//! endpoint, the chain profile's final block): never from an event. The token must be one the chain profile's factory
//! catalogued. Nothing read here feeds a decryption. UNAUDITED.
use super::Admin;
use crate::line::{malformed, read_one, view_at, At};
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
        struct FreezeState { uint64 until; uint64 episodeStart; uint64 issuerCooldownUntil; bool recordBacked; bytes32 recordId;
            bytes32 ref; uint8 refAct; }
        function freezeOf(bytes32 account) external view returns (FreezeState);
        struct RegulatedConfig { address complianceRegistry; uint8 controls; uint64 requiredFlags; uint64 deniedFlags;
            bytes32 termsHash; uint64 pausedUntil; uint64 pauseCooldownUntil; bytes32 pauseRef; uint8 pauseAct; }
        function regulatedConfig() external view returns (RegulatedConfig);
        function operatorRefOf(bytes32 account) external view returns (bytes32);
        function legOf(address u) external view returns (uint96 num, uint96 den, uint256 reserve, uint8 decimals, bool wrapEnabled,
            bytes32 disableReason);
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

/// The act a freeze record's or the pause's latest reference is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum AdminAct {
    Freeze,
    Unfreeze,
    /// a record-backed freeze ended by its order's revocation
    Revocation,
    Pause,
    Unpause,
}

/// An account's freeze record (`freezeOf(account)`), with the latest act on it. One that ran out keeps its reference.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct FreezeRecord {
    pub until: u64,
    pub episode_start: u64,
    pub issuer_cooldown_until: u64,
    pub record_backed: bool,
    /// the order behind a record-backed freeze
    pub record_id: Option<String>,
    /// the reference of the latest act; `None`: no act on this account
    pub ref_id: Option<String>,
    pub act: Option<AdminAct>,
}

/// The token's pause (`regulatedConfig()`), with the latest act on it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PauseRecord {
    pub paused_until: u64,
    pub cooldown_until: u64,
    /// the reference of the latest act; `None`: never paused
    pub ref_id: Option<String>,
    pub act: Option<AdminAct>,
}

/// An underlying's leg of a wrapped token (`legOf(underlying)`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct LegRecord {
    /// decimal
    pub num: String,
    pub den: String,
    pub reserve: String,
    pub decimals: u8,
    /// false for good once a guardian disabled it
    pub wrap_enabled: bool,
    /// the reason it was disabled with; `None`: none given, or not disabled
    pub disable_reason: Option<String>,
}

/// The act of byte `b`, 1 to `acts`' length; `None`: 0, no act.
fn act(at: &At, acts: &[AdminAct], b: u8) -> Result<Option<AdminAct>, ReadError> {
    match b {
        0 => Ok(None),
        _ => match acts.get(usize::from(b) - 1) {
            Some(a) => Ok(Some(*a)),
            None => Err(malformed(
                at,
                "an administrative act this build does not know",
            )),
        },
    }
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

    /// The freeze record of `account` on a regulated `token` (kinds 8 to 13), the reference and the kind of the latest act on it.
    pub async fn freeze_record(
        &self,
        chain: String,
        token: String,
        account: String,
    ) -> Result<FreezeRecord, SdkError> {
        let account = B256::from(id32(&account)?);
        let c = abi::freezeOfCall { account };
        self.record((chain, token), c, |at, r| {
            use AdminAct::{Freeze, Revocation, Unfreeze};
            Ok(FreezeRecord {
                until: r.until,
                episode_start: r.episodeStart,
                issuer_cooldown_until: r.issuerCooldownUntil,
                record_backed: r.recordBacked,
                record_id: given(&r.recordId),
                ref_id: given(&r.r#ref),
                act: act(at, &[Freeze, Unfreeze, Revocation], r.refAct)?,
            })
        })
        .await
    }

    /// The pause of a regulated `token` (kinds 8 to 13), the reference and the kind of the latest act on it.
    pub async fn pause_record(
        &self,
        chain: String,
        token: String,
    ) -> Result<PauseRecord, SdkError> {
        let c = abi::regulatedConfigCall {};
        self.record((chain, token), c, |at, r| {
            Ok(PauseRecord {
                paused_until: r.pausedUntil,
                cooldown_until: r.pauseCooldownUntil,
                ref_id: given(&r.pauseRef),
                act: act(at, &[AdminAct::Pause, AdminAct::Unpause], r.pauseAct)?,
            })
        })
        .await
    }

    /// The reference of the latest operator transfer that debited `account` on a regulated `token` (kinds 8 to 13); `None`: none did.
    pub async fn operator_ref(
        &self,
        chain: String,
        token: String,
        account: String,
    ) -> Result<Option<String>, SdkError> {
        let account = B256::from(id32(&account)?);
        let c = abi::operatorRefOfCall { account };
        self.record((chain, token), c, |_, r| Ok(given(&r))).await
    }

    /// The leg of `underlying` on a wrapped `token`, with the reason a guardian disabled it.
    pub async fn wrap_leg(
        &self,
        chain: String,
        token: String,
        underlying: String,
    ) -> Result<LegRecord, SdkError> {
        let u = Address::from(addr20(&underlying.to_ascii_lowercase())?);
        self.record((chain, token), abi::legOfCall { u }, |_, r| {
            Ok(LegRecord {
                num: r.num.to_string(),
                den: r.den.to_string(),
                reserve: r.reserve.to_string(),
                decimals: r.decimals,
                wrap_enabled: r.wrapEnabled,
                disable_reason: given(&r.disableReason),
            })
        })
        .await
    }
}
