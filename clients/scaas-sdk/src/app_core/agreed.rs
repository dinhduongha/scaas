// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The agreed app read (CTR-CHAT-0023 option d, owner 2026-11-23): an app core asks strict majority (CLI-RPC-0005) for the reads it
//! chooses, whatever its chain's list policy; never forced on the list or on another read.
use super::{AppCore, By};
use crate::SdkError;
use scaas_rpc::Purpose;
use std::sync::Arc;

impl AppCore {
    /// [`AppCore::read_app`] as an agreed read: the same complete answer at one block from ⌊n/2⌋ + 1 of the chain's endpoints
    /// (CLI-RPC-0005, with CLI-RPC-0006: always a read that feeds a decryption, as `read_app`, T26 B-17). The list needs two endpoints or more and a pinned `chain_uid` (`Argument`);
    /// no majority is `EndpointNoMajority`.
    pub async fn read_app_agreed(
        self: &Arc<Self>,
        chain: String,
        contract: String,
        entry: String,
        args: String,
    ) -> Result<String, SdkError> {
        self.read_app_by(
            chain,
            contract,
            entry,
            args,
            Purpose::FeedsDecryption,
            By::Agreed,
        )
        .await
    }

    /// [`AppCore::read_app`] at the latest block instead of the chain profile's final one (a sender's view of what it already
    /// sent, the TreeKEM spec's C37: a piece landed and not final is waited for, never sent twice); a read that feeds a
    /// decryption, as `read_app`.
    pub async fn read_app_latest(
        self: &Arc<Self>,
        chain: String,
        contract: String,
        entry: String,
        args: String,
    ) -> Result<String, SdkError> {
        self.read_app_by(
            chain,
            contract,
            entry,
            args,
            Purpose::FeedsDecryption,
            By::Latest,
        )
        .await
    }

    /// [`AppCore::read_app_agreed`] over the chain's **named** endpoints only (R13 of the TreeKEM spec: a strict majority of at
    /// least 3 named endpoints, discovered and default ones do not count; `AgreementNeedsThree` with fewer).
    pub async fn read_app_agreed_named(
        self: &Arc<Self>,
        chain: String,
        contract: String,
        entry: String,
        args: String,
    ) -> Result<String, SdkError> {
        self.read_app_by(
            chain,
            contract,
            entry,
            args,
            Purpose::FeedsDecryption,
            By::Named,
        )
        .await
    }

    /// The keccak-256 of `contract`'s runtime code on `chain` at the chain profile's final block (`eth_getCode`), `0x` + 64 hex: an app
    /// core's check of a contract it trusts by the code hash its release data pins (pqchat-core's `PqChatStore`, spec
    /// 2026-11-21-avax-polkadot-arweave §5.5 C4); an address without code answers the empty code's hash. Always a read that feeds
    /// a decryption, as [`AppCore::read_app`] (ARCH-POS-0015); `agreed`: the same answer from a strict majority, as
    /// [`AppCore::read_app_agreed`].
    pub async fn code_hash_app(
        self: &Arc<Self>,
        chain: String,
        contract: String,
        agreed: bool,
    ) -> Result<String, SdkError> {
        let to =
            alloy::primitives::Address::from(crate::op::addr20(&contract.to_ascii_lowercase())?);
        let (chain_profile, _, pool) = crate::op::evm(&self.sdk, &chain)?;
        let pool = &pool;
        // code above an app read's bound (1 MiB, as `read_app`'s answer) is no contract's: refused, never hashed
        let call = |at| async move {
            pool.code_at(&at, to)
                .await
                .map(|code| (code.len() <= super::READ_MAX).then(|| scaas_ua::keccak256(&code)))
        };
        let choice = crate::op::final_block(&chain_profile);
        let purpose = Purpose::FeedsDecryption;
        let hash = if agreed {
            pool.read_at_block_agreed(choice, purpose, call).await?
        } else {
            pool.read_at_block(choice, purpose, call).await?
        }
        .value
        .ok_or(SdkError::Argument)?;
        Ok(format!("0x{}", alloy::hex::encode(hash)))
    }

    /// The pair `(chain id, chain_uid)` of `chain`'s chain profile, the one its node list checks every endpoint against
    /// (CLI-RPC-0003: `eth_chainId` and block 0), read from the chain profile alone (no node list needed), so an app core names a
    /// chain by it without keeping a copy (pqchat-core's `chainstore` and `chain` entries). `ChainUnknown` for no such chain
    /// profile; `Argument` for a chain profile without an EVM chain id.
    pub fn chain_pair(&self, chain: &str) -> Result<(u64, String), SdkError> {
        let c = self.sdk.chain(chain)?;
        let id = c.chain_profile.chain_id.ok_or(SdkError::Argument)?;
        Ok((id, c.chain_profile.chain_uid.to_ascii_lowercase()))
    }
}
