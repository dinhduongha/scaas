// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The chain port (spec §5 R1–R3, W1): every read and write the crate makes, by the contract item's name. Each read's trust
//! mark is in [`READS`], once (CLI-PQC-0013): a read of a session's state at an instance, of a registry key or membership, or of
//! the factory's listing feeds a decryption or chooses a key, a recipient or an epoch, so it is made under
//! `Purpose::FeedsDecryption`, and so is a topic view a signed record's `seq` or `version` comes from (CLI-PQC-0021); the
//! discovery and the other topic views choose nothing. The gate `pqc-reads` holds every call site to the
//! table. [`SdkNet`] is the port over the SDK (`read_app` at the chain profile's final block, `prepare_app_call`, the wallet's send);
//! the tests put recording fakes in its place.
use crate::PqChatError;
use async_trait::async_trait;
use scaas_sdk::app_core::{AppCall, AppCore, AppQuote, AppRelay, AppUaSig};
use scaas_sdk::op::{KeyRef, SubmitQuote};
use scaas_sdk::pqchat_records::{PqChatPrepared, PqChatSigned};
use scaas_sdk::pqchat_tree::{PqTreeCommit, PqTreeCommitSigned, PqTreeExit};
use scaas_sdk::Sdk;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

/// A read's mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// `Purpose::FeedsDecryption` (CLI-RPC-0006): never a discovered endpoint alone
    Trusted,
    /// `Purpose::Plain`: a read that chooses nothing
    Plain,
}

use Trust::{Plain, Trusted};

/// Every read of the crate and its mark, by ABI item (`Contract.function` of [`abi.json`](abi.json)).
pub const READS: &[(&str, Trust)] = &[
    ("IOpenFactory.contractsPage", Trusted),
    ("IOpenFactory.infoOf", Trusted),
    ("IPqChat.byAuthor", Plain),
    ("IPqChat.childOf", Trusted),
    ("IPqChat.entryOf", Trusted),
    ("IPqChat.entryRows", Plain),
    ("IPqChat.epochComplete", Trusted),
    ("IPqChat.epochCount", Trusted),
    ("IPqChat.epochOf", Trusted),
    ("IPqChat.epochSig", Trusted),
    ("IPqChat.epochsOf", Trusted),
    ("IPqChat.latestEpoch", Trusted),
    ("IPqChat.leaveAt", Trusted),
    ("IPqChat.leaveCount", Trusted),
    ("IPqChat.leaveSig", Trusted),
    ("IPqChat.leftIn", Trusted),
    ("IPqChat.messageAt", Trusted),
    ("IPqChat.messageCount", Trusted),
    ("IPqChat.messageSig", Trusted),
    ("IPqChat.posts", Plain),
    ("IPqChat.removalAt", Trusted),
    ("IPqChat.removalCount", Trusted),
    ("IPqChat.removalSig", Trusted),
    ("IPqChat.removedIn", Trusted),
    ("IPqChat.replies", Plain),
    ("IPqChat.scoreOf", Plain),
    ("IPqChat.sessionCount", Plain),
    ("IPqChat.sessionOf", Trusted),
    ("IPqChat.sessionSig", Trusted),
    ("IPqChat.sessionsOf", Plain),
    ("IPqChat.sigStore", Trusted),
    ("IPqChat.storedCount", Trusted),
    ("IPqChat.storedRange", Trusted),
    ("IPqChat.topicOf", Trusted),
    ("IPqChat.topics", Plain),
    ("IPqChat.topicsByAdmin", Plain),
    ("IPqChat.versionAt", Plain),
    ("IPqChat.voteOf", Trusted),
    ("IPqChat.wrapAt", Trusted),
    ("IPqChat.writerOf", Trusted),
    ("IPqChat.writersOf", Plain),
    ("IPqChatTreeViews.commitOf", Trusted),
    ("IPqChatTreeViews.goneKeyOf", Trusted),
    ("IPqChatTreeViews.goneOf", Trusted),
    ("IPqChatTreeViews.goneOwnKeyOf", Trusted),
    ("IPqChatTreeViews.pathCtAt", Trusted),
    ("IPqChatTreeViews.pathKeys", Trusted),
    ("IPqChatTreeViews.pathListOf", Trusted),
    ("IPqChatTreeViews.treeLeaves", Trusted),
    ("IPqChatTreeViews.treeNodeKey", Trusted),
    ("IPqChatTreeViews.treeNodes", Trusted),
    ("IPqChatTreeViews.treeOf", Trusted),
    ("IUARegistry.checkedOf", Trusted),
    ("IUARegistry.kemKeyAt", Trusted),
    ("IUARegistry.kemKeyOf", Trusted),
    ("IUARegistry.memberAccepted", Trusted),
    ("IUARegistry.msigAt", Trusted),
    ("IUARegistry.msigOf", Trusted),
    ("IUARegistry.msigStateOf", Trusted),
    ("IUARegistry.registrationOf", Trusted),
    // a `chainstore` entry's identity (owner 2026-11-28, CLI-PQC-0002): its contract a `PqChatStore`
    ("PqChatStore.supportsInterface", Trusted),
];

/// Every write of the crate, by ABI item.
pub const WRITES: &[&str] = &[
    "IPqChat.addPath",
    "IPqChat.addPathKeys",
    "IPqChat.addPathList",
    "IPqChat.addWraps",
    "IPqChat.commit",
    "IPqChat.createSession",
    "IPqChat.createTopic",
    "IPqChat.editEntry",
    "IPqChat.leave",
    "IPqChat.postEntry",
    "IPqChat.postMessage",
    "IPqChat.rekey",
    "IPqChat.remove",
    "IPqChat.setTopicWriter",
    "IPqChat.storeMessage",
    "IPqChat.treeLeave",
    "IPqChat.treeRemove",
    "IPqChat.updateTopic",
    "IPqChat.voteEntry",
];

/// The writes relayed by the chain's gateways by default (CLI-PQC-0018 F3): the six topic records; the others are the payer's own
/// transactions.
pub const RELAYED: &[&str] = &[
    "IPqChat.createTopic",
    "IPqChat.editEntry",
    "IPqChat.postEntry",
    "IPqChat.setTopicWriter",
    "IPqChat.updateTopic",
    "IPqChat.voteEntry",
];

/// The mark of `item`; an item outside the table is `Internal` (no read without a mark).
pub fn trust(item: &str) -> Result<Trust, PqChatError> {
    READS
        .iter()
        .find(|(i, _)| *i == item)
        .map(|(_, t)| *t)
        .ok_or(PqChatError::Internal)
}

/// The JSON ABI item named `item` (generated by `runs/gen_abi.py` from forge's build).
pub fn abi(item: &str) -> Result<&'static str, PqChatError> {
    static ITEMS: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    let m = ITEMS.get_or_init(|| {
        let v: BTreeMap<String, Value> =
            serde_json::from_str(include_str!("abi.json")).unwrap_or_default();
        v.into_iter().map(|(k, x)| (k, x.to_string())).collect()
    });
    m.get(item).map(String::as_str).ok_or(PqChatError::Internal)
}

/// What a confirm signs (CLI-SDK-0036): one of the SDK's PqChat records prepared for its signature, signed once by
/// [`Net::sign`], only on the user's confirm ([`crate::confirm`]).
pub enum Unsigned {
    /// a session, epoch, leave, removal or topic record, or a tree session's genesis (`prepare_pqchat_*`)
    Record(PqChatPrepared),
    /// a tree commit, path or path-less (`pqchat_tree_prepare_commit`, `pqchat_tree_prepare_pathless`)
    Commit(Box<PqTreeCommit>),
    /// a tree exit (`prepare_pqchat_tree_leave`, `prepare_pqchat_tree_remove`)
    Exit(PqTreeExit),
}

/// The signature [`Net::sign`] made, of the kind it was given.
pub enum Signature {
    Record(PqChatSigned),
    Commit(PqTreeCommitSigned),
    Exit(AppUaSig),
}

/// Signs `u` now: the SDK's one signing call of that record.
pub async fn sign_now(u: Unsigned) -> Result<Signature, PqChatError> {
    Ok(match u {
        Unsigned::Record(p) => Signature::Record(p.sign().await?),
        Unsigned::Commit(c) => Signature::Commit(c.sign()?),
        Unsigned::Exit(e) => Signature::Exit(e.sign()?),
    })
}

/// The crate's chain port.
// on wasm32 the SDK's futures are not `Send` (the page's one thread), as the SDK's own async traits
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait Net: Send + Sync {
    /// The view `item` of `contract` on `chain` with `args` (its parameters by name), at the final block, by its own mark;
    /// the outputs by name (the SDK's named JSON).
    async fn read(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError>;
    /// [`Net::read`] at the latest block instead of the final one (C37, D-14 of the TreeKEM T4-T9 review: what a sender
    /// already landed); a port without it reads at the final block.
    async fn read_latest(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError> {
        self.read(chain, contract, item, args).await
    }
    /// The write `item` of `contract` on `chain`, paid by `payer`: quoted and reviewed (the SDK's operation model, W1);
    /// `signer` the key that signed its record where the crate holds it (the SDK's gas rows then bound its regular gas:
    /// `prepare_app_call`, controller call 2026-11-30, owner: no).
    async fn prepare(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        signer: Option<&KeyRef>,
    ) -> Result<AppCall, PqChatError>;
    /// [`Self::prepare`] with the payer's call quoted from a measured figure of the chain's tree rows (`gas`, regular and
    /// state: a tree session's creation and its pieces; owner 2026-12-01, the tree-creation ruling; the SDK's
    /// `prepare_app_call_measured`). A port without one prepares it with no figure (the estimate, whole).
    async fn prepare_measured(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        gas: scaas_sdk::pqchat_tree::PqGas,
    ) -> Result<AppCall, PqChatError> {
        let _ = gas;
        self.prepare(chain, contract, item, args, payer, None).await
    }
    /// Sends exactly a prepared write; the SDK operation's id.
    async fn submit(&self, call: AppCall) -> Result<String, PqChatError>;
    /// The quote of the write `item` before its record is signed (CLI-SDK-0036, the SDK's `quote_app_call`): `args` with the
    /// record's `UASig` empty, paid by `payer`, signed later by `signer`. A port without one answers it unquoted.
    async fn quote(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        signer: &KeyRef,
    ) -> Result<AppQuote, PqChatError> {
        let _ = (chain, contract, item, args, payer, signer);
        Ok(AppQuote {
            review: vec![],
            quote: None,
        })
    }
    /// The review of the write `item` before its record is signed, no gas rows read (the SDK's `review_app_call`): a call the
    /// rows do not describe (a tree session's creation, review B-3-open). A port without one answers no review.
    async fn review(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
    ) -> Result<AppQuote, PqChatError> {
        let _ = (chain, contract, item, args, payer);
        Ok(AppQuote {
            review: vec![],
            quote: None,
        })
    }
    /// What the write `item` costs `payer` with each of `args`, from the SDK's gas rows alone, before there is a record or a
    /// contract to name (docs/clients/pqchat-core.md, message-cost; the SDK's `quote_app_class_calls`): each with its quote or the
    /// reason it has none, the call itself failing on a failed read. A port without rows has no figure.
    async fn cost(
        &self,
        chain: &str,
        item: &'static str,
        args: Vec<Value>,
        payer: &KeyRef,
    ) -> Result<Vec<Result<SubmitQuote, PqChatError>>, PqChatError> {
        let _ = (chain, item, payer);
        Ok(args
            .iter()
            .map(|_| Err(scaas_sdk::SdkError::GasUnquoted.into()))
            .collect())
    }
    /// Whether the gas rows give the write `item` with `args` a figure on `chain`; no request. A port without rows: no.
    fn measured(&self, chain: &str, item: &'static str, args: Value) -> bool {
        let _ = (chain, item, args);
        false
    }
    /// The one signing call of a confirmed write (CLI-SDK-0036); the tests count it.
    async fn sign(&self, u: Unsigned) -> Result<Signature, PqChatError> {
        sign_now(u).await
    }
    /// A signed topic write relayed by the chain's gateways, fee 0 (CLI-PQC-0018 F3; the SDK's `relay_app_call`): whether a
    /// gateway queued it, each refusal, the gateways unreachable. A port or chain without gateways answers `RelayUnavailable`.
    async fn relay(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<AppRelay, PqChatError> {
        let _ = (chain, contract, item, args);
        Err(PqChatError::RelayUnavailable)
    }
    /// The keccak-256 of `contract`'s runtime code on `chain` at the final block (`eth_getCode`), `0x` + 64 hex: a trusted read
    /// (`Purpose::FeedsDecryption`), agreed where the port's trusted instance reads are (CLI-PQC-0016); spec 2026-11-21 §5.5 (C4)
    /// pins a `PqChatStore` by it. A port without one answers `Internal`.
    async fn code_hash(&self, chain: &str, contract: &str) -> Result<String, PqChatError> {
        let _ = (chain, contract);
        Err(PqChatError::Internal)
    }
    /// R13 (CLI-PQC-0017): the view `item` read by a strict majority of the chain's **named** endpoints at the final block
    /// (CLI-RPC-0005 over the named ones only: discovered and default endpoints do not count), with how many named endpoints the
    /// chain lists. A port without an agreed read answers `TreeInfoUnconfirmed`.
    async fn read_majority(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<(Value, usize), PqChatError> {
        let _ = (chain, contract, item, args);
        Err(PqChatError::TreeInfoUnconfirmed)
    }
}

/// [`Net`] over the SDK.
pub struct SdkNet {
    pub sdk: Arc<Sdk>,
    pub app: Arc<AppCore>,
}

/// CLI-PQC-0016 (`PqChatConfig.agreed_reads`): [`SdkNet`] with every trusted `IPqChat` and `IPqChatTreeViews` read (the control
/// plane at an instance) and a `PqChatStore`'s identity reads an agreed read, the SDK's `read_app_agreed`; every other read and
/// every write as [`SdkNet`]'s.
pub struct AgreedNet(pub SdkNet);

/// Whether [`AgreedNet`] reads `item` agreed: a trusted read of an instance (CLI-PQC-0016), its tree views included, or of a
/// `PqChatStore` (its `supportsInterface`, beside the agreed code hash).
pub fn agreed_item(item: &str) -> bool {
    ["IPqChat.", "IPqChatTreeViews.", "PqChatStore."]
        .iter()
        .any(|p| item.starts_with(p))
        && matches!(trust(item), Ok(Trusted))
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl Net for SdkNet {
    async fn read(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError> {
        let trusted = trust(item)? == Trusted;
        let (c, k, e, a) = (
            chain.into(),
            contract.into(),
            abi(item)?.into(),
            args.to_string(),
        );
        let out = if trusted {
            self.app.read_app(c, k, e, a).await?
        } else {
            self.app.read_app_plain(c, k, e, a).await?
        };
        serde_json::from_str(&out).map_err(|_| PqChatError::Internal)
    }

    async fn prepare(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        signer: Option<&KeyRef>,
    ) -> Result<AppCall, PqChatError> {
        if !WRITES.contains(&item) {
            return Err(PqChatError::Internal);
        }
        Ok(self
            .app
            .prepare_app_call(
                chain.into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
                payer.clone(),
                signer.cloned(),
            )
            .await?)
    }

    async fn prepare_measured(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        gas: scaas_sdk::pqchat_tree::PqGas,
    ) -> Result<AppCall, PqChatError> {
        if !WRITES.contains(&item) {
            return Err(PqChatError::Internal);
        }
        Ok(self
            .app
            .prepare_app_call_measured(
                chain.into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
                payer.clone(),
                gas.regular,
                gas.state,
            )
            .await?)
    }

    async fn submit(&self, call: AppCall) -> Result<String, PqChatError> {
        Ok(self.sdk.wallet().submit_native_send(call.quote).await?)
    }

    async fn code_hash(&self, chain: &str, contract: &str) -> Result<String, PqChatError> {
        Ok(self
            .app
            .code_hash_app(chain.into(), contract.into(), false)
            .await?)
    }

    async fn quote(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        signer: &KeyRef,
    ) -> Result<AppQuote, PqChatError> {
        if !WRITES.contains(&item) {
            return Err(PqChatError::Internal);
        }
        Ok(self
            .app
            .quote_app_call(
                chain.into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
                payer.clone(),
                signer.clone(),
            )
            .await?)
    }

    async fn review(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
    ) -> Result<AppQuote, PqChatError> {
        if !WRITES.contains(&item) {
            return Err(PqChatError::Internal);
        }
        Ok(self
            .app
            .review_app_call(
                chain.into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
                payer.clone(),
            )
            .await?)
    }

    async fn cost(
        &self,
        chain: &str,
        item: &'static str,
        args: Vec<Value>,
        payer: &KeyRef,
    ) -> Result<Vec<Result<SubmitQuote, PqChatError>>, PqChatError> {
        if !WRITES.contains(&item) {
            return Err(PqChatError::Internal);
        }
        let args = args.iter().map(Value::to_string).collect();
        let entry = abi(item)?.into();
        let q = (self.app)
            .quote_app_class_calls(chain.into(), entry, args, payer.clone())
            .await?;
        Ok(q.into_iter().map(|q| q.map_err(Into::into)).collect())
    }

    fn measured(&self, chain: &str, item: &'static str, args: Value) -> bool {
        abi(item).is_ok_and(|e| {
            self.app
                .app_class_call_measured(chain, e, &args.to_string())
        })
    }

    async fn relay(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<AppRelay, PqChatError> {
        if !RELAYED.contains(&item) {
            return Err(PqChatError::Internal);
        }
        // a chain without gateways: the relay is unavailable by the crate's name (the payer's transaction is the option)
        self.app
            .relay_app_call(
                chain.into(),
                "pqchat".into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
            )
            .await
            .map_err(|e| match e.code() {
                "SubmitPathNone" => PqChatError::RelayUnavailable,
                _ => e.into(),
            })
    }

    async fn read_latest(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError> {
        trust(item)?;
        let out = self
            .app
            .read_app_latest(
                chain.into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
            )
            .await?;
        serde_json::from_str(&out).map_err(|_| PqChatError::Internal)
    }

    async fn read_majority(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<(Value, usize), PqChatError> {
        trust(item)?;
        let named = self.app.named_endpoints(chain)?;
        let out = self
            .app
            .read_app_agreed_named(
                chain.into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
            )
            .await?;
        Ok((
            serde_json::from_str(&out).map_err(|_| PqChatError::Internal)?,
            named,
        ))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl Net for AgreedNet {
    async fn read(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError> {
        if !agreed_item(item) {
            return self.0.read(chain, contract, item, args).await;
        }
        let out = self
            .0
            .app
            .read_app_agreed(
                chain.into(),
                contract.into(),
                abi(item)?.into(),
                args.to_string(),
            )
            .await?;
        serde_json::from_str(&out).map_err(|_| PqChatError::Internal)
    }

    async fn prepare(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        signer: Option<&KeyRef>,
    ) -> Result<AppCall, PqChatError> {
        self.0
            .prepare(chain, contract, item, args, payer, signer)
            .await
    }

    async fn prepare_measured(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        gas: scaas_sdk::pqchat_tree::PqGas,
    ) -> Result<AppCall, PqChatError> {
        self.0
            .prepare_measured(chain, contract, item, args, payer, gas)
            .await
    }

    async fn submit(&self, call: AppCall) -> Result<String, PqChatError> {
        self.0.submit(call).await
    }

    /// agreed, as the trusted instance reads (CLI-PQC-0016)
    async fn code_hash(&self, chain: &str, contract: &str) -> Result<String, PqChatError> {
        Ok(self
            .0
            .app
            .code_hash_app(chain.into(), contract.into(), true)
            .await?)
    }

    async fn quote(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
        signer: &KeyRef,
    ) -> Result<AppQuote, PqChatError> {
        self.0
            .quote(chain, contract, item, args, payer, signer)
            .await
    }

    async fn review(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
        payer: &KeyRef,
    ) -> Result<AppQuote, PqChatError> {
        self.0.review(chain, contract, item, args, payer).await
    }

    async fn cost(
        &self,
        chain: &str,
        item: &'static str,
        args: Vec<Value>,
        payer: &KeyRef,
    ) -> Result<Vec<Result<SubmitQuote, PqChatError>>, PqChatError> {
        self.0.cost(chain, item, args, payer).await
    }

    fn measured(&self, chain: &str, item: &'static str, args: Value) -> bool {
        self.0.measured(chain, item, args)
    }

    async fn relay(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<AppRelay, PqChatError> {
        self.0.relay(chain, contract, item, args).await
    }

    async fn read_latest(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<Value, PqChatError> {
        self.0.read_latest(chain, contract, item, args).await
    }

    async fn read_majority(
        &self,
        chain: &str,
        contract: &str,
        item: &'static str,
        args: Value,
    ) -> Result<(Value, usize), PqChatError> {
        self.0.read_majority(chain, contract, item, args).await
    }
}
