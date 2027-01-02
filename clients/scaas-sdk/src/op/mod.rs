// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Operations (spec §13; CLI-SDK-0008, CLI-SDK-0009, CLI-SDK-0018; plan T10): prepare → review → quote → sign → write ahead → send →
//! follow. A module's `prepare_<op>` builds a [`Draft`] from its request's named fields; [`Op::prepare`] reads the lane nonce and
//! the chain's time, builds the typed data with `scaas-ua`, and keeps an opaque [`Prepared`] in the SDK's table. `submit` signs
//! exactly that value under its `scaas-ua` check, writes the row (state `signed`) to `sdk.state`, and returns the operation's id;
//! the send runs on as a task and reports as `Event::OpState`. An operation ends only on a chain fact. UNAUDITED.
pub(crate) mod bls_multi;
pub(crate) mod external;
pub(crate) mod follow;
pub(crate) mod gas;
mod handoff;
pub(crate) mod pool_door;
mod prepared;
pub(crate) mod quote;
pub(crate) mod rebuild;
pub(crate) mod row;
pub(crate) mod state;
pub(crate) mod submit;
#[cfg(test)]
pub(crate) mod tests;

pub use crate::events::{InFlight, OpState};
pub use bls_multi::BlsMultiPart;
pub use gas::GasSources;
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub(crate) use gas::NATIVE_EVM;
pub use handoff::{ImportExpect, SignedOpBlob, HANDOFF_MAX};
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub use pool_door::ConfirmPayerLink;
#[cfg(feature = "dex")]
pub(crate) use prepared::flatten;
pub(crate) use prepared::{domain_name, field, Draft, ExpectFn};
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) use prepared::{envelope, Kept, Reads};
pub use prepared::{Prepared, ReviewField, Source, CANCELS_ORDER};
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) use quote::Limits;
pub use quote::{SubmitPath, SubmitQuote};
pub use row::GasFrom;
pub use submit::ConfirmImportedResign;

use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::{Address, Bytes, U256};
use scaas_rpc::evm::{EvmPool, SimError};
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::Purpose;
use scaas_ua::wallet::{NativeKey, Network, UaKey};
use std::sync::Arc;

/// A key the SDK signs with, by reference (spec §5): the seed's open wallet holds it, or, for [`KeyRef::Key`], the platform's
/// authenticator (a passkey or a secure-element key, a row of the seed: owner 2026-11-19, S1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum KeyRef {
    Ua {
        seed: String,
        kind: u16,
        account: u32,
        index: u32,
    },
    Native {
        seed: String,
        /// a `scaas-ua` network name (`evm` for a payer)
        network: String,
        index: u32,
    },
    /// an imported classical key (spec §6.7, `vault.import_key`): the seed's vault `native-import:<network>:<index>`
    Imported {
        seed: String,
        network: String,
        index: u32,
    },
    /// the stored key row `id` of seed `seed` (`AccountRow::Key`: a passkey `webauthn-p256` with its credential id, a
    /// secure-element `p256` key with its handle), signing through the `Authenticator` (`external`)
    Key { seed: String, id: String },
    /// the `msig` UA `ua` (`0x` + 64 hex) of the chain profile's registry, signing by the member slots named (CTR-UA-0009, CTR-UA-0038),
    /// each slot's key one this SDK holds; a minimal set of enabled and accepted slots of its current structure (CTR-UA-0007,
    /// CTR-UA-0037, CTR-UA-0044). A slot's key is never an `Msig` itself (`Argument`).
    Msig { ua: String, slots: Vec<MsigSlot> },
    /// a `bls12381-multi` (`0x0121`) group (plan Task 17): the seed's member key `ua_key(0x0121, account, index)` (EIP-2333:
    /// index 0) and the group's key data `d` (`0x` hex, spec 2026-11-19-bls12381-multi §2); the signer's id is the group's
    /// UA, its signature the members' aggregate ([`Op::submit_bls_multi`])
    BlsMulti {
        seed: String,
        account: u32,
        index: u32,
        key_data: String,
    },
    /// an operation another party signed and handed off (`Op::import_signed`, spec §27.5 (c)): its signer's subject id (`0x`
    /// hex); nothing in this SDK signs for it
    Signed { signer: String },
}

/// One slot of an `msig` signature (`KeyRef::Msig`; `scaas-ua` `Slot`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
pub enum MsigSlot {
    /// the signing (or native) member at `index` signs with `key`
    Member { index: u16, key: KeyRef },
    /// the `msig` member at `index` signs by its own slots, one level down
    Msig { index: u16, members: Vec<MsigLeaf> },
    /// the slot at `index` already signed on another device: its `MemberSig` JSON (`{index, members, sig}`) as
    /// [`Op::member_sign`] returned it, combined with the others by `scaas-ua` `msig_combine` (M1, owner 2026-11-19)
    Signed { index: u16, member: String },
}

impl MsigSlot {
    pub(crate) fn index(&self) -> u16 {
        match self {
            MsigSlot::Member { index, .. }
            | MsigSlot::Msig { index, .. }
            | MsigSlot::Signed { index, .. } => *index,
        }
    }
}

/// A slot of an inner `msig`: its index there and its key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MsigLeaf {
    pub index: u16,
    pub key: KeyRef,
}

/// The operations module.
#[derive(Clone)]
pub struct Op {
    pub(crate) sdk: Arc<Sdk>,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Sdk {
    /// The operations module (spec §13).
    pub fn op(self: &Arc<Self>) -> Arc<Op> {
        Arc::new(Op { sdk: self.clone() })
    }
}

/// A key of an open seed, kept beside its seed (a dropped wallet revokes its handles).
pub(crate) enum Key {
    Ua(#[allow(dead_code)] Arc<crate::vault::OpenSeed>, UaKey),
    Native(#[allow(dead_code)] Arc<crate::vault::OpenSeed>, NativeKey),
    /// the Zether UA (`0x0141`, index 0): the facade's key, signing only the digest `submit` approved (plan T15)
    #[cfg(feature = "zether")]
    Zether(
        #[allow(dead_code)] Arc<crate::vault::OpenSeed>,
        crate::confidential::ZetherSigner,
    ),
    /// a stored key row: its public parts, and a key that refuses every request (it signs only through `external::sign`)
    External(
        external::ExternalRow,
        scaas_ua::wallet::ExternalKey<'static>,
    ),
}

impl Key {
    pub(crate) fn signer(&self) -> &dyn scaas_ua::wallet::Signer {
        match self {
            Key::Ua(_, k) => k,
            Key::Native(_, k) => k,
            #[cfg(feature = "zether")]
            Key::Zether(_, k) => k,
            Key::External(_, k) => k,
        }
    }
}

/// `r`'s key: `WalletLocked` for a locked seed, `Argument` for an unknown network.
pub(crate) fn key(sdk: &Sdk, r: &KeyRef) -> Result<Key, SdkError> {
    Ok(match r {
        KeyRef::Ua {
            seed,
            kind,
            account,
            index,
        } => {
            #[cfg(feature = "zether")]
            if *kind == crate::confidential::ZETHER_KIND {
                if *index != 0 {
                    return Err(SdkError::Argument);
                }
                let (s, k) = crate::confidential::handle(sdk, seed, *account)?;
                return Ok(Key::Zether(s, crate::confidential::ZetherSigner::new(k)));
            }
            let s = sdk.open_seed(seed)?;
            let k = s.wallet.ua_key(*kind, *account, *index)?;
            Key::Ua(s, k)
        }
        KeyRef::Native {
            seed,
            network,
            index,
        } => {
            let n = Network::from_name(network).ok_or(SdkError::Argument)?;
            let s = sdk.open_seed(seed)?;
            let k = s.wallet.native_key(n, *index, None)?;
            Key::Native(s, k)
        }
        KeyRef::Imported {
            seed,
            network,
            index,
        } => {
            let n = Network::from_name(network).ok_or(SdkError::Argument)?;
            let s = sdk.open_seed(seed)?;
            // user-profiles spec §7.4: a key-locked import not opened by its passphrase signs nothing
            let k = s.wallet.imported_key(n, *index).map_err(|e| {
                match key_locked(&s.wallet, n, *index) {
                    true => SdkError::KeyLocked,
                    false => e.into(),
                }
            })?;
            Key::Native(s, k)
        }
        // a stored key row is read from the keystore: `key_opened`; an `msig` signs by its slots (`account::msig`)
        KeyRef::Key { .. } | KeyRef::Msig { .. } | KeyRef::Signed { .. } => {
            return Err(SdkError::Argument)
        }
        KeyRef::BlsMulti {
            seed,
            account,
            index,
            ..
        } => {
            let s = sdk.open_seed(seed)?;
            let k = s.wallet.ua_key(bls_multi_kind(), *account, *index)?;
            Key::Ua(s, k)
        }
    })
}

fn bls_multi_kind() -> u16 {
    scaas_ua::bls_multi::KIND
}

/// Whether the seed's manifest marks import `n` of `network` key-locked (user-profiles spec §7.4).
fn key_locked(w: &scaas_ua::wallet::Wallet, network: Network, n: u32) -> bool {
    w.manifest()
        .key_locked
        .contains(&scaas_ua::wallet::ImportEntry { network, n })
}

/// `r`'s key after opening its vault when the session opens vaults on first use (an imported key under passkey unlock); a
/// key-locked import opens by `Vault::unlock_key` only (`KeyLocked` while it is not open).
pub(crate) async fn key_opened(sdk: &Sdk, r: &KeyRef) -> Result<Key, SdkError> {
    if let KeyRef::Imported {
        seed,
        network,
        index,
    } = r
    {
        let n = Network::from_name(network).ok_or(SdkError::Argument)?;
        if !key_locked(&sdk.open_seed(seed)?.wallet, n, *index) {
            sdk.open_on_use(seed, &format!("native-import:{network}:{index}"))
                .await?;
        }
    }
    if let KeyRef::Key { seed, id } = r {
        drop(sdk.open_seed(seed)?);
        // review T26 A-2: the row signs only from the entry as read now, checked under the open wallet (KeystoreMismatch)
        let e = sdk.entry(seed).await?;
        if !crate::vault::seeds::rows_verified(sdk, &e) {
            return Err(SdkError::KeystoreMismatch);
        }
        let row = e.accounts.into_iter().find_map(|a| match a {
            crate::vault::AccountRow::Key {
                id: i,
                kind,
                key_data,
                credential_id,
                handle,
                ua,
                ..
            } if i == *id => Some((kind, key_data, credential_id, handle, ua)),
            _ => None,
        });
        let (kind, key_data, credential_id, handle, ua) = row.ok_or(SdkError::Argument)?;
        let row = external::ExternalRow {
            kind: u16::try_from(kind).map_err(|_| SdkError::Argument)?,
            key_data: unhex(&key_data)?,
            ua: unhex(&ua)?.try_into().map_err(|_| SdkError::Argument)?,
            credential_id: credential_id.as_deref().map(unhex).transpose()?,
            handle,
        };
        let refuse = scaas_ua::wallet::ExternalKey::new(row.key_ref(), |_| {
            Err(scaas_ua::wallet::Error::ExternalSignature)
        });
        return Ok(Key::External(row, refuse));
    }
    key(sdk, r)
}

/// An EVM chain's chain profile, chain id and the session's pool (`ChainUnknown`; `Argument` without a chain id).
pub(crate) fn evm(sdk: &Sdk, chain: &str) -> Result<(ChainProfile, u64, Arc<EvmPool>), SdkError> {
    sdk.evm(chain)
}

/// A simulation's error: a revert keeps the endpoint's text (capped and cleaned by `scaas-rpc`, CLI-RPC-0011: the decoded reason,
/// or the data's hex), so a write the chain refuses names its error (decision (161): a refused `updateMsig` was an empty
/// `Revert`).
pub(crate) fn sim(e: SimError) -> SdkError {
    match e {
        SimError::Revert(reason) => SdkError::Rpc(scaas_rpc::RpcError::Revert {
            endpoint: 0,
            data: vec![],
            reason,
        }),
        SimError::Transport(_) => SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
            last: None,
            failover_revert: None,
        }),
    }
}

pub(crate) use crate::text::{hex, unhex};

pub(crate) fn dec(v: &serde_json::Value) -> Result<U256, SdkError> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().map(U256::from).ok_or(SdkError::Argument),
        serde_json::Value::String(s) => U256::from_str_radix(s, 10).map_err(|_| SdkError::Argument),
        _ => Err(SdkError::Argument),
    }
}

pub(crate) fn addr20(s: &str) -> Result<[u8; 20], SdkError> {
    unhex(s)?.try_into().map_err(|_| SdkError::Argument)
}

/// The lane view's calldata: `mtxNonce(address,uint256)` on `SmartKeyAccount`, `mtxNonce(bytes32,uint256)` elsewhere; a
/// router op of a derived id (G1, CTR-GOV-0033) `mtxNonceFor(address,bytes32,uint256)` with its `target`, the map of the
/// registry the router checks it on.
pub(crate) fn nonce_call(kind: &str, from: &[u8], batch: U256, target: Option<[u8; 20]>) -> Bytes {
    let router_target = state::lane_target(kind, from, target);
    let sig: &[u8] = if kind == "account" {
        b"mtxNonce(address,uint256)"
    } else if router_target.is_some() {
        b"mtxNonceFor(address,bytes32,uint256)"
    } else {
        b"mtxNonce(bytes32,uint256)"
    };
    let mut d = scaas_ua::keccak256(sig)
        .get(..4)
        .unwrap_or_default()
        .to_vec();
    if let Some(t) = router_target {
        d.extend_from_slice(&[0u8; 12]);
        d.extend_from_slice(&t);
    }
    let mut w = [0u8; 32];
    let at = 32usize.saturating_sub(from.len());
    if let Some(t) = w.get_mut(at..) {
        t.copy_from_slice(from.get(..32 - at).unwrap_or_default());
    }
    d.extend_from_slice(&w);
    d.extend_from_slice(&batch.to_be_bytes::<32>());
    Bytes::from(d)
}

/// A router op's signed `target` (G1, CTR-GOV-0033): the message's `target` word, read for its nonce map.
pub(crate) fn gov_target(message: &serde_json::Value) -> Option<[u8; 20]> {
    message
        .get("target")
        .and_then(serde_json::Value::as_str)
        .and_then(|t| addr20(t).ok())
}

/// The lane's next nonce now (failed over).
pub(crate) async fn lane_nonce(
    pool: &EvmPool,
    contract: Address,
    kind: &str,
    from: &[u8],
    batch: U256,
    target: Option<[u8; 20]>,
) -> Result<U256, SdkError> {
    use alloy::network::TransactionBuilder;
    let tx = alloy::rpc::types::TransactionRequest::default()
        .with_to(contract)
        .with_input(nonce_call(kind, from, batch, target));
    let w = pool
        .call_tx(tx, alloy::eips::BlockNumberOrTag::Pending)
        .await
        .map_err(sim)?;
    if w.len() != 32 {
        return Err(SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
            last: None,
            failover_revert: None,
        }));
    }
    Ok(U256::from_be_slice(&w))
}

/// The head's number and timestamp: the chain's time, the signing check's `now` (one read at `latest`).
pub(crate) async fn head(pool: &EvmPool) -> Result<(u64, u64), SdkError> {
    let a = pool
        .read_at_block(BlockChoice::Latest, Purpose::Plain, |at| async move {
            Ok((at.number, pool.timestamp_at(&at).await?))
        })
        .await?;
    Ok(a.value)
}

/// The number of the chain profile's final block now (one read): the first block an operation signed after it may land in.
pub(crate) async fn final_number(pool: &EvmPool, p: &ChainProfile) -> Result<u64, SdkError> {
    let a = pool
        .read_at_block(
            final_block(p),
            Purpose::Plain,
            |at| async move { Ok(at.number) },
        )
        .await?;
    Ok(a.value)
}

/// `KindDisabled` where the chain profile disables `name` (owner 2026-11-22, ARCH-POS-0018 confirmed): a UA kind's name, or
/// `pqz` for the PQZ token and key attachment; checked before anything is signed.
pub(crate) fn kind_enabled(chain_profile: &ChainProfile, name: &str) -> Result<(), SdkError> {
    if chain_profile.disabled_kinds.iter().any(|k| k == name) {
        return Err(SdkError::KindDisabled);
    }
    Ok(())
}

/// [`kind_enabled`] of UA kind `kind` (by its name in `scaas-ua`'s table; a kind not in it has no name to disable).
pub(crate) fn ua_kind_enabled(chain_profile: &ChainProfile, kind: u16) -> Result<(), SdkError> {
    match scaas_ua::KINDS.iter().find(|k| k.kind == kind) {
        Some(k) => kind_enabled(chain_profile, k.name),
        None => Ok(()),
    }
}

/// The chain profile's final block (spec §13.5).
pub(crate) fn final_block(p: &ChainProfile) -> BlockChoice {
    match p.finality {
        crate::Finality::Finalized => BlockChoice::Finalized,
        crate::Finality::Depth(n) => BlockChoice::Depth(n),
    }
}
