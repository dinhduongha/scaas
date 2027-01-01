// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The `PqChat` chain stores (UA-7 P29, P16, CTR-CHAT-0005): `storeMessage(1, hint, env)` writes an envelope under the epoch's
//! hint; a reader pages `storedRange(hint, offset, 16)` (trusted reads) from its kept position, each payload decoded by the SDK
//! (V2, bounded) and checked as any message (CLI-PQC-0007): anyone may write under a known hint, so a stranger's or an empty
//! envelope is dropped and paged past. `postMessage` posts the envelope's own record and signature at the home instance.
//! A `chainstore` entry (a `PqChatStore`, CTR-CHAT-0022: `PqChat`'s store selectors, event and error; owner 2026-11-28) takes the
//! same path at the store's own address, after its own identity check (CLI-PQC-0002): no factory lists it.
use crate::message::{OpenEpoch, Outgoing};
use crate::model::{at, bytes, hex};
use crate::reads::SessionRef;
use crate::session::StoreEntry;
use crate::store::epoch_item;
use crate::{ChainConf, DropReason, Items, PqChat, PqChatError};
use scaas_sdk::op::KeyRef;
use serde_json::json;

/// `storedRange`'s page (the contract's `STORED_RANGE_MAX`).
pub const PAGE: usize = 16;

/// The most `storedRange` pages one [`PqChat::read_chain_store`] reads (bounded work per read; the kept position resumes at the
/// next read).
pub const READ_PAGES: usize = 64;

/// The most entries a hint's list can hold: each costs its writer at least a `CREATE` and a new storage slot (above 50,000
/// gas), so 2^40 of them is more gas than any chain has run; a count above it (or below the kept position: a list never
/// shrinks) is no store's.
pub const STORED_MAX: u64 = 1 << 40;

/// The largest `env` a `PqChatStore` takes (CTR-CHAT-0022: a blob of at most 24,576 B, so `env` at most 24,416 B): the
/// smallest-bound rule of spec 2026-11-21 §5.5 for a `chainstore` entry.
pub const ENV_MAX: usize = 24_416;

/// The reads that may fail at one payload's signature check (an RPC failure) before it is dropped (`signature`): a payload
/// whose check never runs does not hold the store for ever (review R-2).
pub const CHECK_TRIES: u32 = 3;

/// One chain-store read ([`PqChat::read_store`]).
#[derive(Debug, Default)]
pub(crate) struct StoreRead {
    /// messages shown
    pub shown: usize,
    /// payloads past the read's position, not read this time (the page cap, or a failure)
    pub remaining: u64,
    /// the failure that stopped the read, its position kept
    pub failed: Option<PqChatError>,
}

/// `type(IPqChatStore).interfaceId`: `storeMessage`, `storedCount`, `storedAt` and `storedRange`'s selectors XORed (the forge
/// pin `PqChatStore.t.sol` `test_erc165`).
pub const IPQCHATSTORE_ID: &str = "0xf33ad180";

impl PqChat {
    /// Whether `c` is the chain an entry names by `(chainId, chainUid)` (UA-7 §4.2 O3 (a), NET-ALL-0025: C-Chain and Fuji share
    /// `chain_uid`): its SDK chain profile's pair (the one the chain profile's endpoints are checked against, CLI-RPC-0003), the
    /// chain id in decimal, equal to the entry's, and `c.chain_uid` equal to the chain profile's (a mis-set copy serves
    /// nothing). A chain without a chain profile names no entry.
    pub(crate) fn serves(&self, c: &ChainConf, chain_id: &str, chain_uid: &str) -> bool {
        self.app.chain_pair(&c.chain).is_ok_and(|(i, u)| {
            i.to_string() == chain_id
                && u.eq_ignore_ascii_case(chain_uid)
                && u.eq_ignore_ascii_case(&c.chain_uid)
        })
    }

    /// The served chain the chain store `e` names by its `(chainId, chainUid)` ([`PqChat::serves`]); no request.
    pub(crate) fn chain_of(&self, e: &StoreEntry) -> Option<&ChainConf> {
        match e {
            StoreEntry::Chain {
                chain_id,
                chain_uid,
                ..
            }
            | StoreEntry::Chainstore {
                chain_id,
                chain_uid,
                ..
            } => {
                let mut chains = self.conf.chains.iter();
                chains.find(|c| self.serves(c, chain_id, chain_uid))
            }
            _ => None,
        }
    }

    /// The chain store `e` as this app serves it: its chain and contract. The entry resolves only to a served chain of its
    /// `(chainId, chainUid)` ([`PqChat::serves`]); a `chain` entry's instance is listed by that chain's factory (a trusted
    /// read), a `chainstore` entry's contract is a `PqChatStore` ([`PqChat::is_chat_store`]). `InstanceUnlisted` otherwise,
    /// nothing read there.
    async fn chain_store(&self, e: &StoreEntry) -> Result<(ChainConf, String), PqChatError> {
        let (contract, store) = match e {
            StoreEntry::Chain { contract, .. } => (contract, false),
            StoreEntry::Chainstore { contract, .. } => (contract, true),
            _ => return Err(PqChatError::StoreUnsupported),
        };
        let c = self
            .chain_of(e)
            .ok_or(PqChatError::InstanceUnlisted)?
            .clone();
        let contract = contract.to_ascii_lowercase();
        let known = match store {
            false => self.listed(&c.chain, &contract).await?,
            true => self.is_chat_store(&c, &contract).await?,
        };
        if !known {
            return Err(PqChatError::InstanceUnlisted);
        }
        Ok((c, contract))
    }

    /// Whether `contract` on `c` is a `PqChatStore`: the address `c`'s release data pins (compared before any read: CREATE2
    /// binds the init code, so its storage started empty), its runtime code hash the one pinned there (spec 2026-11-21 §5.5 C4)
    /// and its `supportsInterface(IPqChatStore)` true, both trusted reads. Either pin absent: no store. An address without code
    /// has the empty code's hash.
    pub(crate) async fn is_chat_store(
        &self,
        c: &ChainConf,
        contract: &str,
    ) -> Result<bool, PqChatError> {
        let (Some(pin), Some(addr)) = (
            c.chainstore_code_hash.as_deref(),
            c.chainstore_address.as_deref(),
        ) else {
            return Ok(false);
        };
        if !contract.eq_ignore_ascii_case(addr) {
            return Ok(false);
        }
        let code = self.net.code_hash(&c.chain, contract).await?;
        if !code.eq_ignore_ascii_case(pin) {
            return Ok(false);
        }
        let v = self
            .net
            .read(
                &c.chain,
                contract,
                "PqChatStore.supportsInterface",
                json!({ "id": IPQCHATSTORE_ID }),
            )
            .await?;
        Ok(at(&v, "0").as_bool() == Some(true))
    }

    /// `out` written to the chain store `e` (`storeMessage`, prepared and submitted under the session's spend consent): the
    /// SDK operation's id.
    pub(crate) async fn store_message(
        &self,
        e: &StoreEntry,
        out: &Outgoing,
        payer: &KeyRef,
    ) -> Result<String, PqChatError> {
        let (c, contract) = self.chain_store(e).await?;
        let a = json!({"v": "1", "hint": hex(&out.sealed.hint), "env": hex(&out.sealed.env)});
        let call = self
            .net
            .prepare(&c.chain, &contract, "IPqChat.storeMessage", a, payer, None)
            .await?;
        self.net.submit(call).await
    }

    /// `out` posted at `s`'s home instance (`postMessage`: the envelope's record and signature, one `messageId`).
    pub(crate) async fn post_message(
        &self,
        s: &SessionRef,
        out: &Outgoing,
        payer: &KeyRef,
    ) -> Result<String, PqChatError> {
        let call = self
            .net
            .prepare(
                &s.chain,
                &s.home,
                "IPqChat.postMessage",
                out.post_args(),
                payer,
                None,
            )
            .await?;
        self.net.submit(call).await
    }

    /// The envelopes of `ep` stored in the chain store `e` since the last read, read as [`PqChat::read_store`] does: how many
    /// were shown, or the failure that stopped the read (the position kept where it stopped).
    pub async fn read_chain_store(
        &self,
        ep: &OpenEpoch,
        e: &StoreEntry,
    ) -> Result<usize, PqChatError> {
        let r = self.read_store(ep, e).await?;
        match r.failed {
            Some(x) => Err(x),
            None => Ok(r.shown),
        }
    }

    /// One read of the chain store `e` for `ep`: `storedCount` (above [`STORED_MAX`]: `InstanceUnlisted`; below the kept
    /// position, or a page shorter than it promises: `StoreBehind`, a lagging endpoint), then `storedRange` paged, [`PAGE`] at a
    /// time and at most [`READ_PAGES`] pages, from the kept position (by chain id, `chain_uid`, contract and hint); each payload
    /// checked (CLI-PQC-0007), one that does not decode or names another hint dropped (`decode`). An RPC failure while checking a
    /// payload's signature stops the read at that payload (the position kept there); the [`CHECK_TRIES`]th read failing at the
    /// same payload drops it (`signature`) and goes on. A store fault while checking a payload stops the read there by the
    /// store's code, the position kept, nothing counted and no try spent (review C-3). Only a store of `ep`'s list the user confirmed (`StoreUnconfirmed`).
    pub(crate) async fn read_store(
        &self,
        ep: &OpenEpoch,
        e: &StoreEntry,
    ) -> Result<StoreRead, PqChatError> {
        let sid = ep.epoch.session_id.clone();
        self.require_accepted(&sid).await?;
        if !self.info_of(ep)?.stores.contains(e) || !self.prefs(&sid).await?.confirmed.contains(e) {
            return Err(PqChatError::StoreUnconfirmed);
        }
        let (c, contract) = self.chain_store(e).await?;
        let hint = self.app.pqchat_hint(ep.k.clone())?;
        // an epoch item (the hint is the epoch key's), pruned with its epoch (review C-1)
        let pos = format!(
            "{}/{}/{contract}/{}",
            self.app.chain_pair(&c.chain)?.0,
            c.chain_uid.to_ascii_lowercase(),
            hex(&hint)
        );
        let key = epoch_item(&ep.epoch, &format!("read/{pos}"));
        let mut offset: u64 = Items(&*self.store).get(&key).await?.unwrap_or(0);
        let v = self
            .net
            .read(
                &c.chain,
                &contract,
                "IPqChat.storedCount",
                json!({"hint": hex(&hint)}),
            )
            .await?;
        let n: u64 = at(&v, "0")
            .as_str()
            .and_then(|x| x.parse().ok())
            .filter(|n| *n <= STORED_MAX)
            .ok_or(PqChatError::InstanceUnlisted)?;
        if n < offset {
            return Err(PqChatError::StoreBehind);
        }
        let mut r = StoreRead::default();
        for _ in 0..READ_PAGES {
            if offset >= n {
                break;
            }
            let a = json!({"hint": hex(&hint), "offset": offset.to_string(), "limit": PAGE.to_string()});
            // a failing page read stops the read with what it showed (R-7 (b)), the position kept
            let v = match self
                .net
                .read(&c.chain, &contract, "IPqChat.storedRange", a)
                .await
            {
                Ok(v) => v,
                Err(x) => {
                    r.remaining = n - offset;
                    r.failed = Some(x);
                    return Ok(r);
                }
            };
            let page = at(&v, "0").as_array().ok_or(PqChatError::Internal)?;
            if page.len() > PAGE {
                return Err(PqChatError::Internal);
            }
            // the list only grows: a page shorter than the count promises is an endpoint behind the count's
            if (page.len() as u64) < (n - offset).min(PAGE as u64) {
                r.remaining = n - offset;
                r.failed = Some(PqChatError::StoreBehind);
                return Ok(r);
            }
            for p in page {
                let env = bytes(p)
                    .ok()
                    .and_then(|b| self.app.pqchat_decode_payload(b).ok())
                    .filter(|pl| pl.hint == hint);
                match env {
                    Some(pl) => match self.receive_checked(ep, pl.env).await {
                        Ok(m) => r.shown += usize::from(m.is_ok()),
                        // review C-3: a store fault stops the read at this payload by its code, the position kept there,
                        // nothing counted and no try spent
                        Err(x) if !crate::message::unchecked(&x) => {
                            Items(&*self.store)
                                .update::<u64, _>(&key, |_| Ok(offset))
                                .await?;
                            r.remaining = n - offset;
                            r.failed = Some(x);
                            return Ok(r);
                        }
                        Err(x) => {
                            let tries = epoch_item(&ep.epoch, &format!("tries/{pos}"));
                            let (at_, n_): (u64, u32) = Items(&*self.store)
                                .get(&tries)
                                .await?
                                .unwrap_or((u64::MAX, 0));
                            let t = if at_ == offset { n_ + 1 } else { 1 };
                            if t < CHECK_TRIES {
                                Items(&*self.store)
                                    .update::<(u64, u32), _>(&tries, |_| Ok((offset, t)))
                                    .await?;
                                Items(&*self.store)
                                    .update::<u64, _>(&key, |_| Ok(offset))
                                    .await?;
                                r.remaining = n - offset;
                                r.failed = Some(x);
                                return Ok(r);
                            }
                            // the same payload's check failed at every read: dropped, the store read on past it
                            self.drops.add(&sid, DropReason::Signature);
                        }
                    },
                    None => self.drops.add(&sid, DropReason::Decode),
                }
                offset += 1;
            }
            Items(&*self.store)
                .update::<u64, _>(&key, |_| Ok(offset))
                .await?;
        }
        r.remaining = n.saturating_sub(offset);
        Ok(r)
    }

    /// `out` delivered to the chain store `e`: a `chainstore` envelope above [`ENV_MAX`] refused for that store
    /// (`ContentTooLarge`, nothing prepared: spec 2026-11-21 §5.5's smallest bound), else [`PqChat::store_message`].
    pub(crate) async fn deliver_chain(
        &self,
        e: &StoreEntry,
        out: &Outgoing,
        payer: &KeyRef,
    ) -> Result<String, PqChatError> {
        if matches!(e, StoreEntry::Chainstore { .. }) && out.sealed.env.len() > ENV_MAX {
            return Err(PqChatError::ContentTooLarge);
        }
        self.store_message(e, out, payer).await
    }
}
