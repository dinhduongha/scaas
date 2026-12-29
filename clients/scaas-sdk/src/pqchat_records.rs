// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `PqChat`'s signed records as named SDK entries (spec §12.5, review r2 R8, owner R15; feature `pqchat-records`, bit 27): one
//! entry per signed struct of the SCaaS contract `PqChat` (factory class 3, `PURPOSE_PQCHAT` on the registry's closed list),
//! the public-topics records included. Each takes the struct's fields by name, computes what it can itself (a session's and an
//! epoch's `wrapHashes` from its `Wrap` objects, the record's id from its fields), has `scaas-ua` build the typed data in
//! `DS_C` and sign it by a UA key, and returns the review of every field. A caller passes ciphertexts, `sealedInfo` and ids,
//! never a digest. Vectors: `smartcontracts/vectors/pqchat/`. UNAUDITED.
use crate::app_core::{AppCore, AppUaSig};
use crate::error::SdkError;
use crate::op::{hex, KeyRef, ReviewField, Source};
use scaas_ua::wallet::pqchat;
use serde_json::{json, Value};
use std::sync::Arc;

/// `MemberKey(bytes32 ua, uint64 keyId, bytes32 via)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqMemberKey {
    pub ua: String,
    pub key_id: u64,
    pub via: String,
}

/// `Wrap(bytes32 member, uint64 keyId, bytes mlkemCt, bytes32 x25519Eph, bytes sealedKey)`: hashed into `wrapHashes`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqWrap {
    pub member: String,
    pub key_id: u64,
    pub mlkem_ct: Vec<u8>,
    pub x25519_eph: String,
    pub sealed_key: Vec<u8>,
}

/// `PqChatSession`: `wrapHashes` computed from `wraps`; id `sessionId(creator, nonce)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqChatSession {
    pub creator: String,
    pub nonce: u64,
    pub home_chain: String,
    pub home_chat_contract: String,
    pub admins: Vec<String>,
    pub members: Vec<PqMemberKey>,
    pub wraps: Vec<PqWrap>,
    pub sealed_info: Vec<u8>,
}

/// `PqChatEpoch`: `wrapHashes` computed from `wraps`; id `epochId(sessionId, author, nonce)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqChatEpoch {
    pub session_id: String,
    pub author: String,
    pub nonce: u64,
    pub epoch: u64,
    pub parent_epoch_id: String,
    pub admins: Vec<String>,
    pub members: Vec<PqMemberKey>,
    pub wraps: Vec<PqWrap>,
    pub sealed_info: Vec<u8>,
}

/// `PqChatLeave`: id its typed digest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqChatLeave {
    pub session_id: String,
    pub epoch_id: String,
    pub member: String,
    pub nonce: u64,
}

/// `PqChatRemove`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqChatRemove {
    pub session_id: String,
    pub epoch_id: String,
    pub next_epoch: u64,
    pub members: Vec<String>,
    pub admin: String,
    pub nonce: u64,
}

/// `PqChatMessage`: id its typed digest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqChatMessage {
    pub session_id: String,
    pub epoch_id: String,
    pub sender: String,
    /// `bytes16`
    pub device: String,
    pub counter: u64,
    pub parents: Vec<String>,
    pub ciphertext: Vec<u8>,
}

/// `PqTopic`: id `topicId(admin, nonce)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqTopic {
    pub admin: String,
    pub nonce: u64,
    pub home_chain: String,
    pub home_chat_contract: String,
    pub name: String,
    pub about: Vec<u8>,
    pub open_replies: bool,
}

/// `PqTopicUpdate`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqTopicUpdate {
    pub topic_id: String,
    pub seq: u64,
    pub name: String,
    pub about: Vec<u8>,
    pub open_replies: bool,
}

/// `PqTopicWriter`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqTopicWriter {
    pub topic_id: String,
    pub writer: String,
    pub granted: bool,
    pub seq: u64,
}

/// `EntryRef(bytes32 chainUid, address pqchat, bytes32 entryId, bytes32 contentHash)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqEntryRef {
    pub chain_uid: String,
    pub pqchat: String,
    pub entry_id: String,
    pub content_hash: String,
}

/// `PqTopicEntry`: id `entryId(topicId, author, nonce)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqTopicEntry {
    pub topic_id: String,
    pub author: String,
    pub nonce: u64,
    pub parent_id: String,
    pub entry_ref: PqEntryRef,
    pub media_type: String,
    pub body: Vec<u8>,
}

/// `PqTopicEdit`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqTopicEdit {
    pub entry_id: String,
    pub author: String,
    pub nonce: u64,
    pub version: u32,
    pub media_type: String,
    pub body: Vec<u8>,
}

/// `PqTopicVote`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqTopicVote {
    pub entry_id: String,
    pub voter: String,
    pub value: i8,
    pub seq: u64,
}

/// The signed contact card (UA-7 §14 O7, CLI-PQC-0005): `PqChatCard(bytes32 ua, uint64 kemVersion, string matrixId)` in `DS_C`
/// under `PURPOSE_PQCHAT`; `matrix_id` empty when the UA has none. Signed off chain and exchanged out of band; no contract
/// stores it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqChatCard {
    pub ua: String,
    pub kem_version: u64,
    pub matrix_id: String,
}

/// A card signed: the card, its typed digest, the `UASig` and the review shown before signing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqCardSigned {
    pub card: PqChatCard,
    pub typed: String,
    pub sig: AppUaSig,
    pub review: Vec<ReviewField>,
}

/// A signed PqChat record: its struct, id (`None` for a struct without one), typed digest, the `wrapHashes` it computed, the
/// `UASig` and the review shown before signing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqChatSigned {
    pub record: String,
    pub id: Option<String>,
    pub typed: String,
    pub wrap_hashes: Vec<String>,
    pub sig: AppUaSig,
    pub review: Vec<ReviewField>,
}

/// A PqChat record prepared for its signature (T26 A-5 part b, decision (135)): the review to show and the typed digest, built
/// after every refusal; [`Self::sign`] signs exactly that typed data, once (it consumes the value). S5 (`pqchat_seal_message`)
/// alone signs without a per-signature review (CLI-PQC-0004).
pub struct PqChatPrepared {
    pub record: String,
    pub id: Option<String>,
    /// the typed digest the signature covers
    pub typed: String,
    pub wrap_hashes: Vec<String>,
    /// the review shown before the signature (the struct, the id, every field)
    pub review: Vec<ReviewField>,
    sdk: Arc<crate::Sdk>,
    account: KeyRef,
    td: scaas_ua::wallet::TypedData,
}

impl PqChatPrepared {
    /// Signs the prepared record after its review: `account`'s UA key opened now (a native key or an `msig`: `Argument`).
    pub async fn sign(self) -> Result<PqChatSigned, SdkError> {
        let sdk = self.sdk.clone();
        sdk.clone()
            .spawn(async move {
                let crate::op::Key::Ua(_, k) = crate::op::key(&sdk, &self.account)? else {
                    return Err(SdkError::Argument);
                };
                let s = pqchat::sign(&k, &self.td)?;
                Ok(PqChatSigned {
                    record: self.record,
                    id: self.id,
                    typed: self.typed,
                    wrap_hashes: self.wrap_hashes,
                    sig: AppUaSig {
                        key_data: s.key_data,
                        signature: s.signature,
                        members: vec![],
                    },
                    review: self.review,
                })
            })
            .await
    }
}

/// The contact card prepared for its signature (T26 A-5 part b): as [`PqChatPrepared`].
pub struct PqCardPrepared {
    pub card: PqChatCard,
    /// the typed digest the signature covers
    pub typed: String,
    /// the review shown before the signature
    pub review: Vec<ReviewField>,
    sdk: Arc<crate::Sdk>,
    account: KeyRef,
    c: pqchat::Card,
}

impl PqCardPrepared {
    /// Signs the prepared card after its review: `account`'s UA key opened now (a native key or an `msig`: `Argument`).
    pub async fn sign(self) -> Result<PqCardSigned, SdkError> {
        let sdk = self.sdk.clone();
        sdk.clone()
            .spawn(async move {
                let crate::op::Key::Ua(_, k) = crate::op::key(&sdk, &self.account)? else {
                    return Err(SdkError::Argument);
                };
                let s = pqchat::sign_card(&k, &self.c)?;
                Ok(PqCardSigned {
                    card: self.card,
                    typed: self.typed,
                    sig: AppUaSig {
                        key_data: s.key_data,
                        signature: s.signature,
                        members: vec![],
                    },
                    review: self.review,
                })
            })
            .await
    }
}

fn w32(s: &str) -> Result<[u8; 32], SdkError> {
    crate::op::unhex(&s.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

fn w64(n: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn members(m: &[PqMemberKey]) -> Value {
    m.iter()
        .map(|k| json!({"ua": k.ua, "keyId": k.key_id, "via": k.via}))
        .collect()
}

/// Each wrap's `hashStruct(Wrap)`, in order.
fn wrap_hashes(wraps: &[PqWrap]) -> Result<Vec<String>, SdkError> {
    wraps
        .iter()
        .map(|w| {
            let v = json!({"member": w.member, "keyId": w.key_id, "mlkemCt": hex(&w.mlkem_ct),
                "x25519Eph": w.x25519_eph, "sealedKey": hex(&w.sealed_key)});
            Ok(hex(&pqchat::wrap_hash(v)?))
        })
        .collect()
}

fn entry_json(r: &PqTopicEntry) -> Value {
    let e = &r.entry_ref;
    json!({"topicId": r.topic_id, "author": r.author, "nonce": r.nonce, "parentId": r.parent_id,
        "ref": {"chainUid": e.chain_uid, "pqchat": e.pqchat, "entryId": e.entry_id, "contentHash": e.content_hash},
        "mediaType": r.media_type, "body": hex(&r.body)})
}

fn edit_json(r: &PqTopicEdit) -> Value {
    json!({"entryId": r.entry_id, "author": r.author, "nonce": r.nonce, "version": r.version,
        "mediaType": r.media_type, "body": hex(&r.body)})
}

/// How a record's id is made.
enum Id {
    None,
    Typed,
    Of(&'static str, Vec<[u8; 32]>),
}

/// The exit review's line (spec §9, sc-E-3, sc-F-6; F-4 / D2-3): an exit is applied at the head whenever it lands within
/// `EXIT_LAG_MAX` = 16 epochs of the epoch it names, and it cannot be withdrawn.
fn applies_within(named: &str) -> crate::op::ReviewField {
    crate::app_core::field(
        "appliesWithin",
        format!("applies if it lands within 16 epochs of {named}; it cannot be withdrawn"),
        Source::Derived,
    )
}

fn card_of(c: &PqChatCard) -> Result<pqchat::Card, SdkError> {
    Ok(pqchat::Card {
        ua: w32(&c.ua)?,
        kem_version: c.kem_version,
        matrix_id: c.matrix_id.clone(),
    })
}

impl AppCore {
    /// The entry under each `prepare_pqchat_*`: the typed data of `name` holding `message`, its id and the review (the struct,
    /// the id, every field), in a PqChat scope; nothing is signed until [`PqChatPrepared::sign`] (T26 A-5 part b, decision
    /// (135)), by `account` (a UA key; a native key or an `msig`: `Argument` there).
    async fn prepare_pq(
        self: &Arc<Self>,
        account: KeyRef,
        name: &'static str,
        message: Value,
        id: Id,
        wrap_hashes: Vec<String>,
    ) -> Result<PqChatPrepared, SdkError> {
        // T26 A-9: a scope that declared PqChat's prefix only (`AppLabelRefused`). The signer field (creator, author, member,
        // admin, sender, voter) is the request's: the cross-language vectors sign records whose signer field is not the
        // vector key's UA, and the contract refuses a record whose signer is not that field (decision (126))
        self.label(scaas_ua::wallet::pqchat_keys::PREFIX.as_bytes())?;
        let td = pqchat::typed(name, message)?;
        let digest = td.digest()?;
        let id = match id {
            Id::None => None,
            Id::Typed => Some(hex(&digest)),
            Id::Of(tag, words) => Some(hex(&pqchat::id(tag, &words))),
        };
        let mut review = vec![crate::app_core::field(
            "record",
            name.into(),
            Source::Derived,
        )];
        if let Some(i) = &id {
            review.push(crate::app_core::field("id", i.clone(), Source::Derived));
        }
        let v = td.to_value();
        crate::app_core::flatten(
            "message",
            v.get("message").unwrap_or(&Value::Null),
            &mut review,
        );
        Ok(PqChatPrepared {
            record: name.into(),
            id,
            typed: hex(&digest),
            wrap_hashes,
            review,
            sdk: self.sdk.clone(),
            account,
            td,
        })
    }

    /// `PqChatSession`, its `wrapHashes` from `r.wraps`.
    pub async fn prepare_pqchat_session(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqChatSession,
    ) -> Result<PqChatPrepared, SdkError> {
        let wh = wrap_hashes(&r.wraps)?;
        let m = json!({"creator": r.creator, "nonce": r.nonce, "homeChain": r.home_chain,
            "homeChatContract": r.home_chat_contract, "groupMode": 0, "admins": r.admins, "members": members(&r.members),
            "wrapHashes": wh, "sealedInfo": hex(&r.sealed_info),
            // the path-less delta §3.1: mode 1's option and epoch 0's tag, both 0 in mode 0
            "pathRefreshBound": 0, "confirmTag": format!("0x{}", "00".repeat(32)), "treeLeaves": 0});
        let id = Id::Of("session", vec![w32(&r.creator)?, w64(r.nonce)]);
        self.prepare_pq(account, "PqChatSession", m, id, wh).await
    }

    /// A tree session's record (`groupMode` 1, or 2 with path-less Adds: ARCH-POS-0033) as `scaas-ua`'s creation built it
    /// (`AppCore::pqchat_tree_genesis`: its `wrapHashes` and `sealedInfo`), prepared for the creator's signature; any other
    /// `groupMode`: `Argument`.
    pub async fn prepare_pqchat_tree_session(
        self: &Arc<Self>,
        account: KeyRef,
        record: Value,
    ) -> Result<PqChatPrepared, SdkError> {
        if !matches!(record.get("groupMode").and_then(Value::as_u64), Some(1 | 2)) {
            return Err(SdkError::Argument);
        }
        let wh: Vec<String> = record
            .get("wrapHashes")
            .and_then(Value::as_array)
            .ok_or(SdkError::Argument)?
            .iter()
            .map(|h| h.as_str().map(str::to_string).ok_or(SdkError::Argument))
            .collect::<Result<_, _>>()?;
        let creator = record
            .get("creator")
            .and_then(Value::as_str)
            .ok_or(SdkError::Argument)?;
        let nonce = record
            .get("nonce")
            .and_then(Value::as_u64)
            .ok_or(SdkError::Argument)?;
        // the path-less delta §3.1 (C46): the creation review names the forced key refresh
        let bound = record
            .get("pathRefreshBound")
            .and_then(Value::as_u64)
            .ok_or(SdkError::Argument)?;
        let id = Id::Of("session", vec![w32(creator)?, w64(nonce)]);
        let mut p = self
            .prepare_pq(account, "PqChatSession", record, id, wh)
            .await?;
        p.review.push(crate::app_core::field(
            "keyRefresh",
            crate::pqchat_tree::refresh_line(bound),
            Source::Derived,
        ));
        Ok(p)
    }

    /// `PqChatEpoch`, its `wrapHashes` from `r.wraps`.
    pub async fn prepare_pqchat_epoch(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqChatEpoch,
    ) -> Result<PqChatPrepared, SdkError> {
        let wh = wrap_hashes(&r.wraps)?;
        let m = json!({"sessionId": r.session_id, "author": r.author, "nonce": r.nonce, "epoch": r.epoch,
            "parentEpochId": r.parent_epoch_id, "admins": r.admins, "members": members(&r.members),
            "wrapHashes": wh, "sealedInfo": hex(&r.sealed_info)});
        let id = Id::Of(
            "epoch",
            vec![w32(&r.session_id)?, w32(&r.author)?, w64(r.nonce)],
        );
        self.prepare_pq(account, "PqChatEpoch", m, id, wh).await
    }

    /// `PqChatLeave`; its review says that it applies if it lands within the lag (spec §9, F-4 / D2-3: a signed exit cannot be
    /// withdrawn).
    pub async fn prepare_pqchat_leave(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqChatLeave,
    ) -> Result<PqChatPrepared, SdkError> {
        let named = format!("the epoch it names ({})", r.epoch_id);
        let m = json!({"sessionId": r.session_id, "epochId": r.epoch_id, "member": r.member, "nonce": r.nonce});
        let mut p = self
            .prepare_pq(account, "PqChatLeave", m, Id::Typed, vec![])
            .await?;
        p.review.push(applies_within(&named));
        Ok(p)
    }

    /// `PqChatRemove`; its review says that it applies if it lands within the lag of the epoch it names (`nextEpoch - 1`).
    pub async fn prepare_pqchat_remove(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqChatRemove,
    ) -> Result<PqChatPrepared, SdkError> {
        let named = format!("epoch {}", r.next_epoch.saturating_sub(1));
        let m = json!({"sessionId": r.session_id, "epochId": r.epoch_id, "nextEpoch": r.next_epoch,
            "members": r.members, "admin": r.admin, "nonce": r.nonce});
        let mut p = self
            .prepare_pq(account, "PqChatRemove", m, Id::None, vec![])
            .await?;
        p.review.push(applies_within(&named));
        Ok(p)
    }

    /// `PqChatMessage`.
    pub async fn prepare_pqchat_message(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqChatMessage,
    ) -> Result<PqChatPrepared, SdkError> {
        let m = json!({"sessionId": r.session_id, "epochId": r.epoch_id, "sender": r.sender, "device": r.device,
            "counter": r.counter, "parents": r.parents, "ciphertext": hex(&r.ciphertext)});
        self.prepare_pq(account, "PqChatMessage", m, Id::Typed, vec![])
            .await
    }

    /// V2: `hashStruct(Wrap)` of a wrap read from state, for pqchat-core's check against the signed record's `wrapHashes[i]`
    /// before the wrap enters a decapsulation (CLI-PQC-0007). No key; a wrap that does not build: `Argument`.
    pub fn pqchat_wrap_hash(&self, wrap: PqWrap) -> Result<String, SdkError> {
        wrap_hashes(std::slice::from_ref(&wrap))?
            .pop()
            .ok_or(SdkError::Internal)
    }

    /// The `messageId` of a received `PqChatMessage` (UA-7 §4.3, `typed(PqChatMessage)`): the one id a message has on every
    /// store (P19), for pqchat-core's dedupe. No key; a record that does not build: `Argument`.
    pub fn pqchat_message_id(&self, r: PqChatMessage) -> Result<String, SdkError> {
        let m = json!({"sessionId": r.session_id, "epochId": r.epoch_id, "sender": r.sender, "device": r.device,
            "counter": r.counter, "parents": r.parents, "ciphertext": hex(&r.ciphertext)});
        Ok(hex(&pqchat::typed("PqChatMessage", m)?.digest()?))
    }

    /// S4: `sessionId(creator, nonce)` (UA-7 §4.3), before signing: the wraps' AAD and the KEK bind it. No key.
    pub fn pqchat_session_id(&self, creator: String, nonce: u64) -> Result<String, SdkError> {
        Ok(hex(&pqchat::id("session", &[w32(&creator)?, w64(nonce)])))
    }

    /// S4: `epochId(sessionId, author, nonce)` (UA-7 §4.3), before signing. No key.
    pub fn pqchat_epoch_id(
        &self,
        session_id: String,
        author: String,
        nonce: u64,
    ) -> Result<String, SdkError> {
        Ok(hex(&pqchat::id(
            "epoch",
            &[w32(&session_id)?, w32(&author)?, w64(nonce)],
        )))
    }

    /// `PqTopic`.
    pub async fn prepare_pqchat_topic(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqTopic,
    ) -> Result<PqChatPrepared, SdkError> {
        let m = json!({"admin": r.admin, "nonce": r.nonce, "homeChain": r.home_chain,
            "homeChatContract": r.home_chat_contract, "name": r.name, "about": hex(&r.about),
            "openReplies": r.open_replies});
        let id = Id::Of("topic", vec![w32(&r.admin)?, w64(r.nonce)]);
        self.prepare_pq(account, "PqTopic", m, id, vec![]).await
    }

    /// `PqTopicUpdate`.
    pub async fn prepare_pqchat_topic_update(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqTopicUpdate,
    ) -> Result<PqChatPrepared, SdkError> {
        let m = json!({"topicId": r.topic_id, "seq": r.seq, "name": r.name, "about": hex(&r.about),
            "openReplies": r.open_replies});
        self.prepare_pq(account, "PqTopicUpdate", m, Id::None, vec![])
            .await
    }

    /// `PqTopicWriter`.
    pub async fn prepare_pqchat_topic_writer(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqTopicWriter,
    ) -> Result<PqChatPrepared, SdkError> {
        let m =
            json!({"topicId": r.topic_id, "writer": r.writer, "granted": r.granted, "seq": r.seq});
        self.prepare_pq(account, "PqTopicWriter", m, Id::None, vec![])
            .await
    }

    /// `PqTopicEntry` (a post or a reply).
    pub async fn prepare_pqchat_topic_entry(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqTopicEntry,
    ) -> Result<PqChatPrepared, SdkError> {
        let m = entry_json(&r);
        let id = Id::Of(
            "entry",
            vec![w32(&r.topic_id)?, w32(&r.author)?, w64(r.nonce)],
        );
        self.prepare_pq(account, "PqTopicEntry", m, id, vec![])
            .await
    }

    /// `PqTopicEdit`.
    pub async fn prepare_pqchat_topic_edit(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqTopicEdit,
    ) -> Result<PqChatPrepared, SdkError> {
        self.prepare_pq(account, "PqTopicEdit", edit_json(&r), Id::None, vec![])
            .await
    }

    /// G5 (CTR-CHAT-0031): the `contentHash` a topic `ref` may pin for version 1 of an entry, the typed digest of its
    /// `PqTopicEntry` rebuilt from state (the place, the version's nonce, media type and body), for a reader to compare. No key;
    /// a record that does not build: `Argument`.
    pub fn pqchat_entry_hash(&self, r: PqTopicEntry) -> Result<String, SdkError> {
        Ok(hex(
            &pqchat::typed("PqTopicEntry", entry_json(&r))?.digest()?
        ))
    }

    /// G5: as [`Self::pqchat_entry_hash`] for a later version, the typed digest of its `PqTopicEdit`.
    pub fn pqchat_edit_hash(&self, r: PqTopicEdit) -> Result<String, SdkError> {
        Ok(hex(&pqchat::typed("PqTopicEdit", edit_json(&r))?.digest()?))
    }

    /// `PqTopicVote`.
    pub async fn prepare_pqchat_topic_vote(
        self: &Arc<Self>,
        account: KeyRef,
        r: PqTopicVote,
    ) -> Result<PqChatPrepared, SdkError> {
        let m = json!({"entryId": r.entry_id, "voter": r.voter, "value": r.value, "seq": r.seq});
        self.prepare_pq(account, "PqTopicVote", m, Id::None, vec![])
            .await
    }

    /// The account's contact card (UA-7 §14 O7), in a PqChat scope (`AppLabelRefused`): its UA from the signing account (a UA key; a native key or an `msig`:
    /// `Argument`), `kem_version` and `matrix_id` (empty: none; a malformed one `Argument`) as given and shown in the review;
    /// signed by [`PqCardPrepared::sign`] after it (T26 A-5 part b).
    pub async fn prepare_pqchat_card(
        self: &Arc<Self>,
        account: KeyRef,
        kem_version: u64,
        matrix_id: String,
    ) -> Result<PqCardPrepared, SdkError> {
        // T26 A-9: a PqChat scope only, as every PqChat entry
        self.label(scaas_ua::wallet::pqchat_keys::PREFIX.as_bytes())?;
        let card = PqChatCard {
            ua: hex(&self.account_ua(&account)?),
            kem_version,
            matrix_id,
        };
        let c = card_of(&card)?;
        let td = pqchat::card_typed(&c)?;
        let mut review = vec![crate::app_core::field(
            "record",
            "PqChatCard".into(),
            Source::Derived,
        )];
        let v = td.to_value();
        crate::app_core::flatten(
            "message",
            v.get("message").unwrap_or(&Value::Null),
            &mut review,
        );
        Ok(PqCardPrepared {
            typed: hex(&td.digest()?),
            card,
            review,
            sdk: self.sdk.clone(),
            account,
            c,
        })
    }

    /// Whether `card` counts for `ua` (CLI-PQC-0005): its `ua` is `ua`, its Matrix id well formed, and `sig` is `ua`'s portable
    /// signature of it as V1 judges a record, on the registry's records read at the chain profile's final block as a read that
    /// feeds a decryption. A card whose `ua` is not 32 bytes: `Argument`; any other refusal: `false`, no detail.
    pub async fn verify_pqchat_card(
        self: &Arc<Self>,
        chain: String,
        ua: String,
        card: PqChatCard,
        sig: AppUaSig,
    ) -> Result<bool, SdkError> {
        let id = w32(&ua)?;
        let c = card_of(&card)?;
        let sig = scaas_ua::ua_portable::UASig::from(&sig);
        self.with_records(&chain, id, false, &sig, |state| {
            pqchat::verify_card(&id, &c, &sig, state)
        })
        .await
    }
}
