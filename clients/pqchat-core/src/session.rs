// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Sessions and epochs (spec §4 rows Session, Epoch, Remove / leave, Wraps / KEM, `msig`; CTR-CHAT-0006 to CTR-CHAT-0010,
//! CTR-CHAT-0020): what to build and from which reads. The creator is in `members` and `admins`, both strictly sorted; a fresh
//! `K` per epoch (drawn, never the parent's); `msig` seats expanded into their accepted leaves (two levels, `via` the seat);
//! each member wrapped at the highest KEM version seen (trusted reads), a member without a usable key skipped and named; the
//! `sealedInfo` sealed and the record signed by the SDK's PqChat entries from named fields; the wraps sent in as many chunks as
//! the SDK's quote accepts. Every write is the SDK's prepared operation: the app shows its review, submits it, follows it.
use crate::confirm::{Path, Prepared, RecordWrite, Then};
use crate::message::OpenEpoch;
use crate::model::{self, at, Epoch, Member, ZERO32};
use crate::net::{Signature, Unsigned};
use crate::reads::SessionRef;
use crate::topics::At;
use crate::{Event, PqChat, PqChatError};
use async_trait::async_trait;
use scaas_sdk::app_core::{AppCall, AppKey, AppUaSig};
use scaas_sdk::op::{KeyRef, ReviewField};
use scaas_sdk::pqchat_keys::{PqEpochNew, PqSessionNew};
use scaas_sdk::pqchat_records::{
    PqChatLeave, PqChatPrepared, PqChatRemove, PqChatSigned, PqMemberKey, PqWrap,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The registry's `msig` kind (CTR-UA-0037).
pub const MSIG: u64 = 0x0120;

/// An account as the crate acts for it: the SDK key and its UA (the app's account list gives both).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Me {
    pub key: KeyRef,
    pub ua: String,
}

/// One store of a session's list (UA-7 P27, §4.2), as `sealedInfo` names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum StoreEntry {
    Matrix {
        room: String,
    },
    #[serde(rename_all = "camelCase")]
    Chain {
        #[serde(deserialize_with = "decimal")]
        chain_id: String,
        chain_uid: String,
        contract: String,
    },
    #[serde(rename_all = "camelCase")]
    Chainstore {
        #[serde(deserialize_with = "decimal")]
        chain_id: String,
        chain_uid: String,
        contract: String,
    },
    Hcs {
        topic: String,
    },
    #[serde(rename_all = "camelCase")]
    Waku {
        content_topic: String,
    },
    Libp2p,
}

/// A store entry's `chainId` (UA-7 §4.2, spec 2026-11-21 §5.5: `<decimal u64>`) read as a JSON number or a decimal string;
/// written as the string. A string that is not the canonical decimal names no chain (the entry is not served).
fn decimal<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Id {
        Text(String),
        Number(u64),
    }
    Ok(match <Id as serde::Deserialize>::deserialize(d)? {
        Id::Text(t) => t,
        Id::Number(n) => n.to_string(),
    })
}

impl StoreEntry {
    /// The identity of a chain entry (UA-7 §4.2: distinct by `(chainId, chainUid, contract)`), as it resolves: its kind, its
    /// chain id (a JSON number read as its decimal), `chain_uid` and `contract` in lower case.
    fn chain_identity(&self) -> Option<(bool, String, String, String)> {
        match self {
            StoreEntry::Chain {
                chain_id,
                chain_uid,
                contract,
            }
            | StoreEntry::Chainstore {
                chain_id,
                chain_uid,
                contract,
            } => Some((
                matches!(self, StoreEntry::Chainstore { .. }),
                chain_id.clone(),
                chain_uid.to_ascii_lowercase(),
                contract.to_ascii_lowercase(),
            )),
            _ => None,
        }
    }
    /// A store that holds messages (`libp2p` signals calls only).
    pub fn holds_messages(&self) -> bool {
        !matches!(self, StoreEntry::Libp2p)
    }
    /// A store this build reads and writes (CLI-PQC-0002: Matrix, `PqChat` chain stores and `PqChatStore`s).
    pub fn implemented(&self) -> bool {
        matches!(
            self,
            StoreEntry::Matrix { .. } | StoreEntry::Chain { .. } | StoreEntry::Chainstore { .. }
        )
    }
    /// A store on a chain, written by `storeMessage` (gas under the session's spend consent): `chain` or `chainstore`.
    pub fn on_chain(&self) -> bool {
        matches!(
            self,
            StoreEntry::Chain { .. } | StoreEntry::Chainstore { .. }
        )
    }
}

/// An epoch's `sealedInfo` (UA-7 §4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Info {
    pub stores: Vec<StoreEntry>,
    pub name: String,
    pub topic: String,
    /// UA → Matrix user id; present only with a Matrix store
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub matrix: BTreeMap<String, String>,
}

/// UA-7 §4.2's list rules (`StoreListInvalid`): at least one message store; at most one Matrix, HCS, Waku and `libp2p`
/// entry; chain entries distinct by their identity (not their spelling); the Matrix map only with a Matrix store. Then every kind implemented (`StoreUnsupported`).
pub fn check_stores(i: &Info) -> Result<(), PqChatError> {
    let count = |f: fn(&StoreEntry) -> bool| i.stores.iter().filter(|s| f(s)).count();
    let matrix = count(|s| matches!(s, StoreEntry::Matrix { .. }));
    let one_each = [
        matrix,
        count(|s| matches!(s, StoreEntry::Hcs { .. })),
        count(|s| matches!(s, StoreEntry::Waku { .. })),
        count(|s| matches!(s, StoreEntry::Libp2p)),
    ];
    let mut chains: Vec<_> = i
        .stores
        .iter()
        .filter_map(StoreEntry::chain_identity)
        .collect();
    let n = chains.len();
    chains.sort();
    chains.dedup();
    if count(StoreEntry::holds_messages) == 0
        || one_each.iter().any(|c| *c > 1)
        || chains.len() != n
        || (!i.matrix.is_empty() && matrix == 0)
    {
        return Err(PqChatError::StoreListInvalid);
    }
    if !i.stores.iter().all(StoreEntry::implemented) {
        return Err(PqChatError::StoreUnsupported);
    }
    Ok(())
}

/// A session to create (CTR-CHAT-0006): the home, the members and admins (the creator added to both), the store list.
#[derive(Debug, Clone)]
pub struct CreateSession {
    pub me: Me,
    pub chain: String,
    pub home: String,
    pub nonce: u64,
    /// UAs or `msig` seats
    pub members: Vec<String>,
    pub admins: Vec<String>,
    pub info: Info,
    pub payer: KeyRef,
}

/// A new epoch after an open parent (CTR-CHAT-0008, CTR-CHAT-0009): members (UAs or seats) and admins; those who left the parent
/// or were removed from it are dropped.
#[derive(Debug, Clone)]
pub struct Rekey {
    pub me: Me,
    pub nonce: u64,
    pub members: Vec<String>,
    pub admins: Vec<String>,
    pub info: Info,
    pub payer: KeyRef,
}

/// A listed UA left out of the record, named for the user: its seat (`via`, zero for a direct member) and the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub ua: String,
    pub via: String,
    pub code: &'static str,
}

/// A session or epoch built for the review, unsigned (CLI-SDK-0036): [`PqChat::confirm`] signs it into a [`Built`].
pub type SessionWrite = Prepared<EpochWrite>;
/// A flat leave or removal built for the review, unsigned: [`PqChat::confirm`] signs it, [`PqChat::dispatch`] calls it.
pub type ExitWrite = Prepared<RecordWrite>;

/// A session or epoch's facts for its review and what its confirm sends: its ids, the UAs skipped, the record and its wraps.
pub struct EpochWrite {
    pub session_id: String,
    pub epoch_id: String,
    pub skipped: Vec<Skipped>,
    pub(crate) epoch: Epoch,
    pub(crate) k: Arc<AppKey>,
    pub(crate) wraps: Vec<PqWrap>,
    pub(crate) at: At,
    pub(crate) payer: KeyRef,
    /// the key that signs the record (its gas rows in the SDK's quote of the call)
    pub(crate) signer: KeyRef,
    pub(crate) item: &'static str,
    pub(crate) name: &'static str,
    pub(crate) record: Value,
    /// a creation: its room bound after the signature, the session accepted once its first write is prepared (CLI-PQC-0005)
    pub(crate) create: Option<(SessionRef, Option<String>)>,
    /// a rekey: the session and the parent whose slot must still be free at the confirm
    pub(crate) rekey_of: Option<(SessionRef, String)>,
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl Then for EpochWrite {
    type Out = Built;

    /// A rekey on a parent whose slot another child took since the review (review A-6): `EpochTaken` before the signature.
    async fn before(&self, chat: &PqChat) -> Result<(), PqChatError> {
        if let Some((s, parent)) = &self.rekey_of {
            if chat.child_of(s, parent).await?.is_some() {
                return Err(PqChatError::EpochTaken);
            }
        }
        Ok(())
    }

    async fn then(self, chat: &PqChat, s: Signature) -> Result<Built, PqChatError> {
        let Signature::Record(signed) = s else {
            return Err(PqChatError::Internal);
        };
        let sig = sig_json(&signed.sig);
        // a creation: only a room this client created for the session, bound to it once its record is signed and before
        // anything leaves the device (CLI-PQC-0005); released when the first write cannot be prepared (review A-1)
        let room = match &self.create {
            Some((s, Some(room))) => {
                chat.bind_created(room, &s.session_id).await?;
                Some((room, &s.session_id))
            }
            _ => None,
        };
        let (record, wraps, name) = (&self.record, &self.wraps, self.name);
        let fitted = chat
            .fit(
                &self.at.chain,
                &self.at.instance,
                &self.payer,
                Some(&self.signer),
                wraps.len(),
                self.item,
                |n| {
                    json!({ name: record, "wraps": wraps.iter().take(n).map(wrap_json).collect::<Vec<_>>(), "sig": sig})
                },
            )
            .await;
        let (call, sent) = match fitted {
            Ok(x) => x,
            Err(e) => {
                if let Some((room, sid)) = room {
                    chat.release_created(room, sid).await?;
                }
                return Err(e);
            }
        };
        if let Some((s, _)) = &self.create {
            // the creator's own session: accepted on this device
            chat.set_consent(s, crate::consent::Consent::Accepted, true)
                .await?;
        }
        Ok(Built {
            session_id: self.session_id,
            epoch_id: self.epoch_id,
            epoch: self.epoch,
            k: self.k,
            wraps: self.wraps,
            signed,
            call,
            sent,
            skipped: self.skipped,
        })
    }
}

/// A signed session or epoch ready to send: its record, key, wraps, the first write (`createSession` or `rekey`) with the wraps
/// that fit, and the UAs skipped; the rest of the wraps go by [`PqChat::next_wraps`] once that write has landed.
pub struct Built {
    pub session_id: String,
    pub epoch_id: String,
    pub epoch: Epoch,
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub k: Arc<AppKey>,
    pub wraps: Vec<PqWrap>,
    pub signed: PqChatSigned,
    pub call: AppCall,
    /// how many wraps the writes prepared so far carry
    pub sent: usize,
    pub skipped: Vec<Skipped>,
}

/// Lower case, strictly sorted after adding `add`; a duplicate in `v` is `MembersInvalid`.
fn sorted(v: &[String], add: Option<&str>) -> Result<Vec<String>, PqChatError> {
    let mut v: Vec<String> = v.iter().map(|s| s.to_ascii_lowercase()).collect();
    v.sort();
    if !crate::check::strictly_sorted(v.iter().map(String::as_str)) {
        return Err(PqChatError::MembersInvalid);
    }
    if let Some(a) = add {
        if let Err(i) = v.binary_search_by(|x| x.as_str().cmp(a)) {
            v.insert(i, a.to_string());
        }
    }
    Ok(v)
}

fn field<'a>(review: &'a [ReviewField], name: &str) -> Result<&'a str, PqChatError> {
    review
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.as_str())
        .ok_or(PqChatError::Internal)
}

pub(crate) fn sig_json(s: &AppUaSig) -> Value {
    let inner = |m: &scaas_sdk::app_core::AppMemberSig| -> Vec<Value> {
        m.members
            .iter()
            .map(|x| json!({"index": x.index.to_string(), "sig": model::hex(&x.sig)}))
            .collect()
    };
    json!({"keyData": model::hex(&s.key_data), "signature": model::hex(&s.signature),
        "members": s.members.iter().map(|m| json!({"index": m.index.to_string(), "sig": model::hex(&m.sig),
            "members": inner(m)})).collect::<Vec<_>>()})
}

fn wrap_json(w: &PqWrap) -> Value {
    json!({"member": w.member, "keyId": w.key_id.to_string(), "mlkemCt": model::hex(&w.mlkem_ct),
        "x25519Eph": w.x25519_eph, "sealedKey": model::hex(&w.sealed_key)})
}

fn members_json(m: &[PqMemberKey]) -> Vec<Value> {
    m.iter()
        .map(|k| json!({"ua": k.ua, "keyId": k.key_id.to_string(), "via": k.via}))
        .collect()
}

fn as_members(m: &[PqMemberKey]) -> Vec<Member> {
    m.iter()
        .map(|k| Member {
            ua: k.ua.clone(),
            key_id: k.key_id,
            via: k.via.clone(),
        })
        .collect()
}

/// The seed of a single UA key; an `msig` author is out of this round (CLI-PQC-0002).
pub(crate) fn seed_of(k: &KeyRef) -> Result<&str, PqChatError> {
    match k {
        KeyRef::Ua { seed, .. } => Ok(seed),
        KeyRef::Msig { .. } => Err(PqChatError::MsigAuthorPlanned),
        _ => Err(PqChatError::NotMember),
    }
}

/// The members and wraps of a record being built.
struct Wrapped {
    keys: Vec<PqMemberKey>,
    wraps: Vec<PqWrap>,
    skipped: Vec<Skipped>,
}

impl PqChat {
    /// `ua`'s `msig` slots accepted now (`msigOf`, `memberAccepted`, trusted reads), `(kind, id)` each; `None` for a UA that
    /// is no `msig` (threshold 0).
    async fn accepted_slots(
        &self,
        chain: &str,
        ua: &str,
    ) -> Result<Option<Vec<(u64, String)>>, PqChatError> {
        let reg = &self.conf(chain)?.registry;
        let v = self
            .net
            .read(chain, reg, "IUARegistry.msigOf", json!({ "ua": ua }))
            .await?;
        let st = at(&v, "0");
        if model::num(at(st, "threshold"))? == 0 {
            return Ok(None);
        }
        let slots = at(st, "members").as_array().ok_or(PqChatError::Internal)?;
        let mut out = vec![];
        for (i, m) in slots.iter().enumerate() {
            let a = self
                .net
                .read(
                    chain,
                    reg,
                    "IUARegistry.memberAccepted",
                    json!({ "ua": ua, "index": i.to_string() }),
                )
                .await?;
            if at(&a, "0") == true {
                out.push((model::num(at(m, "kind"))?, model::h(at(m, "id"))?));
            }
        }
        Ok(Some(out))
    }

    /// The leaves of `uas` (P13, CTR-UA-0038): a UA as itself (`via` zero); an `msig` seat as its accepted slots, an accepted
    /// `msig` slot as its own accepted leaves (two levels), each with `via` = the seat; a deeper level is no leaf. A leaf named
    /// twice keeps its first `via` (direct members first). `MembersInvalid` for a seat with no leaf.
    pub(crate) async fn expand(
        &self,
        chain: &str,
        uas: &[String],
    ) -> Result<Vec<(String, String)>, PqChatError> {
        let mut direct = vec![];
        let mut seated = vec![];
        for ua in uas {
            let Some(slots) = self.accepted_slots(chain, ua).await? else {
                direct.push((ua.clone(), ZERO32.to_string()));
                continue;
            };
            let mut leaves = vec![];
            for (kind, id) in slots {
                if kind != MSIG {
                    leaves.push(id);
                    continue;
                }
                for (k2, id2) in self.accepted_slots(chain, &id).await?.unwrap_or_default() {
                    if k2 != MSIG {
                        leaves.push(id2);
                    }
                }
            }
            if leaves.is_empty() {
                return Err(PqChatError::MembersInvalid);
            }
            seated.extend(leaves.into_iter().map(|l| (l, ua.clone())));
        }
        let mut out: Vec<(String, String)> = vec![];
        for (ua, via) in direct.into_iter().chain(seated) {
            if !out.iter().any(|(u, _)| *u == ua) {
                out.push((ua, via));
            }
        }
        out.sort();
        Ok(out)
    }

    /// The highest KEM version of `ua` (a trusted read, kept in the store); a raised one is an event, never a rekey.
    async fn member_kem(&self, chain: &str, session: &str, ua: &str) -> Result<u64, PqChatError> {
        let (v, raised) = self.kem_version(chain, ua).await?;
        if raised {
            self.event(Event::KemVersionRaised {
                session: session.to_string(),
                member: ua.to_string(),
            });
        }
        Ok(v)
    }

    /// `members` expanded and `k` wrapped to each leaf at its highest KEM version; a leaf without a usable key
    /// (`KemKeyMissing`) or whose key P14 refuses (`KemKeyInvalid`) skipped and named; a seat left with no leaf
    /// `MembersInvalid`; every other error stops.
    async fn wrap_members(
        &self,
        chain: &str,
        k: &Arc<AppKey>,
        session_id: &str,
        epoch_id: &str,
        members: &[String],
    ) -> Result<Wrapped, PqChatError> {
        let mut w = Wrapped {
            keys: vec![],
            wraps: vec![],
            skipped: vec![],
        };
        for (ua, via) in self.expand(chain, members).await? {
            let wrap = match self.member_kem(chain, session_id, &ua).await {
                Ok(v) => self
                    .app
                    .pqchat_wrap(
                        chain.into(),
                        k.clone(),
                        session_id.into(),
                        epoch_id.into(),
                        ua.clone(),
                        v,
                    )
                    .await
                    .map_err(PqChatError::from)
                    .map(|x| (v, x)),
                Err(e) => Err(e),
            };
            match wrap {
                Ok((v, x)) => {
                    w.keys.push(PqMemberKey {
                        ua: ua.clone(),
                        key_id: v,
                        via: via.clone(),
                    });
                    w.wraps.push(x);
                }
                Err(e @ (PqChatError::KemKeyMissing | PqChatError::KemKeyInvalid)) => {
                    w.skipped.push(Skipped {
                        ua,
                        via,
                        code: e.code(),
                    })
                }
                Err(e) => return Err(e),
            }
        }
        let kept = |s: &str| w.keys.iter().any(|m| m.via == s);
        if w.skipped.iter().any(|s| s.via != ZERO32 && !kept(&s.via)) {
            return Err(PqChatError::MembersInvalid);
        }
        Ok(w)
    }

    /// Builds a session (S1) for the review, unsigned (CLI-SDK-0036): its `K`, the wraps, `sealedInfo` sealed and the record
    /// prepared, the quote of `createSession` with every wrap; on the confirm the room is bound and the session accepted on
    /// this device, the record signed and `createSession` prepared with as many wraps as the quote accepts.
    pub async fn create(&self, r: CreateSession) -> Result<SessionWrite, PqChatError> {
        let seed = seed_of(&r.me.key)?;
        let me = r.me.ua.to_ascii_lowercase();
        let members = sorted(&r.members, Some(&me))?;
        let admins = sorted(&r.admins, Some(&me))?;
        check_stores(&r.info)?;
        self.require_listed(&r.chain, &r.home).await?;
        if self.conf.require_signed_records
            && self.sig_store(&r.chain, &r.home).await != Ok(crate::signed::SIG_SSTORE2)
        {
            return Err(PqChatError::HomeUnsigned);
        }
        let c = self.conf(&r.chain)?.clone();
        let sid = self.app.pqchat_session_id(me.clone(), r.nonce)?;
        let room = crate::matrix::room_of(&r.info.stores).map(str::to_string);
        let k = self.app.pqchat_epoch_key(seed)?;
        let w = self
            .wrap_members(&r.chain, &k, &sid, &sid, &members)
            .await?;
        if let Some(s) = w.skipped.iter().find(|s| s.ua == me) {
            return Err(match s.code {
                "KemKeyMissing" => PqChatError::KemKeyMissing,
                _ => PqChatError::KemKeyInvalid,
            });
        }
        if w.keys.len() < 2 || !w.keys.iter().any(|m| m.ua == me) {
            return Err(PqChatError::MembersInvalid);
        }
        let info_json = serde_json::to_string(&r.info).map_err(|_| PqChatError::Internal)?;
        let prepared = self
            .app
            .pqchat_prepare_session(
                r.me.key.clone(),
                k.clone(),
                PqSessionNew {
                    nonce: r.nonce,
                    home_chain: c.chain_uid.clone(),
                    home_chat_contract: r.home.to_ascii_lowercase(),
                    admins: admins.clone(),
                    members: w.keys.clone(),
                    wraps: w.wraps.clone(),
                    info_json,
                },
            )
            .await?;
        if field(&prepared.review, "message.creator")? != me
            || prepared.id.as_deref() != Some(sid.as_str())
        {
            return Err(PqChatError::Internal);
        }
        let sealed = model::unhex(field(&prepared.review, "message.sealedInfo")?)?;
        let s = json!({"creator": me, "nonce": r.nonce.to_string(), "homeChain": c.chain_uid,
            "homeChatContract": r.home.to_ascii_lowercase(), "groupMode": "0", "admins": admins, "members": members_json(&w.keys),
            "wrapHashes": prepared.wrap_hashes, "sealedInfo": model::hex(&sealed),
            // the path-less delta §3.1: mode 1's option and epoch 0's tag, both 0 in mode 0
            "pathRefreshBound": "0", "confirmTag": format!("0x{}", "00".repeat(32)), "treeLeaves": "0"});
        let epoch = Epoch {
            id: sid.clone(),
            session_id: sid.clone(),
            author: me,
            nonce: r.nonce,
            epoch: 0,
            parent: ZERO32.into(),
            admins,
            members: as_members(&w.keys),
            wrap_hashes: prepared.wrap_hashes.clone(),
            sealed_info: sealed,
            sig_hash: String::new(),
        };
        let home = r.home.to_ascii_lowercase();
        let then = EpochWrite {
            session_id: sid.clone(),
            epoch_id: sid.clone(),
            skipped: w.skipped,
            epoch,
            k,
            wraps: w.wraps,
            at: At {
                chain: r.chain.clone(),
                instance: home.clone(),
            },
            payer: r.payer,
            signer: r.me.key.clone(),
            item: "IPqChat.createSession",
            name: "s",
            record: s,
            rekey_of: None,
            create: Some((
                SessionRef {
                    chain: r.chain,
                    home,
                    session_id: sid,
                },
                room,
            )),
        };
        self.epoch_write(&r.me, prepared, then).await
    }

    /// `then`'s record prepared for the review: its review and the quote of its first write with every wrap. A write with
    /// every wrap that does not fit one transaction (`GasAboveTxCap`: its regular gas above the cap, or the whole above the
    /// block's limit) is still reviewed, with no quote: the confirm sends it in chunks, each quoted ([`Self::fit`]).
    async fn epoch_write(
        &self,
        me: &Me,
        prepared: PqChatPrepared,
        then: EpochWrite,
    ) -> Result<SessionWrite, PqChatError> {
        let args = json!({ then.name: then.record, "wraps": then.wraps.iter().map(wrap_json).collect::<Vec<_>>() });
        let quote = match self
            .quote_unsigned(&then.at, then.item, args.clone(), &then.payer, &me.key)
            .await
        {
            Err(e) if e.code() == "GasAboveTxCap" => {
                self.review_unsigned(&then.at, then.item, args, &then.payer)
                    .await?
            }
            q => q?,
        };
        Ok(Prepared {
            review: prepared.review.clone(),
            unsigned: Unsigned::Record(prepared),
            quote: Some(quote),
            then,
        })
    }

    /// A new epoch of `s` after the open `parent` (S2): `epoch = parent + 1`, a fresh `K`, the members expanded and wrapped
    /// at their highest versions, those who left or were removed dropped. A plain rekey (the parent's members and admins
    /// less UAs that left or were removed, [`crate::check::plain`]) by a member of the parent; anything else by an admin of it
    /// (`NotAdmin`). The author must not
    /// have left nor been removed (`NotMember`); the home's slot must be free (`EpochTaken`: rebuild on the winner,
    /// [`PqChat::child_of`]).
    pub async fn rekey(
        &self,
        s: &SessionRef,
        parent: &OpenEpoch,
        r: Rekey,
    ) -> Result<SessionWrite, PqChatError> {
        let seed = seed_of(&r.me.key)?;
        let p = &parent.epoch;
        let ua = r.me.ua.to_ascii_lowercase();
        let left = self.flags(s, p, "IPqChat.leftIn").await?;
        let removed = self.flags(s, p, "IPqChat.removedIn").await?;
        let out = |u: &String| left.contains(u) || removed.contains(u);
        if out(&ua) || !(p.has_member(&ua) || p.admins.contains(&ua)) {
            return Err(PqChatError::NotMember);
        }
        let members: Vec<String> = sorted(&r.members, None)?
            .into_iter()
            .filter(|u| !out(u))
            .collect();
        let admins: Vec<String> = sorted(&r.admins, None)?
            .into_iter()
            .filter(|u| !out(u))
            .collect();
        check_stores(&r.info)?;
        if self.child_of(s, &p.id).await?.is_some() {
            return Err(PqChatError::EpochTaken);
        }
        let eid = self
            .app
            .pqchat_epoch_id(s.session_id.clone(), ua.clone(), r.nonce)?;
        let k = self.app.pqchat_epoch_key(seed)?;
        let w = self
            .wrap_members(&s.chain, &k, &s.session_id, &eid, &members)
            .await?;
        if w.keys.is_empty() {
            return Err(PqChatError::MembersInvalid);
        }
        // E-1: plain as the contract's `_keeps` (the flagged UAs dropped here, left or removed)
        let mut uas: Vec<&String> = w.keys.iter().map(|m| &m.ua).collect();
        uas.dedup();
        let plain = crate::check::plain(&uas, &admins, p, &left, &removed);
        if plain && !p.has_member(&ua) {
            return Err(PqChatError::NotMember);
        }
        if !plain && !p.admins.contains(&ua) {
            return Err(PqChatError::NotAdmin);
        }
        let number = p.epoch + 1;
        let info_json = serde_json::to_string(&r.info).map_err(|_| PqChatError::Internal)?;
        let prepared = self
            .app
            .pqchat_prepare_epoch(
                r.me.key.clone(),
                k.clone(),
                PqEpochNew {
                    session_id: s.session_id.clone(),
                    nonce: r.nonce,
                    epoch: number,
                    parent_epoch_id: p.id.clone(),
                    admins: admins.clone(),
                    members: w.keys.clone(),
                    wraps: w.wraps.clone(),
                    info_json,
                },
            )
            .await?;
        if field(&prepared.review, "message.author")? != ua
            || prepared.id.as_deref() != Some(eid.as_str())
        {
            return Err(PqChatError::Internal);
        }
        let sealed = model::unhex(field(&prepared.review, "message.sealedInfo")?)?;
        let e = json!({"sessionId": s.session_id, "author": ua, "nonce": r.nonce.to_string(), "epoch": number.to_string(),
            "parentEpochId": p.id, "admins": admins, "members": members_json(&w.keys), "wrapHashes": prepared.wrap_hashes,
            "sealedInfo": model::hex(&sealed)});
        let epoch = Epoch {
            id: eid.clone(),
            session_id: s.session_id.clone(),
            author: ua,
            nonce: r.nonce,
            epoch: number,
            parent: p.id.clone(),
            admins,
            members: as_members(&w.keys),
            wrap_hashes: prepared.wrap_hashes.clone(),
            sealed_info: sealed,
            sig_hash: String::new(),
        };
        let then = EpochWrite {
            session_id: s.session_id.clone(),
            epoch_id: eid,
            skipped: w.skipped,
            epoch,
            k,
            wraps: w.wraps,
            at: At {
                chain: s.chain.clone(),
                instance: s.home.clone(),
            },
            payer: r.payer,
            signer: r.me.key.clone(),
            item: "IPqChat.rekey",
            name: "e",
            record: e,
            create: None,
            rekey_of: Some((s.clone(), p.id.clone())),
        };
        self.epoch_write(&r.me, prepared, then).await
    }

    /// The members and admins of `e` flagged by `item` (`leftIn` or `removedIn`, trusted reads at home).
    async fn flags(
        &self,
        s: &SessionRef,
        e: &Epoch,
        item: &'static str,
    ) -> Result<Vec<String>, PqChatError> {
        let mut out = vec![];
        for m in e.members.iter().map(|m| &m.ua).chain(e.admins.iter()) {
            let v = self
                .net
                .read(
                    &s.chain,
                    &s.home,
                    item,
                    json!({"epochId": e.id, "member": m}),
                )
                .await?;
            if at(&v, "0") == true && !out.contains(m) {
                out.push(m.clone());
            }
        }
        Ok(out)
    }

    /// The child holding `parent`'s slot at home (`childOf`, a trusted read at the final block, R3); `None` while free.
    pub async fn child_of(
        &self,
        s: &SessionRef,
        parent: &str,
    ) -> Result<Option<String>, PqChatError> {
        let v = self
            .net
            .read(
                &s.chain,
                &s.home,
                "IPqChat.childOf",
                json!({"parentEpochId": parent}),
            )
            .await?;
        let c = model::h(at(&v, "0"))?;
        Ok((c != ZERO32).then_some(c))
    }

    /// How many of `b`'s wraps are in state at home, from the first with none missing: where the next `addWraps` starts. Read
    /// at the latest block; the last of them is then asked at the final block (`EpochNotFinal` while it is not there), so a
    /// call is never built on a write that can still go.
    pub async fn wraps_landed(&self, s: &SessionRef, b: &Built) -> Result<usize, PqChatError> {
        let args = |i: usize| json!({"epochId": b.epoch_id, "i": i.to_string()});
        let there = |v: &Value| {
            at(at(v, "0"), "mlkemCt")
                .as_str()
                .is_some_and(|h| h.len() > 2)
        };
        let item = "IPqChat.wrapAt";
        let mut n = 0;
        // ponytail: one read a wrap from the first; a bisection once an epoch of many thousand direct members is real
        while n < b.wraps.len()
            && there(
                &self
                    .net
                    .read_latest(&s.chain, &s.home, item, args(n))
                    .await?,
            )
        {
            n += 1;
        }
        if n > 0 && !there(&self.net.read(&s.chain, &s.home, item, args(n - 1)).await?) {
            return Err(PqChatError::EpochNotFinal);
        }
        Ok(n)
    }

    /// The next `addWraps` of `b` once its earlier writes landed (`None` when every wrap is in): as many as the quote
    /// accepts. `EpochTaken` when another child of the parent holds the home's slot.
    pub async fn next_wraps(
        &self,
        s: &SessionRef,
        b: &mut Built,
        payer: &KeyRef,
    ) -> Result<Option<AppCall>, PqChatError> {
        if b.sent >= b.wraps.len() {
            return Ok(None);
        }
        if b.epoch.epoch > 0
            && self
                .child_of(s, &b.epoch.parent)
                .await?
                .is_some_and(|c| c != b.epoch_id)
        {
            return Err(PqChatError::EpochTaken);
        }
        let first = b.sent;
        let (eid, wraps) = (&b.epoch_id, &b.wraps);
        let (call, n) = self
            .fit(
                &s.chain,
                &s.home,
                payer,
                None,
                wraps.len() - first,
                "IPqChat.addWraps",
                |n| {
                    json!({"epochId": eid, "first": first.to_string(),
                    "wraps": wraps.iter().skip(first).take(n).map(wrap_json).collect::<Vec<_>>()})
                },
            )
            .await?;
        b.sent += n;
        Ok(Some(call))
    }

    /// The write `item` with the most of `n` wraps whose quote the SDK accepts, found by bisection: a quote refused as a
    /// transaction that does not fit (`GasAboveTxCap`: regular gas above the chain profile's cap or the whole above the block's
    /// limit; `Revert`: the simulation out of gas, which the SDK's endpoint layer gives as a revert without data) bounds it from
    /// above, an accepted one from below. When not even one wrap fits beside a record (`createSession`, `rekey`), the record
    /// alone (no wrap: the contract takes it, every wrap then by `addWraps`), else that refusal; an `addWraps` that cannot
    /// carry one wrap is that refusal. No limit of ours assumed (UA-7 P11).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fit<F: Fn(usize) -> Value>(
        &self,
        chain: &str,
        home: &str,
        payer: &KeyRef,
        signer: Option<&KeyRef>,
        n: usize,
        item: &'static str,
        args: F,
    ) -> Result<(AppCall, usize), PqChatError> {
        let (mut lo, mut hi) = (0, n + 1);
        let (mut best, mut refused) = (None, None);
        let mut take = n;
        loop {
            match self
                .net
                .prepare(chain, home, item, args(take), payer, signer)
                .await
            {
                Ok(c) => {
                    lo = take;
                    best = Some((c, take));
                }
                Err(e) if matches!(e.code(), "GasAboveTxCap" | "Revert") => {
                    hi = take;
                    refused = Some(e);
                }
                Err(e) => return Err(e),
            }
            if hi - lo <= 1 {
                break;
            }
            take = (lo + hi) / 2;
        }
        if best.is_none() && n > 0 && item != "IPqChat.addWraps" {
            match self
                .net
                .prepare(chain, home, item, args(0), payer, signer)
                .await
            {
                Ok(c) => best = Some((c, 0)),
                Err(e) if matches!(e.code(), "GasAboveTxCap" | "Revert") => refused = Some(e),
                Err(e) => return Err(e),
            }
        }
        best.ok_or(refused.unwrap_or(PqChatError::Internal))
    }

    /// The home's head for an exit naming `e` (D2-4): the contract checks and applies a leave or removal at the head (C9,
    /// CTR-CHAT-0010, CTR-CHAT-0020), so the builder judges it there: `latestEpoch` (a trusted read) and its record, `e` the head
    /// or an ancestor at most [`crate::signed::EXIT_LAG_MAX`] below it (`ExitLag`, the contract's `PqChatExitLag`).
    async fn exit_head(&self, s: &SessionRef, e: &Epoch) -> Result<Epoch, PqChatError> {
        let id = self.latest_epoch(s).await?;
        let h = if id == e.id {
            e.clone()
        } else {
            self.signed_record_at(&s.chain, &s.home, &s.session_id, &id)
                .await
                .map_err(|_| PqChatError::Internal)?
                .ok_or(PqChatError::Internal)?
        };
        if h.epoch < e.epoch || h.epoch > e.epoch + crate::signed::EXIT_LAG_MAX {
            return Err(PqChatError::ExitLag);
        }
        Ok(h)
    }

    /// Whether `ua` is flagged by `item` (`leftIn` or `removedIn`, a trusted read at home) at `e`.
    async fn flag(
        &self,
        s: &SessionRef,
        e: &Epoch,
        item: &'static str,
        ua: &str,
    ) -> Result<bool, PqChatError> {
        let v = self
            .net
            .read(
                &s.chain,
                &s.home,
                item,
                json!({"epochId": e.id, "member": ua}),
            )
            .await?;
        Ok(at(&v, "0") == true)
    }

    /// An admin's `remove` of `members` naming `e` (P48, S3): signed, prepared. `e` is the head or an ancestor within 16 epochs,
    /// and the contract checks and applies it at the head (C9), so the builder does (D2-4, [`Self::exit_head`]): the signer a
    /// live admin of the head (`NotAdmin`), each UA a member or an admin of it (`MembersInvalid`) not already removed there
    /// (`NotMember`, A-4); only those UAs' flags are read. When `e` is not the head, E-2 (C-5): the signer an admin of `e` too
    /// (`NotAdmin`) and each UA a member or an admin of `e` (`NotMember`), as the contract's `_namedLists`.
    pub async fn remove(
        &self,
        s: &SessionRef,
        e: &Epoch,
        me: &Me,
        nonce: u64,
        members: &[String],
        payer: &KeyRef,
    ) -> Result<ExitWrite, PqChatError> {
        seed_of(&me.key)?;
        let ua = me.ua.to_ascii_lowercase();
        let m = sorted(members, None)?;
        if m.is_empty() || m.len() > crate::signed::REMOVE_MAX {
            return Err(PqChatError::MembersInvalid);
        }
        let h = self.exit_head(s, e).await?;
        if !h.admins.contains(&ua)
            || self.flag(s, &h, "IPqChat.leftIn", &ua).await?
            || self.flag(s, &h, "IPqChat.removedIn", &ua).await?
        {
            return Err(PqChatError::NotAdmin);
        }
        if m.iter().any(|u| !(h.has_member(u) || h.admins.contains(u))) {
            return Err(PqChatError::MembersInvalid);
        }
        for u in &m {
            if self.flag(s, &h, "IPqChat.removedIn", u).await? {
                return Err(PqChatError::NotMember);
            }
        }
        if h.id != e.id {
            if !e.admins.contains(&ua) {
                return Err(PqChatError::NotAdmin);
            }
            if m.iter().any(|u| !(e.has_member(u) || e.admins.contains(u))) {
                return Err(PqChatError::NotMember);
            }
        }
        let r = PqChatRemove {
            session_id: s.session_id.clone(),
            epoch_id: e.id.clone(),
            next_epoch: e.epoch + 1,
            members: m.clone(),
            admin: ua.clone(),
            nonce,
        };
        let prepared = self.app.prepare_pqchat_remove(me.key.clone(), r).await?;
        let rec = json!({"sessionId": s.session_id, "epochId": e.id, "nextEpoch": (e.epoch + 1).to_string(),
            "members": m, "admin": ua, "nonce": nonce.to_string()});
        self.exit_write(s, me, "IPqChat.remove", "r", rec, prepared, payer)
            .await
    }

    /// A flat exit's record prepared for the review: its review and the quote of its call before the signature.
    #[allow(clippy::too_many_arguments)]
    async fn exit_write(
        &self,
        s: &SessionRef,
        me: &Me,
        item: &'static str,
        name: &'static str,
        record: Value,
        prepared: PqChatPrepared,
        payer: &KeyRef,
    ) -> Result<ExitWrite, PqChatError> {
        let at = At {
            chain: s.chain.clone(),
            instance: s.home.clone(),
        };
        let quote = self
            .quote_unsigned(&at, item, json!({ name: record }), payer, &me.key)
            .await?;
        Ok(Prepared {
            review: prepared.review.clone(),
            unsigned: Unsigned::Record(prepared),
            quote: Some(quote),
            then: RecordWrite {
                at,
                item,
                name,
                record,
                path: Path::Payer(payer.clone()),
            },
        })
    }

    /// The account's `leave` naming `e` (CTR-CHAT-0010, S3): signed, prepared, checked and applied at the head (C9, D2-4,
    /// [`Self::exit_head`]): a member of the head that neither left nor was removed there (`NotMember`, A-4), and of `e` too
    /// when `e` is not the head (E-2, C-5: `NotMember`).
    pub async fn leave(
        &self,
        s: &SessionRef,
        e: &Epoch,
        me: &Me,
        nonce: u64,
        payer: &KeyRef,
    ) -> Result<ExitWrite, PqChatError> {
        seed_of(&me.key)?;
        let ua = me.ua.to_ascii_lowercase();
        let h = self.exit_head(s, e).await?;
        if !h.has_member(&ua)
            || self.flag(s, &h, "IPqChat.leftIn", &ua).await?
            || self.flag(s, &h, "IPqChat.removedIn", &ua).await?
            || (h.id != e.id && !e.has_member(&ua))
        {
            return Err(PqChatError::NotMember);
        }
        let l = PqChatLeave {
            session_id: s.session_id.clone(),
            epoch_id: e.id.clone(),
            member: ua.clone(),
            nonce,
        };
        let prepared = self.app.prepare_pqchat_leave(me.key.clone(), l).await?;
        let rec = json!({"sessionId": s.session_id, "epochId": e.id, "member": ua, "nonce": nonce.to_string()});
        self.exit_write(s, me, "IPqChat.leave", "l", rec, prepared, payer)
            .await
    }

    /// The members of `e` whose KEM version rose above the highest seen (trusted reads): each an event
    /// (`KemVersionRaised`); the rekey is a write the user confirms, never started here. A member without a usable key now
    /// is not listed (the next build names it).
    pub async fn kem_changes(&self, s: &SessionRef, e: &Epoch) -> Result<Vec<String>, PqChatError> {
        let mut out = vec![];
        for m in &e.members {
            match self.kem_version(&s.chain, &m.ua).await {
                Ok((_, true)) => {
                    self.event(Event::KemVersionRaised {
                        session: s.session_id.to_ascii_lowercase(),
                        member: m.ua.clone(),
                    });
                    out.push(m.ua.clone());
                }
                Ok(_) | Err(PqChatError::KemKeyMissing) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// A complete child of `parent` seen before its finality (its first sight: an own rekey landed, a record under it read
    /// from a store): sends under `parent` are held from now until the home's final block shows it (CLI-PQC-0007).
    pub fn saw_child(&self, parent: &str, child: &str) {
        self.unfinal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(parent.to_ascii_lowercase(), child.to_ascii_lowercase());
    }

    /// The epoch a send of `s` goes under, from `epoch`: its child once the home's final block holds it in the slot
    /// (`childOf`, R3); `EpochNotFinal` while a child was seen and is not final yet; else `epoch`.
    pub async fn send_epoch(&self, s: &SessionRef, epoch: &str) -> Result<String, PqChatError> {
        let epoch = epoch.to_ascii_lowercase();
        if let Some(c) = self.child_of(s, &epoch).await? {
            self.unfinal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&epoch);
            return Ok(c);
        }
        let seen = self
            .unfinal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&epoch)
            .cloned();
        match seen {
            Some(_) => Err(PqChatError::EpochNotFinal),
            None => Ok(epoch),
        }
    }
}

impl Epoch {
    /// The seats and direct members of `self` to list again at the next epoch, so each seat is expanded anew (P13: at every
    /// epoch): the members with `via` zero, then each seat once.
    pub fn seats(&self) -> Vec<String> {
        let mut v: Vec<String> = vec![];
        for m in &self.members {
            let x = if m.via == ZERO32 { &m.ua } else { &m.via };
            if !v.contains(x) {
                v.push(x.clone());
            }
        }
        v
    }
}
