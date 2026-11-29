// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's side of the public topics (plan T14 part C, spec §5.10, CLI-TUI-31; feature `pqchat`): it holds
//! `pqchat-core`'s `PqChat` over the SDK and turns its topic calls into the view models' answers, review rows and codes. No
//! topic logic, no cryptography, no signer: every list, read, `resolve_ref` and record is `pqchat-core`'s (`src/topics.rs`).
//! A write is `pqchat-core`'s `Prepared` (CLI-PQC-21): nothing signed until the user's confirm of its review, then
//! `PqChat::confirm` signs it and `PqChat::dispatch` sends it by the path the review showed: relayed by the chain's gateways
//! (the default, fee 0) or the payer's own transaction, sent on that confirm only when its fresh quote is within the reviewed
//! one (`Confirmed::within_review`), else after a second review. The only value the TUI picks is a record's nonce (P36): 8
//! bytes of the OS generator. An error crosses as its code only. UNAUDITED.

use crate::vm::chat::{Preview, Said};
use crate::vm::topics::{Answer, Read, Score, PAGE};
use pqchat_core::confirm::{Path, Sent};
use pqchat_core::content::Content;
use pqchat_core::reads::SessionRef;
use pqchat_core::session::{CreateSession, Info, Me, SessionWrite, StoreEntry};
use pqchat_core::stores::{Delivery, SendOpts};
use pqchat_core::topics::{At, TopicWrite, Vote};
use pqchat_core::{ChainConf, MemoryStore, PqChat, PqChatConfig, PqChatError};
use scaas_sdk::app_core::{AppCall, AppQuote, AppRelay};
use scaas_sdk::op::KeyRef;
use scaas_sdk::op::{ReviewField, Source};
use scaas_sdk::pqchat_records::PqEntryRef;
use scaas_sdk::{ChainProfile, Family, Sdk};
use std::sync::Arc;

type R<T> = Result<T, &'static str>;

/// A topic write as the form gave it (named fields). Its `Debug` names the kind only.
#[derive(Clone, PartialEq, Eq)]
pub enum TopicReq {
    Create {
        name: String,
        about: Vec<u8>,
    },
    Update {
        topic: String,
        name: String,
        about: Vec<u8>,
        open_replies: bool,
    },
    Writer {
        topic: String,
        writer: String,
        granted: bool,
    },
    /// a post (`parent` none) or a reply
    Post {
        topic: String,
        parent: Option<String>,
        entry_ref: Option<PqEntryRef>,
        body: Vec<u8>,
    },
    Edit {
        entry: String,
        body: Vec<u8>,
    },
    Vote {
        entry: String,
        vote: Vote,
    },
}

impl TopicReq {
    pub fn name(&self) -> &'static str {
        match self {
            TopicReq::Create { .. } => "pqchat prepare-create-topic",
            TopicReq::Update { .. } => "pqchat prepare-update-topic",
            TopicReq::Writer { .. } => "pqchat prepare-set-writer",
            TopicReq::Post { parent: None, .. } => "pqchat prepare-post",
            TopicReq::Post { .. } => "pqchat prepare-reply",
            TopicReq::Edit { .. } => "pqchat prepare-edit",
            TopicReq::Vote { .. } => "pqchat prepare-vote",
        }
    }

    /// The instance's entry the record is sent to (`IPqChat.postEntry`, ...).
    pub fn item(&self) -> &'static str {
        match self {
            TopicReq::Create { .. } => "IPqChat.createTopic",
            TopicReq::Update { .. } => "IPqChat.updateTopic",
            TopicReq::Writer { .. } => "IPqChat.setTopicWriter",
            TopicReq::Post { .. } => "IPqChat.postEntry",
            TopicReq::Edit { .. } => "IPqChat.editEntry",
            TopicReq::Vote { .. } => "IPqChat.voteEntry",
        }
    }
}

impl std::fmt::Debug for TopicReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The chains `pqchat-core` serves: each EVM chain profile with a registry and a factory.
pub fn conf(chain_profiles: &[ChainProfile]) -> PqChatConfig {
    PqChatConfig {
        chains: chain_profiles
            .iter()
            .filter(|p| p.family == Family::Evm)
            .filter_map(|p| {
                Some(ChainConf {
                    chain: p.key.clone(),
                    chain_uid: p.chain_uid.clone(),
                    registry: p.registry.clone()?,
                    factory: p.factory.clone()?,
                    tree_gas: None,
                    // no `chainstore` entry served: the topics keep nothing on a chain store
                    chainstore_code_hash: None,
                    chainstore_address: None,
                })
            })
            .collect(),
        ..PqChatConfig::default()
    }
}

/// The Runner's `pqchat-core` over the SDK: the topics and (plan B2) the PqChat sessions, one `PqChat` for the process (the
/// Matrix client attaches to it). Its store is in memory (controller call 2026-11-30, owner: no): a session's consent and
/// keys last for the process until T15 brings the user profile's store (`ProfileStore`); after a restart the sessions are
/// found from contract state again, pending again (CLI-PQC-09).
pub struct Topics {
    pub pq: Arc<PqChat>,
}

fn c(e: PqChatError) -> &'static str {
    e.code()
}

fn row(name: &str, value: &str, source: Source) -> ReviewField {
    ReviewField {
        name: name.into(),
        value: value.into(),
        display: value.into(),
        source,
    }
}

/// A record's nonce (P36): 8 bytes of the OS generator.
fn nonce() -> R<u64> {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).map_err(|_| "Internal")?;
    Ok(u64::from_le_bytes(b))
}

impl Topics {
    pub fn new(sdk: &Arc<Sdk>, conf: PqChatConfig) -> R<Topics> {
        let pq = PqChat::new(sdk.clone(), Arc::new(MemoryStore::new()), conf).map_err(c)?;
        Ok(Topics { pq })
    }

    /// One read, answered as the view model takes it.
    pub async fn read(&self, at: &At, read: Read) -> R<Answer> {
        let pq = &self.pq;
        Ok(match read {
            Read::Instance => {
                let newest = pq.instances(&at.chain).await.map_err(c)?.pop();
                Answer::Instance(At {
                    chain: at.chain.clone(),
                    instance: newest.ok_or("InstanceUnlisted")?,
                })
            }
            Read::Page { list, start } => {
                Answer::Page(pq.page(at, &list, start, PAGE).await.map_err(c)?)
            }
            Read::Topic(id) => Answer::Topic(pq.topic(at, &id).await.map_err(c)?),
            Read::Entry(id) => Answer::Entry(pq.entry(at, &id).await.map_err(c)?),
            Read::Version { entry, n } => {
                Answer::Version(pq.version_at(at, &entry, n).await.map_err(c)?)
            }
            Read::Score { entry, ua } => {
                let (up, down) = pq.score(at, &entry).await.map_err(c)?;
                let (vote, seq) = pq.vote_of(at, &entry, &ua).await.map_err(c)?;
                Answer::Score(Score {
                    up,
                    down,
                    vote,
                    seq,
                })
            }
            Read::Ref { r, .. } => Answer::Ref(pq.resolve_ref(&r).await),
        })
    }

    /// A write built for its review (`pqchat-core`'s `Prepared`: nothing signed) on `path`, and the rows its review adds (the
    /// instance, a body as text).
    pub async fn write(
        &self,
        at: &At,
        me: &Me,
        req: TopicReq,
        path: &Path,
    ) -> R<(TopicWrite, Vec<ReviewField>)> {
        let pq = &self.pq;
        let mut extra = vec![row("instance", &at.instance, Source::Derived)];
        let body = |b: &[u8], extra: &mut Vec<ReviewField>| {
            extra.push(row(
                "body as text",
                &String::from_utf8_lossy(b),
                Source::Derived,
            ));
        };
        let w = match &req {
            TopicReq::Create { name, about } => {
                pq.create_topic(at, me, nonce()?, name, about, path).await
            }
            TopicReq::Update {
                topic,
                name,
                about,
                open_replies,
            } => {
                pq.update_topic(at, topic, me, name, about, *open_replies, path)
                    .await
            }
            TopicReq::Writer {
                topic,
                writer,
                granted,
            } => pq.set_writer(at, topic, me, writer, *granted, path).await,
            TopicReq::Post {
                topic,
                parent,
                entry_ref,
                body: b,
            } => {
                body(b, &mut extra);
                pq.post(
                    at,
                    topic,
                    me,
                    nonce()?,
                    parent.clone(),
                    entry_ref.clone(),
                    b,
                    path,
                )
                .await
            }
            TopicReq::Edit { entry, body: b } => {
                body(b, &mut extra);
                pq.edit(at, entry, me, nonce()?, b, path).await
            }
            TopicReq::Vote { entry, vote } => pq.vote(at, entry, me, *vote, path).await,
        }
        .map_err(c)?;
        Ok((w, extra))
    }

    /// The user's confirm of `w`'s review (CLI-PQC-21): signed now (`PqChat::confirm`), then sent by its path. A relayed
    /// record goes to the gateways on this confirm (fee 0, no cost to compare); the payer's call is sent on this confirm only
    /// when its fresh quote is within the reviewed one, else it comes back for a second review. `Err`: nothing signed. A
    /// session's creation (plan B2) is the payer's `createSession` with the wraps that fit, under the same rule.
    pub async fn confirm(&self, w: Write) -> R<Next> {
        let w = match w {
            Write::Topic(w) => *w,
            Write::Session(w) => {
                let k = self.pq.confirm(*w).await.map_err(c)?;
                let call = Box::new(k.out.call.clone());
                return Ok(if k.within_review(&call) {
                    Next::Send(call)
                } else {
                    Next::Second(call, Box::new(reviewed(k.reviewed)))
                });
            }
        };
        let k = self.pq.confirm(w).await.map_err(c)?;
        Ok(match self.pq.dispatch(&k.out).await {
            Ok(Sent::Relayed(r)) => Next::Relayed(r),
            Ok(Sent::Call(call)) if k.within_review(&call) => Next::Send(call),
            Ok(Sent::Call(call)) => Next::Second(call, Box::new(reviewed(k.reviewed))),
            Err(e) => Next::NotSent(c(e)),
        })
    }

    /// The pending session `s`'s preview for `me` (`pqchat-core`'s `preview`: its latest epoch opened on this device, no
    /// store read, no join, no write); its name and topic read from `sealedInfo`.
    pub async fn preview(&self, s: &SessionRef, me: &Me) -> R<Preview> {
        let p = self.pq.preview(s, me).await.map_err(c)?;
        let info: Info = p
            .info
            .with(|b| serde_json::from_slice(b))
            .map_err(|_| "Internal")?;
        Ok(Preview {
            creator: p.creator,
            members: p.members,
            admins: p.admins,
            name: info.name,
            topic: info.topic,
            chain_stores: p.chain_stores,
            matrix: p.matrix,
        })
    }

    /// The user's acceptance of `s` on this device with the chain-spend consent, or its decline (`accept` false): local,
    /// nothing written.
    pub async fn consent(&self, s: &SessionRef, accept: bool, chain_spend: bool) -> R<()> {
        if accept {
            self.pq.accept(s, chain_spend).await
        } else {
            self.pq.decline(s).await
        }
        .map_err(c)
    }

    /// The accepted session `s` opened for `me` (its latest epoch in use, its chain stores and room read) and its timeline
    /// in the crate's order; a text's body as text, another kind `None`.
    pub async fn open(&self, s: &SessionRef, me: &Me) -> R<Vec<Said>> {
        self.pq.open_session(s, me).await.map_err(c)?;
        Ok(self
            .pq
            .timeline(&s.session_id)
            .into_iter()
            .map(|m| Said {
                text: m
                    .content
                    .with(Content::from_json)
                    .ok()
                    .and_then(|x| match x {
                        Content::Text { body, .. } => Some(body),
                        _ => None,
                    })
                    .filter(|_| m.supported),
                id: m.id,
                sender: m.sender,
                ts: m.ts,
                edited: m.edited,
            })
            .collect())
    }

    /// A text sent by `me` to every store of `s`'s current epoch, its chain stores paid by `payer` (CLI-PQC-04: the send
    /// is its confirm); how many stores took it and the first refusal's code.
    pub async fn send(&self, s: &SessionRef, me: &Me, text: String, payer: KeyRef) -> R<Sent2> {
        let content = Content::Text {
            media_type: None,
            body: text,
        };
        let o = SendOpts {
            payer,
            post: false,
            post_cost_confirmed: false,
        };
        let r = self
            .pq
            .send_content(s, me, &content, None, &o)
            .await
            .map_err(c)?;
        let sent = r
            .stores
            .iter()
            .filter(|(_, d)| matches!(d, Delivery::Sent(_)))
            .count();
        let failed = r.stores.iter().find_map(|(_, d)| match d {
            Delivery::Failed(code) => Some(*code),
            _ => None,
        });
        Ok(Sent2 { sent, failed })
    }

    /// A session of `groupMode` 0 built for its review (nothing signed): `me` its creator and admin, `members` beside it,
    /// one `chain` store at the chain's newest PqChat instance (its home), its name and topic sealed in `sealedInfo`; the
    /// creation paid by `payer`. Also the rows its review adds (the home).
    pub async fn create(
        &self,
        chain: &str,
        (id, uid): (u64, String),
        me: &Me,
        members: Vec<String>,
        (name, topic): (String, String),
        payer: KeyRef,
    ) -> R<(SessionWrite, Vec<ReviewField>)> {
        let home = self
            .pq
            .instances(chain)
            .await
            .map_err(c)?
            .pop()
            .ok_or("InstanceUnlisted")?;
        let info = Info {
            stores: vec![StoreEntry::Chain {
                chain_id: id.to_string(),
                chain_uid: uid,
                contract: home.clone(),
            }],
            name,
            topic,
            matrix: Default::default(),
        };
        let w = self
            .pq
            .create(CreateSession {
                me: me.clone(),
                chain: chain.into(),
                home: home.clone(),
                nonce: nonce()?,
                members,
                admins: vec![],
                info,
                payer,
            })
            .await
            .map_err(c)?;
        Ok((w, vec![row("home", &home, Source::Derived)]))
    }
}

/// A reviewed quote, or none (relayed, unquoted).
fn reviewed(q: Option<AppQuote>) -> AppQuote {
    q.unwrap_or(AppQuote {
        review: vec![],
        quote: None,
    })
}

/// A `pqchat-core` write kept for its review: a topic write (CLI-PQC-21) or a session's creation (plan B2).
pub enum Write {
    Topic(Box<TopicWrite>),
    Session(Box<SessionWrite>),
}

/// What a message's send did: the stores that took it, the first refusal's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent2 {
    pub sent: usize,
    pub failed: Option<&'static str>,
}

/// What a confirmed topic write became.
pub enum Next {
    /// relayed: whether a gateway queued it (a queue is no landing), each refusal in the gateway's words, how many unreachable
    Relayed(AppRelay),
    /// the payer's call within the reviewed quote: sent on the confirm given
    Send(Box<AppCall>),
    /// the payer's call not within it (another payer, a higher cost): its second review, with the quote first reviewed
    Second(Box<AppCall>, Box<AppQuote>),
    /// signed, not sent: the dispatch was refused (its code)
    NotSent(&'static str),
}
