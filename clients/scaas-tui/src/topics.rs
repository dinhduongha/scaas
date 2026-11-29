// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's side of the public topics (plan T14 part C, spec §5.10, CLI-TUI-31; feature `pqchat`): it holds
//! `pqchat-core`'s `PqChat` over the SDK and turns its topic calls into the view models' answers, review rows and codes. No
//! topic logic, no cryptography, no signer: every list, read, `resolve_ref` and record is `pqchat-core`'s (`src/topics.rs`).
//! A write is `pqchat-core`'s `Prepared` (CLI-PQC-21): nothing signed until the user's confirm of its review, then
//! `PqChat::confirm` signs it and `PqChat::dispatch` sends it by the path the review showed: relayed by the chain's gateways
//! (the default, fee 0) or the payer's own transaction, sent on that confirm only when its fresh quote is within the reviewed
//! one (`Confirmed::within_review`), else after a second review. The only value the TUI picks is a record's nonce (P36): 8
//! bytes of the OS generator. An error crosses as its code only. UNAUDITED.

use crate::vm::topics::{Answer, Read, Score, PAGE};
use pqchat_core::confirm::{Path, Sent};
use pqchat_core::session::Me;
use pqchat_core::topics::{At, TopicWrite, Vote};
use pqchat_core::{ChainConf, MemoryStore, PqChat, PqChatConfig, PqChatError};
use scaas_sdk::app_core::{AppCall, AppQuote, AppRelay};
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

/// The Runner's topics: `pqchat-core` over the SDK (its store in memory: topics keep nothing on the device).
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
    /// when its fresh quote is within the reviewed one, else it comes back for a second review. `Err`: nothing signed.
    pub async fn confirm(&self, w: TopicWrite) -> R<Next> {
        let k = self.pq.confirm(w).await.map_err(c)?;
        Ok(match self.pq.dispatch(&k.out).await {
            Ok(Sent::Relayed(r)) => Next::Relayed(r),
            Ok(Sent::Call(call)) if k.within_review(&call) => Next::Send(call),
            Ok(Sent::Call(call)) => Next::Second(
                call,
                Box::new(k.reviewed.unwrap_or(AppQuote {
                    review: vec![],
                    quote: None,
                })),
            ),
            Err(e) => Next::NotSent(c(e)),
        })
    }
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
