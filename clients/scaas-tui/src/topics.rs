// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's side of the public topics (plan T14 part C, spec §5.10, CLI-TUI-31; feature `pqchat`): it holds
//! `pqchat-core`'s `PqChat` over the SDK and turns its topic calls into the view models' answers, review rows and codes. No
//! topic logic, no cryptography, no signer: every list, read, `resolve_ref` and record is `pqchat-core`'s (`src/topics.rs`),
//! every record signed by `ua-rs` through the SDK's `prepare_pqchat_topic*` entries; a write comes back as the SDK's prepared
//! call of the instance (`AppCall`), reviewed under §6 and sent by `Wallet::submit_native_send` after the confirm (the
//! Runner's native path). A signed record carries its own signature, so anyone may submit it (relayable) and the call's
//! value is 0. The only value the TUI picks is a record's nonce (P36): 8 bytes of the OS generator. An error crosses as its
//! code only. UNAUDITED.

use crate::vm::topics::{Answer, Read, Score, PAGE};
use pqchat_core::session::Me;
use pqchat_core::topics::{At, TopicWrite, Vote};
use pqchat_core::{ChainConf, MemoryStore, PqChat, PqChatConfig, PqChatError};
use scaas_sdk::app_core::AppCall;
use scaas_sdk::op::{KeyRef, ReviewField, Source};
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
}

impl std::fmt::Debug for TopicReq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The chains `pqchat-core` serves: each EVM chain profile with a registry and a factory.
pub fn conf(profiles: &[ChainProfile]) -> PqChatConfig {
    PqChatConfig {
        chains: profiles
            .iter()
            .filter(|p| p.family == Family::Evm)
            .filter_map(|p| {
                Some(ChainConf {
                    chain: p.key.clone(),
                    chain_uid: p.chain_uid.clone(),
                    registry: p.registry.clone()?,
                    factory: p.factory.clone()?,
                    tree_gas: None,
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

    /// A write: `pqchat-core`'s record signed and prepared as the SDK's call, and the rows its review adds (the record's id,
    /// a body as text).
    pub async fn write(
        &self,
        at: &At,
        me: &Me,
        req: TopicReq,
        payer: &KeyRef,
    ) -> R<(AppCall, Vec<ReviewField>)> {
        let pq = &self.pq;
        let mut extra = vec![row("instance", &at.instance, Source::Derived)];
        let body = |b: &[u8], extra: &mut Vec<ReviewField>| {
            extra.push(row(
                "body as text",
                &String::from_utf8_lossy(b),
                Source::Derived,
            ));
        };
        let w: TopicWrite = match &req {
            TopicReq::Create { name, about } => {
                pq.create_topic(at, me, nonce()?, name, about, payer).await
            }
            TopicReq::Update {
                topic,
                name,
                about,
                open_replies,
            } => {
                pq.update_topic(at, topic, me, name, about, *open_replies, payer)
                    .await
            }
            TopicReq::Writer {
                topic,
                writer,
                granted,
            } => pq.set_writer(at, topic, me, writer, *granted, payer).await,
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
                    payer,
                )
                .await
            }
            TopicReq::Edit { entry, body: b } => {
                body(b, &mut extra);
                pq.edit(at, entry, me, nonce()?, b, payer).await
            }
            TopicReq::Vote { entry, vote } => pq.vote(at, entry, me, *vote, payer).await,
        }
        .map_err(c)?;
        if let Some(id) = &w.id {
            extra.push(row("record id", id, Source::Derived));
        }
        Ok((w.call, extra))
    }
}
