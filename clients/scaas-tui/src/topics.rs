// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's side of the public topics (plan T14 part C, spec §5.10, CLI-TUI-0031; feature `pqchat`): it holds
//! `pqchat-core`'s `PqChat` over the SDK and turns its topic calls into the view models' answers, review rows and codes. No
//! topic logic, no cryptography, no signer: every list, read, `resolve_ref` and record is `pqchat-core`'s (`src/topics.rs`).
//! A write is `pqchat-core`'s `Prepared` (CLI-PQC-0021): nothing signed until the user's confirm of its review, then
//! `PqChat::confirm` signs it and `PqChat::dispatch` sends it by the path the review showed: relayed by the chain's gateways
//! (the default, fee 0) or the payer's own transaction, sent on that confirm only when its fresh quote is within the reviewed
//! one (`Confirmed::within_review`), else after a second review. The only value the TUI picks is a record's nonce (P36): 8
//! bytes of the OS generator. An error crosses as its code only. UNAUDITED.

use crate::vm::chat::{Preview, Said, Timeline, Tree, Waiting, Waits, Warn};
use crate::vm::topics::{Answer, Read, Score, PAGE};
use pqchat_core::confirm::{Path, Sent};
use pqchat_core::content::Content;
use pqchat_core::model::ZERO32;
use pqchat_core::reads::SessionRef;
use pqchat_core::session::{Built, CreateSession, Info, Me, Rekey, SessionWrite, StoreEntry};
use pqchat_core::stores::{ChainSpend, Delivery, SendOpts, WaitingStore};
use pqchat_core::topics::{At, TopicWrite, Vote};
use pqchat_core::tree::{CreateTree, TreeBuilt, TreeCommit, TreeCreateWrite, TreeState, TreeWrite};
use pqchat_core::{ChainConf, PqChat, PqChatConfig, PqChatError, PqChatStore};
use scaas_sdk::app_core::{AppCall, AppQuote, AppRelay};
use scaas_sdk::op::KeyRef;
use scaas_sdk::op::{ReviewField, Source};
use scaas_sdk::pqchat_records::PqEntryRef;
use scaas_sdk::{ChainProfile, Family, Sdk};
use std::sync::{Arc, PoisonError};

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

/// The TreeKEM gas rows of the release (the SDK's `gas/pqchat-tree.json`), the data an app ships with `pqchat-core`.
pub const TREE_GAS: &str = include_str!("../../scaas-sdk/gas/pqchat-tree.json");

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
                    // a tree commit split into the transactions that fit, by the release's rows (pqchat-core's ChainConf)
                    tree_gas: Some(TREE_GAS.into()),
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
/// Matrix client attaches to it). Its store is the open user profile's sealed part `pqchat` (CLI-UPR-0003, CLI-PQC-0009): a
/// session's consent and keys are there again after a restart.
pub struct Topics {
    pub pq: Arc<PqChat>,
    /// plan B2: each session's newest epoch this process signed whose wraps did not all fit its first write, by session id;
    /// its `addWraps` go by [`Topics::exit`] (`Exit::Wraps`) once that write landed. In memory: a restart drops it (the
    /// members left out are named by the next rekey). It holds no secret but the epoch's key handle.
    pub built: std::sync::Mutex<std::collections::HashMap<String, Built>>,
    /// plan B2c: each tree session's commit this process signed whose transactions are not all sent, by session id (with its
    /// session); each next one goes by [`Topics::exit`] (`Exit::Next`), its own review. In memory, as `built`.
    pub commits: std::sync::Mutex<std::collections::HashMap<String, (SessionRef, TreeBuilt)>>,
    /// the tree sessions opened here whose device's range ended (a removed member's, one's that left): read, never written; each with its
    /// refusal ([`no_head`]).
    ended: std::sync::Mutex<std::collections::HashMap<String, &'static str>>,
    /// each open session's stores that wait for the user, by session id: the list's number and what the core named (what a
    /// confirmation gives back to it).
    waits: std::sync::Mutex<std::collections::HashMap<String, (u64, Vec<WaitingStore>)>>,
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
    pub fn new(sdk: &Arc<Sdk>, store: Arc<dyn PqChatStore>, conf: PqChatConfig) -> R<Topics> {
        let pq = PqChat::new(sdk.clone(), store, conf).map_err(c)?;
        Ok(Topics::with(pq))
    }

    /// Over an existing `PqChat`.
    pub fn with(pq: Arc<PqChat>) -> Topics {
        Topics {
            pq,
            built: Default::default(),
            commits: Default::default(),
            ended: Default::default(),
            waits: Default::default(),
        }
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

    /// The user's confirm of `w`'s review (CLI-PQC-0021): signed now (`PqChat::confirm`), then sent by its path. A relayed
    /// record goes to the gateways on this confirm (fee 0, no cost to compare); the payer's call is sent on this confirm only
    /// when its fresh quote is within the reviewed one, else it comes back for a second review. `Err`: nothing signed. A
    /// session's creation (plan B2) is the payer's `createSession` with the wraps that fit, under the same rule.
    pub async fn confirm(&self, w: Write) -> R<Next> {
        let w = match w {
            Write::Topic(w) | Write::Exit(w) => *w,
            // plan B2c: a tree session's creation, as a session's (its one transaction within the review, else a second)
            Write::Tree(w, spend) => {
                let k = self.pq.confirm(*w).await.map_err(c)?;
                self.spend_signed(&k.out.session_id, spend).await;
                let call = Box::new(k.out.call.clone());
                return Ok(if k.within_review(&call) {
                    Next::Send(call)
                } else {
                    Next::Second(call, Box::new(reviewed(k.reviewed)))
                });
            }
            // a tree commit: signed and kept; its first transaction comes for its own review (a commit's cost is its plan)
            Write::Commit(w, s, payer) => {
                let k = self.pq.confirm(*w).await.map_err(c)?;
                let sid = s.session_id.clone();
                self.commits
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(sid.clone(), (*s, k.out));
                return Ok(match self.next_tx(&sid, &payer).await {
                    Ok(call) => Next::Second(Box::new(call), Box::new(reviewed(None))),
                    Err(code) => Next::NotSent(code),
                });
            }
            Write::Session(w, spend) => {
                let k = self.pq.confirm(*w).await.map_err(c)?;
                if let Some(yes) = spend {
                    self.spend_signed(&k.out.session_id, yes).await;
                }
                let call = Box::new(k.out.call.clone());
                let next = if k.within_review(&call) {
                    Next::Send(call)
                } else {
                    Next::Second(call, Box::new(reviewed(k.reviewed)))
                };
                let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
                if k.out.sent < k.out.wraps.len() {
                    built.insert(k.out.session_id.clone(), k.out);
                } else {
                    built.remove(&k.out.session_id);
                }
                return Ok(next);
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

    /// The user's answer on chain-store gas for `session`: without a yes its messages are refused (`ChainCostUnconfirmed`).
    pub async fn spend(&self, session: &str, yes: bool) -> R<()> {
        let spend = spend_of(yes);
        self.pq.consent_chain_spend(session, spend).await.map_err(c)
    }

    /// The creator's answer, kept once the creation is signed. A fault of the device's store never holds back a signed
    /// creation: it goes on to its send, and the answer that is missing is asked at the next open ([`Timeline::asks_spend`]).
    async fn spend_signed(&self, session: &str, yes: bool) {
        let _ = self.spend(session, yes).await;
    }

    /// The pending session `s`'s preview for `me` (`pqchat-core`'s `preview`: its latest epoch opened on this device, no
    /// store read, no join, no write); its name and topic read from `sealedInfo`. A tree session (`tree`, plan B2c): its
    /// state replayed from contract state instead.
    pub async fn preview(&self, s: &SessionRef, me: &Me, tree: bool) -> R<Preview> {
        if tree {
            return self.tree_preview(s, me).await;
        }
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
            tree: None,
        })
    }

    /// The user's acceptance of `s` on this device with the chain-spend consent, or its decline (`accept` false): local,
    /// nothing written.
    pub async fn consent(&self, s: &SessionRef, accept: bool, chain_spend: bool) -> R<()> {
        if accept {
            self.pq.accept(s, spend_of(chain_spend)).await
        } else {
            self.pq.decline(s).await
        }
        .map_err(c)
    }

    /// The accepted session `s` opened for `me` (its latest epoch in use, its chain stores and room read) and its timeline
    /// in the crate's order; a text's body as text, another kind `None`. A tree session (`tree`, plan B2c): opened at the
    /// last epoch this device was in (its head, or where its range ended: read only).
    pub async fn open(&self, s: &SessionRef, me: &Me, tree: bool) -> R<Timeline> {
        if tree {
            return self.tree_open(s, me).await;
        }
        let o = self.pq.open_session(s, me).await.map_err(c)?;
        let mut t = self.timeline(s, &o.epoch).await;
        t.unread = unread(&o.skipped, &o.behind);
        self.waits(s, me, None, &mut t).await;
        Ok(t)
    }

    /// `t` with `s`'s stores that wait for the user: nothing is asked of them. A read that fails is said beside the timeline.
    async fn waits(&self, s: &SessionRef, me: &Me, tree: Option<&TreeState>, t: &mut Timeline) {
        let kept = match self.pq.stores_waiting(s, me, tree).await {
            Ok(k) => k,
            Err(e) => {
                let code = e.code();
                t.unread.push(format!(
                    "whether a store waits for you was not read ({code}); Enter tries again"
                ));
                return;
            }
        };
        let list = kept
            .iter()
            .map(|w| Waiting {
                index: w.index,
                kind: w.kind,
                place: w.place.clone(),
                chain: w.chain.clone(),
                added: w.added.clone(),
            })
            .collect();
        let mut all = self.waits.lock().unwrap_or_else(PoisonError::into_inner);
        // the same list keeps its number: a session read again under an open review is no change of it
        let read = all
            .get(&s.session_id)
            .map_or(1, |(n, was)| n + u64::from(*was != kept));
        all.insert(s.session_id.clone(), (read, kept));
        t.waits = Waits { read, list };
    }

    /// The stores of `session` as its list `read` named them, confirmed on this device; whether its gas is to be asked now.
    /// `StoreListChanged`: another list was read since, or the core's is another by now; nothing confirmed.
    pub async fn confirm_stores(&self, session: &str, read: u64) -> R<bool> {
        let shown = {
            let all = self.waits.lock().unwrap_or_else(PoisonError::into_inner);
            all.get(session).filter(|(n, _)| *n == read).cloned()
        };
        let (_, shown) = shown.ok_or("StoreListChanged")?;
        self.pq.confirm_waiting(session, &shown).await.map_err(c)
    }

    /// `s`'s timeline, and whether the user is to be asked for its gas (a choice that cannot be read: asked).
    async fn timeline(&self, s: &SessionRef, ep: &pqchat_core::message::OpenEpoch) -> Timeline {
        Timeline {
            asks_spend: self.pq.chain_spend_asked(ep).await.unwrap_or(true),
            said: self.said(s),
            unread: vec![],
            waits: Waits::default(),
        }
    }

    /// `s`'s timeline in the crate's order; a text's body as text, another kind `None`.
    fn said(&self, s: &SessionRef) -> Vec<Said> {
        self.pq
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
            .collect()
    }

    /// A text sent by `me` to every store of `s`'s current epoch, its chain stores paid by `payer` (CLI-PQC-0004: the send
    /// is its confirm); how many stores took it and the first refusal's code.
    pub async fn send(&self, s: &SessionRef, me: &Me, text: String, payer: KeyRef) -> R<Sent2> {
        if let Some(code) = self
            .ended
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&s.session_id)
        {
            return Err(code);
        }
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
        let unconfirmed = r
            .stores
            .iter()
            .filter(|(_, d)| matches!(d, Delivery::Unconfirmed))
            .count();
        Ok(Sent2 {
            sent,
            failed,
            unconfirmed,
        })
    }

    /// A session of `groupMode` 0, or (`tree`, plan B2c) a tree session created small, built for its review (nothing
    /// signed): `me` its creator and admin, `members` beside it, one `chain` store at the chain's newest PqChat instance
    /// (its home), its name and topic sealed in `sealedInfo`; the creation paid by `payer`. Also the rows its review adds
    /// (the home).
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        &self,
        chain: &str,
        (id, uid): (u64, String),
        me: &Me,
        members: Vec<String>,
        (name, topic): (String, String),
        payer: KeyRef,
        tree: bool,
        chain_spend: bool,
    ) -> R<(Write, Vec<ReviewField>)> {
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
        let answer = if chain_spend { "yes" } else { "no" };
        let extra = vec![
            row("home", &home, Source::Derived),
            row(crate::vm::chat::CHAIN_SPEND, answer, Source::Request),
            row(
                crate::vm::chat::MESSAGE_COST,
                crate::vm::chat::NO_GAS_FIGURE,
                Source::Derived,
            ),
        ];
        if tree {
            // plan B2c: groupMode 1, created small in one transaction; more members come by commits of Adds
            let w = self
                .pq
                .create_tree(CreateTree {
                    me: me.clone(),
                    chain: chain.into(),
                    home,
                    nonce: nonce()?,
                    admins: vec![],
                    members,
                    info,
                    payer,
                    path_refresh_bound: None,
                    // `groupMode` 1, the default size: the form offers no other
                    pathless_adds: false,
                    tree_leaves: None,
                })
                .await
                .map_err(c)?;
            return Ok((Write::Tree(Box::new(w), chain_spend), extra));
        }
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
        Ok((Write::Session(Box::new(w), Some(chain_spend)), extra))
    }
}

impl Topics {
    /// An accepted session's change built for its review (plan B2; nothing signed): its latest epoch opened again for `me`
    /// (the head an exit names, the parent a rekey follows), then `pqchat-core`'s rekey (the epoch's members, admins and
    /// info: a plain rekey), removal or leave, paid by `payer`. `Exit::Wraps`: the next `addWraps` of the epoch kept from
    /// this process's confirm, the payer's call (`NoWrapsLeft` when none is kept or every wrap went). A tree session
    /// (`tree`, plan B2c): its own changes only ([`Exit::Add`], [`Exit::Evict`], [`Exit::Refresh`], [`Exit::Leave`],
    /// [`Exit::Next`]).
    pub async fn exit(
        &self,
        s: &SessionRef,
        me: &Me,
        x: &Exit,
        payer: KeyRef,
        tree: bool,
    ) -> R<Change> {
        if tree {
            return self.tree_exit(s, me, x, payer).await;
        }
        if *x == Exit::Wraps {
            let kept = || self.built.lock().unwrap_or_else(PoisonError::into_inner);
            let mut b = kept().remove(&s.session_id).ok_or("NoWrapsLeft")?;
            // from where the chain is: a call built here before may have been dismissed at its review, or never landed
            let r = match self.pq.wraps_landed(s, &b).await {
                Ok(n) => {
                    b.sent = n;
                    self.pq.next_wraps(s, &mut b, &payer).await
                }
                Err(e) => Err(e),
            };
            // kept until every wrap is in state
            if !matches!(r, Ok(None)) {
                kept().insert(s.session_id.clone(), b);
            }
            return Ok(Change::Call(Box::new(r.map_err(c)?.ok_or("NoWrapsLeft")?)));
        }
        let ep = self.pq.open_session(s, me).await.map_err(c)?.epoch;
        let pq = &self.pq;
        Ok(match x {
            Exit::Rekey => {
                let info: Info = pq
                    .info(&ep)
                    .map_err(c)?
                    .with(|b| serde_json::from_slice(b))
                    .map_err(|_| "Internal")?;
                // a seat's member by its seat, a direct one by its UA (the parent's lists as they are: a plain rekey)
                let mut members: Vec<String> = ep
                    .epoch
                    .members
                    .iter()
                    .map(|m| if m.via == ZERO32 { &m.ua } else { &m.via }.clone())
                    .collect();
                members.sort();
                members.dedup();
                let r = Rekey {
                    me: me.clone(),
                    nonce: nonce()?,
                    members,
                    admins: ep.epoch.admins.clone(),
                    info,
                    payer,
                };
                Change::Epoch(Box::new(pq.rekey(s, &ep, r).await.map_err(c)?))
            }
            Exit::Remove(m) => Change::Record(Box::new(
                pq.remove(s, &ep.epoch, me, nonce()?, m, &payer)
                    .await
                    .map_err(c)?,
            )),
            Exit::Leave => Change::Record(Box::new(
                pq.leave(s, &ep.epoch, me, nonce()?, &payer)
                    .await
                    .map_err(c)?,
            )),
            Exit::Wraps => return Err("Internal"),
            // a tree session's changes only
            Exit::Add(..) | Exit::Evict(..) | Exit::Refresh(_) | Exit::Next => {
                return Err("Argument")
            }
        })
    }
}

/// A tree commit's rows for its review beside the record (plan B2c): its transactions and the gas each asks, whether a strict
/// majority confirmed the head it builds on, the Adds left for the next commit.
pub fn commit_rows(w: &TreeWrite) -> Vec<ReviewField> {
    let f = w.facts();
    let mut v = vec![row(
        "transactions",
        &f.plan.txs.len().to_string(),
        Source::Derived,
    )];
    for (i, t) in f.plan.txs.iter().enumerate() {
        let gas = format!("{}: {} gas asked", t.entry, t.gas.asked());
        v.push(row(
            &format!("transaction {}", i + 1),
            &gas,
            Source::Derived,
        ));
    }
    let head = if f.head_confirmed {
        "confirmed by a strict majority"
    } else {
        "not confirmed by a strict majority of 3 named endpoints"
    };
    v.push(row("head", head, Source::Derived));
    if !f.adds_left.is_empty() {
        let left = format!("{} (a next commit adds them)", f.adds_left.len());
        v.push(row("adds left", &left, Source::Derived));
    }
    v
}

/// The user's answer on the gas as the crate keeps it: no form here shows a figure, so a yes is one without.
fn spend_of(yes: bool) -> ChainSpend {
    if yes {
        ChainSpend::YesWithoutFigure
    } else {
        ChainSpend::No
    }
}

/// The last epoch of this device's range where it ended: by the crate's ended state (its UA left or was removed, also under
/// the head with no commit after it), or the epoch before the one that took its key out of a UA that stayed; `None`: it is in
/// the tree.
fn ended_at(st: &TreeState) -> Option<u64> {
    let key_out = st.replay.end_epoch.map(|e| e.saturating_sub(1));
    st.ended.map(|e| e.epoch).or(key_out)
}

/// Why a device that does not follow the head writes nothing: `SessionEnded` when its UA left or was removed (pqchat-core.md,
/// session-ended), else `EpochIncomplete`.
fn no_head(st: &TreeState) -> &'static str {
    match st.ended {
        Some(e) => c(PqChatError::SessionEnded(e)),
        None => "EpochIncomplete",
    }
}

/// A tree session's `(ua, keyId)` per leaf at its head (`None`: blank).
fn roster(st: &TreeState) -> R<&Vec<Option<(String, u64)>>> {
    st.replay.rosters.get(&st.head).ok_or(no_head(st))
}

/// The session's head as this device replays it: none where the device's range ended before it (its replay stops at the last
/// epoch it was in), so a removed member's old epoch is never taken for the head.
fn tree_head(st: &TreeState) -> R<&scaas_sdk::pqchat_tree::PqTreeEpoch> {
    let last = st.replay.epochs.last();
    last.filter(|e| e.epoch == st.head).ok_or(no_head(st))
}

fn leaf_of(roster: &[Option<(String, u64)>], ua: &str) -> Option<usize> {
    roster
        .iter()
        .position(|x| x.as_ref().is_some_and(|(u, _)| u.eq_ignore_ascii_case(ua)))
}

/// What the view shows of a tree state: its head, the compromise warnings (F-1) and the leaves under review.
pub fn tree_view(st: &TreeState) -> Tree {
    let followed = tree_head(st).is_ok_and(|e| e.state == "followed");
    let warn = |w: &scaas_sdk::pqchat_tree::PqTreeWarning| Warn {
        epoch: w.epoch,
        adds: w.adds.len(),
        removes: w.removes.len(),
        admins_changed: w.admins_changed,
        leaves_left: w.leaves_left.clone(),
    };
    let r = &st.replay;
    Tree {
        head: st.head,
        followed,
        ended: ended_at(st),
        closed: st.closed,
        unconfirmed: st.unconfirmed,
        pin_replaced: st.pin_replaced,
        warnings: r.warnings.iter().map(warn).collect(),
        suspects: r.suspects.iter().map(warn).collect(),
        review: r.review.clone(),
    }
}

impl Topics {
    /// `me`'s replay of the tree session `s` from contract state (spec §10; its KEM key at the version it holds now).
    async fn tree_state(&self, s: &SessionRef, me: &Me) -> R<TreeState> {
        let (key_id, _) = self.pq.kem_version(&s.chain, &me.ua).await.map_err(c)?;
        self.pq.tree_state(s, me, key_id, None).await.map_err(c)
    }

    /// A tree session's preview: its head as `me` replays it, the members and admins there, its name and topic from the
    /// info in force (none taken from a flagged one), the warnings; where the device's range ended before the head, all of it
    /// as of that epoch. Nothing written, nothing sent.
    async fn tree_preview(&self, s: &SessionRef, me: &Me) -> R<Preview> {
        let st = self.tree_state(s, me).await?;
        let r = &st.replay;
        let info: Option<Info> = r
            .epochs
            .last()
            .filter(|e| !e.flagged)
            .and_then(|e| e.in_force.as_deref())
            .and_then(|j| serde_json::from_str(j).ok());
        // what an acceptance confirms (CLI-PQC-0006)
        let shown = info.as_ref().map_or(&[][..], |i| &i.stores);
        self.pq
            .stores_shown(&s.session_id, shown)
            .await
            .map_err(c)?;
        let (chain_stores, matrix) = counted(shown);
        Ok(Preview {
            creator: r
                .epochs
                .first()
                .map(|e| e.author.clone())
                .unwrap_or_default(),
            members: st
                .replay
                .rosters
                .get(&ended_at(&st).unwrap_or(st.head))
                .ok_or("EpochIncomplete")?
                .iter()
                .flatten()
                .map(|(u, _)| u.clone())
                .collect(),
            admins: match (ended_at(&st), r.epochs.last()) {
                (Some(_), Some(e)) => e.admins.clone(),
                _ => r.head_admins.clone(),
            },
            name: info.as_ref().map(|i| i.name.clone()).unwrap_or_default(),
            topic: info.as_ref().map(|i| i.topic.clone()).unwrap_or_default(),
            chain_stores,
            matrix,
            tree: Some(tree_view(&st)),
        })
    }

    /// A tree session opened for `me` at the last epoch it was in (C22: an epoch not followed is refused by the crate, nothing
    /// sent): its stores confirmed at the first open only, each confirmed chain store of the info in force read, its timeline.
    /// Where the session has ended for this device ([`ended_at`]) it is noted, so that a send is refused.
    /// The last epoch of a replay is the head or the one before `end_epoch`, never one between: `scaas-ua`'s `replay` walks
    /// `first..=last` with `last = end_epoch.map_or(head, |e| e - 1)`, a row an epoch, and fails whole on any fault.
    async fn tree_open(&self, s: &SessionRef, me: &Me) -> R<Timeline> {
        let st = self.tree_state(s, me).await?;
        let last = st.replay.epochs.last().ok_or("EpochIncomplete")?;
        let head = last.epoch_id.clone();
        {
            let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
            match ended_at(&st) {
                Some(_) => ended.insert(s.session_id.clone(), no_head(&st)),
                None => ended.remove(&s.session_id),
            };
        }
        let pq = &self.pq;
        let ep = pq
            .use_epoch(s, pq.tree_open(s, &st, &head).map_err(c)?)
            .await
            .map_err(c)?;
        pq.confirm_first_stores(&ep).await.map_err(c)?;
        let info: Info = pq
            .info(&ep)
            .map_err(c)?
            .with(|b| serde_json::from_slice(b))
            .map_err(|_| "Internal")?;
        // one store that is not read hides nothing of the others: named beside the timeline (CLI-PQC-0006)
        let mut skipped = vec![];
        for (i, x) in (0u32..).zip(&info.stores).filter(|(_, x)| x.on_chain()) {
            if let Err(e) = pq.read_chain_store(&ep, x).await {
                skipped.push((i, e.code().to_string()));
            }
        }
        let mut t = self.timeline(s, &ep).await;
        t.unread = unread(&skipped, &[]);
        self.waits(s, me, Some(&st), &mut t).await;
        Ok(t)
    }

    /// A tree session's change built for its review (nothing signed): an Add, a removal or a key refresh is a commit on the
    /// head `me` replays, with its path (groupMode 1: ARCH-POS-33 gives path-less commits a mode of their own, 2); a leave is
    /// `treeLeave` naming the head; `Exit::Next` the next transaction of the commit this process signed.
    async fn tree_exit(&self, s: &SessionRef, me: &Me, x: &Exit, payer: KeyRef) -> R<Change> {
        let (adds, removes, ack) = match x {
            Exit::Next => {
                return Ok(Change::Call(Box::new(
                    self.next_tx(&s.session_id, &payer).await?,
                )))
            }
            Exit::Rekey | Exit::Wraps => return Err("Argument"),
            Exit::Leave => {
                let st = self.tree_state(s, me).await?;
                let head = tree_head(&st)?.epoch_id.clone();
                let w = self
                    .pq
                    .tree_leave(s, me, &head, nonce()?, &payer)
                    .await
                    .map_err(c)?;
                return Ok(Change::Record(Box::new(w)));
            }
            Exit::Add(m, ack) => (m.as_slice(), &[][..], *ack),
            Exit::Evict(m, ack) => (&[][..], m.as_slice(), *ack),
            Exit::Remove(_) => return Err("Argument"),
            Exit::Refresh(ack) => (&[][..], &[][..], *ack),
        };
        let (key_id, _) = self.pq.kem_version(&s.chain, &me.ua).await.map_err(c)?;
        let st = self.pq.tree_state(s, me, key_id, None).await.map_err(c)?;
        let r = roster(&st)?;
        let leaf = leaf_of(r, &me.ua).ok_or("MembersInvalid")? as u32;
        let mut add = vec![];
        for (i, ua) in adds.iter().enumerate() {
            let at = u32::try_from(r.len() + i).map_err(|_| "MembersInvalid")?;
            add.push(self.pq.tree_add(&s.chain, ua, at).await.map_err(c)?);
        }
        let mut remove = vec![];
        for ua in removes {
            let i = leaf_of(r, ua).ok_or("MembersInvalid")?;
            let (u, k) = r.get(i).cloned().flatten().ok_or("MembersInvalid")?;
            remove.push(serde_json::json!({"leaf": i, "ua": u, "keyId": k}));
        }
        let commit = TreeCommit {
            me: me.clone(),
            key_id,
            removes: remove,
            adds: add,
            admins: st.replay.head_admins.clone(),
            info: None,
            info_reviewed: false,
            payer: payer.clone(),
            // ARCH-POS-33: a groupMode 1 commit carries its path; an Adds-only change is never built path-less here
            refresh: true,
            review_acknowledged: ack,
        };
        let w = self.pq.tree_commit(s, &st, commit, leaf).await.map_err(c)?;
        Ok(Change::Commit(Box::new(w), Box::new(s.clone()), payer))
    }

    /// The next transaction of the tree commit kept for `session` (C37), paid by `payer`: `CommitComplete` once the epoch is
    /// complete (the commit then dropped); a refusal keeps the commit for another try, except `TreeVoid` (rebuild it).
    async fn next_tx(&self, session: &str, payer: &KeyRef) -> R<AppCall> {
        let kept = self
            .commits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session)
            .ok_or("CommitComplete")?;
        let (s, b) = &kept;
        let r = self.pq.tree_next(s, &b.signed, &b.plan, payer).await;
        let keep = matches!(&r, Ok(Some(_))) || matches!(&r, Err(e) if e.code() != "TreeVoid");
        if keep {
            self.commits
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(session.to_string(), kept);
        }
        r.map_err(c)?.ok_or("CommitComplete")
    }
}

/// What [`Topics::exit`] built: a new epoch (`rekey`), a removal's or leave's record (each for its review, nothing signed),
/// or an `addWraps` call (the payer's).
pub enum Change {
    Epoch(Box<SessionWrite>),
    Record(Box<pqchat_core::session::ExitWrite>),
    Call(Box<AppCall>),
    /// plan B2c: a tree commit, its session and payer (its transactions go after the confirm)
    Commit(Box<TreeWrite>, Box<SessionRef>, KeyRef),
}

/// A reviewed quote, or none (relayed, unquoted).
fn reviewed(q: Option<AppQuote>) -> AppQuote {
    q.unwrap_or(AppQuote {
        review: vec![],
        quote: None,
    })
}

/// A change of an accepted session of `groupMode` 0 (plan B2): a plain rekey (the same members, admins and info), an admin's
/// removal of `members`, the account's leave, or the next `addWraps` of an epoch this process confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    Rekey,
    Remove(Vec<String>),
    Leave,
    Wraps,
    /// plan B2c, a tree session: a commit of Adds (the UAs; whether the leaves under review were acknowledged), a removal
    /// a commit of Removes (the same), a key refresh (the commit of the author's own path), the commit's next transaction
    Add(Vec<String>, bool),
    Evict(Vec<String>, bool),
    Refresh(bool),
    Next,
}

impl Exit {
    pub fn name(&self) -> &'static str {
        match self {
            Exit::Rekey => "pqchat prepare-rekey",
            Exit::Remove(_) => "pqchat prepare-remove",
            Exit::Leave => "pqchat prepare-leave",
            Exit::Wraps => "pqchat next-wraps",
            Exit::Add(..) | Exit::Evict(..) | Exit::Refresh(_) => "pqchat prepare-tree-commit",
            Exit::Next => "pqchat tree-next",
        }
    }

    /// The home's entry it calls.
    pub fn item(&self) -> &'static str {
        match self {
            Exit::Rekey => "IPqChat.rekey",
            Exit::Remove(_) => "IPqChat.remove",
            Exit::Leave => "IPqChat.leave",
            Exit::Wraps => "IPqChat.addWraps",
            Exit::Add(..) | Exit::Evict(..) | Exit::Refresh(_) | Exit::Next => "IPqChat.commit",
        }
    }

    /// The entry it calls on a session of its mode (a tree session's leave is `treeLeave`).
    pub fn item_of(&self, tree: bool) -> &'static str {
        match (self, tree) {
            (Exit::Leave, true) => "IPqChat.treeLeave",
            _ => self.item(),
        }
    }
}

/// A `pqchat-core` write kept for its review: a topic write (CLI-PQC-0021), a session's creation or rekey, or its removal or
/// leave (plan B2).
pub enum Write {
    Topic(Box<TopicWrite>),
    /// with a creation's answer on chain-store gas (`None`: a rekey)
    Session(Box<SessionWrite>, Option<bool>),
    /// a session's removal or leave (plan B2): the payer's own call, as a topic write on that path
    Exit(Box<pqchat_core::session::ExitWrite>),
    /// plan B2c: a tree session's creation; a tree commit with its session and payer
    Tree(Box<TreeCreateWrite>, bool),
    Commit(Box<TreeWrite>, Box<SessionRef>, KeyRef),
}

/// What a message's send did: the stores that took it, the first refusal's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent2 {
    pub sent: usize,
    pub failed: Option<&'static str>,
    /// the stores not written because the user has not confirmed them
    pub unconfirmed: usize,
}

/// The stores a preview counts, as the crate's own preview does: every store on a chain, and whether a Matrix room is one.
pub fn counted(stores: &[StoreEntry]) -> (usize, bool) {
    let room = |x: &StoreEntry| matches!(x, StoreEntry::Matrix { .. });
    (
        stores.iter().filter(|x| x.on_chain()).count(),
        stores.iter().any(room),
    )
}

/// What of a session's stores an open did not read, in words: `skipped` by its code, `behind` with the payloads left. A store
/// the user has not confirmed is none of these: it is named with those that wait.
fn unread(skipped: &[(u32, String)], behind: &[(u32, u64)]) -> Vec<String> {
    let n = |i: &u32| u64::from(*i) + 1;
    let a = skipped
        .iter()
        .filter(|(_, code)| code != "StoreUnconfirmed")
        .map(|(i, code)| format!("store {} was not read ({code}); Enter tries again", n(i)));
    let b = behind
        .iter()
        .map(|(i, left)| format!("store {} has {left} more; Enter reads on", n(i)));
    a.chain(b).collect()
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
