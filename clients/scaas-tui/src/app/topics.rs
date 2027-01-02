// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App's public topics view (plan T14 part C, spec §5.10, CLI-TUI-0031; feature `pqchat`): a UA row's view of the chain's
//! PqChat instance, opened from its operations list as T9's DEX. Every read is a command the Runner runs over `pqchat-core`;
//! every write (create and update a topic, set a writer, post, reply, edit, vote) is a form whose `pqchat-core` `Prepared`
//! (nothing signed) goes through the review and gate of spec §6 (`Msg::Prepared`), then `pqchat confirm` (CLI-PQC-0021):
//! relayed by the chain's gateways by default; `p` on the review builds it again for the payer's own transaction, whose call
//! is sent on the confirm only within the reviewed quote, else after a second review. A vote key opens its form and builds it
//! at once (the review still gates it). No read, tick or event emits a write. UNAUDITED.

use super::{pages, App, Cmd, Msg};
use crate::input::secret::Field as Input;
use crate::input::Action;
use crate::topics::TopicReq;
use crate::vm::accounts::View;
use crate::vm::ops::Op;
use crate::vm::seeds::{Dialog, Form, Kind};
use crate::vm::send;
use crate::vm::target::{Target, TopicsAt as Ctx};
use crate::vm::topics::{
    Answer, Level, Read, TopicOp, Topics, BODY, MAYBE_QUEUED, NOT_QUEUED, NOT_READ, REF, REF_NOTE,
    RELAYED, UA_NOTE, YES_NO,
};
use pqchat_core::confirm::Path;
use pqchat_core::topics::{At, List, Vote};
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::{KeyRef, SubmitPath};
use scaas_sdk::pqchat_records::PqEntryRef;

/// A text field's capacity on a topics form (a body is bounded by the transaction only; the field by this).
pub const TEXT: usize = 4096;

impl App {
    fn topics(&self) -> Option<&Topics> {
        match &self.accounts.view {
            View::Topics(t) => Some(t),
            _ => None,
        }
    }

    fn topics_mut(&mut self) -> Option<&mut Topics> {
        match &mut self.accounts.view {
            View::Topics(t) => Some(t),
            _ => None,
        }
    }

    /// The reads as commands at the view's instance (none before it is known).
    fn topic_reads(&self, reads: Vec<Read>) -> Vec<Cmd> {
        let Some(Ok(at)) = self.topics().and_then(|t| t.at.as_ref()) else {
            return vec![];
        };
        reads
            .into_iter()
            .map(|read| Cmd::TopicRead {
                at: at.clone(),
                read,
            })
            .collect()
    }

    fn instance_read(chain: &str) -> Cmd {
        Cmd::TopicRead {
            at: At {
                chain: chain.into(),
                instance: String::new(),
            },
            read: Read::Instance,
        }
    }

    /// The topics view of the row `account` on `chain`: its instance asked first.
    pub(super) fn topics_view(&mut self, account: &str, chain: &str) -> Vec<Cmd> {
        let Some(row) = self.accounts.row(&self.seeds, account) else {
            return vec![];
        };
        let Some(key) = send::key_ref(&row.info).filter(|k| matches!(k, KeyRef::Ua { .. })) else {
            return vec![];
        };
        let t = Topics::new(account, &row.info.seed, key, &row.info.id_text, chain);
        self.accounts.view = View::Topics(Box::new(t));
        vec![Self::instance_read(chain)]
    }

    /// The view's keys (`None`: a shell action).
    pub(super) fn act_topics(&mut self, a: Action) -> Option<Vec<Cmd>> {
        let page = self.last.as_ref().map_or(1, |(d, _)| d.lines.len().max(1)) as isize;
        let t = self.topics_mut()?;
        if !pages(a) {
            t.note = None;
        }
        let reads = match a {
            Action::Up => {
                t.move_by(-1);
                vec![]
            }
            Action::Down => {
                t.move_by(1);
                vec![]
            }
            Action::PageUp => {
                t.scroll(-page);
                vec![]
            }
            Action::PageDown => {
                t.scroll(page);
                vec![]
            }
            Action::NextPage => t.turn(1),
            Action::PrevPage => t.turn(-1),
            Action::Expand => t.expand(),
            Action::Open => {
                if t.at.is_none() || matches!(t.at, Some(Err(_))) {
                    t.at = None;
                    let chain = t.chain.clone();
                    return Some(vec![Self::instance_read(&chain)]);
                }
                if t.failed().is_some() {
                    t.refresh()
                } else {
                    t.open()
                }
            }
            Action::VoteUp => return Some(self.topics_vote(Vote::Up)),
            Action::VoteDown => return Some(self.topics_vote(Vote::Down)),
            Action::VoteWithdraw => return Some(self.topics_vote(Vote::Withdraw)),
            Action::Operations => {
                let ops = t.ops();
                let (seed, account, chain) = (t.seed.clone(), t.account.clone(), t.chain.clone());
                if !ops.is_empty() {
                    self.dialog = Some(Dialog::Ops {
                        seed,
                        account,
                        chain,
                        ops,
                        sel: 0,
                    });
                }
                vec![]
            }
            Action::Back => match t.pop() {
                Some(reads) => reads,
                None => {
                    self.accounts.view = View::List;
                    vec![]
                }
            },
            _ => return None,
        };
        Some(self.topic_reads(reads))
    }

    /// An operation chosen from the list: a list shown at once, else its form (the user's UA, the topic or the entry's
    /// values and the first payer prefilled).
    pub(super) fn topics_op(&mut self, op: TopicOp) -> Vec<Cmd> {
        let reads = match (op, self.topics_mut()) {
            (TopicOp::All, Some(t)) => t.browse(List::Topics),
            (TopicOp::Writers, Some(t)) => match t.topic() {
                Some(id) => t.push(Level::List(crate::vm::topics::Paged::new(List::Writers(
                    id,
                )))),
                None => vec![],
            },
            _ => {
                let t = std::mem::take(&mut self.target);
                return self.topics_form(op, t);
            }
        };
        self.topic_reads(reads)
    }

    fn topics_form(&mut self, op: TopicOp, on: Target) -> Vec<Cmd> {
        if let Some(n) = on.gone(&self.accounts.view) {
            if let Some(t) = self.topics_mut() {
                t.note = Some(n);
            }
            return vec![];
        }
        let Target::Topics(x) = &on else {
            return vec![];
        };
        let Some(t) = self.topics() else {
            return vec![];
        };
        let all: Vec<AccountInfo> = self
            .accounts
            .all(&self.seeds)
            .into_iter()
            .map(|r| r.info)
            .collect();
        let Some(row) = all.iter().find(|i| i.id == t.account) else {
            return vec![];
        };
        let Some(mut f) = send::form(Kind::Op(Op::Topics(op)), row, &t.chain, &all) else {
            return vec![];
        };
        f.fields = op
            .fields()
            .into_iter()
            .map(|n| Input::new(n, None, false, TEXT))
            .collect();
        let topic = x.topic.as_ref().and_then(|id| t.topics.get(id).cloned());
        let entry = x.entry.as_ref().and_then(|id| t.entries.get(id).cloned());
        let prefill: Vec<(&str, Vec<u8>)> = match op {
            TopicOp::ByOwner => vec![("owner", t.ua.clone().into())],
            TopicOp::ByAuthor => vec![("author", t.ua.clone().into())],
            TopicOp::Update => match topic {
                Some(Ok(x)) => vec![
                    ("name", x.name.into()),
                    ("about", x.about),
                    (
                        "open replies",
                        if x.open_replies { "yes" } else { "no" }.into(),
                    ),
                ],
                _ => vec![("open replies", "yes".into())],
            },
            TopicOp::SetWriter => vec![
                ("writer", t.writer().unwrap_or_default().into()),
                ("granted", "yes".into()),
            ],
            TopicOp::Edit => match entry {
                Some(Ok(e)) => vec![(BODY, e.body)],
                _ => vec![],
            },
            _ => vec![],
        };
        for (name, v) in prefill {
            send::fill(&mut f, name, &v);
        }
        if let Some((addr, _)) = f.op.as_ref().and_then(|c| c.payers.first()).cloned() {
            send::set(&mut f, send::PAYER, &addr);
        }
        // CLI-PQC-0021: relayed by default; the payer's transaction only on the user's `p` on the review
        if let Some(c) = f.op.as_mut() {
            c.path = SubmitPath::Gateway;
        }
        self.dialog = Some(Dialog::Form(f.on(Op::Topics(op), on)));
        vec![]
    }

    /// `p` on a topic write's review: the other path (relayed, or the payer the form names), the write built again for its
    /// own review (nothing was signed). No payer on the form: nothing changes.
    pub(super) fn topics_path(&mut self) -> Vec<Cmd> {
        let Some(Dialog::Review { seed }) = &self.dialog else {
            return vec![];
        };
        let seed = seed.clone();
        let Some(f) = self
            .held
            .get(&seed)
            .and_then(|h| h.review.as_ref())
            .and_then(|r| r.form.as_ref())
        else {
            return vec![];
        };
        let Kind::Op(Op::Topics(op)) = f.kind else {
            return vec![];
        };
        let Some(ctx) = f.op.as_deref() else {
            return vec![];
        };
        let prev = ctx.path.clone();
        let next = match &ctx.path {
            SubmitPath::SelfRelay { .. } => SubmitPath::Gateway,
            _ => match send::payer(f, ctx) {
                Ok(Some(payer)) => SubmitPath::SelfRelay { payer },
                Ok(None) => return vec![],
                Err(n) => {
                    if let Some(r) = self.review_mut() {
                        r.note = Some(crate::vm::review::Note::Payer(n));
                        r.redrawn();
                    }
                    return vec![];
                }
            },
        };
        // the form moved out of the review (a clone of a field never copies its value)
        let Some(mut f) = self
            .held
            .get_mut(&seed)
            .and_then(|h| h.review.as_mut())
            .and_then(|r| r.form.take())
        else {
            return vec![];
        };
        if let Some(c) = f.op.as_mut() {
            c.path = next;
        }
        let c = match topics_cmd(op, &f) {
            Ok(c) => c,
            Err(_) => {
                // put back: the review stays as it was
                if let Some(r) = self.held.get_mut(&seed).and_then(|h| h.review.as_mut()) {
                    if let Some(c) = f.op.as_mut() {
                        c.path = prev;
                    }
                    r.form = Some(f);
                }
                return vec![];
            }
        };
        if let Some(h) = self.held.get_mut(&seed) {
            h.review = None;
        }
        f.busy = true;
        f.note = None;
        self.dialog = Some(Dialog::Form(f));
        vec![c]
    }

    /// A vote key: its form, prepared at once when the payer is prefilled (the review gates it as any write).
    fn topics_vote(&mut self, v: Vote) -> Vec<Cmd> {
        if self.topics().and_then(Topics::entry).is_none() {
            return vec![];
        }
        let t = Target::of(&self.accounts.view);
        self.topics_form(TopicOp::Vote(v), t);
        self.topics_submit().unwrap_or_default()
    }

    /// Enter on a topics form (`None`: not one): a list shown, or the write's command.
    pub(super) fn topics_submit(&mut self) -> Option<Vec<Cmd>> {
        let (op, gone) = match &self.dialog {
            Some(Dialog::Form(f)) if !f.busy => match f.kind {
                Kind::Op(Op::Topics(op)) => (op, f.target.gone(&self.accounts.view)),
                _ => return None,
            },
            _ => return None,
        };
        let Some(Dialog::Form(f)) = &mut self.dialog else {
            return None;
        };
        f.note = gone;
        if gone.is_some() {
            return Some(vec![]);
        }
        if matches!(op, TopicOp::ByOwner | TopicOp::ByAuthor) {
            let ua = match uas(
                f,
                if op == TopicOp::ByOwner {
                    "owner"
                } else {
                    "author"
                },
            ) {
                Ok(u) => u,
                Err(n) => {
                    f.note = Some(n);
                    return Some(vec![]);
                }
            };
            self.dialog = None;
            let list = if op == TopicOp::ByOwner {
                List::TopicsByAdmin(ua)
            } else {
                List::ByAuthor(ua)
            };
            let reads = self
                .topics_mut()
                .map(|t| t.browse(list))
                .unwrap_or_default();
            return Some(self.topic_reads(reads));
        }
        match topics_cmd(op, f) {
            Ok(c) => {
                f.busy = true;
                Some(vec![c])
            }
            Err(n) => {
                f.note = Some(n);
                Some(vec![])
            }
        }
    }

    /// A topics result (`Err`: not one; the message given back). Reads, and a confirmed write's outcome: nothing here emits
    /// a write.
    pub(super) fn topics_msg(&mut self, m: Msg) -> Result<Vec<Cmd>, Box<Msg>> {
        let (at, read, r) = match m {
            Msg::TopicRead { at, read, r } => (at, read, r),
            Msg::TopicRelayed { id, r } => {
                if self.busy_review(&id) {
                    self.writes = self.writes.saturating_sub(1);
                    self.close_review();
                    if let Some(t) = self.topics_mut() {
                        t.note = Some(match r.unreachable {
                            _ if r.queued => RELAYED,
                            0 => NOT_QUEUED,
                            _ => MAYBE_QUEUED,
                        });
                    }
                }
                return Ok(vec![]);
            }
            // CLI-PQC-0021: the payer's fresh call's second review, or signed and not sent
            Msg::TopicAgain { id, r } => {
                if !self.busy_review(&id) {
                    return Ok(vec![]);
                }
                self.writes = self.writes.saturating_sub(1);
                let Some(rv) = self.review_mut() else {
                    return Ok(vec![]);
                };
                return Ok(match r {
                    Ok(shown) => {
                        let (seed, path, form) = (rv.seed.clone(), rv.path.clone(), rv.form.take());
                        self.close_review();
                        self.open_review(&seed, shown, path, form)
                    }
                    Err(code) => {
                        rv.busy = false;
                        rv.note = Some(crate::vm::review::Note::NothingSent(code));
                        vec![]
                    }
                });
            }
            m => return Err(Box::new(m)),
        };
        let Some(t) = self.topics_mut().filter(|t| t.chain == at.chain) else {
            return Ok(vec![]);
        };
        if read == Read::Instance {
            if t.at.is_some() {
                return Ok(vec![]);
            }
            t.at = Some(r.and_then(|a| match a {
                Answer::Instance(at) => Ok(at),
                _ => Err("Internal"),
            }));
            let reads = if matches!(t.at, Some(Ok(_))) {
                t.level_reads()
            } else {
                vec![]
            };
            return Ok(self.topic_reads(reads));
        }
        // an answer of another instance (the view opened again meanwhile) is dropped
        if !matches!(&t.at, Some(Ok(a)) if *a == at) {
            return Ok(vec![]);
        }
        let reads = t.set(read, r);
        Ok(self.topic_reads(reads))
    }
}

fn field<'a>(f: &'a Form, name: &str) -> &'a str {
    f.fields
        .iter()
        .find(|x| x.name == name)
        .map_or("", |x| x.text_value())
}

/// A UA field: `0x` and 64 hex, lower case.
fn uas(f: &Form, name: &str) -> Result<String, &'static str> {
    let t = field(f, name).trim().to_ascii_lowercase();
    let ok =
        t.len() == 66 && t.starts_with("0x") && t.bytes().skip(2).all(|b| b.is_ascii_hexdigit());
    ok.then_some(t).ok_or(UA_NOTE)
}

fn yes_no(f: &Form, name: &str) -> Result<bool, &'static str> {
    match field(f, name).trim() {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(YES_NO),
    }
}

/// The body as typed (never trimmed: Markdown keeps its spaces); needed.
fn body(f: &Form) -> Result<Vec<u8>, &'static str> {
    let b = field(f, BODY);
    if b.trim().is_empty() {
        return Err(send::EMPTY);
    }
    Ok(b.as_bytes().to_vec())
}

/// The four ref fields: all empty (no ref) or all given.
fn entry_ref(f: &Form) -> Result<Option<PqEntryRef>, &'static str> {
    let v: Vec<String> = REF.iter().map(|n| field(f, n).trim().to_string()).collect();
    if v.iter().all(String::is_empty) {
        return Ok(None);
    }
    if v.iter().any(|x| !x.starts_with("0x")) {
        return Err(REF_NOTE);
    }
    let mut v = v.into_iter();
    let mut next = || v.next().unwrap_or_default();
    Ok(Some(PqEntryRef {
        chain_uid: next(),
        pqchat: next(),
        entry_id: next(),
        content_hash: next(),
    }))
}

/// The command of a topics write form on its path: relayed, unless the user chose the payer's transaction on the review (the
/// form's path then names the payer, a native EVM key of the seed).
pub(super) fn topics_cmd(op: TopicOp, f: &Form) -> Result<Cmd, &'static str> {
    let Target::Topics(x) = &f.target else {
        return Err(NOT_READ);
    };
    let x: &Ctx = x;
    let seed = f.seed.clone().unwrap_or_default();
    let ctx = f.op.as_deref().ok_or(send::EMPTY)?;
    let path = match &ctx.path {
        SubmitPath::SelfRelay { payer } => Path::Payer(payer.clone()),
        _ => Path::Relayed,
    };
    let at = x.at.clone().ok_or(NOT_READ)?;
    let key = x.key.clone();
    let topic = || x.topic.clone().ok_or(NOT_READ);
    let entry = || x.entry.clone().ok_or(NOT_READ);
    // as typed: a value kept is written back byte for byte
    let text = |n: &str| field(f, n).to_string();
    let req = match op {
        TopicOp::Create => TopicReq::Create {
            name: Some(text("name"))
                .filter(|n| !n.trim().is_empty())
                .ok_or(send::EMPTY)?,
            about: text("about").into_bytes(),
        },
        TopicOp::Update => TopicReq::Update {
            topic: topic()?,
            name: Some(text("name"))
                .filter(|n| !n.trim().is_empty())
                .ok_or(send::EMPTY)?,
            about: text("about").into_bytes(),
            open_replies: yes_no(f, "open replies")?,
        },
        TopicOp::SetWriter => TopicReq::Writer {
            topic: topic()?,
            writer: uas(f, "writer")?,
            granted: yes_no(f, "granted")?,
        },
        TopicOp::Post => TopicReq::Post {
            topic: topic()?,
            parent: None,
            entry_ref: entry_ref(f)?,
            body: body(f)?,
        },
        TopicOp::Reply => TopicReq::Post {
            topic: topic()?,
            parent: Some(entry()?),
            entry_ref: entry_ref(f)?,
            body: body(f)?,
        },
        TopicOp::Edit => TopicReq::Edit {
            entry: entry()?,
            body: body(f)?,
        },
        TopicOp::Vote(vote) => TopicReq::Vote {
            entry: entry()?,
            vote,
        },
        TopicOp::View | TopicOp::All | TopicOp::ByOwner | TopicOp::ByAuthor | TopicOp::Writers => {
            return Err(send::EMPTY)
        }
    };
    Ok(Cmd::TopicWrite {
        serial: 0,
        seed,
        at,
        key,
        ua: x.ua.clone(),
        req: Box::new(req),
        path,
    })
}
