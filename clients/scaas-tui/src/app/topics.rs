// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The App's public topics view (plan T14 part C, spec §5.10, CLI-TUI-31; feature `pqchat`): a UA row's view of the chain's
//! PqChat instance, opened from its operations list as T9's DEX. Every read is a command the Runner runs over `pqchat-core`;
//! every write (create and update a topic, set a writer, post, reply, edit, vote) is a form whose prepared call goes through
//! the review and gate of spec §6 like any operation (`Msg::Prepared`). A vote key opens its form and prepares it at once
//! when the seed has a payer (the review still gates it). No read, tick or event emits a write. UNAUDITED.

use super::{App, Cmd, Msg};
use crate::input::secret::Field as Input;
use crate::input::Action;
use crate::topics::TopicReq;
use crate::vm::accounts::View;
use crate::vm::ops::Op;
use crate::vm::seeds::{Dialog, Form, Kind};
use crate::vm::send;
use crate::vm::topics::{
    Answer, Level, Read, TopicOp, Topics, BODY, NOT_READ, REF, REF_NOTE, UA_NOTE, YES_NO,
};
use pqchat_core::topics::{At, List, Vote};
use scaas_sdk::account::AccountInfo;
use scaas_sdk::op::KeyRef;
use scaas_sdk::pqchat_records::PqEntryRef;

/// A text field's capacity on a topics form (a body is bounded by the transaction only; the field by this).
pub const TEXT: usize = 4096;

/// What a topics form acts on, read from the view before the form is borrowed.
#[derive(Debug, Clone, Default)]
pub(super) struct Ctx {
    at: Option<At>,
    key: Option<KeyRef>,
    ua: String,
    topic: Option<String>,
    entry: Option<String>,
}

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
        t.note = None;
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
            _ => return self.topics_form(op),
        };
        self.topic_reads(reads)
    }

    fn topics_form(&mut self, op: TopicOp) -> Vec<Cmd> {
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
        let topic = t.topic().and_then(|id| t.topics.get(&id).cloned());
        let entry = t.entry().and_then(|id| t.entries.get(&id).cloned());
        let prefill: Vec<(&str, String)> = match op {
            TopicOp::ByOwner => vec![("owner", t.ua.clone())],
            TopicOp::ByAuthor => vec![("author", t.ua.clone())],
            TopicOp::Update => match topic {
                Some(Ok(x)) => vec![
                    ("name", x.name),
                    ("about", String::from_utf8_lossy(&x.about).into_owned()),
                    (
                        "open replies",
                        if x.open_replies { "yes" } else { "no" }.into(),
                    ),
                ],
                _ => vec![("open replies", "yes".into())],
            },
            TopicOp::SetWriter => vec![
                ("writer", t.writer().unwrap_or_default()),
                ("granted", "yes".into()),
            ],
            TopicOp::Edit => match entry {
                Some(Ok(e)) => vec![(BODY, String::from_utf8_lossy(&e.body).into_owned())],
                _ => vec![],
            },
            _ => vec![],
        };
        for (name, v) in prefill {
            send::set(&mut f, name, &v);
        }
        if let Some((addr, _)) = f.op.as_ref().and_then(|c| c.payers.first()).cloned() {
            send::set(&mut f, send::PAYER, &addr);
        }
        self.dialog = Some(Dialog::Form(f));
        vec![]
    }

    /// A vote key: its form, prepared at once when the payer is prefilled (the review gates it as any write).
    fn topics_vote(&mut self, v: Vote) -> Vec<Cmd> {
        if self.topics().and_then(Topics::entry).is_none() {
            return vec![];
        }
        self.topics_form(TopicOp::Vote(v));
        self.topics_submit().unwrap_or_default()
    }

    pub(super) fn topics_ctx(&self) -> Ctx {
        let Some(t) = self.topics() else {
            return Ctx::default();
        };
        Ctx {
            at: t.at.as_ref().and_then(|r| r.as_ref().ok()).cloned(),
            key: Some(t.key.clone()),
            ua: t.ua.clone(),
            topic: t.topic(),
            entry: t.entry(),
        }
    }

    /// Enter on a topics form (`None`: not one): a list shown, or the write's command.
    pub(super) fn topics_submit(&mut self) -> Option<Vec<Cmd>> {
        let op = match &self.dialog {
            Some(Dialog::Form(f)) if !f.busy => match f.kind {
                Kind::Op(Op::Topics(op)) => op,
                _ => return None,
            },
            _ => return None,
        };
        let x = self.topics_ctx();
        let Some(Dialog::Form(f)) = &mut self.dialog else {
            return None;
        };
        f.note = None;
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
        match topics_cmd(op, f, &x) {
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

    /// A topics result (`Err`: not one; the message given back). Only reads come this way: nothing here emits a write.
    pub(super) fn topics_msg(&mut self, m: Msg) -> Result<Vec<Cmd>, Box<Msg>> {
        let Msg::TopicRead { at, read, r } = m else {
            return Err(Box::new(m));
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

/// The command of a topics write form, with its payer (a native EVM key of the seed).
pub(super) fn topics_cmd(op: TopicOp, f: &Form, x: &Ctx) -> Result<Cmd, &'static str> {
    let seed = f.seed.clone().unwrap_or_default();
    let ctx = f.op.as_deref().ok_or(send::EMPTY)?;
    let payer = send::payer(f, ctx)?.ok_or(send::PAYER_NOTE)?;
    let at = x.at.clone().ok_or(NOT_READ)?;
    let key = x.key.clone().ok_or(NOT_READ)?;
    let topic = || x.topic.clone().ok_or(NOT_READ);
    let entry = || x.entry.clone().ok_or(NOT_READ);
    let text = |n: &str| field(f, n).trim().to_string();
    let req = match op {
        TopicOp::Create => TopicReq::Create {
            name: Some(text("name"))
                .filter(|n| !n.is_empty())
                .ok_or(send::EMPTY)?,
            about: text("about").into_bytes(),
        },
        TopicOp::Update => TopicReq::Update {
            topic: topic()?,
            name: Some(text("name"))
                .filter(|n| !n.is_empty())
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
        seed,
        at,
        key,
        ua: x.ua.clone(),
        req: Box::new(req),
        payer,
    })
}
