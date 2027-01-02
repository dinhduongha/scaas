// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The public topics' view models (plan T14 part C, spec §5.10; owner 2026-11-26, CLI-TUI-0031; feature `pqchat`): the crate's
//! paged lists (every topic, a topic owner's, an author's entries, a topic's writers), a topic's posts with the replies the
//! user opens under them (the crate's tree: each reply's parent, to the depth the contract keeps), an entry's versions, its
//! score and the user's vote, and a cross-chain `ref` unverified until `pqchat-core`'s `resolve_ref` answers. No topic logic,
//! no cryptography, no signer: every read and record is `pqchat-core`'s through the SDK. Rows are selected by id (CLI-TUI-0008
//! (7)): a page read again or reordered keeps the selection on the same id. Bodies are public, untrusted Markdown, drawn as
//! inert text by `crate::ui::topics` (CLI-TUI-0005). The view is one of an account row's (as T9's DEX), so a lock of the row's
//! seed closes it. UNAUDITED.

use super::ops::Op;
use crate::input::Action;
use pqchat_core::topics::{At, Entry, List, Page, RefFault, RefState, Topic, Vote};
use scaas_sdk::op::KeyRef;
use scaas_sdk::pqchat_records::PqEntryRef;
use std::collections::{BTreeMap, BTreeSet};

type R<T> = Result<T, &'static str>;
/// A version as `pqchat-core` reads it (media type, body, nonce, posted and edited times), or the code its read failed with.
pub type Version = R<pqchat_core::topics::Version>;

/// The ids one page asks for (at most the crate's `PAGE_MAX`).
pub const PAGE: u64 = 16;
/// The reply levels a thread draws under a post (a deeper reply opens in its entry view); a bound on an untrusted tree.
pub const TREE_MAX: usize = 32;
/// The rows a thread draws at most (every opened page together).
pub const ROWS_MAX: usize = 1024;
/// Drawn first on every topics screen.
pub const PUBLIC: &str = "Public topics (pqchat-core): public, untrusted text (UNAUDITED)";
/// Where the instance came from.
pub const FROM_CATALOGUE: &str = "the newest PqChat instance the factory lists (class 3)";
/// A relayed write's outcome (CLI-PQC-0021): a queue is not a landing.
pub const RELAYED: &str =
    "relayed: a gateway queued the signed record (a queue is not a landing: Enter reads it again)";
pub const NOT_QUEUED: &str =
    "relayed: no gateway queued the signed record (each refused it): nothing landed";
/// A gateway that gave no answer may have taken the record before its timeout.
pub const MAYBE_QUEUED: &str =
    "relayed: no gateway queued the signed record (one or more gave no answer): it may still land: Enter reads it again";
/// A form's notes.
pub const UA_NOTE: &str = "a UA: 0x and 64 hex";
pub const YES_NO: &str = "open replies, granted: yes or no";
pub const REF_NOTE: &str = "ref: all four fields (0x hex) or none";
pub const NOT_READ: &str = "the topic or entry is not read yet";

/// A read of the Runner over `pqchat-core` (`Cmd::TopicRead`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// the chain's PqChat instance (the factory's newest class-3 entry)
    Instance,
    Page {
        list: List,
        start: u64,
    },
    Topic(String),
    Entry(String),
    Version {
        entry: String,
        n: u64,
    },
    /// `scoreOf` and the user's `voteOf`
    Score {
        entry: String,
        ua: String,
    },
    /// `resolve_ref` of the entry's reference (reads only)
    Ref {
        entry: String,
        r: PqEntryRef,
    },
}

impl Read {
    /// The CLI-style name (`--log`, the palette).
    pub fn cli(&self) -> &'static str {
        match self {
            Read::Instance => "pqchat instances",
            Read::Page { .. } => "pqchat topic-page",
            Read::Topic(_) => "pqchat topic",
            Read::Entry(_) => "pqchat entry",
            Read::Version { .. } => "pqchat version-at",
            Read::Score { .. } => "pqchat score",
            Read::Ref { .. } => "pqchat resolve-ref",
        }
    }
}

/// An entry's score (up and down, never combined) and the user's own vote with its `seq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Score {
    pub up: u64,
    pub down: u64,
    pub vote: i8,
    pub seq: u64,
}

/// A read's answer. Its `Debug` names the variant only (a body never reaches a log line).
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    Instance(At),
    Page(Page),
    Topic(Topic),
    Entry(Entry),
    /// a version: its media type, body, nonce and times
    Version(pqchat_core::topics::Version),
    Score(Score),
    Ref(RefState),
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Answer::Instance(_) => "Instance",
            Answer::Page(_) => "Page",
            Answer::Topic(_) => "Topic",
            Answer::Entry(_) => "Entry",
            Answer::Version(..) => "Version",
            Answer::Score(_) => "Score",
            Answer::Ref(_) => "Ref",
        })
    }
}

/// The topics' operations: the row's entry (`View`), the lists, and the writes (each a form, then `pqchat-core`'s record
/// signed by `ua-rs` and the SDK's prepared call reviewed under §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicOp {
    View,
    /// every topic of the instance
    All,
    /// a topic owner's topics (the owner typed; the user's own UA prefilled)
    ByOwner,
    /// an author's entries
    ByAuthor,
    /// the topic's writers
    Writers,
    Create,
    Update,
    SetWriter,
    Post,
    Reply,
    Edit,
    Vote(Vote),
}

pub const BODY: &str = "body";
pub const REF: [&str; 4] = [
    "ref chain uid",
    "ref instance",
    "ref entry",
    "ref content hash",
];

impl TopicOp {
    pub fn title(self) -> &'static str {
        match self {
            TopicOp::View => "Public topics (pqchat-core, UNAUDITED)",
            TopicOp::All => "Topics: every topic of the instance",
            TopicOp::ByOwner => "Topics: one owner's",
            TopicOp::ByAuthor => "Entries: one author's",
            TopicOp::Writers => "The topic's writers",
            TopicOp::Create => "A new topic (replies open to any registered UA)",
            TopicOp::Update => "Update the topic (its owner's)",
            TopicOp::SetWriter => "Grant or revoke a writer (the topic owner's)",
            TopicOp::Post => "A new post",
            TopicOp::Reply => "A reply to the selected entry",
            TopicOp::Edit => "Edit the entry (a new version; none removed)",
            TopicOp::Vote(Vote::Up) => "Vote up",
            TopicOp::Vote(Vote::Down) => "Vote down",
            TopicOp::Vote(Vote::Withdraw) => "Withdraw the vote",
        }
    }

    /// A list, not a write.
    pub fn browse(self) -> bool {
        matches!(
            self,
            TopicOp::View | TopicOp::All | TopicOp::ByOwner | TopicOp::ByAuthor | TopicOp::Writers
        )
    }

    /// The form's text fields in order (a write's last is the payer).
    pub fn fields(self) -> Vec<&'static str> {
        let mut v = match self {
            TopicOp::View | TopicOp::All | TopicOp::Writers => return vec![],
            TopicOp::ByOwner => return vec!["owner"],
            TopicOp::ByAuthor => return vec!["author"],
            TopicOp::Create => vec!["name", "about"],
            TopicOp::Update => vec!["name", "about", "open replies"],
            TopicOp::SetWriter => vec!["writer", "granted"],
            TopicOp::Post | TopicOp::Reply => {
                let mut v = vec![BODY];
                v.extend(REF);
                v
            }
            TopicOp::Edit => vec![BODY],
            TopicOp::Vote(_) => vec![],
        };
        v.push(super::send::PAYER);
        v
    }
}

/// A page of one of the crate's lists: its cursor (`start`) and the page read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paged {
    pub list: List,
    pub start: u64,
    pub page: Option<R<Page>>,
}

impl Paged {
    pub fn new(list: List) -> Paged {
        Paged {
            list,
            start: 0,
            page: None,
        }
    }

    pub fn ids(&self) -> &[String] {
        match &self.page {
            Some(Ok(p)) => &p.ids,
            _ => &[],
        }
    }

    pub fn total(&self) -> Option<u64> {
        match &self.page {
            Some(Ok(p)) => Some(p.total),
            _ => None,
        }
    }

    pub fn read(&self) -> Read {
        Read::Page {
            list: self.list.clone(),
            start: self.start,
        }
    }

    pub fn has_next(&self) -> bool {
        self.total().is_some_and(|t| self.start + PAGE < t)
    }

    pub fn has_prev(&self) -> bool {
        self.start > 0
    }

    /// The next (`by` > 0) or previous page by the crate's cursor: its read, or none at an end.
    pub fn turn(&mut self, by: i64) -> Option<Read> {
        let ok = if by > 0 {
            self.has_next()
        } else {
            self.has_prev()
        };
        if !ok {
            return None;
        }
        self.start = if by > 0 {
            self.start + PAGE
        } else {
            self.start.saturating_sub(PAGE)
        };
        self.page = None;
        Some(self.read())
    }

    /// What its rows are.
    pub fn rows(&self) -> Rows {
        match self.list {
            List::Topics | List::TopicsByAdmin(_) => Rows::Topics,
            List::Writers(_) => Rows::Writers,
            List::Posts(_) | List::Replies(_) | List::ByAuthor(_) => Rows::Entries,
        }
    }
}

/// The kind of a list's rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rows {
    Topics,
    Entries,
    Writers,
}

/// Where the view is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Level {
    /// topics, an author's entries, a topic's writers
    List(Paged),
    /// a topic: its posts and the replies opened under them (by parent id)
    Topic {
        id: String,
        posts: Paged,
        open: BTreeMap<String, Paged>,
    },
    /// an entry: its versions from `start` (version `start + 1` first)
    Entry { id: String, start: u64 },
}

/// One level and its selection (an id), its scroll and whether the view follows the selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub level: Level,
    pub sel: Option<String>,
    pub top: usize,
    pub follow: bool,
}

impl Step {
    fn new(level: Level) -> Step {
        Step {
            level,
            sel: None,
            top: 0,
            follow: true,
        }
    }
}

/// A row of the level shown: its id, its tree level under the post (0 for a list row), and for an opened entry its replies'
/// page `(start, shown, total)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: String,
    pub level: usize,
    pub open: Option<(u64, usize, Option<u64>)>,
}

/// The topics view of a UA row: the instance, the levels opened, what has been read (public chain data, by id).
#[derive(Clone, PartialEq, Eq)]
pub struct Topics {
    pub account: String,
    pub seed: String,
    /// the row's key (the author of every record) and its UA
    pub key: KeyRef,
    pub ua: String,
    pub chain: String,
    pub at: Option<R<At>>,
    /// the first level (every topic, or the list chosen) and the levels opened over it
    pub first: Step,
    pub stack: Vec<Step>,
    pub topics: BTreeMap<String, R<Topic>>,
    pub entries: BTreeMap<String, R<Entry>>,
    pub versions: BTreeMap<(String, u64), Version>,
    pub scores: BTreeMap<String, R<Score>>,
    /// `resolve_ref`'s answers by entry id
    pub refs: BTreeMap<String, RefState>,
    pub note: Option<&'static str>,
}

impl std::fmt::Debug for Topics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Topics(levels {})", self.stack.len() + 1)
    }
}

/// The word of a `ref`'s standing (`HashUnchecked` and the other faults by name; a pinned version by its number).
pub fn ref_word(s: RefState) -> String {
    match s {
        RefState::Unresolved => "unverified: not resolved yet".into(),
        RefState::Verified => "verified".into(),
        RefState::VerifiedVersion(v) => format!("verified: the pinned content is version {v}"),
        RefState::Unverified(f) => match f {
            RefFault::ChainNotServed => "unverified: ChainNotServed",
            RefFault::Unlisted => "unverified: Unlisted",
            RefFault::Unreadable => "unverified: Unreadable",
            RefFault::OtherHome => "unverified: OtherHome",
            RefFault::HashUnchecked => "unverified: HashUnchecked",
            RefFault::HashMismatch => "unverified: HashMismatch",
        }
        .into(),
    }
}

impl Topics {
    pub fn new(account: &str, seed: &str, key: KeyRef, ua: &str, chain: &str) -> Topics {
        Topics {
            account: account.into(),
            seed: seed.into(),
            key,
            ua: ua.into(),
            chain: chain.into(),
            at: None,
            first: Step::new(Level::List(Paged::new(List::Topics))),
            stack: vec![],
            topics: BTreeMap::new(),
            entries: BTreeMap::new(),
            versions: BTreeMap::new(),
            scores: BTreeMap::new(),
            refs: BTreeMap::new(),
            note: None,
        }
    }

    /// The level shown.
    pub fn step(&self) -> &Step {
        self.stack.last().unwrap_or(&self.first)
    }

    fn step_mut(&mut self) -> &mut Step {
        match self.stack.last_mut() {
            Some(s) => s,
            None => &mut self.first,
        }
    }

    /// The rows of the level shown, in drawing order.
    pub fn nodes(&self) -> Vec<Node> {
        match &self.step().level {
            Level::List(p) => p
                .ids()
                .iter()
                .map(|id| Node {
                    id: id.clone(),
                    level: 0,
                    open: None,
                })
                .collect(),
            Level::Topic { posts, open, .. } => {
                let mut out = vec![];
                let mut seen = BTreeSet::new();
                walk(posts.ids(), open, 0, &mut seen, &mut out);
                out
            }
            Level::Entry { id, start } => self
                .version_range(id, *start)
                .map(|n| Node {
                    id: n.to_string(),
                    level: 0,
                    open: None,
                })
                .collect(),
        }
    }

    /// The versions of `id`'s page from `start`.
    pub fn version_range(&self, id: &str, start: u64) -> std::ops::RangeInclusive<u64> {
        let count = match self.entries.get(id) {
            Some(Ok(e)) => e.version_count,
            _ => 0,
        };
        (start + 1)..=(start + PAGE).min(count)
    }

    /// The selected row's id: the selection when it is on the level, else its first row.
    pub fn selected(&self) -> Option<String> {
        let nodes = self.nodes();
        let sel = self.step().sel.as_ref();
        nodes
            .iter()
            .find(|n| Some(&n.id) == sel)
            .or(nodes.first())
            .map(|n| n.id.clone())
    }

    /// A move over the rows, by id.
    pub fn move_by(&mut self, by: isize) {
        let nodes = self.nodes();
        let at = self
            .selected()
            .and_then(|s| nodes.iter().position(|n| n.id == s))
            .unwrap_or(0);
        let to = at
            .saturating_add_signed(by)
            .min(nodes.len().saturating_sub(1));
        let st = self.step_mut();
        st.follow = true;
        st.sel = nodes.get(to).map(|n| n.id.clone());
    }

    /// What the last frame drew of the level shown: its first line.
    pub fn set_top(&mut self, top: usize) {
        self.step_mut().top = top;
    }

    /// A page key: the view moves, the selection stays.
    pub fn scroll(&mut self, by: isize) {
        let st = self.step_mut();
        st.follow = false;
        st.top = st.top.saturating_add_signed(by);
    }

    /// The entry the votes, the reply and the edit act on.
    pub fn entry(&self) -> Option<String> {
        match &self.step().level {
            Level::Entry { id, .. } => Some(id.clone()),
            Level::Topic { .. } => self.selected(),
            Level::List(p) if p.rows() == Rows::Entries => self.selected(),
            Level::List(_) => None,
        }
    }

    /// The topic the post, the update and the writers act on.
    pub fn topic(&self) -> Option<String> {
        match &self.step().level {
            Level::Topic { id, .. } => Some(id.clone()),
            Level::List(p) => match &p.list {
                List::Writers(t) => Some(t.clone()),
                _ if p.rows() == Rows::Topics => self.selected(),
                _ => self.entry_topic(),
            },
            Level::Entry { .. } => self.entry_topic(),
        }
    }

    fn entry_topic(&self) -> Option<String> {
        match self.entries.get(&self.entry()?) {
            Some(Ok(e)) => Some(e.topic_id.clone()),
            _ => None,
        }
    }

    /// The writer selected on a writers list.
    pub fn writer(&self) -> Option<String> {
        match &self.step().level {
            Level::List(p) if p.rows() == Rows::Writers => self.selected(),
            _ => None,
        }
    }

    /// A `ref`'s standing: unresolved until `resolve_ref` answered (`None`: no ref).
    pub fn ref_state(&self, entry: &str) -> Option<RefState> {
        match self.entries.get(entry) {
            Some(Ok(e)) if e.entry_ref.is_some() => Some(
                self.refs
                    .get(entry)
                    .copied()
                    .unwrap_or(RefState::Unresolved),
            ),
            _ => None,
        }
    }

    /// The reads the level shown needs (opening it, or Enter on a failed read).
    pub fn level_reads(&self) -> Vec<Read> {
        match &self.step().level {
            Level::List(p) => vec![p.read()],
            Level::Topic { id, posts, open } => {
                let mut v = vec![Read::Topic(id.clone()), posts.read()];
                v.extend(open.values().map(Paged::read));
                v
            }
            Level::Entry { id, .. } => vec![
                Read::Entry(id.clone()),
                Read::Score {
                    entry: id.clone(),
                    ua: self.ua.clone(),
                },
            ],
        }
    }

    /// A level opened over the one shown: its reads.
    pub fn push(&mut self, level: Level) -> Vec<Read> {
        self.stack.push(Step::new(level));
        self.level_reads()
    }

    /// Back one level, the level now shown read again (its selection kept by id): `None` on the first (the view closes).
    pub fn pop(&mut self) -> Option<Vec<Read>> {
        self.stack.pop()?;
        Some(self.refresh())
    }

    /// The level shown read again: its pages emptied, then asked (the selection stays on its id).
    pub fn refresh(&mut self) -> Vec<Read> {
        match &mut self.step_mut().level {
            Level::List(p) => p.page = None,
            Level::Topic { posts, open, .. } => {
                posts.page = None;
                open.values_mut().for_each(|p| p.page = None);
            }
            Level::Entry { .. } => {}
        }
        self.level_reads()
    }

    /// Enter on the selected row: a topic opened, an entry opened; nothing on a writer.
    pub fn open(&mut self) -> Vec<Read> {
        let Some(id) = self.selected() else {
            return vec![];
        };
        let level = match &self.step().level {
            Level::List(p) => match p.rows() {
                Rows::Topics => Level::Topic {
                    id: id.clone(),
                    posts: Paged::new(List::Posts(id)),
                    open: BTreeMap::new(),
                },
                Rows::Entries => Level::Entry { id, start: 0 },
                Rows::Writers => return vec![],
            },
            Level::Topic { .. } => Level::Entry { id, start: 0 },
            Level::Entry { .. } => return vec![],
        };
        self.push(level)
    }

    /// A list chosen from the operations: the view's first level replaced by it.
    pub fn browse(&mut self, list: List) -> Vec<Read> {
        self.stack.clear();
        self.first = Step::new(Level::List(Paged::new(list)));
        self.level_reads()
    }

    /// The replies of the selected entry opened (their first page read) or closed.
    pub fn expand(&mut self) -> Vec<Read> {
        let Some(id) = self.selected() else {
            return vec![];
        };
        let Level::Topic { open, .. } = &mut self.step_mut().level else {
            return vec![];
        };
        if open.remove(&id).is_some() {
            return vec![];
        }
        let p = Paged::new(List::Replies(id.clone()));
        let r = p.read();
        open.insert(id, p);
        vec![r]
    }

    /// The next or previous page of the list that holds the selection (a thread: the posts, or the replies of the selected
    /// row's parent; an entry: its versions).
    pub fn turn(&mut self, by: i64) -> Vec<Read> {
        let sel = self.selected().unwrap_or_default();
        let count = match &self.step().level {
            Level::Entry { id, .. } => match self.entries.get(id) {
                Some(Ok(e)) => e.version_count,
                _ => 0,
            },
            _ => 0,
        };
        let st = self.step_mut();
        st.follow = true;
        match &mut st.level {
            Level::List(p) => p.turn(by).into_iter().collect(),
            Level::Topic { posts, open, .. } => {
                let holder = open
                    .iter()
                    .find(|(_, p)| p.ids().contains(&sel))
                    .map(|(k, _)| k.clone())
                    .filter(|_| !posts.ids().contains(&sel));
                let p = match holder.and_then(|k| open.get_mut(&k)) {
                    Some(p) => p,
                    None => posts,
                };
                p.turn(by).into_iter().collect()
            }
            Level::Entry { id, start } => {
                let next = if by > 0 {
                    Some(*start + PAGE).filter(|n| *n < count)
                } else {
                    Some(start.saturating_sub(PAGE)).filter(|n| *n < *start)
                };
                let Some(next) = next else {
                    return vec![];
                };
                *start = next;
                let id = id.clone();
                st.sel = None;
                self.version_reads(&id)
            }
        }
    }

    /// The version reads of the entry shown, for its page.
    fn version_reads(&self, id: &str) -> Vec<Read> {
        let Level::Entry { start, .. } = &self.step().level else {
            return vec![];
        };
        self.version_range(id, *start)
            .map(|n| Read::Version {
                entry: id.to_string(),
                n,
            })
            .collect()
    }

    /// An answer stored; the reads it calls for (the rows of a page, an entry's versions and its ref).
    pub fn set(&mut self, read: Read, r: R<Answer>) -> Vec<Read> {
        let mut out = vec![];
        match read {
            Read::Instance => {}
            Read::Page { list, start } => {
                let page = r.and_then(|a| match a {
                    Answer::Page(p) => Ok(p),
                    _ => Err("Internal"),
                });
                for st in std::iter::once(&mut self.first).chain(self.stack.iter_mut()) {
                    let lists: Vec<&mut Paged> = match &mut st.level {
                        Level::List(p) => vec![p],
                        Level::Topic { posts, open, .. } => {
                            std::iter::once(posts).chain(open.values_mut()).collect()
                        }
                        Level::Entry { .. } => vec![],
                    };
                    for p in lists {
                        if p.list == list && p.start == start && p.page.is_none() {
                            p.page = Some(page.clone());
                            let ids = p.ids().to_vec();
                            out.extend(ids.into_iter().filter_map(|id| match p.rows() {
                                Rows::Topics => Some(Read::Topic(id)),
                                Rows::Entries => Some(Read::Entry(id)),
                                Rows::Writers => None,
                            }));
                        }
                    }
                }
            }
            Read::Topic(id) => {
                let t = r.and_then(|a| match a {
                    Answer::Topic(t) => Ok(t),
                    _ => Err("Internal"),
                });
                self.topics.insert(id, t);
            }
            Read::Entry(id) => {
                let e = r.and_then(|a| match a {
                    Answer::Entry(e) => Ok(e),
                    _ => Err("Internal"),
                });
                let shown = matches!(&self.step().level, Level::Entry { id: x, .. } if *x == id);
                let to_resolve = e.as_ref().ok().and_then(|e| e.entry_ref.clone());
                self.entries.insert(id.clone(), e);
                if shown {
                    out.extend(self.version_reads(&id));
                    if let Some(r) = to_resolve.filter(|_| !self.refs.contains_key(&id)) {
                        out.push(Read::Ref { entry: id, r });
                    }
                }
            }
            Read::Version { entry, n } => {
                let v = r.and_then(|a| match a {
                    Answer::Version(v) => Ok(v),
                    _ => Err("Internal"),
                });
                self.versions.insert((entry, n), v);
            }
            Read::Score { entry, .. } => {
                let s = r.and_then(|a| match a {
                    Answer::Score(s) => Ok(s),
                    _ => Err("Internal"),
                });
                self.scores.insert(entry, s);
            }
            Read::Ref { entry, .. } => {
                if let Ok(Answer::Ref(s)) = r {
                    self.refs.insert(entry, s);
                }
            }
        }
        out
    }

    /// The first failed read of the level shown, if any (Enter reads the level again).
    pub fn failed(&self) -> Option<&'static str> {
        if let Some(Err(c)) = &self.at {
            return Some(c);
        }
        match &self.step().level {
            Level::List(p) => p.page.as_ref().and_then(|r| r.as_ref().err().copied()),
            Level::Topic { id, posts, .. } => match (self.topics.get(id), &posts.page) {
                (Some(Err(c)), _) | (_, Some(Err(c))) => Some(c),
                _ => None,
            },
            Level::Entry { id, .. } => match self.entries.get(id) {
                Some(Err(c)) => Some(c),
                _ => None,
            },
        }
    }

    /// The operations offered where the view is (`o`).
    pub fn ops(&self) -> Vec<Op> {
        if !matches!(self.at, Some(Ok(_))) {
            return vec![];
        }
        let mut v = vec![];
        match &self.step().level {
            Level::List(p) => {
                v.extend([
                    TopicOp::All,
                    TopicOp::ByOwner,
                    TopicOp::ByAuthor,
                    TopicOp::Create,
                ]);
                if p.rows() == Rows::Writers {
                    v.push(TopicOp::SetWriter);
                }
                if p.rows() == Rows::Topics && self.selected().is_some() {
                    v.push(TopicOp::Writers);
                }
                if p.rows() == Rows::Entries && self.selected().is_some() {
                    v.extend([TopicOp::Reply, TopicOp::Edit]);
                }
            }
            Level::Topic { .. } => {
                v.extend([
                    TopicOp::Post,
                    TopicOp::Writers,
                    TopicOp::Update,
                    TopicOp::SetWriter,
                ]);
                if self.selected().is_some() {
                    v.extend([TopicOp::Reply, TopicOp::Edit]);
                }
            }
            Level::Entry { .. } => v.extend([TopicOp::Reply, TopicOp::Edit]),
        }
        v.into_iter().map(Op::Topics).collect()
    }

    /// The view's keys: moves (two rows or more), the scroll, the crate's pages, Enter, the replies, the votes, the
    /// operations, Esc.
    pub fn actions(&self) -> Vec<Action> {
        let mut v = vec![];
        let nodes = self.nodes();
        if nodes.len() >= 2 {
            v.extend([Action::Up, Action::Down]);
        }
        v.extend([Action::PageUp, Action::PageDown]);
        let (next, prev) = match &self.step().level {
            Level::List(p) => (p.has_next(), p.has_prev()),
            Level::Topic { posts, .. } => (posts.has_next(), posts.has_prev()),
            Level::Entry { id, start } => {
                let count = match self.entries.get(id) {
                    Some(Ok(e)) => e.version_count,
                    _ => 0,
                };
                (start + PAGE < count, *start > 0)
            }
        };
        if next {
            v.push(Action::NextPage);
        }
        if prev {
            v.push(Action::PrevPage);
        }
        let openable = match &self.step().level {
            Level::List(p) => p.rows() != Rows::Writers && !nodes.is_empty(),
            Level::Topic { .. } => !nodes.is_empty(),
            Level::Entry { .. } => false,
        };
        if openable || self.failed().is_some() || self.at.is_none() {
            v.push(Action::Open);
        }
        if matches!(self.step().level, Level::Topic { .. }) && !nodes.is_empty() {
            v.push(Action::Expand);
        }
        if self.entry().is_some() && matches!(self.at, Some(Ok(_))) {
            v.extend([Action::VoteUp, Action::VoteDown, Action::VoteWithdraw]);
        }
        if !self.ops().is_empty() {
            v.push(Action::Operations);
        }
        v.push(Action::Back);
        v
    }
}

/// The tree under `ids`: each row, then the replies opened under it, each id once, at most [`TREE_MAX`] levels and
/// [`ROWS_MAX`] rows (an untrusted answer may name a row twice or under itself).
fn walk(
    ids: &[String],
    open: &BTreeMap<String, Paged>,
    level: usize,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<Node>,
) {
    for id in ids {
        if out.len() >= ROWS_MAX || !seen.insert(id.clone()) {
            continue;
        }
        let sub = open.get(id);
        out.push(Node {
            id: id.clone(),
            level,
            open: sub.map(|p| (p.start, p.ids().len(), p.total())),
        });
        if let Some(p) = sub.filter(|_| level + 1 < TREE_MAX) {
            walk(p.ids(), open, level + 1, seen, out);
        }
    }
}
