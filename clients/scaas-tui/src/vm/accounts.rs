// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The accounts screen (spec §5.4): `account accounts` per seed, in the seed list's order, each row with its marks first
//! (`unverified` for a locked seed's rows, `delegated` from `account marks` on the chosen chain), its name, kind and id whole;
//! the selection follows the row's id, never its index (CLI-TUI-0008 (7)); `/` filters the rows by a substring of their drawn
//! (inert) text, Esc clears it (CLI-TUI-0018). From a row: its balances on the chosen chain ([`super::balances`]) and its
//! receive view ([`super::receive`]). The chains are the EVM chain profiles in use; with none, the screens say so. UNAUDITED.

use super::balances::Bal;
use super::seeds::Seeds;
use crate::app::Cmd;
use crate::input::Action;
use crate::ui::text::{inert_label, inert_name, inert_value, Inert};
use scaas_sdk::account::AccountInfo;
use std::collections::{BTreeMap, BTreeSet};

type R<T> = Result<T, &'static str>;

/// A state an account or token row shows, always as its word, drawn before the outside text at a fixed column (spec §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// a locked seed's row: its index MAC not verified this session
    Unverified,
    /// an EVM row whose code is an EIP-7702 designator (`account marks`)
    Delegated,
    /// a token off the chain profile's reviewed list
    Unlisted,
}

impl Mark {
    pub const ALL: [Mark; 3] = [Mark::Unverified, Mark::Delegated, Mark::Unlisted];

    pub fn word(self) -> &'static str {
        match self {
            Mark::Unverified => "unverified",
            Mark::Delegated => "delegated",
            Mark::Unlisted => "unlisted",
        }
    }
}

/// The warning under a delegated row (CLI-SDK-0031), in lines that fit the narrowest list.
pub const DELEGATED: [&str; 2] = [
    "EIP-7702 delegation: code runs for this address;",
    "the SDK builds no transaction to clear it",
];

/// A search's query bound, in bytes.
pub const QUERY_MAX: usize = 64;

/// One account row as the list draws it; `info` as the SDK gave it (T5 builds a `KeyRef` from it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub info: AccountInfo,
    pub name: Inert,
    pub kind: Inert,
    pub id_text: Inert,
    pub marks: Vec<Mark>,
}

impl Row {
    fn of(info: &AccountInfo, delegated: bool) -> Row {
        let mut marks = vec![];
        if !info.verified {
            marks.push(Mark::Unverified);
        }
        if info.delegated || delegated {
            marks.push(Mark::Delegated);
        }
        Row {
            info: info.clone(),
            name: inert_label(&info.name),
            kind: inert_name(&kind(info)),
            id_text: inert_value(&info.id_text),
            marks,
        }
    }

    /// Whether the row's drawn text holds `q`.
    fn holds(&self, q: &str) -> bool {
        [&self.name, &self.kind, &self.id_text]
            .iter()
            .any(|t| t.text(false).contains(q))
    }
}

/// A row's kind in words: `ua 0x0101, account 0, index 0`, `native evm, index 0`, `key 0x0100`, `watch`.
fn kind(i: &AccountInfo) -> String {
    let n = |v: Option<u32>| v.map_or("?".to_string(), |v| v.to_string());
    let k = i.kind.map_or("?".to_string(), |k| format!("0x{k:04x}"));
    match i.shape.as_str() {
        "ua" => format!("ua {k}, account {}, index {}", n(i.account), n(i.index)),
        "key" => format!("key {k}"),
        "native" => format!(
            "native {}, index {}",
            i.network.as_deref().unwrap_or("?"),
            n(i.index)
        ),
        s => s.to_string(),
    }
}

/// A chain profile in use: its key, and whether it has a factory (its token index is read too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub key: String,
    pub index: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum View {
    #[default]
    List,
    /// the balances of a row on the chosen chain
    Balances(Box<Bal>),
    /// the receive view of row `id`
    Receive { id: String },
    /// a confidential family's view of row `id` (plan T8): its decrypted balances (held per seed), its operations
    #[cfg(any(feature = "zether", feature = "pqz"))]
    Confidential {
        family: super::confidential::Family,
        id: String,
    },
    /// the DEX's view of a row (plan T9): the venue's reads, its operations
    #[cfg(feature = "dex")]
    Dex(Box<super::dex::Dex>),
    /// the vaults of a UA row (plan T14 part A): its items are the view's, so closing it forgets them
    #[cfg(feature = "pqvault")]
    Vault(Box<super::vault::Vault>),
    /// the public topics of a UA row (plan T14 part C): public chain data, its forms and reviews per seed
    #[cfg(feature = "pqchat")]
    Topics(Box<super::topics::Topics>),
    /// the chat of a UA row (plan T14 part B1): Matrix rooms and PqChat sessions apart
    #[cfg(feature = "pqchat")]
    Chat(Box<super::chat::Chat>),
}

/// The search over the list: typed into while `active`; a query left by Enter keeps filtering until Esc.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Search {
    pub active: bool,
    pub query: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Accounts {
    /// per seed, its rows as the last read gave them, or the SDK's code
    pub by_seed: BTreeMap<String, R<Vec<AccountInfo>>>,
    /// per seed, the row ids `account marks` found delegated on the chosen chain
    pub delegated: BTreeMap<String, BTreeSet<String>>,
    /// `account marks` refused on the chosen chain: its code
    pub marks_failed: BTreeMap<String, &'static str>,
    pub chains: Vec<Chain>,
    /// the chosen chain's key
    pub chain: Option<String>,
    /// the selected row's id
    pub selected: Option<String>,
    pub search: Search,
    pub view: View,
    /// the first document line the last completed frame drew
    pub top: usize,
}

impl Accounts {
    /// The rows in the seed list's order, the search applied.
    pub fn visible(&self, seeds: &Seeds) -> Vec<Row> {
        let q = &self.search.query;
        self.all(seeds)
            .into_iter()
            .filter(|r| q.is_empty() || r.holds(q))
            .collect()
    }

    /// Every row in the seed list's order.
    pub fn all(&self, seeds: &Seeds) -> Vec<Row> {
        let mut out = vec![];
        for s in &seeds.rows {
            if let Some(Ok(list)) = self.by_seed.get(&s.id) {
                let d = self.delegated.get(&s.id);
                out.extend(
                    list.iter()
                        .map(|i| Row::of(i, d.is_some_and(|d| d.contains(&i.id)))),
                );
            }
        }
        out
    }

    pub fn row(&self, seeds: &Seeds, id: &str) -> Option<Row> {
        self.all(seeds).into_iter().find(|r| r.info.id == id)
    }

    pub fn selected_row(&self, seeds: &Seeds) -> Option<Row> {
        let id = self.selected.as_ref()?;
        self.visible(seeds).into_iter().find(|r| &r.info.id == id)
    }

    /// The selection kept by id while its row is shown, else the first shown row.
    pub fn keep(&mut self, seeds: &Seeds) {
        let v = self.visible(seeds);
        if !v.iter().any(|r| Some(&r.info.id) == self.selected.as_ref()) {
            if let Some(r) = v.first() {
                self.selected = Some(r.info.id.clone());
            }
        }
    }

    /// The selection moved by `by` shown rows, held to the list.
    pub fn step(&mut self, seeds: &Seeds, by: isize) {
        let v = self.visible(seeds);
        let Some(last) = v.len().checked_sub(1) else {
            return;
        };
        let i = v
            .iter()
            .position(|r| Some(&r.info.id) == self.selected.as_ref())
            .unwrap_or(0) as isize;
        let j = (i + by).clamp(0, last as isize) as usize;
        self.selected = v.get(j).map(|r| r.info.id.clone());
    }

    /// A view with no rows of its own moved by `by` lines (the next frame holds it to the document).
    pub fn scroll(&mut self, by: isize) {
        self.top = self.top.saturating_add_signed(by);
    }

    /// A read's result: `chain` is `Some` for `account marks` (a result for another chain than the chosen one is dropped).
    pub fn read(&mut self, seed: String, chain: Option<String>, r: R<Vec<AccountInfo>>) {
        match (chain, r) {
            (Some(c), _) if self.chain.as_ref() != Some(&c) => {}
            (Some(_), Ok(list)) => {
                let ids = list
                    .iter()
                    .filter(|i| i.delegated)
                    .map(|i| i.id.clone())
                    .collect();
                self.delegated.insert(seed.clone(), ids);
                self.marks_failed.remove(&seed);
                self.by_seed.insert(seed, Ok(list));
            }
            (Some(_), Err(code)) => {
                self.marks_failed.insert(seed, code);
            }
            (None, r) => {
                self.by_seed.insert(seed, r);
            }
        }
    }

    /// The reads of every seed's rows: `account accounts`, then `account marks` on the chosen chain.
    pub fn reads(&self, seeds: &Seeds) -> Vec<Cmd> {
        let mut out = vec![];
        for s in &seeds.rows {
            out.push(Cmd::AccountAccounts { seed: s.id.clone() });
            if let Some(chain) = &self.chain {
                out.push(Cmd::AccountMarks {
                    seed: s.id.clone(),
                    chain: chain.clone(),
                });
            }
        }
        out
    }

    /// The reads of the open balances view.
    pub fn balance_reads(&self) -> Vec<Cmd> {
        let View::Balances(b) = &self.view else {
            return vec![];
        };
        let Some(c) = self.chains.iter().find(|c| c.key == b.chain) else {
            return vec![];
        };
        vec![
            Cmd::WalletTokens {
                chain: c.key.clone(),
                with_index: c.index,
            },
            Cmd::WalletBalances {
                id: b.id_text.clone(),
                chain: c.key.clone(),
            },
        ]
    }

    /// The selected row's balances view, and its reads.
    pub fn open_balances(&mut self, seeds: &Seeds) -> Vec<Cmd> {
        let Some(r) = self.selected_row(seeds) else {
            return vec![];
        };
        let chain = self.chain.clone().unwrap_or_default();
        self.view = View::Balances(Box::new(Bal::new(
            &r.info.id,
            &r.info.seed,
            &r.info.id_text,
            &chain,
        )));
        self.balance_reads()
    }

    /// The next chain profile: the marks and the open balances read again on it.
    pub fn next_chain(&mut self, seeds: &Seeds) -> Vec<Cmd> {
        let i = self
            .chains
            .iter()
            .position(|c| Some(&c.key) == self.chain.as_ref())
            .map_or(0, |i| (i + 1) % self.chains.len().max(1));
        self.chain = self.chains.get(i).map(|c| c.key.clone());
        self.delegated.clear();
        self.marks_failed.clear();
        let mut out = self.reads(seeds);
        if let View::Balances(b) = &self.view {
            let chain = self.chain.clone().unwrap_or_default();
            self.view = View::Balances(Box::new(Bal::new(&b.account, &b.seed, &b.id_text, &chain)));
            out.extend(self.balance_reads());
        }
        out
    }

    /// A seed locked: a view on one of its rows closed (its balances forgotten), its marks dropped.
    pub fn forget(&mut self, seed: &str) {
        let on = match &self.view {
            View::Balances(b) => b.seed == seed,
            View::Receive { id } => self.has(seed, id),
            #[cfg(any(feature = "zether", feature = "pqz"))]
            View::Confidential { id, .. } => self.has(seed, id),
            #[cfg(feature = "dex")]
            View::Dex(d) => d.seed == seed,
            #[cfg(feature = "pqvault")]
            View::Vault(v) => v.seed == seed,
            #[cfg(feature = "pqchat")]
            View::Topics(t) => t.seed == seed,
            #[cfg(feature = "pqchat")]
            View::Chat(c) => c.seed == seed,
            View::List => false,
        };
        if on {
            self.view = View::List;
        }
        self.delegated.remove(seed);
    }

    /// Whether `seed`'s rows as last read hold the row `id`.
    fn has(&self, seed: &str, id: &str) -> bool {
        self.by_seed
            .get(seed)
            .and_then(|r| r.as_ref().ok())
            .is_some_and(|l| l.iter().any(|i| i.id == id))
    }

    /// A character typed into the search (refused past [`QUERY_MAX`]).
    pub fn typed(&mut self, seeds: &Seeds, c: char) {
        if self.search.query.len() + c.len_utf8() <= QUERY_MAX {
            self.search.query.push(c);
            self.keep(seeds);
        }
    }

    /// The actions this screen takes now.
    pub fn actions(&self, seeds: &Seeds) -> Vec<Action> {
        if self.search.active {
            return vec![Action::Back, Action::Open, Action::Delete];
        }
        let mut v = vec![];
        match &self.view {
            View::Receive { .. } => return vec![Action::Back],
            #[cfg(feature = "pqvault")]
            View::Vault(v) => return v.actions(),
            #[cfg(feature = "pqchat")]
            View::Topics(t) => return t.actions(),
            #[cfg(feature = "pqchat")]
            View::Chat(c) => return c.actions(),
            // plan T8: Enter reads a balance (a form), `o` its family's operations
            #[cfg(any(feature = "zether", feature = "pqz"))]
            View::Confidential { .. } => {
                return vec![
                    Action::Up,
                    Action::Down,
                    Action::PageUp,
                    Action::PageDown,
                    Action::Open,
                    Action::Operations,
                    Action::Back,
                ]
            }
            // plan T9: a move over the markets and orders, Enter reads the market again, `o` the DEX's operations
            #[cfg(feature = "dex")]
            View::Dex(d) => {
                if d.rows() >= 2 {
                    v.extend([Action::Up, Action::Down]);
                }
                v.extend([
                    Action::PageUp,
                    Action::PageDown,
                    Action::Open,
                    Action::Operations,
                    Action::Back,
                ]);
                return v;
            }
            View::Balances(_) => {
                v.extend([
                    Action::Up,
                    Action::Down,
                    Action::PageUp,
                    Action::PageDown,
                    Action::Receive,
                ]);
                if self.chains.len() >= 2 {
                    v.push(Action::Chain);
                }
                v.push(Action::Back);
                return v;
            }
            View::List => {}
        }
        let shown = self.visible(seeds);
        if shown.len() >= 2 {
            v.extend([
                Action::Up,
                Action::Down,
                Action::PageUp,
                Action::PageDown,
                Action::First,
                Action::Last,
            ]);
        }
        if self.selected_row(seeds).is_some() {
            v.extend([Action::Open, Action::Receive]);
        }
        // plan T5: a row that signs, on a chosen chain
        let signs = self
            .selected_row(seeds)
            .is_some_and(|r| super::send::key_ref(&r.info).is_some());
        if signs && self.chain.is_some() {
            v.extend([Action::Send, Action::Pay]);
        }
        // plan T7: the account operations the row offers
        let ops = self
            .selected_row(seeds)
            .is_some_and(|r| !super::ops::offered(&r.info).is_empty());
        if ops && self.chain.is_some() {
            v.push(Action::Operations);
        }
        if self.chains.len() >= 2 {
            v.push(Action::Chain);
        }
        if !self.all(seeds).is_empty() {
            v.push(Action::Search);
        }
        if !self.search.query.is_empty() {
            v.push(Action::Back);
        }
        v
    }
}
