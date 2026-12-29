// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The public tree calls (ZAP-0076 "The public tree calls", controller call 68; ZAP-0007, ZAP-0012, ZAP-0025, ZAP-0026):
//! from public bytes only, with no handle. Every word is 32 bytes big-endian and `Argument` unless `< r`. A run of leaf
//! pages is resumable: it starts from a [`TreeState`] (the contract's `nextIndex` and `frontier[32]`; the empty tree's
//! is [`TreeState::empty`]) and returns the state after it, so successive runs give the one run's root; a path is
//! followed through runs by its [`PathFollow`]. An exclusion's `ref` is no output of a tree call: it is the issuer's own
//! case reference, an input of the exclusion's builder. UNAUDITED.
use crate::wallet::{Error, Result};
use zether_pool::poseidon::tag;
use zether_pool::tree::words::{self, Refused, Run};

/// A 32-byte big-endian field word.
pub type Word = [u8; 32];
/// The trees' depth (ZAP-0007).
pub const DEPTH: usize = 32;
/// A page's most words: the contract's page bound (`poolLeaves`, `poolDeposits`: n ≤ 100, ZAP-0066).
pub const PAGE_MAX: usize = 100;
/// A run's most pages, and an ASP list's most entries (`RUN_MAX_PAGES · PAGE_MAX`; the overview's RR-7): a list past
/// it is `Argument` before any word is read.
// ponytail: one fixed bound for every tree call; the per-command bounds against the reader's cap are Task 24's.
pub const RUN_MAX_PAGES: usize = 100;

/// A tree's leaf count and frontier, as the contract keeps them; a run's start and its result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeState {
    pub next: u64,
    pub frontier: [Word; DEPTH],
}

impl TreeState {
    /// The empty tree.
    pub fn empty() -> TreeState {
        TreeState {
            next: 0,
            frontier: [[0; 32]; DEPTH],
        }
    }
}

/// A path being followed: the leaf's index, its node once a run read it (the leaf word, or the association leaf) and its
/// siblings found so far, from the leaf up (`None`: not yet found).
#[derive(Clone, PartialEq, Eq)]
pub struct PathFollow {
    pub index: u32,
    pub leaf: Option<Word>,
    pub siblings: [Option<Word>; DEPTH],
}

name_alone!(PathFollow);

impl PathFollow {
    /// A path not followed yet.
    pub fn new(index: u32) -> PathFollow {
        PathFollow {
            index,
            leaf: None,
            siblings: [None; DEPTH],
        }
    }
}

/// A run's result: the state for the next run, the root over every leaf so far, and the followed path, which folds to
/// that root (a carried leaf or sibling does not enter the root, so the run checks it: `Argument`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRun {
    pub state: TreeState,
    pub root: Word,
    pub follow: Option<PathFollow>,
}

impl TreeRun {
    /// The followed leaf's 32 siblings in the tree so far (an empty subtree's node where none was found), or `None`
    /// while the run has not reached the leaf.
    pub fn path(&self) -> Option<[Word; DEPTH]> {
        let f = self.follow.as_ref()?;
        if u64::from(f.index) >= self.state.next {
            return None;
        }
        let z = words::empty_nodes();
        Some(core::array::from_fn(|h| f.siblings[h].unwrap_or(z[h])))
    }
}

/// One `poolDeposits` position, as the association tree reads it (ZAP-0012): its label and whether its record says
/// `excluded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositPosition {
    pub label: Word,
    pub excluded: bool,
}

/// One entry of an ASP's published list (ZAP-0026): the position it chose and the label there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AspEntry {
    pub position: u32,
    pub label: Word,
}

/// A label's place in an ASP list's tree.
#[derive(Clone, PartialEq, Eq)]
pub struct AspPath {
    pub position: u32,
    pub siblings: [Word; DEPTH],
}

name_alone!(AspPath);

fn refused(_: Refused) -> Error {
    Error::Argument
}

fn start(from: &TreeState, follow: Option<&PathFollow>) -> Result<Run> {
    let mut run = Run::resume(from.next, &from.frontier).map_err(refused)?;
    if let Some(f) = follow {
        run.follow(f.index, f.leaf.as_ref(), &f.siblings)
            .map_err(refused)?;
    }
    Ok(run)
}

fn finish(run: Run) -> Result<TreeRun> {
    run.path().map_err(refused)?;
    let (next, frontier) = run.state();
    Ok(TreeRun {
        state: TreeState { next, frontier },
        root: run.root(),
        follow: run.followed().map(|(index, leaf, siblings)| PathFollow {
            index,
            leaf,
            siblings,
        }),
    })
}

/// The note tree (ZAP-0007) over a run of `poolLeaves` pages appended to `from`: each page a run of 32-byte words,
/// at most [`PAGE_MAX`] of them, at most [`RUN_MAX_PAGES`] pages; with `follow`, that leaf's path. `Argument`: a page
/// whose length is not a whole number of words or is past its bound, a run past its bound (both before any word is
/// read), a word `>= r`, a leaf past `2^32 − 1`, a path whose leaf or siblings behind the run were not given or do not
/// fold to the run's root.
pub fn note_tree(
    from: &TreeState,
    pages: &[&[u8]],
    follow: Option<&PathFollow>,
) -> Result<TreeRun> {
    if pages.len() > RUN_MAX_PAGES
        || pages
            .iter()
            .any(|p| p.len() % 32 != 0 || p.len() / 32 > PAGE_MAX)
    {
        return Err(Error::Argument);
    }
    let mut run = start(from, follow)?;
    for w in pages.iter().flat_map(|p| p.as_chunks::<32>().0) {
        run.push(w).map_err(refused)?;
    }
    finish(run)
}

/// The association tree (ZAP-0012, `CHAIN_DERIVED`) over a run of `poolDeposits` pages appended to `from`:
/// `hash2(ASSOC, label, 0)` per position, 0 where `excluded`; with `follow`, that label's path, which is also an
/// exclusion's `siblings` (ZAP-0025). Bounds and refusals as [`note_tree`]'s.
pub fn association_tree(
    from: &TreeState,
    pages: &[&[DepositPosition]],
    follow: Option<&PathFollow>,
) -> Result<TreeRun> {
    if pages.len() > RUN_MAX_PAGES || pages.iter().any(|p| p.len() > PAGE_MAX) {
        return Err(Error::Argument);
    }
    let mut run = start(from, follow)?;
    for d in pages.iter().flat_map(|p| p.iter()) {
        run.push_label(&d.label, d.excluded).map_err(refused)?;
    }
    finish(run)
}

/// An ASP list's root (ZAP-0026), and with `label` that label's position and 32 siblings in it (`None` when the list
/// does not name it; the first entry in list order when it names it twice): the ASP chooses the positions, so deposit
/// order gives no path. `Argument`: more than `RUN_MAX_PAGES · PAGE_MAX` entries (before any word is read), a position
/// named twice, a word `>= r`.
pub fn asp_tree(list: &[AspEntry], label: Option<&Word>) -> Result<(Word, Option<AspPath>)> {
    if list.len() > RUN_MAX_PAGES * PAGE_MAX {
        return Err(Error::Argument);
    }
    let entries: Vec<(u32, Word)> = list.iter().map(|e| (e.position, e.label)).collect();
    let (root, at) = words::asp_tree(&entries, label).map_err(refused)?;
    Ok((
        root,
        at.map(|(position, siblings)| AspPath { position, siblings }),
    ))
}

/// A label's association leaf, `hash2(ASSOC, label, 0)` (ZAP-0012; an ASP's list uses the same form, ZAP-0026).
/// `Argument` for a word `>= r`.
pub fn association_leaf(label: &Word) -> Result<Word> {
    words::association_leaf(label).map_err(refused)
}

/// The leaf of the note worth `v` under `label` whose right pair is `right`, `hash2(LEAF, hash2(PAIR, v, label), right)`
/// (ZAP-0012, ZAP-0033): public words alone. `Argument` for a word `>= r`.
pub fn note_leaf(label: &Word, v: u64, right: &Word) -> Result<Word> {
    let mut value = [0u8; 32];
    value[24..].copy_from_slice(&v.to_be_bytes());
    let left = words::hash2_word(tag::PAIR, &value, label).map_err(refused)?;
    words::hash2_word(tag::LEAF, &left, right).map_err(refused)
}

/// The root a path folds to: `leaf` at `index` under its 32 siblings from the leaf up. `Argument` for a word `>= r`.
pub fn path_root(leaf: &Word, index: u32, siblings: &[Word; DEPTH]) -> Result<Word> {
    words::path_root(leaf, index, siblings).map_err(refused)
}
