// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The public tree calls of the PQZ pool (ua-rs spec PQP-0115, controller call 68; contract spec PQP-0007, PQP-0009,
//! PQP-0037, PQP-0038), per set and `hashMatrix` ([`Trees`]), from public words only, with no handle: the leaf tree, the
//! association tree under either `poolAssocStep()`, an ASP's list, a leaf's path and the exclusion's path. Depth 32, empty
//! leaf `0^8`, node `C(l, r)` (`pqz_ffi::pool::hash`); an association leaf is `H_5(label)`, a deposit's label
//! `H_6(depositNo)`, both under `π` (PQP-0006).
//!
//! **Runs.** Each call takes a bounded run and the public carry of the run before it, and answers the next carry. An
//! ordered tree's carry is [`TreeState`]: the count and the token's *current* frontier nodes, those at the count's set
//! bits, as op 13's `APPEND` takes them (no stale entry is ever an input). Where `poolAssocStep()` is 2 leaves land
//! behind any cursor, so the carry is the stored nodes a run's paths need (PQP-0009's `nodeAt`: a node not given is
//! the empty subtree's). **What is checked:** a wrong page, list, count, frontier or node a run reads gives another root,
//! which the caller refuses with [`root_known`] against the token's roots; a followed leaf's own carry does not enter the
//! root, so a run answers a path only when it folds to the root beside it, else `Argument`. **The ASP call is sparse:**
//! a gap between two positions is filled by the empty subtrees that cover it: at most 64 joins a record, and no memory
//! beside the list and the frontier, whatever the positions. A length past its bound, a word `>= q`, an index past
//! `2^32 − 1` and a malformed carry are `Argument`. Zether ≠ PQZ. UNAUDITED.
use super::Elem;
use crate::wallet::{Error, Result};
use pqz_ffi::pool::hash::{self as h, PoolMatrix, PoolSet};
use std::collections::{BTreeMap, BTreeSet};

/// The trees' depth (PQP-0007).
pub const TREE_DEPTH: usize = 32;
/// A page's most records: the token's page bound (`poolLeaves`, `poolDeposits`, `poolCompletions`: `count <= 100`).
pub const PAGE_MAX: usize = 100;
/// A run's most pages; an ASP run's most records are `RUN_PAGES_MAX · PAGE_MAX`.
pub const RUN_PAGES_MAX: usize = 100;
/// A stored-node run's most writes: one page of deposits and one of completions.
const WRITES_MAX: usize = 2 * PAGE_MAX;
/// The most stored nodes a run takes: 33 a write.
pub const STORED_MAX: usize = (TREE_DEPTH + 1) * WRITES_MAX;

const LEAVES: u64 = 1 << TREE_DEPTH;
const EMPTY: Elem = [0; 8];
/// PQP-0011's tags: the association leaf `H_5(label)`, the label `H_6(depositNo)`.
const TAG_ASSOC: u64 = 5;
const TAG_LABEL: u64 = 6;

/// An ordered tree's leaf count and current frontier: the node at each set bit of `next`, lowest level first (`APPEND`'s
/// order). A full tree (`next = 2^32`) holds one node, its root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeState {
    pub next: u64,
    pub frontier: Vec<Elem>,
}

impl TreeState {
    /// The empty tree.
    pub fn empty() -> TreeState {
        TreeState {
            next: 0,
            frontier: vec![],
        }
    }
}

/// A leaf followed through an ordered tree's runs: the leaf once a run passed its index (`0^8` where nothing was written
/// there), and its complete siblings found so far, from the leaf up.
#[derive(Clone, PartialEq, Eq)]
pub struct TreeFollow {
    pub index: u32,
    pub leaf: Option<Elem>,
    pub siblings: [Option<Elem>; TREE_DEPTH],
}

name_alone!(TreeFollow);

impl TreeFollow {
    /// A leaf not reached yet: the first run given it starts at or below its index.
    pub fn new(index: u32) -> TreeFollow {
        TreeFollow {
            index,
            leaf: None,
            siblings: [None; TREE_DEPTH],
        }
    }
}

/// A leaf and its 32 siblings, from the leaf up.
#[derive(Clone, PartialEq, Eq)]
pub struct TreePath {
    pub index: u32,
    pub leaf: Elem,
    pub siblings: [Elem; TREE_DEPTH],
}

name_alone!(TreePath);

/// A run's result: the carry, the root over every leaf so far, and for a followed leaf its carry (over stored nodes the
/// request as given: the nodes carry the path) and its path in the tree so far (`None` while no leaf is written at its
/// index; over stored nodes also when the caller left the written leaf out of the nodes given, which reads the same). A
/// path answered folds to `root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRun<S = TreeState> {
    pub state: S,
    pub root: Elem,
    pub follow: Option<TreeFollow>,
    pub path: Option<TreePath>,
}

/// The token's `poolAssocStep()`: the association leaf is inserted at step 1 (in `depositNo` order), or written at its
/// `depositNo` when step 2 lands; a public deposit's leaf lands with the deposit under both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssocStep {
    One,
    Two,
}

impl AssocStep {
    /// The view's word; `Argument` for any other (0: the token is not `CHAIN_DERIVED`).
    pub fn from_word(w: u8) -> Result<AssocStep> {
        match w {
            1 => Ok(AssocStep::One),
            2 => Ok(AssocStep::Two),
            _ => Err(Error::Argument),
        }
    }
}

/// A `poolDeposits` record as the association tree reads it, its `depositNo` its position in the pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssocDeposit {
    /// `source` 2: a public deposit
    pub public: bool,
    pub excluded: bool,
}

/// A `poolCompletions` entry with its record's `excluded` flag, reread at the run's block (an exclusion moves it behind
/// the cursor).
///
/// A deposit excluded after the run that wrote its leaf is not in any later page or log entry. Where the step is 1 the
/// caller runs the `poolDeposits` pages again from 0 with the flags as they now are (the token replaces the leaf by `0^8`
/// and repairs its frontier: the carries and follows from before are stale). Where 2 it writes `0^8` at the `depositNo`
/// with [`Trees::write_leaves`] and keeps the nodes answered; a deposit still pending has no leaf and needs no write, its
/// completion then carries `excluded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssocCompletion {
    pub deposit_no: u32,
    pub excluded: bool,
}

/// A written node of the association tree: `level` 0 (a leaf) to 32 (the root), `index` in its level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredNode {
    pub level: u8,
    pub index: u32,
    pub node: Elem,
}

/// The association tree's carry, by the token's step. `Stored`: the count of deposits read, and the nodes. A run is given
/// the written nodes among its writes' siblings (`(i, (depositNo >> i) ^ 1)`, `i < 32`; the followed leaf and its
/// siblings too) and the root, and answers the nodes it wrote: the caller keeps them over its own. A node not given, or
/// given as `0^8`, is the empty subtree's (`nodeAt`). No nodes at all say that nothing was written yet; nodes without the
/// written root are `Argument`. A sibling left out gives another root, or no path (`Argument`) where only the followed leaf
/// reads it; the followed leaf left out reads as a pending deposit's: [`TreeRun::path`] is `None`, with no error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssocState {
    Frontier(TreeState),
    Stored { next: u64, nodes: Vec<StoredNode> },
}

impl AssocState {
    /// The empty tree of a token's step.
    pub fn start(step: AssocStep) -> AssocState {
        match step {
            AssocStep::One => AssocState::Frontier(TreeState::empty()),
            AssocStep::Two => AssocState::Stored {
                next: 0,
                nodes: vec![],
            },
        }
    }
}

/// One record of an ASP's published list (PQP-0038): the position it chose and the label there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AspRecord {
    pub position: u32,
    pub label: Elem,
}

/// `Argument` unless `root` is one of the token's `known` roots (`poolRoots()`, `poolAspRoots()`): the check every rebuilt
/// tree or list passes before its paths are used. `known` is the ring as the token holds it now: its live entries, as many
/// as it has written; once the ring has wrapped and restarted, a root it overwrote is no longer known (Codex P2-8).
pub fn root_known(root: &Elem, known: &[Elem]) -> Result<()> {
    known.contains(root).then_some(()).ok_or(Error::Argument)
}

#[cfg(feature = "vectors")]
thread_local! {
    static BUDGET: core::cell::Cell<usize> = const { core::cell::Cell::new(usize::MAX) };
}

/// Test-only (feature `vectors`): `f` with at most `max` pool hashes of this module on this thread; one more panics.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_tree_budget<R>(max: usize, f: impl FnOnce() -> R) -> R {
    BUDGET.with(|b| b.set(max));
    let r = f();
    BUDGET.with(|b| b.set(usize::MAX));
    r
}

fn count_hash() {
    #[cfg(feature = "vectors")]
    BUDGET.with(|b| {
        let left = b.get().checked_sub(1);
        b.set(left.expect("the tree call is over its hash budget"));
    });
}

/// `π` (PQP-0006): six words below `q` of `keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid ‖ token ‖ be64(ctr))`, `ctr` from 0,
/// each `u64be` masked to `q`'s bits and kept when `< q`.
pub(super) fn pool_dom(q: u64, chain_uid: &[u8; 32], token: &[u8; 20]) -> [u64; 6] {
    let mut words = expand(q, [&b"SCAAS-POOL-DOM-V0"[..], chain_uid, token].concat());
    core::array::from_fn(|_| words.next().expect("an endless stream"))
}

/// The sink's key `pk_pool` of the build's set on the chain `chain_uid` (PQP-0005), as a statement holds it (`u64be`
/// coefficients): `expand` from the public seed `keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid,
/// keccak256(bytes(<set>))))`. Nobody knows a secret for it.
pub(super) fn sink_key(set: PoolSet, chain_uid: &[u8; 32]) -> Result<Vec<u8>> {
    let hex = |b: &[u8]| crate::wallet::to_hex(b).into();
    let seed = crate::keccak256(&crate::wallet::entries::abi_encode(
        &["string", "bytes32", "bytes32"],
        &[
            &"SCAAS-PQZ-POOL-SINK-V1".into(),
            &hex(chain_uid),
            &hex(&crate::keccak256(set.name().as_bytes())),
        ],
    )?);
    Ok(expand(super::derive::q_of(set), seed.to_vec())
        .take(pqz_ffi::stmt::PK_BYTES / 8)
        .flat_map(u64::to_be_bytes)
        .collect())
}

/// [`sink_key`] of the build's set, for the auditor's sink read (`pqz3k`).
pub(crate) fn sink_key_of(chain_uid: &[u8; 32]) -> Result<Vec<u8>> {
    sink_key(super::wire::pool_set()?, chain_uid)
}

/// The endless words below `q` of `keccak256(seed ‖ be64(ctr))`, `ctr` from 0, each `u64be` masked to `q`'s bits and kept
/// when `< q`.
fn expand(q: u64, seed: Vec<u8>) -> impl Iterator<Item = u64> {
    let mask = u64::MAX >> (q - 1).leading_zeros();
    (0u64..).flat_map(move |ctr| {
        let d = crate::keccak(&[&seed, &ctr.to_be_bytes()]);
        let w: [u64; 4] = core::array::from_fn(|i| {
            u64::from_be_bytes(core::array::from_fn(|k| d[8 * i + k])) & mask
        });
        w.into_iter().filter(move |w| *w < q)
    })
}

/// The tree calls of one hash instance and pool: the set, `hashMatrix`, the pool's `π` and the empty subtrees.
pub struct Trees {
    set: PoolSet,
    matrix: PoolMatrix,
    q: u64,
    dom: [u64; 6],
    /// `z_0 … z_32`
    zeros: [Elem; TREE_DEPTH + 1],
}

impl Trees {
    /// The calls for the token at `token` on the chain `chain_uid`, of `set` and the matrix of its `hashMatrix`.
    pub fn new(set: PoolSet, matrix: PoolMatrix, chain_uid: &[u8; 32], token: &[u8; 20]) -> Trees {
        let q = super::derive::q_of(set);
        let mut t = Trees {
            set,
            matrix,
            q,
            dom: pool_dom(q, chain_uid, token),
            zeros: [EMPTY; TREE_DEPTH + 1],
        };
        for i in 0..TREE_DEPTH {
            t.zeros[i + 1] = t
                .node(&t.zeros[i], &t.zeros[i])
                .expect("an output word is < q");
        }
        t
    }

    /// `C(l, r)`; `Argument` for a word `>= q`.
    fn node(&self, l: &Elem, r: &Elem) -> Result<Elem> {
        count_hash();
        let mut out = EMPTY;
        h::compress(self.set, self.matrix, l, r, &mut out).map_err(|_| Error::Argument)?;
        Ok(out)
    }

    fn sponge(&self, tag: u64, m: &[u64]) -> Result<Elem> {
        count_hash();
        let mut out = EMPTY;
        h::sponge(self.set, self.matrix, tag, &self.dom, m, &mut out)
            .map_err(|_| Error::Argument)?;
        Ok(out)
    }

    fn canonical(&self, e: &Elem) -> Result<()> {
        let ok = e.iter().all(|w| *w < self.q);
        ok.then_some(()).ok_or(Error::Argument)
    }

    /// Deposit `deposit_no`'s label `H_6(depositNo)`.
    pub fn label(&self, deposit_no: u32) -> Elem {
        self.sponge(TAG_LABEL, &[deposit_no.into()])
            .expect("every set's q is above 2^32")
    }

    /// A label's association leaf `H_5(label)`; `Argument` for a word `>= q`.
    pub fn association_leaf(&self, label: &Elem) -> Result<Elem> {
        self.sponge(TAG_ASSOC, label)
    }

    /// The leaf tree over a run of `poolLeaves` pages appended to `from`, with `follow` that leaf's path.
    pub fn leaf_run(
        &self,
        from: &TreeState,
        pages: &[&[Elem]],
        follow: Option<&TreeFollow>,
    ) -> Result<TreeRun> {
        pages_bounded(pages, RUN_PAGES_MAX)?;
        let mut run = Run::resume(self, from, follow)?;
        for leaf in pages.iter().flat_map(|p| p.iter()) {
            run.put(0, *leaf)?;
        }
        run.finish()
    }

    /// The association tree over a run of `poolDeposits` pages appended to `from` and, where the step is 2, of completion
    /// log entries (at most one page of each there), with `follow` that deposit's path. Where the step is 1 every record's
    /// leaf is inserted in `depositNo` order (`0^8` where excluded) and the log is not read; where 2 the leaf is written at
    /// its `depositNo` for each public deposit of the pages and each completed one, an excluded record writing nothing.
    /// `Argument` for an entry at or past the count of deposits, one named twice, one naming a public deposit, or one whose
    /// flag is not its record's in these pages.
    pub fn association_run(
        &self,
        from: &AssocState,
        pages: &[&[AssocDeposit]],
        completions: &[AssocCompletion],
        follow: Option<&TreeFollow>,
    ) -> Result<TreeRun<AssocState>> {
        match from {
            AssocState::Frontier(s) => {
                pages_bounded(pages, RUN_PAGES_MAX)?;
                let mut run = Run::resume(self, s, follow)?;
                for d in pages.iter().flat_map(|p| p.iter()) {
                    let n = u32::try_from(run.next).map_err(|_| Error::Argument)?;
                    let leaf = if d.excluded {
                        EMPTY
                    } else {
                        self.association_leaf(&self.label(n))?
                    };
                    run.put(0, leaf)?;
                }
                let r = run.finish()?;
                Ok(TreeRun {
                    state: AssocState::Frontier(r.state),
                    root: r.root,
                    follow: r.follow,
                    path: r.path,
                })
            }
            AssocState::Stored { next, nodes } => {
                pages_bounded(pages, 1)?;
                if completions.len() > PAGE_MAX {
                    return Err(Error::Argument);
                }
                let page = pages.first().copied().unwrap_or(&[]);
                let end = next
                    .checked_add(page.len() as u64)
                    .filter(|e| *e <= LEAVES)
                    .ok_or(Error::Argument)?;
                let mut landed: Vec<u64> = (*next..)
                    .zip(page)
                    .filter(|(_, d)| d.public && !d.excluded)
                    .map(|(n, _)| n)
                    .collect();
                let mut seen = BTreeSet::new();
                for c in completions {
                    let n = u64::from(c.deposit_no);
                    let record = n.checked_sub(*next).and_then(|i| page.get(i as usize));
                    let differs = record.is_some_and(|d| d.public || d.excluded != c.excluded);
                    if n >= end || differs || !seen.insert(n) {
                        return Err(Error::Argument);
                    }
                    if !c.excluded {
                        landed.push(n);
                    }
                }
                let mut writes = Vec::with_capacity(landed.len());
                for n in landed {
                    let j = n as u32; // below `end <= 2^32`
                    writes.push((j, self.association_leaf(&self.label(j))?));
                }
                let mut store = self.store(nodes)?;
                let (root, nodes) = self.write(&mut store, &writes)?;
                let path = follow
                    .map(|f| self.stored_path(&store, f.index))
                    .filter(|p| p.leaf != EMPTY);
                let path = self.folding(path, &root)?;
                Ok(TreeRun {
                    state: AssocState::Stored { next: end, nodes },
                    root,
                    follow: follow.cloned(),
                    path,
                })
            }
        }
    }

    /// The token's stored-node writes (PQP-0007's `PATH` table) over the nodes given: each leaf at its index, its siblings
    /// by `nodeAt`, the 32 nodes above it; an exclusion writes `0^8`. Answers the root and every node written, by level and
    /// index. At most two pages of writes, each index once.
    pub fn write_leaves(
        &self,
        nodes: &[StoredNode],
        writes: &[(u32, Elem)],
    ) -> Result<(Elem, Vec<StoredNode>)> {
        let mut store = self.store(nodes)?;
        self.write(&mut store, writes)
    }

    /// `path` where it folds to `root`, else `Argument`: a followed leaf's carry is the caller's, and only this reads it.
    fn folding(&self, path: Option<TreePath>, root: &Elem) -> Result<Option<TreePath>> {
        match &path {
            Some(p) if self.path_root(p)? != *root => Err(Error::Argument),
            _ => Ok(path),
        }
    }

    /// The nodes given, each at a place of the tree, once, canonical; the written root among them unless none is written.
    fn store(&self, nodes: &[StoredNode]) -> Result<Store> {
        if nodes.len() > STORED_MAX {
            return Err(Error::Argument);
        }
        let mut store = Store::new();
        for n in nodes {
            self.canonical(&n.node)?;
            if usize::from(n.level) > TREE_DEPTH
                || u64::from(n.index) >= LEAVES >> n.level
                || store.insert((n.level, n.index), n.node).is_some()
            {
                return Err(Error::Argument);
            }
        }
        let rooted = match store.get(&(TREE_DEPTH as u8, 0)) {
            Some(root) => *root != EMPTY || store.values().all(|n| *n == EMPTY),
            None => store.is_empty(),
        };
        rooted.then_some(store).ok_or(Error::Argument)
    }

    /// `nodeAt(level, index)`: the stored node, or the empty subtree's where none is given or it is `0^8` (the token's
    /// unwritten slot).
    fn node_at(&self, store: &Store, level: u8, index: u32) -> Elem {
        let z = self.zeros[usize::from(level)];
        let node = store.get(&(level, index)).copied();
        node.filter(|n| *n != EMPTY).unwrap_or(z)
    }

    fn write(&self, store: &mut Store, writes: &[(u32, Elem)]) -> Result<(Elem, Vec<StoredNode>)> {
        let once: BTreeSet<u32> = writes.iter().take(WRITES_MAX + 1).map(|w| w.0).collect();
        if writes.len() > WRITES_MAX || once.len() != writes.len() {
            return Err(Error::Argument);
        }
        let mut wrote = BTreeSet::new();
        for (index, leaf) in writes {
            let (mut k, mut cur) = (*index, *leaf);
            for level in 0..=TREE_DEPTH as u8 {
                store.insert((level, k), cur);
                wrote.insert((level, k));
                if usize::from(level) < TREE_DEPTH {
                    let sibling = self.node_at(store, level, k ^ 1);
                    cur = self.join(k & 1 == 1, &cur, &sibling)?;
                    k >>= 1;
                }
            }
        }
        let nodes = wrote.into_iter().map(|(level, index)| StoredNode {
            level,
            index,
            node: store[&(level, index)],
        });
        Ok((self.node_at(store, TREE_DEPTH as u8, 0), nodes.collect()))
    }

    fn stored_path(&self, store: &Store, index: u32) -> TreePath {
        TreePath {
            index,
            leaf: self.node_at(store, 0, index),
            siblings: core::array::from_fn(|i| self.node_at(store, i as u8, (index >> i) ^ 1)),
        }
    }

    /// An ASP list's tree (PQP-0038) over a run of its records after `from`, with `follow` one position's path: `H_5(label)`
    /// at each record's position, every other position empty. A run's records come in any order. A list longer than one run
    /// is the caller's to sort: each run's positions are above every one of the runs before it, since a run leaves the
    /// positions it passed empty. A position below, or one named twice, within a run or across two, is `Argument`. Sparse: see
    /// the module's text.
    pub fn asp_run(
        &self,
        from: &TreeState,
        list: &[AspRecord],
        follow: Option<&TreeFollow>,
    ) -> Result<TreeRun> {
        if list.len() > RUN_PAGES_MAX * PAGE_MAX {
            return Err(Error::Argument);
        }
        let mut sorted: Vec<&AspRecord> = list.iter().collect();
        sorted.sort_unstable_by_key(|r| r.position);
        let mut run = Run::resume(self, from, follow)?;
        for r in sorted {
            let position = u64::from(r.position);
            if position < run.next {
                return Err(Error::Argument);
            }
            run.skip_to(position)?;
            run.put(0, self.association_leaf(&r.label)?)?;
        }
        run.finish()
    }

    /// `cur` joined with its sibling, `cur` the right child or the left.
    fn join(&self, right: bool, cur: &Elem, sibling: &Elem) -> Result<Elem> {
        if right {
            self.node(sibling, cur)
        } else {
            self.node(cur, sibling)
        }
    }

    /// The 32 nodes above a path's leaf, levels 1 to 32, the root last (op 13's `PATH`); `Argument` for a word `>= q`.
    pub fn path_nodes(&self, p: &TreePath) -> Result<[Elem; TREE_DEPTH]> {
        let (mut out, mut cur) = ([EMPTY; TREE_DEPTH], p.leaf);
        for (i, sibling) in p.siblings.iter().enumerate() {
            cur = self.join((p.index >> i) & 1 == 1, &cur, sibling)?;
            out[i] = cur;
        }
        Ok(out)
    }

    /// The root a path folds to.
    pub fn path_root(&self, p: &TreePath) -> Result<Elem> {
        Ok(self.path_nodes(p)?[TREE_DEPTH - 1])
    }

    /// The exclusion's `path` argument for deposit `deposit_no` (PQP-0037), in the form of the token's step: where 1 the 32
    /// siblings of `path`, which must take the record's own leaf to the current association `root`; where 2 empty, and no
    /// `path` is taken (the token reads its stored nodes). The other form is `Argument`.
    pub fn exclusion_path(
        &self,
        step: AssocStep,
        deposit_no: u32,
        root: &Elem,
        path: Option<&TreePath>,
    ) -> Result<Vec<Elem>> {
        match (step, path) {
            (AssocStep::One, Some(p)) => {
                let ok = p.index == deposit_no
                    && p.leaf == self.association_leaf(&self.label(deposit_no))?
                    && self.path_root(p)? == *root;
                ok.then(|| p.siblings.to_vec()).ok_or(Error::Argument)
            }
            (AssocStep::Two, None) => Ok(vec![]),
            _ => Err(Error::Argument),
        }
    }
}

type Store = BTreeMap<(u8, u32), Elem>;

/// `Argument` for more than `max` pages or a page past [`PAGE_MAX`].
fn pages_bounded<T>(pages: &[&[T]], max: usize) -> Result<()> {
    let ok = pages.len() <= max && pages.iter().all(|p| p.len() <= PAGE_MAX);
    ok.then_some(()).ok_or(Error::Argument)
}

/// A run over an ordered tree: a binary counter of complete subtrees, so an insert joins only the subtrees it completes
/// and the root is folded once, at the end.
struct Run<'a> {
    t: &'a Trees,
    next: u64,
    /// the complete subtrees at the set bits of `next`, the highest level first
    nodes: Vec<Elem>,
    follow: Option<TreeFollow>,
}

impl<'a> Run<'a> {
    fn resume(t: &'a Trees, from: &TreeState, follow: Option<&TreeFollow>) -> Result<Run<'a>> {
        if from.next > LEAVES || from.frontier.len() != from.next.count_ones() as usize {
            return Err(Error::Argument);
        }
        from.frontier.iter().try_for_each(|n| t.canonical(n))?;
        let mut run = Run {
            t,
            next: from.next,
            nodes: from.frontier.iter().rev().copied().collect(),
            follow: None,
        };
        run.follow = follow.map(|f| run.resume_follow(f)).transpose()?;
        Ok(run)
    }

    /// The node at level `i` of the frontier, where bit `i` of the count is set.
    fn frontier(&self, i: usize) -> Option<Elem> {
        let below = (self.next & ((1 << i) - 1)).count_ones() as usize;
        ((self.next >> i) & 1 == 1).then(|| self.nodes[self.nodes.len() - 1 - below])
    }

    /// A followed leaf's carry checked against the count: the leaf given exactly when the runs passed its index, and each
    /// sibling whose subtree is complete given or in the frontier, no other.
    fn resume_follow(&self, f: &TreeFollow) -> Result<TreeFollow> {
        let index = u64::from(f.index);
        if f.leaf.is_some() != (index < self.next) {
            return Err(Error::Argument);
        }
        let mut f = f.clone();
        if f.leaf == Some(EMPTY) {
            return Ok(f); // nothing written there: no path, nothing to follow
        }
        f.leaf.iter().try_for_each(|l| self.t.canonical(l))?;
        for (i, s) in f.siblings.iter_mut().enumerate() {
            let at = (index >> i) ^ 1;
            let complete = (at + 1) << i <= self.next;
            if s.is_none() && complete && (self.next >> i) == at + 1 {
                *s = self.frontier(i);
            }
            if s.is_some() != complete {
                return Err(Error::Argument);
            }
            s.iter().try_for_each(|w| self.t.canonical(w))?;
        }
        Ok(f)
    }

    /// Append a complete subtree of height `level` (a leaf: 0) at the count, a multiple of its size, and join what it
    /// completes; `Argument` past the last leaf.
    fn put(&mut self, level: usize, node: Elem) -> Result<()> {
        let end = self.next + (1 << level);
        if end > LEAVES {
            return Err(Error::Argument);
        }
        let (mut i, mut k, mut cur) = (level, self.next >> level, node);
        loop {
            if let Some(f) = &mut self.follow {
                let index = u64::from(f.index);
                if i == 0 && k == index {
                    f.leaf = Some(cur);
                } else if i < TREE_DEPTH && k == (index >> i) ^ 1 {
                    f.siblings[i] = Some(cur);
                }
            }
            if k & 1 == 0 {
                break;
            }
            let left = self.nodes.pop().expect("a subtree at each set bit");
            cur = self.t.node(&left, &cur)?;
            (i, k) = (i + 1, k >> 1);
        }
        self.nodes.push(cur);
        self.next = end;
        Ok(())
    }

    /// Leave every position from the count up to `position` empty, by the largest empty subtrees that fit.
    fn skip_to(&mut self, position: u64) -> Result<()> {
        while self.next < position {
            let level = (self.next.trailing_zeros()).min((position - self.next).ilog2()) as usize;
            if let Some(f) = &mut self.follow {
                if (self.next..self.next + (1 << level)).contains(&f.index.into()) {
                    f.leaf = Some(EMPTY);
                }
            }
            self.put(level, self.t.zeros[level])?;
        }
        Ok(())
    }

    /// The root (the subtree that holds the next index joined up to level 32), the carry and the followed path.
    fn finish(self) -> Result<TreeRun> {
        let z = &self.t.zeros;
        // `open[i]`: the node at level `i` that holds the next index, its leaves from there on empty
        let mut open = [EMPTY; TREE_DEPTH + 1];
        if self.next == LEAVES {
            open[TREE_DEPTH] = self.nodes[0];
        } else {
            for i in 0..TREE_DEPTH {
                open[i + 1] = match self.frontier(i) {
                    Some(left) => self.t.node(&left, &open[i])?,
                    None if open[i] == z[i] => z[i + 1],
                    None => self.t.node(&open[i], &z[i])?,
                };
            }
        }
        let root = open[TREE_DEPTH];
        let path = self.follow.as_ref().and_then(|f| {
            let leaf = f.leaf.filter(|l| *l != EMPTY)?;
            let index = u64::from(f.index);
            Some(TreePath {
                index: f.index,
                leaf,
                siblings: core::array::from_fn(|i| match f.siblings[i] {
                    Some(s) => s,
                    None if (index >> i) ^ 1 == self.next >> i => open[i],
                    None => z[i],
                }),
            })
        });
        let path = self.t.folding(path, &root)?;
        Ok(TreeRun {
            state: TreeState {
                next: self.next,
                frontier: self.nodes.into_iter().rev().collect(),
            },
            root,
            follow: self.follow,
            path,
        })
    }
}
