// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 10 (ua-rs spec PQP-0115 "The public tree calls"; contract spec PQP-0007, PQP-0037, PQP-0038): the tree
//! calls from public words against pqz-core's hash rows (`pqz-pool/<set>/hash-<matrix>.json`), op 13's rows and scenarios
//! (`merkle-op.json`, the build's set) and clientkeys' association and ASP rows (`trees.json`, stage `trees`). The set
//! and `hashMatrix` are inputs of the calls, so the small files are read for every pool set. The work bound of the ASP
//! calls (hashes counted) needs feature `vectors`; the memory bound holds in both. UNAUDITED.
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use scaas_ua::facade::pqz_pool::tree::{
    root_known, AspRecord, AssocCompletion, AssocDeposit, AssocState, AssocStep, StoredNode,
    TreeFollow, TreePath, TreeState, Trees, PAGE_MAX, RUN_PAGES_MAX, STORED_MAX, TREE_DEPTH,
};
use scaas_ua::facade::pqz_pool::Elem;
use scaas_ua::wallet::Error;
use serde_json::Value;
use std::collections::BTreeMap;

const ZERO: Elem = [0; 8];
const CHAIN: [u8; 32] = [0x76; 32];
const TOKEN: [u8; 20] = [0x22; 20];

fn load(set: PoolSet, f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/pqz-pool/{}/{f}",
        env!("CARGO_MANIFEST_DIR"),
        set.name()
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn list(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}
fn elem(v: &Value) -> Elem {
    let w: Vec<u64> = list(v).iter().map(num).collect();
    w.try_into().unwrap()
}
fn elems(v: &Value) -> Vec<Elem> {
    list(v).iter().map(elem).collect()
}
/// the digests of a hex string's bytes
fn digests(b: &[u8]) -> Vec<Elem> {
    assert_eq!(b.len() % 64, 0);
    b.chunks(64)
        .map(|d| {
            core::array::from_fn(|i| u64::from_be_bytes(d[8 * i..8 * i + 8].try_into().unwrap()))
        })
        .collect()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn matrix(v: &Value) -> PoolMatrix {
    match v.as_str().unwrap() {
        "mds" => PoolMatrix::Mds,
        "p2" => PoolMatrix::P2,
        m => panic!("{m}"),
    }
}
fn trees(set: PoolSet, m: PoolMatrix) -> Trees {
    Trees::new(set, m, &CHAIN, &TOKEN)
}
/// the pool set whose large files are read: the build's (the default one's in a build without a pool)
fn own() -> PoolSet {
    PoolSet::from_name(pqz_ffi::stmt::SET).unwrap_or(PoolSet::N2304Kmax4096)
}
/// every hash instance: its calls and its hash rows
fn instances() -> Vec<(Trees, Value, String)> {
    let mut out = vec![];
    for set in PoolSet::ALL {
        for (m, n) in [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")] {
            let v = load(set, &format!("hash-{n}.json"));
            out.push((trees(set, m), v, format!("{} {n}", set.name())));
        }
    }
    out
}
fn follow(i: u32) -> TreeFollow {
    TreeFollow::new(i)
}

/// one op 13 row
struct Op {
    matrix: PoolMatrix,
    name: String,
    class: String,
    path: bool,
    index: u32,
    digests: Vec<Elem>,
    out: Vec<Elem>,
}
/// a refused row: its name, matrix and input
type Refused = (String, PoolMatrix, Vec<u8>);
fn op_rows() -> (Vec<Op>, Vec<Refused>, Value) {
    let v = load(own(), "merkle-op.json");
    let (mut rows, mut refused) = (vec![], vec![]);
    for r in list(&v["rows"]) {
        let (b, m) = (bytes(&r["input"]), matrix(&r["matrix"]));
        let name = r["name"].as_str().unwrap().to_string();
        if r["class"] == "refusal" {
            refused.push((name, m, b));
            continue;
        }
        rows.push(Op {
            matrix: m,
            name,
            class: r["class"].as_str().unwrap().into(),
            path: b[2] == 1,
            index: u32::from_be_bytes(b[28..32].try_into().unwrap()),
            digests: digests(&b[32..]),
            out: digests(&bytes(&r["output"])),
        });
    }
    (rows, refused, v["scenarios"].clone())
}
impl Op {
    fn state(&self) -> TreeState {
        TreeState {
            next: self.index.into(),
            frontier: self.digests[1..].to_vec(),
        }
    }
    fn tree_path(&self) -> TreePath {
        TreePath {
            index: self.index,
            leaf: self.digests[0],
            siblings: self.digests[1..].to_vec().try_into().unwrap(),
        }
    }
}

#[test]
fn roots_after_0_to_5_inserts() {
    for (t, v, at) in instances() {
        let (leaves, roots) = (elems(&v["tree"]["leaves"]), elems(&v["tree"]["roots"]));
        assert_eq!((leaves.len(), roots.len()), (5, 6));
        let mut state = TreeState::empty();
        for (k, want) in roots.iter().enumerate() {
            let whole = t
                .leaf_run(&TreeState::empty(), &[&leaves[..k]], None)
                .unwrap();
            assert_eq!(whole.root, *want, "{at}: {k} inserts");
            if k > 0 {
                let one = t.leaf_run(&state, &[&leaves[k - 1..k]], None).unwrap();
                assert_eq!(one, whole, "{at}: insert {k} resumed");
                state = one.state;
            }
        }
    }
}

#[test]
fn empty_root() {
    for (t, v, at) in instances() {
        let want = elem(&v["tree"]["emptyRoot"]);
        let e = TreeState::empty();
        assert_eq!(t.leaf_run(&e, &[], None).unwrap().root, want, "{at}");
        assert_eq!(
            t.asp_run(&e, &[], None).unwrap().root,
            want,
            "{at}: an empty list"
        );
        for w in [1, 2] {
            let s = AssocState::start(AssocStep::from_word(w).unwrap());
            let r = t.association_run(&s, &[], &[], None).unwrap();
            assert_eq!(r.root, want, "{at}: no deposit, step {w}");
        }
    }
}

/// `2^32 − 1` is the last leaf (its row, over a full frontier); an insert at `2^32` is refused, in every tree.
#[test]
fn index_bounds() {
    let last = 1u64 << 32;
    for (t, v, at) in instances() {
        let l = &v["index"]["last"];
        assert_eq!(
            (num(&l["idx"]), num(&v["index"]["firstInvalid"]["idx"])),
            (last - 1, last)
        );
        let s = TreeState {
            next: last - 1,
            frontier: elems(&l["frontier"]),
        };
        let leaf = elem(&l["leaf"]);
        let full = t.leaf_run(&s, &[&[leaf]], None).unwrap();
        assert_eq!(
            (full.root, full.state.next),
            (elem(&l["root"]), last),
            "{at}: the last index"
        );
        let again = t.leaf_run(&full.state, &[], None).unwrap();
        assert_eq!(
            again.root, full.root,
            "{at}: a full tree resumed with no leaf"
        );
        assert_eq!(
            t.leaf_run(&full.state, &[&[leaf]], None),
            Err(Error::Argument),
            "{at}: the first invalid index accepted"
        );
        assert_eq!(
            t.leaf_run(&s, &[&[leaf, leaf]], None),
            Err(Error::Argument),
            "{at}: one run"
        );
    }
    let t = trees(own(), PoolMatrix::P2);
    let past = TreeState {
        next: last + 1,
        frontier: vec![ZERO; 2],
    };
    assert_eq!(
        t.leaf_run(&past, &[], None),
        Err(Error::Argument),
        "a count past the tree"
    );
    let d = [AssocDeposit {
        public: true,
        excluded: false,
    }; 2];
    let front = AssocState::Frontier(TreeState {
        next: last - 1,
        frontier: vec![ZERO; 32],
    });
    let stored = AssocState::Stored {
        next: last - 1,
        nodes: vec![],
    };
    for s in [front, stored] {
        assert!(
            t.association_run(&s, &[&d[..1]], &[], None).is_ok(),
            "the last deposit"
        );
        assert_eq!(
            t.association_run(&s, &[&d[..]], &[], None),
            Err(Error::Argument),
            "depositNo 2^32"
        );
    }
    // a stored node's place: level 32 has one index, level 0 every one
    let root = StoredNode {
        level: 32,
        index: 0,
        node: [1; 8],
    };
    assert!(t.write_leaves(&[root], &[]).is_ok(), "level 32");
    for (level, ok, bad) in [(32, None, 1), (31, Some(1), 2), (0, Some(u32::MAX), 0)] {
        let n = |index| StoredNode {
            level,
            index,
            node: [1; 8],
        };
        if let Some(ok) = ok {
            assert!(t.write_leaves(&[root, n(ok)], &[]).is_ok(), "level {level}");
        }
        if level > 0 {
            assert_eq!(
                t.write_leaves(&[root, n(bad)], &[]),
                Err(Error::Argument),
                "level {level}"
            );
        }
    }
    let n = StoredNode {
        level: 33,
        index: 0,
        node: [1; 8],
    };
    assert_eq!(
        t.write_leaves(&[root, n], &[]),
        Err(Error::Argument),
        "level 33"
    );
}

/// The path of each sampled leaf of op 13's 1,000-leaf tree is the row's and folds to the tree's root; one digest
/// changed, or another index, does not; a path is followed across runs, and never from behind a subtree it lacks.
#[test]
fn membership_path_verifies_against_root() {
    let (rows, _, _) = op_rows();
    for m in PoolMatrix::BOTH {
        let t = trees(own(), m);
        let of = |c: &str| -> Vec<&Op> {
            rows.iter()
                .filter(|r| r.matrix == m && r.class == c)
                .collect()
        };
        let leaves: Vec<Elem> = of("append-seq").iter().map(|r| r.digests[0]).collect();
        let pages: Vec<&[Elem]> = leaves.chunks(PAGE_MAX).collect();
        let samples = of("path-sample");
        assert_eq!(samples.len(), 32);
        for r in samples {
            let run = t
                .leaf_run(&TreeState::empty(), &pages, Some(&follow(r.index)))
                .unwrap_or_else(|e| panic!("{}: the path verifies: {e:?}", r.name));
            let p = run.path.unwrap();
            assert_eq!(p, r.tree_path(), "{}", r.name);
            assert_eq!(
                t.path_root(&p).unwrap(),
                run.root,
                "{}: the path verifies",
                r.name
            );
        }
        let run = t
            .leaf_run(&TreeState::empty(), &pages, Some(&follow(653)))
            .unwrap();
        let p = run.path.unwrap();
        for h in [0, 9, 10, 31] {
            let mut bad = p.clone();
            bad.siblings[h][3] ^= 1;
            assert_ne!(t.path_root(&bad).unwrap(), run.root, "sibling {h} changed");
        }
        let other = TreePath {
            index: 652,
            ..p.clone()
        };
        assert_ne!(t.path_root(&other).unwrap(), run.root, "another index");
        // across runs of uneven pages, from a run that starts before the leaf's page
        let (mut state, mut f) = (TreeState::empty(), None);
        for c in leaves.chunks(77) {
            if state.next == 616 {
                f = Some(follow(653));
            }
            let r = t.leaf_run(&state, &[c], f.as_ref()).unwrap();
            assert_eq!(
                r.path.is_some(),
                state.next >= 616,
                "a path once the leaf is in the tree"
            );
            (state, f) = (r.state, r.follow);
        }
        let end = t.leaf_run(&state, &[], f.as_ref()).unwrap();
        assert_eq!(end.path, Some(p), "the path followed across runs");
        // a leaf behind the run without its siblings; a sibling given that the run cannot have
        let refused = |x: &TreeFollow| t.leaf_run(&state, &[], Some(x)) == Err(Error::Argument);
        assert!(
            refused(&follow(653)),
            "a leaf behind the run, nothing given"
        );
        let mut missing = f.clone().unwrap();
        missing.siblings[0] = None;
        assert!(refused(&missing), "a sibling behind the run missing");
        let mut early = f.clone().unwrap();
        early.siblings[31] = Some(ZERO);
        assert!(refused(&early), "a sibling not complete yet given");
        let mut bad = f.clone().unwrap();
        bad.siblings[0] = Some([u64::MAX; 8]);
        assert!(refused(&bad), "a sibling word >= q");
        let mut bad = f.unwrap();
        bad.leaf = Some([u64::MAX; 8]);
        assert!(refused(&bad), "a followed leaf word >= q");
        // refused though the missing sibling is an empty leaf, which a path could take from the empty subtrees
        let a = t
            .leaf_run(&TreeState::empty(), &[&[leaves[0], ZERO]], Some(&follow(0)))
            .unwrap();
        let mut f = a.follow.unwrap();
        assert_eq!(f.siblings[0], Some(ZERO));
        assert!(t.leaf_run(&a.state, &[], Some(&f)).is_ok(), "the control");
        f.siblings[0] = None;
        assert_eq!(
            t.leaf_run(&a.state, &[], Some(&f)),
            Err(Error::Argument),
            "an empty sibling behind the run missing"
        );
    }
}

/// A carried follow with one canonical word changed, in a sibling or in the leaf, answers no path beside the right root:
/// the run is refused, in each ordered tree; the follow as it was, and the run without it, are taken.
#[test]
fn changed_follow_refused() {
    let t = trees(own(), PoolMatrix::P2);
    let e = TreeState::empty();
    let at = |i: u64| -> Elem { core::array::from_fn(|k| 1 + 8 * i + k as u64) };
    let leaves: Vec<Elem> = (0..6).map(at).collect();
    let records: Vec<AspRecord> = [2, 3, 9]
        .map(|position| AspRecord {
            position,
            label: at(position.into()),
        })
        .to_vec();
    let d = [AssocDeposit {
        public: true,
        excluded: false,
    }; 6];
    let a = t.leaf_run(&e, &[&leaves[..5]], Some(&follow(2))).unwrap();
    let b = t.asp_run(&e, &records[..2], Some(&follow(2))).unwrap();
    let c = t
        .association_run(
            &AssocState::start(AssocStep::One),
            &[&d[..5]],
            &[],
            Some(&follow(2)),
        )
        .unwrap();
    type Next<'a> =
        Box<dyn Fn(Option<&TreeFollow>) -> Result<(Elem, Option<TreePath>), Error> + 'a>;
    let runs: [(&str, Option<TreeFollow>, Next); 3] = [
        (
            "the leaf tree",
            a.follow.clone(),
            Box::new(|f| {
                let r = t.leaf_run(&a.state, &[&leaves[5..]], f)?;
                Ok((r.root, r.path))
            }),
        ),
        (
            "an ASP list",
            b.follow.clone(),
            Box::new(|f| {
                let r = t.asp_run(&b.state, &records[2..], f)?;
                Ok((r.root, r.path))
            }),
        ),
        (
            "the association tree",
            c.follow.clone(),
            Box::new(|f| {
                let r = t.association_run(&c.state, &[&d[5..]], &[], f)?;
                Ok((r.root, r.path))
            }),
        ),
    ];
    for (name, f, next) in runs {
        let f = f.unwrap();
        let (root, path) = next(Some(&f)).unwrap();
        assert_eq!(t.path_root(&path.unwrap()), Ok(root), "{name}: the control");
        assert_eq!(next(None), Ok((root, None)), "{name}: the root alone");
        let mut bad = f.clone();
        bad.siblings[0].as_mut().unwrap()[3] ^= 1;
        assert_eq!(
            next(Some(&bad)),
            Err(Error::Argument),
            "{name}: a changed follow sibling accepted"
        );
        let mut bad = f;
        bad.leaf.as_mut().unwrap()[3] ^= 1;
        assert_eq!(
            next(Some(&bad)),
            Err(Error::Argument),
            "{name}: a changed follow leaf accepted"
        );
    }
}

fn deposits(v: &Value) -> Vec<AssocDeposit> {
    list(v)
        .iter()
        .map(|d| AssocDeposit {
            public: d["public"].as_bool().unwrap(),
            excluded: d["excluded"].as_bool().unwrap(),
        })
        .collect()
}
/// the completion log's entries with their record's flag as read
fn completions(log: &Value, d: &[AssocDeposit]) -> Vec<AssocCompletion> {
    list(log)
        .iter()
        .map(|n| {
            let n = num(n) as u32;
            AssocCompletion {
                deposit_no: n,
                excluded: d[n as usize].excluded,
            }
        })
        .collect()
}
fn row_path(p: &Value) -> TreePath {
    TreePath {
        index: num(&p["index"]) as u32,
        leaf: elem(&p["leaf"]),
        siblings: elems(&p["siblings"]).try_into().unwrap(),
    }
}
/// `trees.json`'s association rows of every pool set, each with its calls
fn association() -> Vec<(Trees, AssocStep, Value, String)> {
    let mut out = vec![];
    for set in PoolSet::ALL {
        let v = load(set, "trees.json");
        assert_eq!(
            (bytes(&v["chainUid"]), bytes(&v["token"])),
            (CHAIN.to_vec(), TOKEN.to_vec())
        );
        let rows = list(&v["association"]);
        assert_eq!(rows.len(), 4);
        for r in rows {
            let step = AssocStep::from_word(num(&r["step"]) as u8).unwrap();
            let at = format!("{} {} step {}", set.name(), r["matrix"], r["step"]);
            out.push((trees(set, matrix(&r["matrix"])), step, r.clone(), at));
        }
    }
    out
}

/// A caller's node store where `poolAssocStep()` is 2: the nodes a run needs (its writes' siblings and the root), the
/// changed ones kept.
#[derive(Default)]
struct Store(BTreeMap<(u8, u32), Elem>);
impl Store {
    fn nodes(&self, writes: &[u32]) -> Vec<StoredNode> {
        let mut keys: Vec<(u8, u32)> = vec![(32, 0)];
        for j in writes {
            keys.extend((0..32u8).map(|i| (i, (j >> i) ^ 1)));
        }
        keys.sort_unstable();
        keys.dedup();
        keys.iter()
            .filter_map(|k| {
                self.0.get(k).map(|n| StoredNode {
                    level: k.0,
                    index: k.1,
                    node: *n,
                })
            })
            .collect()
    }
    fn keep(&mut self, nodes: &[StoredNode]) {
        for n in nodes {
            self.0.insert((n.level, n.index), n.node);
        }
    }
}

/// The completion log's order is not `depositNo` order: each leaf at its own `depositNo` (the row), one completion per
/// run in log order as in one run, and any order of the log the same tree.
#[test]
fn association_root_after_out_of_order_completions() {
    for (t, step, r, at) in association() {
        if step != AssocStep::Two {
            continue;
        }
        let d = deposits(&r["deposits"]);
        let log = completions(&r["completions"], &d);
        assert!(
            log.windows(2).any(|w| w[0].deposit_no > w[1].deposit_no),
            "out of order"
        );
        let start = AssocState::start(step);
        let whole = t.association_run(&start, &[&d], &log, None).unwrap();
        assert_eq!(
            whole.root,
            elem(&r["root"]),
            "{at}: the root after the completions"
        );
        let mut back = log.clone();
        back.reverse();
        assert_eq!(
            t.association_run(&start, &[&d], &back, None).unwrap().root,
            whole.root,
            "{at}: reversed"
        );
        // the deposits first, then one completion a run, each given only the nodes its path needs
        let first = t.association_run(&start, &[&d], &[], None).unwrap();
        assert_ne!(
            first.root, whole.root,
            "{at}: pending deposits are not in the tree"
        );
        let mut store = Store::default();
        let mut root = first.root;
        let keep = |s: AssocState, store: &mut Store| match s {
            AssocState::Stored { next, nodes } => {
                store.keep(&nodes);
                next
            }
            s => panic!("{s:?}"),
        };
        let mut next = keep(first.state, &mut store);
        for c in &log {
            let s = AssocState::Stored {
                next,
                nodes: store.nodes(&[c.deposit_no]),
            };
            let run = t.association_run(&s, &[], &[*c], None).unwrap();
            root = run.root;
            next = keep(run.state, &mut store);
        }
        assert_eq!(
            (root, next),
            (whole.root, d.len() as u64),
            "{at}: one completion a run"
        );
        // what the log cannot say: a deposit twice, one past the count, a public one, a flag its page contradicts
        let run = |c: &[AssocCompletion]| t.association_run(&start, &[&d], c, None).map(|r| r.root);
        let c = |deposit_no, excluded| AssocCompletion {
            deposit_no,
            excluded,
        };
        assert!(run(&[c(7, false)]).is_ok(), "the control");
        for (bad, why) in [
            (vec![c(5, false), c(5, false)], "twice"),
            (vec![c(8, false)], "past the count"),
            (vec![c(1, false)], "a public deposit"),
            (vec![c(3, false)], "its record is excluded"),
        ] {
            assert_eq!(run(&bad), Err(Error::Argument), "{at}: {why}");
        }
    }
}

/// Where the step is 2: a run that completes deposit 8 is given every sibling its write reads, so its root is right, but
/// not the followed deposit 0's sibling: refused, never a path that does not fold to the root. The followed leaf itself
/// left out reads as a pending deposit's: no path.
#[test]
fn forgotten_followed_sibling_refused() {
    let t = trees(own(), PoolMatrix::P2);
    let deposit = |public| AssocDeposit {
        public,
        excluded: false,
    };
    let page: Vec<AssocDeposit> = (0..9).map(|n| deposit(n < 2)).collect();
    let first = t
        .association_run(&AssocState::start(AssocStep::Two), &[&page], &[], None)
        .unwrap();
    let AssocState::Stored { next, nodes } = first.state else {
        panic!("a stored carry")
    };
    let without = |places: &[(u8, u32)]| AssocState::Stored {
        next,
        nodes: nodes
            .iter()
            .filter(|n| !places.contains(&(n.level, n.index)))
            .copied()
            .collect(),
    };
    let log = [AssocCompletion {
        deposit_no: 8,
        excluded: false,
    }];
    let run = |s: &AssocState, f: Option<&TreeFollow>| {
        t.association_run(s, &[], &log, f).map(|r| (r.root, r.path))
    };
    let f = follow(0);
    let (root, path) = run(&without(&[]), Some(&f)).unwrap();
    assert_eq!(t.path_root(&path.unwrap()), Ok(root), "the control");
    let forgot = without(&[(0, 1)]);
    assert_eq!(run(&forgot, None), Ok((root, None)), "the root still right");
    assert_eq!(
        run(&forgot, Some(&f)),
        Err(Error::Argument),
        "a forgotten followed sibling accepted"
    );
    assert_eq!(
        run(&without(&[(0, 0)]), Some(&f)),
        Ok((root, None)),
        "a forgotten followed leaf"
    );
}

/// A storage slot read as it is, unwritten.
fn zero(level: u8, index: u32) -> StoredNode {
    StoredNode {
        level,
        index,
        node: ZERO,
    }
}

/// PQP-0009's `nodeAt` over the nodes given: a zero node reads as the empty subtree's, as an unwritten slot does.
#[test]
fn zero_node_reads_as_the_empty_subtree() {
    for m in PoolMatrix::BOTH {
        let t = trees(own(), m);
        let leaf: Elem = [7; 8];
        let (root, nodes) = t.write_leaves(&[], &[(5, leaf)]).unwrap();
        assert_eq!(t.write_leaves(&nodes, &[]).unwrap().0, root, "the control");
        // a slot of each level read as the raw storage gives it, beside the write that reads it
        let want = t.write_leaves(&nodes, &[(4, leaf)]).unwrap();
        for level in 1..32u8 {
            let mut raw = nodes.clone();
            raw.push(zero(level, (4 >> level) ^ 1));
            assert_eq!(
                t.write_leaves(&raw, &[(4, leaf)]).unwrap(),
                want,
                "level {level}: a zero node is the empty subtree"
            );
        }
    }
}

/// Nodes without the written root are refused: the answer would be the empty tree's root, which the token may know.
#[test]
fn stored_nodes_without_the_root_refused() {
    for m in PoolMatrix::BOTH {
        let t = trees(own(), m);
        let nodes = t.write_leaves(&[], &[(5, [7; 8])]).unwrap().1;
        assert!(t.write_leaves(&nodes, &[]).is_ok(), "the control");
        let rootless: Vec<StoredNode> = nodes.iter().filter(|n| n.level < 32).copied().collect();
        assert_eq!(
            t.write_leaves(&rootless, &[]),
            Err(Error::Argument),
            "nodes without the root accepted"
        );
        let s = AssocState::Stored {
            next: 6,
            nodes: rootless.clone(),
        };
        assert_eq!(
            t.association_run(&s, &[], &[], None),
            Err(Error::Argument),
            "a run's nodes without the root accepted"
        );
        let mut unwritten = rootless;
        unwritten.push(zero(32, 0));
        assert_eq!(
            t.write_leaves(&unwritten, &[]),
            Err(Error::Argument),
            "written nodes under an unwritten root accepted"
        );
        // an unwritten tree read slot by slot
        let empty = t.write_leaves(&[], &[]).unwrap().0;
        assert_eq!(
            t.write_leaves(&[zero(32, 0), zero(3, 1)], &[]).unwrap().0,
            empty
        );
    }
}

/// `poolAssocStep()` decides which leaves are in the tree: where 1 every deposit's, where 2 the public and the completed
/// ones', an excluded record writing nothing under either.
#[test]
fn association_root_per_assoc_step() {
    assert_eq!(AssocStep::from_word(0), Err(Error::Argument));
    assert_eq!(AssocStep::from_word(3), Err(Error::Argument));
    for (t, step, r, at) in association() {
        let d = deposits(&r["deposits"]);
        let log = completions(&r["completions"], &d);
        let run = |d: &[AssocDeposit], c: &[AssocCompletion]| {
            t.association_run(&AssocState::start(step), &[d], c, Some(&follow(4)))
                .unwrap()
        };
        let got = run(&d, &log);
        assert_eq!(got.root, elem(&r["root"]), "{at}: the association root");
        let p = got.path.unwrap();
        assert_eq!(p, row_path(&r["path"]), "{at}: the label's path");
        assert_eq!(p.leaf, t.association_leaf(&t.label(4)).unwrap());
        assert_eq!(t.path_root(&p).unwrap(), got.root);
        // 2 is hidden and pending, 3 hidden, completed and excluded
        let pending = t
            .association_run(&AssocState::start(step), &[&d], &log, Some(&follow(2)))
            .unwrap();
        assert_eq!(
            pending.path.is_some(),
            step == AssocStep::One,
            "{at}: a pending deposit's leaf"
        );
        let out = t
            .association_run(&AssocState::start(step), &[&d], &log, Some(&follow(3)))
            .unwrap();
        assert_eq!(
            out.path, None,
            "{at}: an excluded record has no membership path"
        );
        let mut admitted = d.clone();
        admitted[3].excluded = false;
        let log = completions(&r["completions"], &admitted);
        assert_ne!(
            run(&admitted, &log).root,
            got.root,
            "{at}: the control, not excluded"
        );
    }
}

/// The exclusion by its path (`0^8` under the leaf's siblings) gives the row's root and the tree recomputed with the
/// record excluded; so do the inserts after it, resumed, against one whole run.
#[test]
fn exclusion_path_then_inserts_equals_full_recompute() {
    for (t, step, r, at) in association() {
        let start = AssocState::start(step);
        let mut d = deposits(&r["deposits"]);
        let log = completions(&r["completions"], &d);
        let x = num(&r["exclusion"]["depositNo"]) as u32;
        let p = t
            .association_run(&start, &[&d], &log, Some(&follow(x)))
            .unwrap()
            .path
            .unwrap();
        let by_path = t.path_root(&TreePath { leaf: ZERO, ..p }).unwrap();
        assert_eq!(
            by_path,
            elem(&r["exclusion"]["root"]),
            "{at}: the exclusion's root"
        );
        d[x as usize].excluded = true;
        let mid = t.association_run(&start, &[&d], &log, None).unwrap();
        assert_eq!(mid.root, by_path, "{at}: the tree recomputed");
        if step == AssocStep::Two {
            // the same on the carry of a run before the exclusion
            d[x as usize].excluded = false;
            let run = t.association_run(&start, &[&d], &log, None).unwrap();
            d[x as usize].excluded = true;
            let AssocState::Stored { nodes, .. } = run.state else {
                panic!("{at}")
            };
            let (root, _) = t.write_leaves(&nodes, &[(x, ZERO)]).unwrap();
            assert_eq!(root, by_path, "{at}: the exclusion written");
        }
        // the inserts after it, on the carry (every changed node of a first run is its whole store)
        let more = deposits(&r["after"]["deposits"]);
        let all = [d, more.clone()].concat();
        let later = completions(&r["after"]["completions"], &all);
        let resumed = t
            .association_run(&mid.state, &[&more], &later, None)
            .unwrap();
        assert_eq!(
            resumed.root,
            elem(&r["after"]["root"]),
            "{at}: the inserts after it"
        );
        let whole = t
            .association_run(&start, &[&all], &[log, later].concat(), None)
            .unwrap();
        assert_eq!(whole.root, resumed.root, "{at}: the full recompute");
    }
}

/// The exclusion's path has its step's form: 32 siblings, checked against the current root, where 1; empty where 2.
#[test]
fn exclusion_path_form_per_step() {
    for (t, step, r, at) in association() {
        let (x, root) = (num(&r["exclusion"]["depositNo"]) as u32, elem(&r["root"]));
        let p = row_path(&r["path"]);
        let (good, other) = match step {
            AssocStep::One => (Some(&p), None),
            AssocStep::Two => (None, Some(&p)),
        };
        let got = t.exclusion_path(step, x, &root, good).unwrap();
        assert_eq!(got, elems(&r["exclusion"]["path"]), "{at}");
        assert_eq!(
            got.len(),
            if step == AssocStep::One {
                TREE_DEPTH
            } else {
                0
            },
            "{at}"
        );
        assert_eq!(
            t.exclusion_path(step, x, &root, other),
            Err(Error::Argument),
            "{at}: the other form accepted"
        );
        if step == AssocStep::One {
            let e = |x, root: &Elem, p: &TreePath| t.exclusion_path(step, x, root, Some(p));
            assert_eq!(e(x, &ZERO, &p), Err(Error::Argument), "{at}: another root");
            assert_eq!(
                e(x + 1, &root, &p),
                Err(Error::Argument),
                "{at}: another deposit's path"
            );
            // a path that folds to its own root under another leaf than the record's
            let q = TreePath {
                leaf: ZERO,
                ..p.clone()
            };
            assert_eq!(
                e(x, &t.path_root(&q).unwrap(), &q),
                Err(Error::Argument),
                "{at}: not the record's leaf"
            );
        }
    }
}

fn asp_list(v: &Value) -> Vec<AspRecord> {
    list(v)
        .iter()
        .map(|e| AspRecord {
            position: num(&e["position"]) as u32,
            label: elem(&e["label"]),
        })
        .collect()
}
/// `trees.json`'s ASP rows of every pool set
fn asp() -> Vec<(Trees, Value, String)> {
    let mut out = vec![];
    for set in PoolSet::ALL {
        let v = load(set, "trees.json");
        assert_eq!(list(&v["asp"]).len(), 2 * 6);
        for r in list(&v["asp"]) {
            let at = format!("{} {} {}", set.name(), r["matrix"], r["name"]);
            out.push((trees(set, matrix(&r["matrix"])), r.clone(), at));
        }
    }
    out
}

/// Every ASP row with its outcome; the work of each accepted list is bounded by its records, whatever their positions.
#[test]
fn asp_rows() {
    let mut refused = 0;
    for (t, r, at) in asp() {
        let l = asp_list(&r["list"]);
        let f = (!r["path"].is_null()).then(|| follow(num(&r["path"]["index"]) as u32));
        let got = bounded_work(l.len(), f.is_some(), || {
            t.asp_run(&TreeState::empty(), &l, f.as_ref())
        });
        match got {
            Ok(run) => {
                assert_eq!(r["accept"], true, "{at}");
                assert_eq!(run.root, elem(&r["root"]), "{at}");
                assert_eq!(run.path, f.map(|_| row_path(&r["path"])), "{at}");
            }
            Err(e) => {
                assert_eq!(r["error"], e.code(), "{at}");
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 3 * 2 * 2);
}

fn asp_row(name: &str) -> (Trees, Value) {
    let (t, r, _) = asp()
        .into_iter()
        .find(|(_, r, at)| at.starts_with(own().name()) && r["matrix"] == "p2" && r["name"] == name)
        .unwrap();
    (t, r)
}

/// A position named twice refuses the list, within a run and across two (a run's positions follow its carry's).
#[test]
fn asp_list_duplicate_position_refused() {
    let (t, r) = asp_row("list");
    let e = TreeState::empty();
    let l = asp_list(&r["list"]);
    assert!(t.asp_run(&e, &l, None).is_ok(), "the control");
    let mut twice = l.clone();
    twice.push(AspRecord {
        position: l[1].position,
        ..l[2]
    });
    assert_eq!(
        t.asp_run(&e, &twice, None),
        Err(Error::Argument),
        "a duplicate position accepted"
    );
    twice[4] = l[1];
    assert_eq!(
        t.asp_run(&e, &twice, None),
        Err(Error::Argument),
        "the same record twice accepted"
    );
    let first = t.asp_run(&e, &l[1..3], None).unwrap();
    assert!(
        t.asp_run(&first.state, &[l[0]], None).is_ok(),
        "the control"
    );
    assert_eq!(
        t.asp_run(&first.state, &[l[2]], None),
        Err(Error::Argument),
        "across runs"
    );
    let low = AspRecord {
        position: 0,
        label: l[0].label,
    };
    assert!(l.iter().all(|r| r.position > 0));
    let mut with = l[1..3].to_vec();
    with.push(low);
    assert!(t.asp_run(&e, &with, None).is_ok(), "in one run");
    assert_eq!(
        t.asp_run(&first.state, &[low], None),
        Err(Error::Argument),
        "a new position below the run before"
    );
    // a position the list does not name has no path, and none is followed past it
    let run = t.asp_run(&e, &l, Some(&follow(5))).unwrap();
    assert_eq!(run.path, None, "a position not in the list");
    assert_eq!(
        t.asp_run(&run.state, &[], run.follow.as_ref())
            .unwrap()
            .path,
        None
    );
}

/// A list is taken only when it gives one of the token's roots.
#[test]
fn asp_list_not_rebuilding_root_refused() {
    let (t, r) = asp_row("list");
    let l = asp_list(&r["list"]);
    let posted = elem(&r["root"]);
    let root = |l: &[AspRecord]| t.asp_run(&TreeState::empty(), l, None).unwrap().root;
    assert_eq!(
        root_known(&root(&l), &[ZERO, posted]),
        Ok(()),
        "the control"
    );
    let mut moved = l.clone();
    moved[0].position += 1;
    let mut relabelled = l.clone();
    relabelled[0].label = l[1].label;
    for (x, why) in [
        (&l[1..], "a record left out"),
        (&moved, "moved"),
        (&relabelled, "another label"),
    ] {
        assert_eq!(
            root_known(&root(x), &[ZERO, posted]),
            Err(Error::Argument),
            "{why}"
        );
    }
    assert_eq!(
        root_known(&root(&l), &[]),
        Err(Error::Argument),
        "no root to match"
    );
    // Codex P2-8: the ring restarted, the posted root overwritten by later ones: no longer known
    assert_eq!(
        root_known(&root(&l), &[ZERO, elem(&r["root"]).map(|w| w ^ 1)]),
        Err(Error::Argument),
        "a restarted ring"
    );
}

/// Op 13's rows of the build's set: each `APPEND` as one insert on the row's nodes (the root, the node the token stores),
/// each `PATH` as the 32 nodes over the row's path, the refusals a call can express, and every scenario: its calls, its
/// stored writes through the call's own nodes, its frontier repair and its last root.
#[test]
fn merkle_op_rows_and_scenarios() {
    let (rows, refused, scenarios) = op_rows();
    let (mut appends, mut paths) = (0, 0);
    let mut chain = TreeState::empty();
    for r in &rows {
        let t = trees(own(), r.matrix);
        if r.path {
            assert_eq!(
                t.path_nodes(&r.tree_path()).unwrap().to_vec(),
                r.out,
                "{}",
                r.name
            );
            paths += 1;
            continue;
        }
        let run = t.leaf_run(&r.state(), &[&r.digests[..1]], None).unwrap();
        assert_eq!(run.root, r.out[0], "{}: the root", r.name);
        assert_eq!(
            run.state.frontier[0],
            *r.out.last().unwrap(),
            "{}: the stored node",
            r.name
        );
        if r.class == "append-seq" {
            if r.index == 0 {
                chain = TreeState::empty();
            }
            assert_eq!(
                chain,
                r.state(),
                "{}: the carry is the token's current nodes",
                r.name
            );
            chain = run.state;
        }
        appends += 1;
    }
    assert_eq!((appends, paths), (2 * 1020, 2 * 52));

    let mut words = 0;
    for (name, m, b) in &refused {
        let expressible = ["-leaf-", "-first-", "-last-", "extra-node"];
        if !expressible.iter().any(|x| name.contains(x)) || name.contains("pad") {
            continue;
        }
        let (t, d) = (trees(own(), *m), digests(&b[32..]));
        let index = u32::from_be_bytes(b[28..32].try_into().unwrap());
        let got = if b[2] == 1 {
            let siblings = d[1..].to_vec().try_into().unwrap();
            t.path_nodes(&TreePath {
                index,
                leaf: d[0],
                siblings,
            })
            .map(|n| n[31])
        } else {
            let s = TreeState {
                next: index.into(),
                frontier: d[1..].to_vec(),
            };
            t.leaf_run(&s, &[&d[..1]], None).map(|r| r.root)
        };
        assert_eq!(got, Err(Error::Argument), "{name}");
        words += 1;
    }
    assert_eq!((words, refused.len()), (2 * 13, 2 * 29));

    let find = |m, n: &Value| {
        rows.iter()
            .find(|r| r.matrix == m && r.name == n.as_str().unwrap())
            .unwrap()
    };
    let raw = |v: &Value| -> Vec<Elem> { list(v).iter().map(|x| digests(&bytes(x))[0]).collect() };
    let nums = |v: &Value| -> Vec<u64> { list(v).iter().map(num).collect() };
    let (mut stored, mut frontier) = (0, 0);
    for s in list(&scenarios) {
        let m = matrix(&s["matrix"]);
        let (t, at) = (trees(own(), m), format!("{m:?} {}", s["name"]));
        let calls: Vec<&Op> = list(&s["calls"]).iter().map(|c| find(m, c)).collect();
        let root = digests(&bytes(&s["root"]))[0];
        let (index, value) = (nums(&s["leafIndex"]), raw(&s["leafValue"]));
        if s["kind"] != "frontier-exclusion" {
            // the leaves before, then one write per call on the store
            let mut store = Store::default();
            let pre: Vec<(u32, Elem)> = index.iter().map(|j| *j as u32).zip(value).collect();
            store.keep(&t.write_leaves(&[], &pre).unwrap().1);
            let (js, leaves) = if s["kind"] == "stored-deposits" {
                (nums(&s["deposits"]), raw(&s["depositLeaves"]))
            } else {
                let js = nums(&s["exclude"]);
                (js.clone(), vec![ZERO; js.len()])
            };
            assert_eq!(js.len(), calls.len());
            let mut last = ZERO;
            for ((j, leaf), call) in js.iter().zip(leaves).zip(&calls) {
                let j = *j as u32;
                assert_eq!((call.index, call.digests[0]), (j, leaf), "{at}");
                let (r, nodes) = t.write_leaves(&store.nodes(&[j]), &[(j, leaf)]).unwrap();
                let wrote: Vec<Elem> = nodes.iter().map(|n| n.node).collect();
                assert_eq!(
                    (wrote[0], &wrote[1..]),
                    (leaf, &call.out[..]),
                    "{at}: the nodes written"
                );
                assert!(nodes
                    .iter()
                    .enumerate()
                    .all(|(h, n)| (n.level, n.index) == (h as u8, (u64::from(j) >> h) as u32)));
                store.keep(&nodes);
                last = r;
            }
            assert_eq!(last, root, "{at}: the last root");
            stored += 1;
            continue;
        }
        // two PATH calls an exclusion, the repair (PQP-0037), then below capacity the append that reads it
        let (js, hs) = (nums(&s["exclude"]), nums(&s["repairH"]));
        let next = num(&s["next"]);
        let mut current = None;
        let mut repaired = BTreeMap::new();
        for (k, (j, h)) in js.iter().zip(&hs).enumerate() {
            let (old, new) = (calls[2 * k].tree_path(), calls[2 * k + 1].tree_path());
            assert_eq!(
                (u64::from(old.index), old.siblings),
                (*j, new.siblings),
                "{at}"
            );
            let before = t.path_root(&old).unwrap();
            assert!(
                current.is_none_or(|c| c == before),
                "{at}: the stored root reproduced"
            );
            let nodes = t.path_nodes(&TreePath { leaf: ZERO, ..old }).unwrap();
            current = Some(nodes[31]);
            assert_eq!(u64::from(63 - (next ^ j).leading_zeros()), *h, "{at}");
            let node = if *h == 0 {
                ZERO
            } else {
                nodes[*h as usize - 1]
            };
            if *h < 32 {
                assert_eq!(
                    node,
                    digests(&bytes(&s["repairNode"][k]))[0],
                    "{at}: the repair"
                );
                repaired.insert(*h, node);
            }
        }
        if next == 1 << 32 {
            assert_eq!(current, Some(root), "{at}: at capacity");
        } else {
            let a = calls.last().unwrap();
            let state = a.state();
            assert_eq!(state.next, next);
            for (h, node) in repaired {
                let k = (next & ((1 << h) - 1)).count_ones() as usize;
                assert_eq!(
                    state.frontier[k], node,
                    "{at}: the append reads the repaired node"
                );
            }
            assert_eq!(
                Some(t.leaf_run(&state, &[], None).unwrap().root),
                current,
                "{at}: the frontier's root"
            );
            assert_eq!(
                t.leaf_run(&state, &[&a.digests[..1]], None).unwrap().root,
                root,
                "{at}: the last root"
            );
        }
        frontier += 1;
    }
    assert_eq!((stored, frontier), (2 * 3, 2 * 5));
}

/// Two runs are one whole run, at every split, in each tree; a changed carry is another root.
#[test]
fn run_split_in_two_equals_whole() {
    let (rows, _, _) = op_rows();
    for m in PoolMatrix::BOTH {
        let t = trees(own(), m);
        let leaves: Vec<Elem> = rows
            .iter()
            .filter(|r| r.matrix == m && r.class == "append-seq" && r.index < 77)
            .map(|r| r.digests[0])
            .collect();
        let e = TreeState::empty();
        let whole = t.leaf_run(&e, &[&leaves], Some(&follow(37))).unwrap();
        for k in 0..=leaves.len() {
            let a = t.leaf_run(&e, &[&leaves[..k]], Some(&follow(37))).unwrap();
            let b = t
                .leaf_run(&a.state, &[&leaves[k..]], a.follow.as_ref())
                .unwrap();
            assert_eq!(b, whole, "split at {k}: two runs are not the whole run");
        }
        // 77 = 0b1001101: every node of the carry is read
        assert_eq!(whole.state.frontier.len(), 4);
        for k in 0..4 {
            let mut bad = whole.state.clone();
            bad.frontier[k][0] ^= 1;
            assert_ne!(
                t.leaf_run(&bad, &[], None).unwrap().root,
                whole.root,
                "carry node {k} changed"
            );
        }
        let mut short = whole.state.clone();
        short.frontier.pop();
        assert_eq!(
            t.leaf_run(&short, &[], None),
            Err(Error::Argument),
            "a node missing"
        );
        let mut long = whole.state.clone();
        long.frontier.push(leaves[0]);
        assert_eq!(
            t.leaf_run(&long, &[], None),
            Err(Error::Argument),
            "a node too many"
        );
        let count = TreeState {
            next: 78,
            ..whole.state.clone()
        };
        assert_ne!(
            t.leaf_run(&count, &[], None).unwrap().root,
            whole.root,
            "another count"
        );
    }
    for (t, step, r, at) in association() {
        let d = deposits(&r["deposits"]);
        let log = completions(&r["completions"], &d);
        let start = AssocState::start(step);
        for k in 0..=d.len() {
            let a = t
                .association_run(&start, &[&d[..k]], &[], Some(&follow(4)))
                .unwrap();
            let b = t
                .association_run(&a.state, &[&d[k..]], &log, a.follow.as_ref())
                .unwrap();
            assert_eq!(b.root, elem(&r["root"]), "{at}: split at {k}");
            assert_eq!(
                b.path,
                Some(row_path(&r["path"])),
                "{at}: split at {k}: the path"
            );
        }
        if step == AssocStep::Two {
            let AssocState::Stored { next, mut nodes } =
                t.association_run(&start, &[&d], &[], None).unwrap().state
            else {
                panic!("{at}")
            };
            nodes
                .iter_mut()
                .find(|n| (n.level, n.index) == (0, 4))
                .unwrap()
                .node[0] ^= 1;
            let bad = AssocState::Stored { next, nodes };
            assert_ne!(
                t.association_run(&bad, &[], &log, None).unwrap().root,
                elem(&r["root"]),
                "{at}: a changed node"
            );
        }
    }
    for (t, r, at) in asp() {
        if r["name"] != "list" {
            continue;
        }
        let mut l = asp_list(&r["list"]);
        l.sort_by_key(|x| x.position);
        for k in 0..=l.len() {
            let a = t
                .asp_run(&TreeState::empty(), &l[..k], Some(&follow(2)))
                .unwrap();
            let b = t.asp_run(&a.state, &l[k..], a.follow.as_ref()).unwrap();
            assert_eq!(
                (b.root, b.path),
                (elem(&r["root"]), Some(row_path(&r["path"]))),
                "{at}: split at {k}"
            );
        }
    }
}

/// Every list at its bound is taken and one past it refused, before a word is read.
#[test]
fn run_over_its_bound_refused() {
    let t = trees(own(), PoolMatrix::P2);
    let e = TreeState::empty();
    let page = [ZERO; PAGE_MAX + 1];
    let full = &page[..PAGE_MAX];
    assert_eq!(
        t.leaf_run(&e, &[&page], None),
        Err(Error::Argument),
        "a page one leaf over"
    );
    let run = t.leaf_run(&e, &vec![full; RUN_PAGES_MAX], None).unwrap();
    assert_eq!(run.state.next, (PAGE_MAX * RUN_PAGES_MAX) as u64);
    assert_eq!(
        t.leaf_run(&e, &vec![full; RUN_PAGES_MAX + 1], None),
        Err(Error::Argument),
        "one page over"
    );

    let n = PAGE_MAX * RUN_PAGES_MAX;
    let mut l: Vec<AspRecord> = (0..n as u32)
        .map(|position| AspRecord {
            position,
            label: ZERO,
        })
        .collect();
    assert!(t.asp_run(&e, &l, None).is_ok());
    l.push(AspRecord {
        position: u32::MAX,
        label: ZERO,
    });
    assert_eq!(
        t.asp_run(&e, &l, None),
        Err(Error::Argument),
        "one record over"
    );

    let d = [AssocDeposit {
        public: false,
        excluded: false,
    }; PAGE_MAX + 1];
    let dp = &d[..PAGE_MAX];
    let log: Vec<AssocCompletion> = (0..=PAGE_MAX as u32)
        .map(|deposit_no| AssocCompletion {
            deposit_no,
            excluded: false,
        })
        .collect();
    let [one, two] = [AssocStep::One, AssocStep::Two].map(AssocState::start);
    let run = |s: &AssocState, p: &[&[AssocDeposit]], c: &[AssocCompletion]| {
        t.association_run(s, p, c, None).map(|r| r.root)
    };
    assert!(run(&one, &[dp, dp], &[]).is_ok());
    assert_eq!(
        run(&one, &[&d], &[]),
        Err(Error::Argument),
        "a page one deposit over"
    );
    assert_eq!(
        run(&one, &vec![dp; RUN_PAGES_MAX + 1], &[]),
        Err(Error::Argument),
        "one page over"
    );
    assert!(run(&two, &[dp], &log[..PAGE_MAX]).is_ok());
    assert_eq!(
        run(&two, &[&d], &[]),
        Err(Error::Argument),
        "a stored run's page one deposit over"
    );
    assert_eq!(
        run(&two, &[dp, dp], &[]),
        Err(Error::Argument),
        "a stored run's pages"
    );
    let past = AssocState::Stored {
        next: 200,
        nodes: vec![],
    };
    assert_eq!(
        run(&past, &[], &log),
        Err(Error::Argument),
        "one completion over"
    );

    // the root, then leaves
    let nodes: Vec<StoredNode> = (0..=STORED_MAX as u32)
        .map(|i| StoredNode {
            level: if i == 0 { 32 } else { 0 },
            index: i.saturating_sub(1),
            node: [1; 8],
        })
        .collect();
    assert!(t.write_leaves(&nodes[..STORED_MAX], &[]).is_ok());
    assert_eq!(
        t.write_leaves(&nodes, &[]),
        Err(Error::Argument),
        "one stored node over"
    );
    assert_eq!(
        t.write_leaves(&[nodes[0], nodes[3], nodes[3]], &[]),
        Err(Error::Argument),
        "a stored node twice"
    );
    let writes: Vec<(u32, Elem)> = (0..=2 * PAGE_MAX as u32).map(|j| (j, ZERO)).collect();
    assert!(t.write_leaves(&[], &writes[..2 * PAGE_MAX]).is_ok());
    assert_eq!(
        t.write_leaves(&[], &writes),
        Err(Error::Argument),
        "one write over"
    );
    assert_eq!(
        t.write_leaves(&[], &[writes[3], writes[3]]),
        Err(Error::Argument),
        "a position written twice"
    );
}

/// Every word is `< q` of the call's set, wherever it enters: `q − 1` accepted, `q` refused.
#[test]
fn words_are_canonical() {
    for set in PoolSet::ALL {
        let t = trees(set, PoolMatrix::Mds);
        let q = num(&load(set, "hash-mds.json")["q"]);
        let e = TreeState::empty();
        type Call<'a> = (&'a str, Box<dyn Fn(Elem) -> bool + 'a>);
        let front = |next, n| TreeState {
            next,
            frontier: vec![n; 1],
        };
        let calls: Vec<Call> = vec![
            ("leaf", Box::new(|w| t.leaf_run(&e, &[&[w]], None).is_ok())),
            (
                "frontier",
                Box::new(|w| t.leaf_run(&front(4, w), &[], None).is_ok()),
            ),
            (
                "a full tree's node",
                Box::new(|w| t.leaf_run(&front(1 << 32, w), &[], None).is_ok()),
            ),
            (
                "label",
                Box::new(|w| {
                    t.asp_run(
                        &e,
                        &[AspRecord {
                            position: 9,
                            label: w,
                        }],
                        None,
                    )
                    .is_ok()
                }),
            ),
            (
                "stored node",
                Box::new(|w| {
                    let n = |level, index, node| StoredNode { level, index, node };
                    t.write_leaves(&[n(32, 0, [1; 8]), n(7, 1, w)], &[]).is_ok()
                }),
            ),
            (
                "written leaf",
                Box::new(|w| t.write_leaves(&[], &[(1, w)]).is_ok()),
            ),
            (
                "path leaf",
                Box::new(|w| {
                    t.path_root(&TreePath {
                        index: 1,
                        leaf: w,
                        siblings: [ZERO; 32],
                    })
                    .is_ok()
                }),
            ),
            (
                "sibling",
                Box::new(|w| {
                    t.path_root(&TreePath {
                        index: 1,
                        leaf: ZERO,
                        siblings: [w; 32],
                    })
                    .is_ok()
                }),
            ),
        ];
        assert_eq!(calls.len(), 8);
        for (name, call) in calls {
            let at = |x| core::array::from_fn(|i| if i == 5 { x } else { 1 });
            assert!(call(at(q - 1)), "{} {name}: q - 1", set.name());
            assert!(!call(at(q)), "{} {name}: q accepted", set.name());
        }
    }
}

/// The one-record list at position `2^32 − 1` (PQP-0115): the root, under the fixed memory bound and the work bound of
/// one record; a dense build fills `2^32 − 1` gaps leaf by leaf and stops at the bound.
#[test]
fn asp_root_at_the_last_position() {
    let (t, r) = asp_row("last-position");
    let l = asp_list(&r["list"]);
    assert_eq!((l.len(), l[0].position), (1, u32::MAX));
    let run = bound::under(|| bounded_work(1, false, || t.asp_run(&TreeState::empty(), &l, None)))
        .unwrap();
    let root = elem(&r["root"]);
    assert_eq!(run.root, root, "the row's root");
    assert_eq!(root_known(&run.root, &[root]), Ok(()));
    let wrong = elem(&asp_row("list").1["root"]);
    assert_eq!(
        root_known(&run.root, &[wrong]),
        Err(Error::Argument),
        "a wrong root refused"
    );
}

/// The same record's membership path under the same bounds, verified against the row's root.
#[test]
fn asp_path_at_the_last_position() {
    let (t, r) = asp_row("last-position");
    let l = asp_list(&r["list"]);
    let f = follow(u32::MAX);
    let run =
        bound::under(|| bounded_work(1, true, || t.asp_run(&TreeState::empty(), &l, Some(&f))))
            .unwrap();
    let p = run.path.unwrap();
    assert_eq!(p, row_path(&r["path"]));
    assert_eq!(p.leaf, t.association_leaf(&l[0].label).unwrap());
    assert_eq!(
        t.path_root(&p).unwrap(),
        elem(&r["root"]),
        "the path verifies"
    );
}

/// `f` within the hashes of `records` sparse records: per record its label's leaf, at most 32 joins up to its position and 32
/// from it, then 32 to the root, and 32 more to fold a followed path. Counted under feature `vectors` (one hash more
/// panics there), run as is without it.
fn bounded_work<R>(records: usize, followed: bool, f: impl FnOnce() -> R) -> R {
    let max = records * (2 * TREE_DEPTH + 1) + TREE_DEPTH * (1 + usize::from(followed));
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::pqz_pool::tree::vectors_pqz_pool_tree_budget(max, f);
    #[cfg(not(feature = "vectors"))]
    {
        let _ = max;
        f()
    }
}

/// This binary's allocator: `under(f)` caps the live bytes this thread allocates while `f` runs (a null pointer past the
/// cap, as an exhausted heap), first showing that the cap refuses.
mod bound {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    const CAP: usize = 64 * 1024;
    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static LIVE: Cell<usize> = const { Cell::new(0) };
    }

    pub fn under<R>(f: impl FnOnce() -> R) -> R {
        LIVE.set(0);
        ARMED.set(true);
        let refused = Vec::<u8>::new().try_reserve_exact(CAP + 1).is_err();
        let r = f();
        ARMED.set(false);
        assert!(refused, "the control: the cap refuses one byte more");
        r
    }

    struct Bound;
    unsafe impl GlobalAlloc for Bound {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if ARMED.get() {
                let live = LIVE.get() + l.size();
                if live > CAP {
                    return std::ptr::null_mut();
                }
                LIVE.set(live);
            }
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if ARMED.get() {
                LIVE.set(LIVE.get().saturating_sub(l.size()));
            }
            unsafe { System.dealloc(p, l) }
        }
    }

    #[global_allocator]
    static A: Bound = Bound;
}
