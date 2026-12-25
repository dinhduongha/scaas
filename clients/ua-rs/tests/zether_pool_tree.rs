// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 2 (ZAP-0076 "The public tree calls"; ZAP-0007, ZAP-0012, ZAP-0025, ZAP-0026): the tree calls
//! from public bytes against `smartcontracts/vectors/zether-pool/trees.json` (zether-pool-vectors). UNAUDITED.
use scaas_ua::facade::zether_pool::tree::{
    asp_tree, association_leaf, association_tree, note_tree, path_root, AspEntry, AspPath,
    DepositPosition, PathFollow, TreeRun, TreeState, Word, DEPTH, PAGE_MAX, RUN_MAX_PAGES,
};
use scaas_ua::wallet::Error;
use serde_json::Value;

fn rows() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/trees.json"
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn w(v: &Value) -> Word {
    let s = v.as_str().unwrap().trim_start_matches("0x");
    hex::decode(format!("{s:0>64}"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn words(v: &Value) -> Vec<Word> {
    v.as_array().unwrap().iter().map(w).collect()
}

fn sibs(v: &Value) -> [Word; DEPTH] {
    words(v).try_into().unwrap()
}

fn page(leaves: &[Word]) -> Vec<u8> {
    leaves.concat()
}

/// The field's modulus `r` and `r − 1`, big-endian.
const R: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
fn r_minus(k: u8) -> Word {
    let mut x: Word = hex::decode(R).unwrap().try_into().unwrap();
    x[31] -= k;
    x
}

fn inserted_leaves(t: &Value) -> Vec<Word> {
    t["inserts"].as_array().unwrap()[1..]
        .iter()
        .map(|r| w(&r["leaf"]))
        .collect()
}

/// The empty root and every insert row, in one run and in runs of one leaf each (each run resumed from the frontier the
/// one before returned): root and frontier as the row's.
#[test]
fn note_tree_inserts_and_frontier_crossings() {
    let t = rows();
    let ins = t["inserts"].as_array().unwrap();
    assert_eq!(ins.len(), 6);
    let empty = note_tree(&TreeState::empty(), &[], None).unwrap();
    assert_eq!(empty.root, w(&ins[0]["root"]));
    let leaves = inserted_leaves(&t);
    let mut state = TreeState::empty();
    for (k, row) in ins[1..].iter().enumerate() {
        let one = note_tree(&state, &[&page(&leaves[k..k + 1])], None).unwrap();
        let whole = note_tree(&TreeState::empty(), &[&page(&leaves[..=k])], None).unwrap();
        assert_eq!(one, whole, "run {k}: resumed equals whole");
        assert_eq!(one.root, w(&row["root"]), "insert {k}: root");
        assert_eq!(
            one.state.frontier[..3].to_vec(),
            words(&row["frontier"]),
            "insert {k}: frontier"
        );
        assert_eq!(one.state.next, row["leaves"].as_u64().unwrap());
        state = one.state;
    }
}

/// The path row: index 2's siblings in the five-leaf tree, followed in one run and across runs of one page of one leaf.
#[test]
fn note_tree_path_row() {
    let t = rows();
    let leaves = inserted_leaves(&t);
    let want = sibs(&t["path"]["siblings"]);
    let whole = note_tree(
        &TreeState::empty(),
        &[&page(&leaves)],
        Some(&PathFollow::new(2)),
    )
    .unwrap();
    assert_eq!(whole.path().unwrap(), want);
    assert_eq!(path_root(&leaves[2], 2, &want).unwrap(), whole.root);
    let (mut state, mut follow) = (TreeState::empty(), PathFollow::new(2));
    for l in &leaves {
        let r = note_tree(&state, &[&page(&[*l])], Some(&follow)).unwrap();
        state = r.state.clone();
        follow = r.follow.clone().unwrap();
        if state.next == 2 {
            assert!(r.path().is_none(), "no path before the leaf is in the tree");
        }
    }
    let end = note_tree(&state, &[], Some(&follow)).unwrap();
    assert_eq!(end.path().unwrap(), want, "the path followed across runs");
    // a run started past a sibling subtree it was not given cannot follow the path
    let past = note_tree(&TreeState::empty(), &[&page(&leaves[..3])], None).unwrap();
    assert_eq!(
        note_tree(
            &past.state,
            &[&page(&leaves[3..])],
            Some(&PathFollow::new(2))
        ),
        Err(Error::Argument)
    );
    assert!(
        note_tree(
            &past.state,
            &[&page(&leaves[3..])],
            Some(&PathFollow::new(3))
        )
        .is_ok(),
        "the control"
    );
}

/// A followed leaf's carry does not enter a run's root, so a run whose path does not fold to the root beside it is refused
/// (the class of PQZ L3 Task 10's review): one carried sibling changed, on the note tree and on the association tree, in
/// a run with no page and in one that appends. The control: the carry as returned, its path folding to the root.
#[test]
fn changed_carried_sibling_refused() {
    let t = rows();
    let leaves = inserted_leaves(&t);
    let labels: Vec<DepositPosition> = leaves
        .iter()
        .map(|l| DepositPosition {
            label: *l,
            excluded: false,
        })
        .collect();
    type Tree<'a> = &'a dyn Fn(&TreeState, usize, usize, &PathFollow) -> Result<TreeRun, Error>;
    let notes: Tree<'_> = &|s, a, b, f| note_tree(s, &[&page(&leaves[a..b])], Some(f));
    let assoc: Tree<'_> = &|s, a, b, f| association_tree(s, &[&labels[a..b]], Some(f));
    let n = leaves.len();
    for (name, tree, leaf) in [
        ("notes", notes, leaves[2]),
        ("association", assoc, association_leaf(&leaves[2]).unwrap()),
    ] {
        let first = tree(&TreeState::empty(), 0, 4, &PathFollow::new(2)).unwrap();
        let carry = first.follow.clone().unwrap();
        for to in [4, n] {
            let run = tree(&first.state, 4, to, &carry).unwrap();
            let path = run.path().unwrap();
            assert_eq!(path_root(&leaf, 2, &path).unwrap(), run.root, "{name} {to}");
            for leaf in [None, Some(leaves[0])] {
                let mut bad = carry.clone();
                bad.leaf = leaf;
                assert!(
                    matches!(tree(&first.state, 4, to, &bad), Err(Error::Argument)),
                    "{name} {to}: the leaf {leaf:?} accepted"
                );
            }
            for h in 0..2 {
                let mut bad = carry.clone();
                bad.siblings[h].as_mut().unwrap()[31] ^= 1;
                assert!(
                    matches!(tree(&first.state, 4, to, &bad), Err(Error::Argument)),
                    "{name} {to}: a changed sibling at level {h} accepted"
                );
            }
        }
    }
}

/// The association rows: three labels, the exclusion of index 1 (its `siblings` are the label's path), two inserts
/// after it, the path of index 0; the excluded tree equals the tree rebuilt from scratch with the leaf at 0.
#[test]
fn association_rows() {
    let t = rows();
    let a = &t["association"];
    let leaves = a["leaves"].as_array().unwrap();
    let pos: Vec<DepositPosition> = leaves
        .iter()
        .map(|l| DepositPosition {
            label: w(&l["label"]),
            excluded: false,
        })
        .collect();
    for (l, p) in leaves.iter().zip(&pos) {
        assert_eq!(association_leaf(&p.label).unwrap(), w(&l["leaf"]));
    }
    let x = a["exclusion"]["index"].as_u64().unwrap() as u32;
    let before = association_tree(&TreeState::empty(), &[&pos], Some(&PathFollow::new(x))).unwrap();
    assert_eq!(before.root, w(&a["root"]));
    assert_eq!(
        before.path().unwrap(),
        sibs(&a["exclusion"]["siblings"]),
        "the exclusion's siblings: the label's path"
    );
    let mut after = pos.clone();
    after[x as usize].excluded = true;
    let ex = association_tree(&TreeState::empty(), &[&after], None).unwrap();
    assert_eq!(ex.root, w(&a["exclusion"]["rootAfter"]));
    let mut rebuilt: Vec<Word> = pos
        .iter()
        .map(|p| association_leaf(&p.label).unwrap())
        .collect();
    rebuilt[x as usize] = [0; 32];
    assert_eq!(
        note_tree(&TreeState::empty(), &[&page(&rebuilt)], None)
            .unwrap()
            .root,
        ex.root,
        "from scratch, 0 at x"
    );
    let mut state = ex.state;
    for r in a["insertsAfter"].as_array().unwrap() {
        let d = DepositPosition {
            label: w(&r["label"]),
            excluded: false,
        };
        assert_eq!(association_leaf(&d.label).unwrap(), w(&r["leaf"]));
        let run = association_tree(&state, &[&[d]], None).unwrap();
        assert_eq!(run.root, w(&r["root"]));
        after.push(d);
        state = run.state;
    }
    let last = association_tree(&TreeState::empty(), &[&after], Some(&PathFollow::new(0))).unwrap();
    assert_eq!(last.root, w(&a["path"]["root"]));
    assert_eq!(last.path().unwrap(), sibs(&a["path"]["siblings"]));
}

fn asp_list(v: &Value) -> Vec<AspEntry> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|e| AspEntry {
            position: e["position"].as_u64().unwrap() as u32,
            label: w(&e["label"]),
        })
        .collect()
}

/// An ASP list's root, and from that verified list a label's position and siblings: a sparse list in non-deposit
/// order, whose member verifies at the ASP's position while the path deposit order gives does not.
#[test]
fn asp_rows() {
    let t = rows();
    let a = &t["asp"];
    let list = asp_list(&a["list"]);
    let m = &a["member"];
    let label = w(&m["label"]);
    let (root, at) = asp_tree(&list, Some(&label)).unwrap();
    assert_eq!(root, w(&a["root"]));
    let AspPath { position, siblings } = at.unwrap();
    assert_eq!(position, m["position"].as_u64().unwrap() as u32);
    assert_eq!(siblings, sibs(&m["siblings"]));
    let leaf = association_leaf(&label).unwrap();
    assert_eq!(
        path_root(&leaf, position, &siblings).unwrap(),
        root,
        "the member verifies"
    );
    let d = &a["depositOrder"];
    assert_eq!(w(&d["label"]), label);
    let by_deposit = path_root(
        &leaf,
        d["position"].as_u64().unwrap() as u32,
        &sibs(&d["siblings"]),
    )
    .unwrap();
    assert_ne!(
        by_deposit, root,
        "deposit order gives no path in the ASP's tree"
    );
    assert_eq!(
        asp_tree(&list, Some(&[7; 32])).unwrap().1,
        None,
        "a label the list does not name"
    );
}

/// Every `asp.rows` row with its outcome (review C-6, RFP-0004: the count, the exact code; RFP-0006: the twin): a list
/// naming one position twice is refused (`Argument`), the same list without it accepted; each accepted row's root and
/// its label's path (none for a label the list does not name). The door's reader: `zether_pool_cmd.rs`.
#[test]
fn asp_rows_with_their_outcome() {
    let t = rows();
    let rows = t["asp"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    let mut refused = 0;
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let label = r.get("label").map(w);
        match asp_tree(&asp_list(&r["list"]), label.as_ref()) {
            Err(e) => {
                assert_eq!(format!("{e:?}"), r["outcome"].as_str().unwrap(), "{name}");
                refused += 1;
            }
            Ok((root, at)) => {
                assert_eq!(r["outcome"], "accept", "{name}");
                assert_eq!(root, w(&r["root"]), "{name}");
                let want = (!r["path"].is_null()).then(|| AspPath {
                    position: r["path"]["position"].as_u64().unwrap() as u32,
                    siblings: sibs(&r["path"]["siblings"]),
                });
                assert_eq!(at, want, "{name}");
            }
        }
    }
    assert_eq!(refused, 1);
}

/// A path under an older root of the ring, from the pages as they stood at that root: it verifies against that root,
/// not against the current one.
#[test]
fn path_under_an_older_ring_root() {
    let t = rows();
    let o = &t["olderRoot"];
    let leaves = inserted_leaves(&t);
    let n = o["leaves"].as_u64().unwrap() as usize;
    let i = o["index"].as_u64().unwrap() as u32;
    let older = note_tree(
        &TreeState::empty(),
        &[&page(&leaves[..n])],
        Some(&PathFollow::new(i)),
    )
    .unwrap();
    assert_eq!(older.root, w(&o["root"]));
    let p = older.path().unwrap();
    assert_eq!(p, sibs(&o["siblings"]));
    assert_eq!(path_root(&w(&o["leaf"]), i, &p).unwrap(), w(&o["root"]));
    let current = note_tree(&older.state, &[&page(&leaves[n..])], None).unwrap();
    assert_eq!(current.root, w(&o["currentRoot"]));
    assert_ne!(
        path_root(&w(&o["leaf"]), i, &p).unwrap(),
        current.root,
        "not the current root"
    );
}

/// The calls' output field set is closed and holds no `ref` (an exclusion's `ref` is the issuer's input): each output
/// is destructured whole, so a field added to any of them fails to compile.
#[test]
fn tree_call_has_no_ref_output() {
    let run = note_tree(&TreeState::empty(), &[], Some(&PathFollow::new(0))).unwrap();
    let TreeRun {
        state,
        root: _,
        follow,
    } = run;
    let TreeState {
        next: _,
        frontier: _,
    } = state;
    let PathFollow {
        index: _,
        leaf: _,
        siblings: _,
    } = follow.unwrap();
    let t = rows();
    let (_root, at) = asp_tree(
        &asp_list(&t["asp"]["list"]),
        Some(&w(&t["asp"]["member"]["label"])),
    )
    .unwrap();
    let AspPath {
        position: _,
        siblings: _,
    } = at.unwrap();
}

/// A word equal to `r` is refused, `r − 1` accepted (RFP-0006's twin): a leaf, a label of either tree, an ASP label, a
/// frontier word, a path's leaf and sibling.
#[test]
fn tree_call_refuses_noncanonical() {
    let (bad, good) = (r_minus(0), r_minus(1));
    let e = TreeState::empty();
    assert_eq!(note_tree(&e, &[&bad], None), Err(Error::Argument));
    assert!(note_tree(&e, &[&good], None).is_ok());
    let dp = |label| DepositPosition {
        label,
        excluded: false,
    };
    assert_eq!(
        association_tree(&e, &[&[dp(bad)]], None),
        Err(Error::Argument)
    );
    assert!(association_tree(&e, &[&[dp(good)]], None).is_ok());
    let excl = |label| DepositPosition {
        label,
        excluded: true,
    };
    assert_eq!(
        association_tree(&e, &[&[excl(bad)]], None),
        Err(Error::Argument),
        "an excluded label is checked too"
    );
    assert!(association_tree(&e, &[&[excl(good)]], None).is_ok());
    let ae = |label| AspEntry { position: 3, label };
    assert_eq!(asp_tree(&[ae(bad)], None), Err(Error::Argument));
    assert!(asp_tree(&[ae(good)], None).is_ok());
    let mut f = TreeState::empty();
    f.frontier[31] = bad;
    assert_eq!(note_tree(&f, &[], None), Err(Error::Argument));
    f.frontier[31] = good;
    assert!(note_tree(&f, &[], None).is_ok());
    let z = [[0u8; 32]; DEPTH];
    assert_eq!(path_root(&bad, 0, &z), Err(Error::Argument));
    assert!(path_root(&good, 0, &z).is_ok());
    let mut s = z;
    s[5] = bad;
    assert_eq!(path_root(&good, 0, &s), Err(Error::Argument));
    assert_eq!(association_leaf(&bad), Err(Error::Argument));
    assert!(association_leaf(&good).is_ok());
}

/// The bounded list (the overview's RR-7): a page of `PAGE_MAX` words and a run of `RUN_MAX_PAGES` pages accepted, one
/// word or one page more refused; a page that is not a whole number of words refused; an ASP list at its bound accepted,
/// one entry more refused.
#[test]
fn tree_lists_are_bounded() {
    let e = TreeState::empty();
    let full = vec![0u8; 32 * PAGE_MAX];
    assert!(note_tree(&e, &[&full], None).is_ok());
    let over = vec![0u8; 32 * (PAGE_MAX + 1)];
    assert_eq!(note_tree(&e, &[&over], None), Err(Error::Argument));
    assert_eq!(note_tree(&e, &[&[0u8; 33][..]], None), Err(Error::Argument));
    assert_eq!(note_tree(&e, &[&[0u8; 31][..]], None), Err(Error::Argument));
    let run: Vec<&[u8]> = vec![&full[..]; RUN_MAX_PAGES];
    let whole = note_tree(&e, &run, None).unwrap();
    assert_eq!(whole.state.next, (RUN_MAX_PAGES * PAGE_MAX) as u64);
    let run_over: Vec<&[u8]> = vec![&full[..]; RUN_MAX_PAGES + 1];
    assert_eq!(note_tree(&e, &run_over, None), Err(Error::Argument));
    let d = [DepositPosition {
        label: [0; 32],
        excluded: false,
    }; PAGE_MAX + 1];
    assert!(association_tree(&e, &[&d[..PAGE_MAX]], None).is_ok());
    assert_eq!(association_tree(&e, &[&d[..]], None), Err(Error::Argument));
    let list: Vec<AspEntry> = (0..(RUN_MAX_PAGES * PAGE_MAX) as u32)
        .map(|p| AspEntry {
            position: p,
            label: [0; 32],
        })
        .collect();
    assert!(asp_tree(&list, None).is_ok());
    let mut more = list.clone();
    more.push(AspEntry {
        position: u32::MAX,
        label: [0; 32],
    });
    assert_eq!(asp_tree(&more, None), Err(Error::Argument));
}

/// Controller call (2026-12-14; a spec question for Fable: refuse such a list, or take the first entry): a list naming
/// one label at two positions gives the first entry in list order, not the lowest position, and that path verifies.
#[test]
fn asp_label_named_twice_first_entry() {
    let l = |x: u8| {
        let mut w = [0u8; 32];
        w[31] = x;
        w
    };
    let e = |position, label| AspEntry { position, label };
    for (list, want) in [
        (vec![e(9, l(3)), e(5, l(1)), e(12, l(1))], 5),
        (vec![e(9, l(3)), e(12, l(1)), e(5, l(1))], 12),
    ] {
        let (root, at) = asp_tree(&list, Some(&l(1))).unwrap();
        let AspPath { position, siblings } = at.unwrap();
        assert_eq!(position, want, "the first entry in list order");
        let leaf = association_leaf(&l(1)).unwrap();
        assert_eq!(path_root(&leaf, position, &siblings).unwrap(), root);
    }
}

/// Spec fix of 2026-12-14 (C-5; ZAP-0076: the ASP root and path calls are sparse): a one-record list at the last
/// position `2^32 − 1` gives the row's root and path, and that path does not verify against another root. The call runs
/// in a child process under `bound`'s allocator, whose live bytes are capped while it runs: a call whose memory grew with
/// the highest position (gaps filled leaf by leaf) would exceed the cap and abort the child.
#[test]
fn asp_root_at_the_last_position() {
    if std::env::var("ZPL3_ASP_BOUND_CHILD").is_err() {
        let me = std::env::current_exe().unwrap();
        let st = std::process::Command::new(me)
            .args([
                "--exact",
                "asp_root_at_the_last_position",
                "--test-threads=1",
            ])
            .env("ZPL3_ASP_BOUND_CHILD", "1")
            .status()
            .unwrap();
        assert!(
            st.success(),
            "the call at the last position exceeded the memory bound or failed"
        );
        return;
    }
    let t = rows();
    let a = &t["asp"]["lastPosition"];
    let list = asp_list(&a["list"]);
    let label = w(&a["member"]["label"]);
    let leaf = association_leaf(&label).unwrap();
    let ((root, at), folded) = bound::under(64 * 1024, || {
        let (root, at) = asp_tree(&list, Some(&label)).unwrap();
        let at = at.unwrap();
        let folded = path_root(&leaf, at.position, &at.siblings).unwrap();
        ((root, at), folded)
    });
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].position, u32::MAX);
    assert_eq!(root, w(&a["root"]));
    assert_eq!(at.position, u32::MAX);
    assert_eq!(at.siblings, sibs(&a["member"]["siblings"]));
    assert_eq!(folded, root, "the path verifies");
    assert_ne!(folded, w(&t["asp"]["root"]), "another list's root refused");
}

/// This binary's allocator: `under(cap, f)` caps the live bytes allocated while `f` runs (a null pointer past the cap,
/// as an exhausted heap: the process aborts); no cap otherwise. Only `asp_root_at_the_last_position`'s child arms it.
mod bound {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    static CAP: AtomicUsize = AtomicUsize::new(0);
    static LIVE: AtomicUsize = AtomicUsize::new(0);

    pub fn under<R>(cap: usize, f: impl FnOnce() -> R) -> R {
        LIVE.store(0, Relaxed);
        CAP.store(cap, Relaxed);
        let r = f();
        CAP.store(0, Relaxed);
        r
    }

    struct Bound;
    unsafe impl GlobalAlloc for Bound {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let cap = CAP.load(Relaxed);
            if cap != 0 {
                let live = LIVE.load(Relaxed) + l.size();
                if live > cap {
                    return std::ptr::null_mut();
                }
                LIVE.store(live, Relaxed);
            }
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if CAP.load(Relaxed) != 0 {
                LIVE.store(LIVE.load(Relaxed).saturating_sub(l.size()), Relaxed);
            }
            unsafe { System.dealloc(p, l) }
        }
    }

    #[global_allocator]
    static A: Bound = Bound;
}
