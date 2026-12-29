// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Code review round 2 A-6: generic pool code passes no closure to a value (owner ruling 2026-12-12: `pool::cs::Val`
//! has named operations only, computed by `Fq`, and none panics on a value: round 3 D-5), so witness code is the `Fq`
//! impls' own. A caught unwind or a `static` could still carry a witness word to a gadget that reads it back; this test
//! is a second guard, a text scan and not a proof. It reads the `.rs` files under `src/pool/` only and counts the names
//! in `CATCHERS` wherever they occur and the lines that begin with `static` (after an optional `pub`). It does not see
//! a declaration inside a line (`thread_local! { static … }` on one line), one a macro writes, or a catcher in a helper
//! outside `src/pool/` (round 3 G-9). Within that, a new one fails here and is a reviewed change. Today's are the
//! circuit cache's two catches around a whole build (the payload dropped, the result a refusal), the hooks' unit test,
//! and statics no `Val` operation writes. UNAUDITED.
use std::collections::BTreeMap;
use std::path::Path;

const CATCHERS: [&str; 8] = [
    "catch_unwind",
    "resume_unwind",
    "set_hook",
    "take_hook",
    "panic_any",
    "thread::spawn",
    "thread::scope",
    "thread::Builder",
];

fn scan(dir: &Path, root: &Path, found: &mut BTreeMap<String, usize>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            scan(&p, root, found);
            continue;
        }
        if p.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let file = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&p).unwrap();
        for c in CATCHERS {
            let n = text.matches(c).count();
            if n > 0 {
                *found.entry(format!("{file} {c}")).or_default() += n;
            }
        }
        for l in text.lines() {
            let mut t = l.trim_start();
            if t.starts_with("pub ") || t.starts_with("pub(") {
                t = t.split_once(' ').map_or("", |x| x.1);
            }
            if let Some(r) = t.strip_prefix("static ") {
                let name = r.split([':', ' ']).next().unwrap_or("");
                *found.entry(format!("{file} static {name}")).or_default() += 1;
            }
        }
    }
}

#[test]
fn pool_unwind_catchers_and_statics_are_the_listed_ones() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pool");
    let mut found = BTreeMap::new();
    scan(&root, &root, &mut found);
    let want: BTreeMap<String, usize> = [
        // around a whole `build_shape` (build_all, the on-demand slot): the payload dropped, a panic is a refusal
        ("circuit_cache.rs catch_unwind", 2),
        // the cheat guard's unit test
        ("hooks.rs catch_unwind", 1),
        ("circuit_cache.rs static ALL", 1),
        ("circuit_cache.rs static LOCK", 1),
        ("circuit_cache.rs static SLOTS", 1),
        ("cs.rs static FORMS", 1),
        ("cs.rs static GENERIC_PERM", 1),
        ("hash.rs static OPT_CALLS", 1),
        ("hash.rs static Z_MDS", 1),
        ("hash.rs static Z_P2", 1),
        ("hooks.rs static A2R_OPEN", 1),
        ("hooks.rs static A2R_OPENED", 1),
        ("hooks.rs static ON", 1),
        ("mod.rs static NS", 1),
        ("rel.rs static BUILDS", 1),
        ("rel.rs static ROWS", 1),
    ]
    .into_iter()
    .map(|(k, n)| (k.to_string(), n))
    .collect();
    assert_eq!(
        found, want,
        "an unwind catcher or a static under src/pool/ that the list does not hold (code review round 2 A-6)"
    );
    eprintln!("pool channels: {} listed entries", want.len());
}
