// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Falcon vector file smartcontracts/vectors/fndsa/verify.json (fndsa-precompile spec FP-7; the Merkle hash plan's
//! Task 7a), over fresh output: the generator `fndsa-vectors` run into a temp directory, so a generator mutant reaches
//! these tests; the committed file passes `--check`; falcon-rs's resolved features are the signer's (FP-3). Mutants
//! `POOL_TASK=merkle-7a`. UNAUDITED.

mod fndsa_common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::OnceLock;

use fndsa_common::{field, lengths, num, opt, rows, unhex, vectors, KINDS};

const BIN: &str = env!("CARGO_BIN_EXE_fndsa-vectors");
const INPUTS: [&str; 2] = ["ua/pq_external.json", "ua/rs_signatures.json"];

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("the generator runs")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// a temp vectors directory holding the generator's inputs (removed on drop)
struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("fndsa-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("ua")).unwrap();
        for f in INPUTS {
            fs::copy(vectors().join(f), d.join(f)).unwrap();
        }
        Tmp(d)
    }
    fn dir(&self) -> &str {
        self.0.to_str().unwrap()
    }
    fn write(&self) -> String {
        let w = run(&["--dir", self.dir()]);
        assert!(w.status.success(), "{}", text(&w));
        fs::read_to_string(self.0.join("fndsa/verify.json")).unwrap()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// one fresh generation, shared by the tests that only read it
fn fresh() -> &'static str {
    static F: OnceLock<String> = OnceLock::new();
    F.get_or_init(|| Tmp::new("fresh").write())
}

fn by_class<'a>(rs: &'a [String], kind: &str, class: &str) -> Vec<&'a String> {
    rs.iter()
        .filter(|l| field(l, "kind") == kind && field(l, "class") == class)
        .collect()
}

/// every class per kind, with its word; the norm and decoder rows' recorded norms
#[test]
fn fndsa_rows_coverage() {
    let f = fresh();
    let wire = rows(f, "wire");
    let ua = rows(f, "ua");
    let typed = rows(f, "typed");
    let accept = [
        "kat",
        "empty-msg",
        "long-msg",
        "dec-2047",
        "norm-eq",
        "timed-valid",
    ];
    let refuse = [
        "frame-empty",
        "frame-short",
        "frame-pk-minus-1",
        "frame-pk-plus-1",
        "frame-sig-minus-1",
        "frame-sig-plus-1",
        "pk-header-other",
        "pk-header-high",
        "sig-header-other",
        "sig-header-unpadded",
        "pk-coeff-q",
        "minus-zero",
        "unused-bit",
        "padding",
        "salt",
        "msg",
        "dec-2048",
        "dec-minus-zero",
        "norm-over",
        "timed-late",
    ];
    for kind in KINDS {
        let (pk, sig) = lengths(kind);
        let bound = if kind == "fndsa512" {
            34_034_726
        } else {
            70_265_242
        };
        for (classes, word) in [(&accept[..], 1), (&refuse[..], 0)] {
            for c in classes {
                let got = by_class(&wire, kind, c);
                assert!(!got.is_empty(), "{kind}: no wire row of class {c}");
                for r in got {
                    assert_eq!(num(r, "expect"), word, "{kind} {c}: {}", field(r, "id"));
                }
            }
        }
        assert_eq!(
            by_class(&wire, kind, "kat").len(),
            10,
            "{kind}: the ten NIST KAT rows"
        );
        let len = |c: &str| unhex(field(by_class(&wire, kind, c)[0], "input")).len();
        assert_eq!(len("frame-empty"), 0);
        assert_eq!(len("frame-short"), pk + sig - 1);
        assert_eq!(len("empty-msg"), pk + sig);
        assert!(len("long-msg") >= pk + sig + 4096);
        let norm = |c: &str| num(by_class(&wire, kind, c)[0], "norm");
        assert_eq!(norm("norm-eq"), bound, "{kind}: the equality row");
        assert_eq!(norm("norm-over"), bound + 1, "{kind}: bound + 1");
        assert_eq!(norm("dec-2047"), 2047 * 2047, "{kind}: s1 = 0, s2 = 2047");
        assert_eq!(norm("dec-2048"), 2048 * 2048, "{kind}: s1 = 0, s2 = 2048");
        assert!(norm("dec-minus-zero") <= bound, "{kind}: −0 only refuses");
        let u: Vec<_> = ua.iter().filter(|l| field(l, "kind") == kind).collect();
        assert!(!u.is_empty(), "{kind}: no ua row");
        for r in &u {
            let want = u64::from(opt(r, "probe") != Some("twin"));
            assert_eq!(num(r, "expect"), want, "{}", field(r, "id"));
            assert_eq!(unhex(field(r, "msg")).len(), 32, "ua_msg");
        }
        for c in ["key-short", "key-long", "sig-short", "sig-long"] {
            let got = by_class(&typed, kind, c);
            assert_eq!(got.len(), 1, "{kind}: typed {c}");
            assert_eq!(num(got[0], "expect"), 0);
        }
    }
    let ids: Vec<_> = wire
        .iter()
        .chain(&ua)
        .chain(&typed)
        .map(|l| field(l, "id"))
        .collect();
    assert_eq!(
        ids.len(),
        ids.iter().collect::<BTreeSet<_>>().len(),
        "ids unique"
    );
}

#[test]
fn fndsa_generation_deterministic() {
    let again = Tmp::new("again").write();
    assert_eq!(fresh(), again, "two runs differ");
    let c = run(&["--check"]);
    assert!(c.status.success(), "the committed file: {}", text(&c));
}

/// the timed rows (FP-7, FP-10): the listed lengths, one row of 65,536 B per degree and class and none longer (revision
/// 10), two word counts of at least 1 KiB per degree and class, two draw counts per degree. The name is the Task 7a
/// test's (the slope fit it served is gone, revision 10); the two-word-count assert stays as the spec says and pins the
/// generator's list (it cannot fail on its own while 4,096 and 65,536 are required above it).
#[test]
fn fndsa_timed_rows_cover_fit() {
    let wire = rows(fresh(), "wire");
    for kind in KINDS {
        let mut draws = BTreeSet::new();
        for c in ["timed-valid", "timed-late"] {
            let t = by_class(&wire, kind, c);
            let lens: BTreeSet<u64> = t.iter().map(|r| num(r, "msgLen")).collect();
            for want in [0, 32, 95, 96, 4096, 65536] {
                assert!(lens.contains(&want), "{kind} {c}: no row of {want} bytes");
            }
            // the long row (FP-7, revision 10): one of 65,536 B per degree and class, nothing above
            let long = t.iter().filter(|r| num(r, "msgLen") == 65536).count();
            assert_eq!(long, 1, "{kind} {c}: {long} rows of 65,536 B");
            assert!(*lens.last().unwrap() <= 65536, "{kind} {c}: above 64 KiB");
            let mut words = BTreeSet::new();
            for r in &t {
                assert!(r.contains("\"timed\":true"), "{}", field(r, "id"));
                let (pk, sig) = lengths(kind);
                let l = num(r, "msgLen");
                assert_eq!(unhex(field(r, "input")).len() as u64, (pk + sig) as u64 + l);
                assert_eq!(num(r, "words"), l.div_ceil(32));
                if l >= 1024 {
                    words.insert(num(r, "words"));
                }
                draws.insert(num(r, "draws"));
            }
            // pins the generator's list of lengths of at least 1 KiB (implied by 4,096 and 65,536 above)
            assert!(
                words.len() >= 2,
                "{kind} {c}: {} word counts of at least 1 KiB",
                words.len()
            );
        }
        assert!(draws.len() >= 2, "{kind}: one draw count");
    }
    let untimed = wire
        .iter()
        .filter(|r| r.contains("\"timed\":true") && !field(r, "class").starts_with("timed-"));
    assert_eq!(untimed.count(), 0, "a timed mark outside the timed classes");
}

/// per kind exactly one probe positive and one twin, one byte apart, both `PK + SIG + 32` bytes
#[test]
fn fndsa_probe_rows_pair() {
    let ua = rows(fresh(), "ua");
    for kind in KINDS {
        let (pk, sig) = lengths(kind);
        let mut probe: BTreeMap<&str, Vec<Vec<u8>>> = BTreeMap::new();
        for r in ua.iter().filter(|l| field(l, "kind") == kind) {
            if let Some(p) = opt(r, "probe") {
                probe.entry(p).or_default().push(unhex(field(r, "input")));
            }
        }
        let pos = probe.get("positive").expect("a probe positive");
        let twin = probe.get("twin").expect("a probe twin");
        assert_eq!(
            (pos.len(), twin.len(), probe.len()),
            (1, 1, 2),
            "{kind}: probe rows"
        );
        let (a, b) = (&pos[0], &twin[0]);
        assert_eq!(a.len(), pk + sig + 32, "{kind}: probe length");
        assert_eq!(b.len(), a.len(), "{kind}: twin length");
        let diff = a.iter().zip(b).filter(|(x, y)| x != y).count();
        assert_eq!(diff, 1, "{kind}: the twin is one byte apart");
    }
}

/// an input changed by one byte: `--check` refuses it by name (each input; the unchanged directory passes first)
#[test]
fn fndsa_inputs_digest() {
    for f in INPUTS {
        let t = Tmp::new("inputs");
        t.write();
        let ok = run(&["--check", "--dir", t.dir()]);
        assert!(ok.status.success(), "control: {}", text(&ok));
        let p = t.0.join(f);
        let mut b = fs::read(&p).unwrap();
        let last = b.len() - 1;
        b[last] = if b[last] == b'\n' { b' ' } else { b'\n' };
        fs::write(&p, b).unwrap();
        let bad = run(&["--check", "--dir", t.dir()]);
        assert!(!bad.status.success(), "{f} changed: --check passed");
        assert!(
            text(&bad).contains(&format!("STALE_INPUT {f}")),
            "{f}: {}",
            text(&bad)
        );
    }
}

/// a hand edit is refused, naming the row (a byte of the equality row's signature)
#[test]
fn fndsa_hand_edit_refused() {
    let t = Tmp::new("edit");
    let f = t.write();
    let p = t.0.join("fndsa/verify.json");
    let row = rows(&f, "wire")
        .into_iter()
        .find(|l| field(l, "class") == "norm-eq")
        .unwrap();
    let id = field(&row, "id").to_string();
    let input = field(&row, "input");
    let at = 2 + 2 * (897 + 100); // a byte of s2's encoding
    let flipped = if &input[at..at + 1] == "0" { "1" } else { "0" };
    let edited = format!("{}{flipped}{}", &input[..at], &input[at + 1..]);
    fs::write(&p, f.replace(input, &edited)).unwrap();
    let c = run(&["--check", "--dir", t.dir()]);
    assert!(!c.status.success(), "a hand edit passed --check");
    assert!(text(&c).contains(&id), "{}", text(&c));
}

/// the resolved feature set of falcon-rs in pqz-ffi's graph (every pqz-ffi feature on) against the signer's declaration
fn feature_problems(tree: &str, ua_rs_manifest: &str) -> Vec<String> {
    // ua-rs's declaration: default-features = false, features = [...]
    let decl = ua_rs_manifest
        .split("\nfalcon-rs = {")
        .nth(1)
        .expect("ua-rs declares falcon-rs")
        .split("}\n")
        .next()
        .unwrap();
    assert!(decl.contains("default-features = false"), "ua-rs: {decl}");
    let list = decl
        .split("features = [")
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    let want: BTreeSet<String> = list
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut got: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for l in tree.lines().filter(|l| l.starts_with("falcon-rs v")) {
        let (pkg, feats) = l.split_once('|').unwrap();
        let ver = pkg.split_whitespace().nth(1).unwrap().to_string();
        let set = got.entry(ver).or_default();
        set.extend(
            feats
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        );
    }
    let mut bad = Vec::new();
    // 0.4.0: exactly the declared set; 0.3.1 (`round3`'s tree): what `fpemu` forwards, nothing else
    let expect = [
        ("v0.4.0", want.clone()),
        ("v0.3.1", BTreeSet::from(["fpemu".to_string()])),
    ];
    if got.len() != 2 {
        bad.push(format!("falcon-rs packages: {:?}", got.keys()));
    }
    for (v, w) in expect {
        match got.get(v) {
            Some(s) if *s == w => {}
            s => bad.push(format!("falcon-rs {v}: {s:?}, want {w:?}")),
        }
    }
    bad
}

#[test]
fn falcon_rs_features_pinned() {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let o = Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "--locked",
            "--manifest-path",
            manifest,
            "--all-features",
            "-e",
            "normal,build",
            "-f",
            "{p}|{f}",
            "--prefix",
            "none",
        ])
        .output()
        .expect("cargo tree runs");
    assert!(o.status.success(), "cargo tree: {}", text(&o));
    let tree = String::from_utf8(o.stdout).unwrap();
    let ua = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../clients/ua-rs/Cargo.toml"
    ))
    .unwrap();
    assert_eq!(feature_problems(&tree, &ua), Vec::<String>::new());
    // the control: `std` added to 0.4.0's resolved set is refused
    let with_std = tree.replace("|fpemu,round3", "|fpemu,round3,std");
    assert_ne!(with_std, tree, "the control's text is in the tree");
    assert!(!feature_problems(&with_std, &ua).is_empty(), "std accepted");
}
