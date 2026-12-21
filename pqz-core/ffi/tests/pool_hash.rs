// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool hash of all three pool sets in every build (PQP-0126 "Every build computes all six"; the PQZ L2 plan's
//! Task 4b): `pqz_ffi::pool::hash`, at each of the four builds (the `n2816-kmax65536` build without Ligero included),
//! against the generator's rows `smartcontracts/vectors/pqz-pool/<set>/hash-<m>.json` (each set's one-set Ligero build
//! reproduces them: pqzh-ligero tests/pool_hash.rs). No feature required, so the test runs at every build. UNAUDITED.

use pqz_ffi::pool::hash::{self as ph, constants, HashError, PoolMatrix, PoolSet};
use sha3::{Digest, Keccak256};

// ---- the export as a value: `out` filled with a non-zero word first, and on every refusal required to be 0 (review E-1:
// the export writes into the caller's buffer and clears it when it refuses) ----

fn answer(r: Result<(), HashError>, out: [u64; 8]) -> Result<[u64; 8], HashError> {
    if r.is_err() {
        assert_eq!(out, [0; 8], "a refusal ({r:?}) leaves the output words 0");
    }
    r.map(|()| out)
}

fn compress(s: PoolSet, m: PoolMatrix, l: &[u64; 8], r: &[u64; 8]) -> Result<[u64; 8], HashError> {
    let mut o = [7; 8];
    answer(ph::compress(s, m, l, r, &mut o), o)
}

fn tcompress(
    s: PoolSet,
    m: PoolMatrix,
    tag: u64,
    dom: &[u64; 6],
    x: &[u64; 8],
    y: &[u64; 8],
) -> Result<[u64; 8], HashError> {
    let mut o = [7; 8];
    answer(ph::tcompress(s, m, tag, dom, x, y, &mut o), o)
}

fn sponge(
    s: PoolSet,
    m: PoolMatrix,
    tag: u64,
    dom: &[u64; 6],
    msg: &[u64],
) -> Result<[u64; 8], HashError> {
    let mut o = [7; 8];
    answer(ph::sponge(s, m, tag, dom, msg, &mut o), o)
}

// ---- a minimal JSON reader (the crate takes no JSON dependency): objects, arrays, integers, strings without escapes ----

#[derive(Debug)]
enum J {
    Num(u64),
    Str(String),
    Null,
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> &J {
        match self {
            J::Obj(v) => {
                &v.iter()
                    .find(|(n, _)| n == k)
                    .unwrap_or_else(|| panic!("no key {k}"))
                    .1
            }
            _ => panic!("not an object at {k}"),
        }
    }
    fn arr(&self) -> &[J] {
        match self {
            J::Arr(v) => v,
            _ => panic!("not an array"),
        }
    }
    /// a number, or a decimal string (the constants)
    fn u64(&self) -> u64 {
        match self {
            J::Num(n) => *n,
            J::Str(s) => s.parse().expect("a decimal string"),
            _ => panic!("not a number"),
        }
    }
    fn str(&self) -> &str {
        match self {
            J::Str(s) => s,
            _ => panic!("not a string"),
        }
    }
    fn words(&self) -> Vec<u64> {
        self.arr().iter().map(J::u64).collect()
    }
    fn w<const N: usize>(&self) -> [u64; N] {
        self.words().try_into().expect("length")
    }
}

fn parse(b: &[u8], i: &mut usize) -> J {
    while b[*i].is_ascii_whitespace() {
        *i += 1;
    }
    let close = |b: &[u8], i: &mut usize, c: u8| {
        while b[*i].is_ascii_whitespace() || b[*i] == b',' {
            *i += 1;
        }
        let end = b[*i] == c;
        if end {
            *i += 1;
        }
        end
    };
    match b[*i] {
        b'{' => {
            *i += 1;
            let mut v = vec![];
            while !close(b, i, b'}') {
                let J::Str(k) = parse(b, i) else {
                    panic!("a key")
                };
                while b[*i] != b':' {
                    *i += 1;
                }
                *i += 1;
                v.push((k, parse(b, i)));
            }
            J::Obj(v)
        }
        b'[' => {
            *i += 1;
            let mut v = vec![];
            while !close(b, i, b']') {
                v.push(parse(b, i));
            }
            J::Arr(v)
        }
        b'n' => {
            assert!(b[*i..].starts_with(b"null"), "a literal");
            *i += 4;
            J::Null
        }
        b'"' => {
            let s = *i + 1;
            *i = s + b[s..].iter().position(|&c| c == b'"').unwrap();
            assert!(!b[s..*i].contains(&b'\\'), "escapes are not read");
            *i += 1;
            J::Str(String::from_utf8(b[s..*i - 1].to_vec()).unwrap())
        }
        _ => {
            let s = *i;
            while b[*i].is_ascii_digit() {
                *i += 1;
            }
            J::Num(
                std::str::from_utf8(&b[s..*i])
                    .unwrap()
                    .parse()
                    .expect("a non-negative integer"),
            )
        }
    }
}

fn file(m: PoolMatrix) -> &'static str {
    match m {
        PoolMatrix::Mds => "hash-mds.json",
        PoolMatrix::P2 => "hash-p2.json",
    }
}

/// `smartcontracts/vectors/pqz-pool/<set>/hash-<m>.json`, whatever set this build links
fn rows(s: PoolSet, m: PoolMatrix) -> J {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../smartcontracts/vectors/pqz-pool")
        .join(s.name())
        .join(file(m));
    let t = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    parse(&t, &mut 0)
}

/// every instance: (set, matrix), PQP-0010's order (`n2304-kmax4096`, `n2560-kmax16384`, `n2048-kmax1024`, each Cauchy
/// then Poseidon2)
fn instances() -> Vec<(PoolSet, PoolMatrix)> {
    PoolSet::ALL
        .iter()
        .flat_map(|&s| PoolMatrix::BOTH.map(|m| (s, m)))
        .collect()
}

/// one instance's rows through the export: every compress, sponge and tcompress row of its file (`f` = the hash of
/// each row's inputs under the set named, its expected word); the words fed to `out`
fn each_row(
    s: PoolSet,
    m: PoolMatrix,
    mut f: impl FnMut(&str, Result<[u64; 8], HashError>, [u64; 8]),
) {
    let k = rows(s, m);
    for r in k.get("compress").arr() {
        f(
            "compress",
            compress(s, m, &r.get("left").w(), &r.get("right").w()),
            r.get("output").w(),
        );
    }
    for r in k.get("sponge").arr() {
        let got = sponge(
            s,
            m,
            r.get("tag").u64(),
            &r.get("dom").w(),
            &r.get("input").words(),
        );
        f("sponge", got, r.get("output").w());
    }
    for r in k.get("tcompress").arr() {
        let got = tcompress(
            s,
            m,
            r.get("tag").u64(),
            &r.get("dom").w(),
            &r.get("x").w(),
            &r.get("y").w(),
        );
        f("tcompress", got, r.get("output").w());
    }
}

/// the carried constants of one instance, byte for byte as the generator wrote them (its JSON's `constants`, `q`,
/// `label`)
fn constants_are_generated(s: PoolSet, m: PoolMatrix) {
    let (c, k) = (constants(s, m), rows(s, m));
    let g = k.get("constants");
    let at = format!("{} {m:?}", s.name());
    assert_eq!(c.label, k.get("label").str(), "{at}: label");
    assert_eq!(c.q, k.get("q").u64(), "{at}: q");
    assert_eq!(c.rf as u64, k.get("rf").u64(), "{at}: RF");
    assert_eq!(c.rc_part.len() as u64, k.get("rp").u64(), "{at}: RP");
    let full: Vec<Vec<u64>> = g.get("RC_FULL").arr().iter().map(J::words).collect();
    assert_eq!(
        c.rc_full.iter().map(|r| r.to_vec()).collect::<Vec<_>>(),
        full,
        "{at}: RC_FULL"
    );
    assert_eq!(c.rc_part, g.get("RC_PART").words(), "{at}: RC_PART");
    let me: Vec<Vec<u64>> = g.get("ME").arr().iter().map(J::words).collect();
    assert_eq!(
        c.me.iter().map(|r| r.to_vec()).collect::<Vec<_>>(),
        me,
        "{at}: ME"
    );
    assert_eq!(c.mu.to_vec(), g.get("MU").words(), "{at}: MU");
    assert_eq!(c.iv.to_vec(), g.get("IV").words(), "{at}: IV");
}

/// the carried constants and every row's output of the six instances, in one digest
fn fingerprint() -> [u8; 32] {
    let mut h = Keccak256::new();
    for (s, m) in instances() {
        let c = constants(s, m);
        h.update(c.label.as_bytes());
        let words = [c.q, c.rf as u64]
            .into_iter()
            .chain(c.rc_full.iter().flatten().copied())
            .chain(c.rc_part.iter().copied())
            .chain(c.me.iter().flatten().copied())
            .chain(c.mu.iter().copied())
            .chain(c.iv.iter().copied());
        words.for_each(|w| h.update(w.to_be_bytes()));
        each_row(s, m, |_, got, _| {
            got.unwrap().iter().for_each(|w| h.update(w.to_be_bytes()))
        });
    }
    h.finalize().into()
}

/// the fingerprint of the six instances: the same at every build (the generator's constants and the hash rows of
/// `hash-*.json` at the three pool sets; recorded at the first build of this test, n2304-kmax4096)
const ALL_SETS_FINGERPRINT: &str =
    "9ce63db02e1fd5f5bb479976a3c82acb06ee1a1ee3764f666385a900fa1d24b2";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// the build's own set, if it has a pool
fn build_set() -> Option<PoolSet> {
    PoolSet::ALL
        .into_iter()
        .find(|s| s.name() == pqz_ffi::stmt::SET)
}

/// Every build carries the six instances and hashes them: each row of each set's file through the export, the carried
/// constants equal to the generator's, and one digest of both the same at every build (the four builds pin one value)
#[test]
fn all_sets_hash_in_every_build() {
    for (s, m) in instances() {
        constants_are_generated(s, m);
        each_row(s, m, |what, got, want| {
            assert_eq!(got, Ok(want), "{} {m:?} {what}", s.name())
        });
    }
    let fp = hex(&fingerprint());
    println!(
        "build {}: six instances' fingerprint {fp}",
        pqz_ffi::stmt::SET
    );
    assert_eq!(
        fp, ALL_SETS_FINGERPRINT,
        "the six instances differ from the other builds'"
    );
}

/// The build's own set: its carried constants byte-identical to the one-set constants the build links (pqzh-ligero's
/// `pool::hash::{mds, p2}`, unchanged by this task), and the export equal to that one-set hash on fixed inputs. The
/// control of the other side: a build without a pool links no pool set
#[test]
fn active_set_constants_identical() {
    #[cfg(feature = "pqzh")]
    {
        use pqzh_ligero::fq::Fq;
        use pqzh_ligero::pool::hash::{self as one, mds, p2};
        let s = build_set().expect("a build with PQZH links a pool set");
        let same = |m: PoolMatrix,
                    label: &str,
                    q: u64,
                    rf: usize,
                    rcf: &[[u64; 16]],
                    rcp: &[u64],
                    me: &[[u64; 16]; 16],
                    mu: &[u64; 16],
                    iv: &[u64; 6]| {
            let c = constants(s, m);
            assert_eq!((c.label, c.q, c.rf), (label, q, rf), "{m:?}");
            assert_eq!((c.rc_full, c.rc_part), (rcf, rcp), "{m:?}");
            assert_eq!((c.me, c.mu, c.iv), (me, mu, iv), "{m:?}");
        };
        same(
            PoolMatrix::Mds,
            mds::LABEL,
            mds::Q,
            mds::RF,
            &mds::RC_FULL,
            &mds::RC_PART,
            &mds::ME,
            &mds::MU,
            &mds::IV,
        );
        same(
            PoolMatrix::P2,
            p2::LABEL,
            p2::Q,
            p2::RF,
            &p2::RC_FULL,
            &p2::RC_PART,
            &p2::ME,
            &p2::MU,
            &p2::IV,
        );
        assert_eq!(constants(s, PoolMatrix::Mds).q, pqzh_ligero::fq::Q);
        // the export against the one-set hash of the linked build, on inputs that are not the rows'
        let w = |i: u64| -> [u64; 8] {
            std::array::from_fn(|j| {
                (i * 0x9E37_79B9_7F4A + j as u64 * 0x1234_5678_9AB) % pqzh_ligero::fq::Q
            })
        };
        let f = |a: [u64; 8]| -> [Fq; 8] { a.map(Fq) };
        let back = |a: [Fq; 8]| -> [u64; 8] { a.map(|x| x.0) };
        for (m, om) in [
            (PoolMatrix::Mds, one::PoolMatrix::Mds),
            (PoolMatrix::P2, one::PoolMatrix::P2),
        ] {
            for i in 0..4 {
                let (x, y, d) = (w(i), w(i + 9), w(i + 17));
                let dom: [u64; 6] = std::array::from_fn(|j| d[j]);
                assert_eq!(
                    compress(s, m, &x, &y),
                    Ok(back(one::compress(om, &f(x), &f(y))))
                );
                let tc = one::tcompress(om, 14, &dom.map(Fq), &f(x), &f(y));
                assert_eq!(tcompress(s, m, 14, &dom, &x, &y), Ok(back(tc)));
                let msg: Vec<u64> = x.iter().chain(&y).take(11 + i as usize).copied().collect();
                let sp = one::sponge(
                    om,
                    13,
                    &dom.map(Fq),
                    &msg.iter().map(|&v| Fq(v)).collect::<Vec<_>>(),
                );
                assert_eq!(sponge(s, m, 13, &dom, &msg), Ok(back(sp)));
            }
        }
    }
    #[cfg(not(feature = "pqzh"))]
    assert_eq!(build_set(), None, "a build without PQZH links no pool set");
}

/// The build's dependency tree, from cargo (`cargo tree -e normal` at this build's own features): whether
/// `pqzh-ligero` is in it
fn ligero_in_tree() -> bool {
    let feats: Vec<&str> = [
        ("set-n2048-kmax1024", cfg!(feature = "set-n2048-kmax1024")),
        ("set-n2304-kmax4096", cfg!(feature = "set-n2304-kmax4096")),
        ("set-n2560-kmax16384", cfg!(feature = "set-n2560-kmax16384")),
        ("set-n2816-kmax65536", cfg!(feature = "set-n2816-kmax65536")),
        ("pqzh", cfg!(feature = "pqzh")),
        ("pqzl-rust", cfg!(feature = "pqzl-rust")),
        ("pqzl-c", cfg!(feature = "pqzl-c")),
        ("prove", cfg!(feature = "prove")),
        ("fndsa-multi", cfg!(feature = "fndsa-multi")),
        ("test-hooks", cfg!(feature = "test-hooks")),
        ("hazmat", cfg!(feature = "hazmat")),
    ]
    .into_iter()
    .filter_map(|(f, on)| on.then_some(f))
    .collect();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "-e",
            "normal",
            "--prefix",
            "none",
            "--no-default-features",
            "--manifest-path",
        ])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .args(["--features", &feats.join(",")])
        .output()
        .expect("cargo tree runs");
    let t = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && t.starts_with("pqz-ffi v"),
        "cargo tree: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    t.lines().any(|l| l.starts_with("pqzh-ligero v"))
}

/// Fact 1: the `n2816-kmax65536` build, without the feature `pqzh` and without `pqzh-ligero` in its tree (both asserted),
/// carries the three pool sets' constants and computes their hash. The control, so the two assertions can fail: a
/// pool-set build has `pqzh` on and `pqzh-ligero` in its tree, with the same constants and the same hash
#[test]
fn no_ligero_build_carries_pool_hash() {
    let no_ligero = pqz_ffi::stmt::SET == "n2816-kmax65536";
    assert_eq!(
        cfg!(feature = "pqzh"),
        !no_ligero,
        "feature pqzh at {}",
        pqz_ffi::stmt::SET
    );
    assert_eq!(
        ligero_in_tree(),
        !no_ligero,
        "pqzh-ligero in the tree at {}",
        pqz_ffi::stmt::SET
    );
    for (s, m) in instances() {
        constants_are_generated(s, m);
        each_row(s, m, |what, got, want| {
            assert_eq!(got, Ok(want), "{} {m:?} {what}", s.name())
        });
    }
}

/// Fact 2: through the export, each set and both matrices: the hash of the fixed inputs is the set's known answer (the
/// rows its own one-set build gives); the same inputs under another set's name give another word (or a refusal: a word
/// at or above that set's q), so no set answers for another
#[test]
fn export_hash_equals_set_constants() {
    for (s, m) in instances() {
        let mut n = 0;
        each_row(s, m, |what, got, want| {
            assert_eq!(got, Ok(want), "{} {m:?} {what}", s.name());
            n += 1;
        });
        assert_eq!(n, 4 + 7 + 7, "{} {m:?}: the rows read", s.name());
        let k = rows(s, m);
        for o in PoolSet::ALL.into_iter().filter(|&o| o != s) {
            for r in k.get("tcompress").arr() {
                let got = tcompress(
                    o,
                    m,
                    r.get("tag").u64(),
                    &r.get("dom").w(),
                    &r.get("x").w(),
                    &r.get("y").w(),
                );
                assert_ne!(
                    got,
                    Ok(r.get("output").w()),
                    "{}'s row under {}",
                    s.name(),
                    o.name()
                );
            }
            for r in k.get("sponge").arr() {
                let got = sponge(
                    o,
                    m,
                    r.get("tag").u64(),
                    &r.get("dom").w(),
                    &r.get("input").words(),
                );
                assert_ne!(
                    got,
                    Ok(r.get("output").w()),
                    "{}'s row under {}",
                    s.name(),
                    o.name()
                );
            }
        }
        // the other matrix of the same set is another hash too
        let other = if m == PoolMatrix::Mds {
            PoolMatrix::P2
        } else {
            PoolMatrix::Mds
        };
        let r = &k.get("compress").arr()[0];
        assert_ne!(
            compress(s, other, &r.get("left").w(), &r.get("right").w()),
            Ok(r.get("output").w())
        );
    }
}

/// The export's refusals: a word at or above the set's q (one operand at a time, each position kind), a tag at or above
/// q, a sponge length outside 1..=19; each beside its accepted control
#[test]
fn export_refuses_non_canonical() {
    for (s, m) in instances() {
        let q = constants(s, m).q;
        let (z8, z6) = ([0u64; 8], [0u64; 6]);
        let mut x = z8;
        assert!(compress(s, m, &x, &z8).is_ok(), "the control");
        x[3] = q - 1;
        assert!(compress(s, m, &x, &z8).is_ok(), "q - 1 is canonical");
        x[3] = q;
        assert_eq!(compress(s, m, &x, &z8), Err(HashError::NotCanonical));
        assert_eq!(compress(s, m, &z8, &x), Err(HashError::NotCanonical));
        assert_eq!(
            tcompress(s, m, 3, &z6, &x, &z8),
            Err(HashError::NotCanonical)
        );
        assert_eq!(
            tcompress(s, m, 3, &z6, &z8, &x),
            Err(HashError::NotCanonical)
        );
        let mut d = z6;
        d[5] = u64::MAX;
        assert_eq!(
            tcompress(s, m, 3, &d, &z8, &z8),
            Err(HashError::NotCanonical)
        );
        assert_eq!(sponge(s, m, 13, &d, &[1]), Err(HashError::NotCanonical));
        assert_eq!(
            sponge(s, m, 13, &z6, &[1, 2, q]),
            Err(HashError::NotCanonical)
        );
        assert!(sponge(s, m, 13, &z6, &[1, 2, q - 1]).is_ok(), "the control");
        assert_eq!(sponge(s, m, q, &z6, &[1]), Err(HashError::Tag));
        assert_eq!(tcompress(s, m, q, &z6, &z8, &z8), Err(HashError::Tag));
        assert!(sponge(s, m, q - 1, &z6, &[1]).is_ok(), "the control");
        assert_eq!(sponge(s, m, 13, &z6, &[]), Err(HashError::Length));
        assert_eq!(sponge(s, m, 13, &z6, &[0; 20]), Err(HashError::Length));
        assert!(sponge(s, m, 13, &z6, &[0; 19]).is_ok(), "the control");
    }
}

/// The `pqz_*` exports of `so`, read as ffi/run.sh's symbol scan reads them (`nm -D --defined-only`, type T, prefix
/// `pqz_`), sorted
fn c_abi(so: &std::path::Path) -> Vec<String> {
    let out = std::process::Command::new("nm")
        .args(["-D", "--defined-only"])
        .arg(so)
        .output()
        .expect("nm runs");
    assert!(out.status.success(), "nm {}", so.display());
    let mut v: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| match l.split_whitespace().collect::<Vec<_>>()[..] {
            [_, "T", n] if n.starts_with("pqz_") => Some(n.to_string()),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

/// every `libpqz_ffi.so` of this test's profile: the profile's directory is the nearest ancestor of the test's executable
/// with `build/` (cargo's build-dir layout: `build/pqz-ffi/<hash>/out/`, where `cargo test` builds the library) or
/// `deps/` (the old layout), and its uplifted copy
fn libraries() -> Vec<std::path::PathBuf> {
    let exe = std::env::current_exe().unwrap();
    let prof = exe
        .ancestors()
        .skip(1)
        .find(|d| d.join("build").is_dir() || d.join("deps").is_dir())
        .unwrap();
    let mut v = vec![prof.join("libpqz_ffi.so"), prof.join("deps/libpqz_ffi.so")];
    if let Ok(rd) = std::fs::read_dir(prof.join("build/pqz-ffi")) {
        v.extend(rd.flatten().map(|e| e.path().join("out/libpqz_ffi.so")));
    }
    v.retain(|p| p.is_file());
    v
}

/// C-1: the C ABI gains no symbol: the `pqz_*` exports are pqz_ffi.h's list before this task (ffi/run.sh's pinned list;
/// `pqz_fndsa_multi*` with the feature `fndsa-multi` only). Every library of the profile is read: one is this build's
/// (its list exactly, at this build's features), none exports a name outside the list (a library of other features has
/// the list without `pqz_fndsa_multi*`). The control: the same compare with one export added fails
#[cfg(target_os = "linux")]
#[test]
fn export_adds_no_c_symbol() {
    let base = [
        "pqz_fndsa_verify",
        "pqz_max_input",
        "pqz_pool_rows",
        "pqz_precompile",
        "pqz_precompile_bytes",
    ];
    let multi = ["pqz_fndsa_multi", "pqz_fndsa_multi_max_input"];
    let allowed = |v: &[String]| {
        let mut b: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        b.sort();
        let mut a: Vec<String> = base.iter().chain(&multi).map(|s| s.to_string()).collect();
        a.sort();
        v == b || v == a
    };
    let mut want: Vec<String> = base.iter().map(|s| s.to_string()).collect();
    if cfg!(feature = "fndsa-multi") {
        want.extend(multi.map(String::from));
    }
    want.sort();
    let libs = libraries();
    assert!(!libs.is_empty(), "no libpqz_ffi.so in this test's profile");
    let mut this_build = false;
    for so in &libs {
        let got = c_abi(so);
        assert!(
            allowed(&got),
            "the C ABI's exports of {}: {got:?}",
            so.display()
        );
        this_build |= got == want;
        let mut more = got.clone();
        more.push("pqz_pool_hash".into());
        more.sort();
        assert!(!allowed(&more), "the control: one export added is seen");
    }
    assert!(
        this_build,
        "no library with this build's exports {want:?} among {libs:?}"
    );
}
