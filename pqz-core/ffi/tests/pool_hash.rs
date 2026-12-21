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

// ---- review F-1: a plain `u128 %` reference of the three primitives over the carried constants ----

struct Plain(&'static ph::Consts);

impl Plain {
    fn add(&self, a: u64, b: u64) -> u64 {
        ((a as u128 + b as u128) % self.0.q as u128) as u64
    }
    fn mul(&self, a: u64, b: u64) -> u64 {
        ((a as u128 * b as u128) % self.0.q as u128) as u64
    }
    fn ext(&self, s: &mut [u64; 16]) {
        let o: [u64; 16] = std::array::from_fn(|i| {
            self.0.me[i]
                .iter()
                .zip(s.iter())
                .fold(0, |a, (&m, &x)| self.add(a, self.mul(m, x)))
        });
        *s = o;
    }
    fn full(&self, rc: &[u64; 16], s: &mut [u64; 16]) {
        for (x, &c) in s.iter_mut().zip(rc) {
            let y = self.add(*x, c);
            *x = self.mul(self.mul(y, y), y);
        }
        self.ext(s);
    }
    fn permute(&self, s: &mut [u64; 16]) {
        let c = self.0;
        self.ext(s);
        c.rc_full[..c.rf / 2].iter().for_each(|rc| self.full(rc, s));
        for &k in c.rc_part {
            let y = self.add(s[0], k);
            s[0] = self.mul(self.mul(y, y), y);
            let sum = s.iter().fold(0, |a, &x| self.add(a, x));
            for (x, &mu) in s.iter_mut().zip(c.mu) {
                *x = self.add(self.mul(mu, *x), sum);
            }
        }
        c.rc_full[c.rf / 2..].iter().for_each(|rc| self.full(rc, s));
    }
    fn node(&self, mut s: [u64; 16]) -> [u64; 8] {
        let l = s;
        self.permute(&mut s);
        std::array::from_fn(|i| self.add(s[i], l[i]))
    }
    fn cap(&self, tag: u64, len: usize, dom: &[u64; 6]) -> [u64; 8] {
        std::array::from_fn(|i| match i {
            0 => tag,
            1 => len as u64,
            _ => self.add(self.0.iv[i - 2], dom[i - 2]),
        })
    }
    fn compress(&self, l: &[u64; 8], r: &[u64; 8]) -> [u64; 8] {
        self.node(std::array::from_fn(|i| if i < 8 { l[i] } else { r[i - 8] }))
    }
    fn tcompress(&self, tag: u64, dom: &[u64; 6], x: &[u64; 8], y: &[u64; 8]) -> [u64; 8] {
        let k = self.cap(tag, 16, dom);
        self.node(std::array::from_fn(|i| {
            if i < 8 {
                x[i]
            } else {
                self.add(y[i - 8], k[i - 8])
            }
        }))
    }
    fn sponge(&self, tag: u64, dom: &[u64; 6], msg: &[u64]) -> [u64; 8] {
        let mut s = [0u64; 16];
        s[8..].copy_from_slice(&self.cap(tag, msg.len(), dom));
        for c in msg.chunks(8) {
            for (x, &w) in s.iter_mut().zip(c) {
                *x = self.add(*x, w);
            }
            self.permute(&mut s);
        }
        std::array::from_fn(|i| s[i])
    }
}

/// Review F-1: the export against a plain `u128 %` reference (above) at all six instances, at the edges the rows do not
/// reach: every word `q - 1`, every word 0, a mixed row (0, 1, q - 1, q - 2 and spread words), every sponge length
/// 1..=19, tags 0, 13 and q - 1. The positive control: the reference reproduces every row of the instance's
/// `hash-*.json` first (the permute rows' 16 output words included)
#[test]
fn export_equals_plain_reference() {
    for (s, m) in instances() {
        let p = Plain(constants(s, m));
        let (k, q, at) = (rows(s, m), p.0.q, format!("{} {m:?}", s.name()));
        // re-review R1-codex-F-5: every permute row, all 16 output words
        let perm = k.get("permute").arr();
        assert!(!perm.is_empty(), "{at}: no permute row");
        for r in perm {
            let mut st: [u64; 16] = r.get("input").words().try_into().unwrap();
            p.permute(&mut st);
            assert_eq!(
                st.to_vec(),
                r.get("output").words(),
                "{at}: the reference, permute row"
            );
        }
        for r in k.get("compress").arr() {
            let got = p.compress(&r.get("left").w(), &r.get("right").w());
            assert_eq!(
                got,
                r.get("output").w(),
                "{at}: the reference, compress row"
            );
        }
        for r in k.get("sponge").arr() {
            let got = p.sponge(
                r.get("tag").u64(),
                &r.get("dom").w(),
                &r.get("input").words(),
            );
            assert_eq!(got, r.get("output").w(), "{at}: the reference, sponge row");
        }
        for r in k.get("tcompress").arr() {
            let (x, y) = (r.get("x").w(), r.get("y").w());
            let got = p.tcompress(r.get("tag").u64(), &r.get("dom").w(), &x, &y);
            assert_eq!(
                got,
                r.get("output").w(),
                "{at}: the reference, tcompress row"
            );
        }
        let mixed: [u64; 19] = std::array::from_fn(|i| match i % 5 {
            0 => 0,
            1 => 1,
            2 => q - 1,
            3 => q - 2,
            _ => (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) % q,
        });
        for w in [[q - 1; 19], [0; 19], mixed] {
            let a: [u64; 8] = std::array::from_fn(|i| w[i]);
            let b: [u64; 8] = std::array::from_fn(|i| w[i + 8]);
            let d: [u64; 6] = std::array::from_fn(|i| w[i + 13]);
            assert_eq!(compress(s, m, &a, &b), Ok(p.compress(&a, &b)), "{at} {w:?}");
            for tag in [0, 13, q - 1] {
                let want = p.tcompress(tag, &d, &a, &b);
                assert_eq!(
                    tcompress(s, m, tag, &d, &a, &b),
                    Ok(want),
                    "{at} {tag} {w:?}"
                );
                for n in 1..=ph::MAX_SPONGE {
                    let want = p.sponge(tag, &d, &w[..n]);
                    assert_eq!(
                        sponge(s, m, tag, &d, &w[..n]),
                        Ok(want),
                        "{at} {tag} {n} {w:?}"
                    );
                }
            }
        }
    }
}

/// Review F-2: the key chain's tags the export carries are pqzh-ligero's (PQP-0011's table), at every build with PQZH
#[cfg(feature = "pqzh")]
#[test]
fn key_chain_tags_equal_ligero() {
    use pqzh_ligero::pool::hash as one;
    assert_eq!(
        (ph::TAG_SPEND, ph::TAG_IVK, ph::TAG_ADDR),
        (one::TAG_SPEND, one::TAG_IVK, one::TAG_ADDR)
    );
}

/// Review E-3: the set and the matrix from a token's data (the set name, the `hashMatrix` byte); any other value refused,
/// no default
#[test]
fn set_and_matrix_from_token_data() {
    for s in PoolSet::ALL {
        assert_eq!(PoolSet::from_name(s.name()), Some(s));
    }
    for n in [
        "n2816-kmax65536",
        "",
        "N2304-KMAX4096",
        "n2304-kmax4096 ",
        "n2304",
    ] {
        assert_eq!(PoolSet::from_name(n), None, "{n:?}");
    }
    assert_eq!(PoolSet::from_name(pqz_ffi::stmt::SET), build_set());
    assert_eq!(PoolMatrix::from_u8(0), Some(PoolMatrix::Mds));
    assert_eq!(PoolMatrix::from_u8(1), Some(PoolMatrix::P2));
    for b in [2u8, 255] {
        assert_eq!(PoolMatrix::from_u8(b), None, "{b}");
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

/// every function `so` exports (`nm -D --defined-only`, type T: any name, not only `pqz_*`), sorted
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
            [_, "T", n] => Some(n.to_string()),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

/// the crate roots `Cs<id>_7pqz_ffi` (v0 mangling) in `f`'s symbol table: pqz-ffi as one build compiled it (the id
/// follows cargo's metadata of the unit, its features included), so the test executable and the library of the same
/// build share it, and a library of other features or another profile does not
fn crate_ids(f: &std::path::Path) -> std::collections::BTreeSet<String> {
    let out = std::process::Command::new("nm")
        .arg(f)
        .output()
        .expect("nm runs");
    assert!(out.status.success(), "nm {}", f.display());
    let mut ids = std::collections::BTreeSet::new();
    for l in String::from_utf8_lossy(&out.stdout).lines() {
        let mut t = l;
        while let Some(i) = t.find("_7pqz_ffi") {
            if let Some(j) = t[..i].rfind("Cs") {
                if t[j + 2..i].bytes().all(|b| b.is_ascii_alphanumeric()) {
                    ids.insert(t[j..i + 9].to_string());
                }
            }
            t = &t[i + 9..];
        }
    }
    ids
}

/// the test's profile directory: the nearest ancestor of the test's executable with `build/` (cargo's build-dir layout)
fn profile() -> std::path::PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .find(|d| d.join("build/pqz-ffi").is_dir())
        .expect("cargo's build-dir layout: <profile>/build/pqz-ffi/")
        .to_path_buf()
}

/// this build's cdylib, cargo's own artifact: `<prof>/build/pqz-ffi/<unit>/out/libpqz_ffi.so` beside the unit's rlib,
/// the one whose crate id is `me` (exactly one). The uplifted `<prof>/libpqz_ffi.so` is never read: it is a hard link
/// that a later rebuild of the unit leaves behind, so it can be a stale copy of the same crate id (re-review
/// R1-codex-E-2: the crate id follows the unit's metadata, not the code)
fn this_build(
    prof: &std::path::Path,
    me: &std::collections::BTreeSet<String>,
) -> std::path::PathBuf {
    let mut v: Vec<std::path::PathBuf> = std::fs::read_dir(prof.join("build/pqz-ffi"))
        .unwrap()
        .flatten()
        .map(|e| e.path().join("out/libpqz_ffi.so"))
        .filter(|so| so.is_file() && so.with_file_name("libpqz_ffi.rlib").is_file())
        .filter(|so| !crate_ids(so).is_disjoint(me))
        .collect();
    assert_eq!(v.len(), 1, "one library of this build ({me:?}): {v:?}");
    v.pop().unwrap()
}

/// C-1: the C ABI gains no symbol. This build's library is the one whose pqz-ffi crate id is the test executable's
/// (review E-4, A-6, codex E-2: never any library of the profile), cargo's artifact of the unit (R1-codex-E-2: never the
/// uplifted copy, which can be stale); it exports exactly pqz_ffi.h's
/// list before this task (ffi/run.sh's pinned list; `pqz_fndsa_multi*` with the feature `fndsa-multi` only), every
/// exported function compared, whatever its name. The controls: one export added, prefixed or not, fails the compare;
/// a stale copy of the same crate id with another export list is not read
#[cfg(target_os = "linux")]
#[test]
fn export_adds_no_c_symbol() {
    let mut want: Vec<String> = [
        "pqz_fndsa_verify",
        "pqz_max_input",
        "pqz_pool_rows",
        "pqz_precompile",
        "pqz_precompile_bytes",
    ]
    .map(String::from)
    .to_vec();
    if cfg!(feature = "fndsa-multi") {
        want.extend(["pqz_fndsa_multi", "pqz_fndsa_multi_max_input"].map(String::from));
    }
    want.sort();
    let me = crate_ids(&std::env::current_exe().unwrap());
    assert_eq!(
        me.len(),
        1,
        "the test executable names one pqz-ffi build: {me:?}"
    );
    let so = this_build(&profile(), &me);
    assert_eq!(c_abi(&so), want, "the C ABI's exports of {}", so.display());
    for extra in ["pqz_pool_hash", "pool_hash_compress"] {
        let mut more = want.clone();
        more.push(extra.into());
        more.sort();
        assert_ne!(
            more, want,
            "the control: one export added ({extra}) is seen"
        );
    }
    // the stale-copy control (R1-codex-E-2): a profile whose uplifted copy has this build's crate id but another
    // export list (one name renamed in .dynstr, as a library left by an earlier build of other code); the selection
    // reads the unit's library, not the copy, which would fail the compare
    let fake = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("stale-copy-{}", std::process::id()));
    let unit = fake.join("build/pqz-ffi/u/out");
    std::fs::create_dir_all(&unit).unwrap();
    std::os::unix::fs::symlink(&so, unit.join("libpqz_ffi.so")).unwrap();
    std::fs::write(unit.join("libpqz_ffi.rlib"), b"").unwrap();
    let (from, to) = (b"pqz_max_input\0", b"pqz_max_inpuX\0");
    let mut b = std::fs::read(&so).unwrap();
    let at: Vec<usize> = b
        .windows(from.len())
        .enumerate()
        .filter(|(_, w)| w == from)
        .map(|(i, _)| i)
        .collect();
    assert!(
        !at.is_empty(),
        "the stale copy's name is in {}",
        so.display()
    );
    at.iter()
        .for_each(|&i| b[i..i + to.len()].copy_from_slice(to));
    std::fs::write(fake.join("libpqz_ffi.so"), b).unwrap();
    let stale = fake.join("libpqz_ffi.so");
    assert!(
        !crate_ids(&stale).is_disjoint(&me),
        "the stale copy has this build's crate id"
    );
    assert_ne!(
        c_abi(&stale),
        want,
        "the control: the stale copy fails the compare"
    );
    assert_eq!(
        this_build(&fake, &me),
        unit.join("libpqz_ffi.so"),
        "the stale copy is not read"
    );
    std::fs::remove_dir_all(&fake).unwrap();
}
