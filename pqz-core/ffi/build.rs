//! Feature `pqzl-c` (without it no C is compiled): builds libpqz (the PQZL C core) as build.sh does: the same
//! sources, `-std=gnu11 -O2 -fno-builtin -fno-math-errno -ffp-contract=off`, the specialised verifier (`-DPQZ_SV`),
//! native with `-fstack-protector-strong`; wasm32 freestanding (`-DPQZ_FREESTANDING`, src/freestanding) with
//! pqz_wasm_rt.c's 128-bit helpers only (their shifts are branch-free, the prover shifts by secret amounts; Rust's
//! compiler_builtins provides mem*). Then the symbol scan (../pqzl/check_symbols.sh) on the archive: no malloc,
//! stdio, libm, GMP, MPFR. Always: the self-test proofs from the REGISTER rows of
//! smartcontracts/vectors/pqz/proof_{pqzl,pqzh}.json (bytes for include_bytes!); for a parameter set other than
//! n2048-kmax1024 from smartcontracts/vectors/pqz/<set>/proof_{pqzl,pqzh}.json (PQZH: every set with it, plan 5h Task 8c
//! part 2; a build without feature `pqzh` compiles an empty PQZH proof).
//! A missing proof_pqzl.json fails the build (8b review m4: never a silently empty self-test proof), except with
//! PQZ_VECTORS_BOOTSTRAP=1, which vectors/run.sh write sets for its first build only (pqz-vectors then writes the
//! vectors and the rebuild compiles them in; --check flags stale self-test proofs).
use std::path::{Path, PathBuf};
use std::{env, fs};

// the pool self-test's source-row loader (shared with tests/ffi.rs)
include!("pool_selftest_src.rs");

/// The parameter set of this build: the one feature `set-<set>` (pqz-stmt refuses any other count), from cargo's
/// CARGO_FEATURE_SET_<SET> variable (`n2304-kmax4096` <- `N2304_KMAX4096`).
fn set() -> String {
    let s: Vec<String> = env::vars()
        .filter_map(|(k, _)| {
            k.strip_prefix("CARGO_FEATURE_SET_")
                .map(|x| x.to_lowercase().replace('_', "-"))
        })
        .collect();
    assert_eq!(
        s.len(),
        1,
        "exactly one parameter set feature set-<set>: {s:?}"
    );
    s[0].clone()
}

/// The set's vectors directory: n2048-kmax1024 at the canonical path the contracts read until plan 5h Task 8d part 2,
/// every other set below it.
fn vectors_dir(core: &Path, set: &str) -> PathBuf {
    let v = core.join("../../smartcontracts/vectors/pqz");
    if set == "n2048-kmax1024" {
        v
    } else {
        v.join(set)
    }
}

fn main() {
    let core = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../pqzl"); // the PQZL C core
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let set = set();
    let set = set.as_str();
    #[cfg(feature = "pqzl-c")]
    c_core(&core, &out, set);

    // the self-test's compiled-in R_REG proofs (D13): the REGISTER rows of the canonical vectors (D9: read in place,
    // no copy here); written by this crate's pqz-vectors binary
    let vec = vectors_dir(&core, set);
    let pqzh = env::var_os("CARGO_FEATURE_PQZH").is_some();
    println!("cargo:rerun-if-env-changed=PQZ_VECTORS_BOOTSTRAP");
    let boot = env::var("PQZ_VECTORS_BOOTSTRAP").as_deref() == Ok("1");
    for id in ["pqzl", "pqzh"] {
        let src = vec.join(format!("proof_{id}.json"));
        println!("cargo:rerun-if-changed={}", src.display());
        if id == "pqzh" && !pqzh {
            fs::write(out.join(format!("{id}_reg.bin")), []).unwrap();
            continue;
        }
        if !src.exists() {
            assert!(boot, "{}: missing; set {set} needs its vectors (PQZ_VECTORS_BOOTSTRAP=1 only for the first build of \
                           ffi/vectors/run.sh write)", src.display());
            fs::write(out.join(format!("{id}_reg.bin")), []).unwrap();
            continue;
        }
        let j = fs::read_to_string(&src).unwrap_or_else(|e| panic!("{}: {e}", src.display()));
        let row = &j[j.find("\"form\": \"REGISTER\"").expect("REGISTER row")..];
        let hex = &row[row.find("\"proof\": \"").expect("proof field") + 10..];
        let hex = &hex[..hex.find('"').unwrap()];
        let nib = |c: u8| (c as char).to_digit(16).expect("proof hex") as u8;
        let bin: Vec<u8> = hex
            .as_bytes()
            .chunks(2)
            .map(|p| nib(p[0]) << 4 | nib(p[1]))
            .collect();
        fs::write(out.join(format!("{id}_reg.bin")), bin).unwrap();
    }

    // op 15's pairs (PQP-0051; pqz-pool L0 Task 21): at a set with a pool (its generated hash output says HAS_POOL) and
    // feature `pqzh`, the valid statement and proof of each pool id from smartcontracts/vectors/pqz-pool/<set>/
    // selftest.json's source rows (D9: read in place); a missing file or a row without stored bytes fails the build
    // (PQZ_VECTORS_BOOTSTRAP=1 aside, as above); elsewhere empty
    let hash_rs = core
        .join("../params/sets")
        .join(set)
        .join("rust/pool_hash_mds.rs");
    println!("cargo:rerun-if-changed={}", hash_rs.display());
    let has_pool = fs::read_to_string(&hash_rs)
        .map(|t| t.contains("pub const HAS_POOL: bool = true;"))
        .unwrap_or(false);
    let pool_dir = core.join("../../smartcontracts/vectors/pqz-pool").join(set);
    let st = pool_dir.join("selftest.json");
    println!("cargo:rerun-if-changed={}", st.display());
    let mut pairs = vec![(Vec::new(), Vec::new()); 2];
    if has_pool && pqzh && !(boot && !st.exists()) {
        println!(
            "cargo:rerun-if-changed={}",
            pool_dir.join("proofs").display()
        );
        let rows = pool_sources(&pool_dir).unwrap_or_else(|e| panic!("{e}"));
        for (i, (_, stmt, proof)) in rows.into_iter().enumerate() {
            pairs[i] = (stmt, proof);
        }
    }
    for (m, (stmt, proof)) in ["mds", "p2"].iter().zip(pairs) {
        fs::write(out.join(format!("pool_{m}_stmt.bin")), stmt).unwrap();
        fs::write(out.join(format!("pool_{m}_proof.bin")), proof).unwrap();
    }

    // fndsa512-multi's OP_SELFTEST vector (spec CTR-PQZ-0052; plan 2026-12-13-fndsa-multi-l01 Task 12), feature
    // `fndsa-multi`: the input of kat-1 (N = 1) of smartcontracts/vectors/fndsa-multi/vectors.json (D9: read in place);
    // a missing file or row fails the build; without the feature empty
    let fm = out.join("fndsa_multi_selftest.bin");
    if env::var_os("CARGO_FEATURE_FNDSA_MULTI").is_some() {
        let src = core.join("../../smartcontracts/vectors/fndsa-multi/vectors.json");
        println!("cargo:rerun-if-changed={}", src.display());
        let j = fs::read_to_string(&src).unwrap_or_else(|e| panic!("{}: {e}", src.display()));
        let row = j
            .lines()
            .find(|l| l.starts_with("{\"id\":\"kat-1\",\"count\":1,"))
            .expect("kat-1 (N = 1)");
        let hex = &row[row.find("\"input\":\"0x").expect("input field") + 11..];
        let hex = &hex[..hex.find('"').unwrap()];
        let nib = |c: u8| (c as char).to_digit(16).expect("input hex") as u8;
        let bin: Vec<u8> = hex
            .as_bytes()
            .chunks(2)
            .map(|p| nib(p[0]) << 4 | nib(p[1]))
            .collect();
        fs::write(fm, bin).unwrap();
    } else {
        fs::write(fm, []).unwrap();
    }
}

#[cfg(feature = "pqzl-c")]
fn c_core(core: &Path, out: &Path, set: &str) {
    let wasm = env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "wasm32";

    // lazer.h as build.sh's lazer_h() assembles it
    let inc = out.join("include");
    fs::create_dir_all(&inc).unwrap();
    let rd = |p: &str| fs::read_to_string(core.join(p)).unwrap();
    let h = format!(
        "{}\n#ifndef LAZER_CONFIG_H\n#define LAZER_CONFIG_H\n{}#endif\n\n{}\n/* PQZ: no CRT moduli tables (upstream \
         moduli.h); generated rings name them, the fork ignores them */\n#define moduli_d64 ((const modulus_srcptr *)0)\n\
         #define moduli_d128 ((const modulus_srcptr *)0)\n",
        rd("lazer/lazer-in1.h"),
        rd("lazer/config.h"),
        rd("lazer/lazer-in2.h")
    );
    fs::write(inc.join("lazer.h"), h).unwrap();

    let mut b = cc::Build::new();
    b.no_default_flags(true).cargo_warnings(false);
    if !wasm {
        b.compiler(env::var("CC").unwrap_or("clang".into()));
    }
    for f in [
        "-std=gnu11",
        "-O2",
        "-fno-builtin",
        "-fno-math-errno",
        "-ffp-contract=off",
        "-DPQZ_SV",
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
        "-Wno-unused-function",
        "-Wno-sign-compare",
    ] {
        b.flag(f);
    }
    // the parameter set of this build (feature set-<set>, the same as pqz-stmt's and the Rust core's)
    let setdir = core.join("../params/sets").join(set);
    b.include(&inc)
        .include(core.join("src"))
        .include(core.join("lazer"))
        .include(&setdir);
    for f in [
        "pqz_lazer",
        "pqz_ntt",
        "pqz_arena",
        "pqz_rel",
        "pqz_keys",
        "pqz_sv",
    ] {
        b.file(core.join(format!("src/{f}.c")));
    }
    if wasm {
        for f in [
            "--target=wasm32-unknown-unknown",
            "-ffreestanding",
            "-DPQZ_FREESTANDING",
        ] {
            b.flag(f);
        }
        b.include(core.join("src/freestanding"));
        b.file("csrc/wasm_ti3.c");
    } else {
        for f in [
            "-fPIC",
            "-fstack-protector-strong",
            "-ffunction-sections",
            "-fdata-sections",
        ] {
            b.flag(f);
        }
    }
    // feature `fuzz` (pqz-core/fuzz): ASan + UBSan (minus the upstream nits of STATUS.md Open 4, as sv/fuzz.sh),
    // libFuzzer coverage, the test hooks; the sanitizer runtime is linked by the fuzz target, so no symbol scan
    let fuzz = env::var_os("CARGO_FEATURE_FUZZ").is_some();
    if fuzz {
        // every UBSan check, vla-bound and pointer-overflow included since review Q-F (owner 2026-10-19)
        for f in [
            "-g",
            "-fno-omit-frame-pointer",
            "-DPQZ_TEST_HOOKS",
            "-fsanitize=address,undefined,fuzzer-no-link",
            "-fno-sanitize-recover=all",
        ] {
            b.flag(f);
        }
    }
    // review round 2, Q-G: the C prover's constant time depends on the compiler (fix E was checked with clang 18;
    // E-constant-time.md): record which one built this archive in the build script's log (target/*/build/pqz-ffi-*/output)
    let cc = b.get_compiler();
    let ver = std::process::Command::new(cc.path())
        .arg("--version")
        .output();
    let ver = ver.map(|o| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .to_string()
    });
    println!(
        "pqz-ffi C core compiler: {} ({})",
        cc.path().display(),
        ver.unwrap_or_else(|e| e.to_string())
    );
    b.compile("pqz");

    if !fuzz {
        let st = std::process::Command::new(core.join("check_symbols.sh"))
            .arg(out.join("libpqz.a"))
            .output()
            .unwrap();
        if !st.status.success() {
            panic!("check_symbols.sh: {}", String::from_utf8_lossy(&st.stderr));
        }
    }

    for d in ["src", "lazer", "check_symbols.sh"] {
        println!("cargo:rerun-if-changed={}", core.join(d).display());
    }
    println!("cargo:rerun-if-changed={}", setdir.display());
    println!("cargo:rerun-if-changed=csrc");
}
