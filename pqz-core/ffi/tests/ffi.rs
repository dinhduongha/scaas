//! pqz-ffi tests (P6e Task 7): honest round trips of every form of both ids through the precompile, every decoder
//! rejection, the PQZL differential test (specialised vs generic verifier through the FFI), the self-test, the C
//! ABI's argument handling, the 1 MiB caller stack. Abort-freedom and the arena checks run in a fresh verify-only
//! process: `tests/verify_only.rs`.
mod common;
mod pool_common;

use std::sync::OnceLock;

use common::*;
use pqz_ffi::fixture;
use pqz_ffi::stmt;
use pqz_ffi::*;

/// Every form of both ids, proved once per process.
fn honest() -> &'static [Honest] {
    static H: OnceLock<Vec<Honest>> = OnceLock::new();
    H.get_or_init(prove_all)
}

#[test]
fn round_trip_every_form() {
    for h in honest() {
        let r = precompile(&h.input());
        eprintln!(
            "{} {}: proof {} B, input {} B, {:?}",
            if h.pqzl() { "PQZL" } else { "PQZH" },
            h.name(),
            h.proof.len(),
            h.input().len(),
            r
        );
        assert_eq!(r, Ok(VALID), "{}", h.name());
        assert_eq!(precompile(&h.input()), Ok(VALID), "same input twice");
    }
    // 8 forms each; op 7: PQZL M in {1, 2, 4, 8}, PQZH {1, 2, 4}, auditor on and off (P6-ANON D3 / D20)
    assert_eq!(honest().iter().filter(|h| h.pqzl()).count(), 8 + 8);
    assert_eq!(
        honest().iter().filter(|h| !h.pqzl()).count(),
        if PQZH { 8 + 6 } else { 0 }
    );
}

/// Op 7 (P6-ANON S3, D3): every built shape's input within `MAX_INPUT` with the id's worst-case proof (PQZL
/// `MAX_PROOF`, PQZH Ligero's exact bound for the shape); the PQZH (4, on) boundary (`MAX_INPUT` exactly ⇒ decoded and
/// rejected, one byte more ⇒ revert); the oversize shapes refused by the decoder; `recipientsHash` and the memo.
#[test]
fn multi_limits_and_memo() {
    let mut largest = 0;
    for h in honest().iter().filter(|h| h.multi.is_some()) {
        let (m, aud) = h.multi.unwrap();
        let bound = if h.pqzl() {
            stmt::MAX_PROOF_PQZL
        } else {
            pqzh::max_proof_len_multi(m, aud)
        };
        let worst = 5 + h.stmt.len() + bound;
        eprintln!(
            "op 7 {} {}: statement {} B, proof {} B (bound {bound}), input {} B, worst-case input {worst} B (MAX_INPUT {MAX_INPUT})",
            if h.pqzl() { "PQZL" } else { "PQZH" },
            h.name(),
            h.stmt.len(),
            h.proof.len(),
            h.input().len()
        );
        assert!(h.proof.len() <= bound && worst <= MAX_INPUT, "{}", h.name());
        largest = largest.max(worst);
    }
    eprintln!("op 7 largest worst-case input {largest} B of MAX_INPUT {MAX_INPUT}");
    // PQZH (4, on) padded to exactly MAX_INPUT (n2048-kmax1024: 5 + 149,376 + 374,907, G = 2 since the R0 review fix)
    // decodes or fails ProofLength, so invalid; one byte more reverts (the set's MAX_INPUT, plan 5h Task 8c part 2)
    if PQZH {
        let h = honest()
            .iter()
            .find(|h| !h.pqzl() && h.multi == Some((4, true)))
            .unwrap();
        let pad = |n: usize| {
            stmt::input(
                7,
                &h.stmt,
                &[&h.proof[..], &vec![0; n - h.proof.len()]].concat(),
            )
        };
        let room = MAX_INPUT - 5 - h.stmt.len();
        assert!(stmt::SET != "n2048-kmax1024" || room == 374_907);
        assert_eq!(pad(room).len(), MAX_INPUT);
        assert_eq!(precompile(&pad(room)), Ok(INVALID));
        assert_eq!(precompile(&pad(room + 1)), Err(Error::Revert));
    }
    // oversize shapes (bench builds only) never decode here: PQZL M = 16, PQZH M = 8 (the decoder knows both ids in
    // every build of a set with PQZH; n2816-kmax65536 has none)
    for (id, m) in [(PQZL_ID, 16), (PQZH_ID, 8)]
        .into_iter()
        .filter(|&(id, _)| id == PQZL_ID || stmt::HAS_PQZH)
    {
        let mut st = vec![0u8; stmt::multi_len(m, true)];
        for (i, w) in stmt::Multi::header(&id, m, true).iter().enumerate() {
            st[32 * i..32 * i + 32].copy_from_slice(w);
        }
        // Legs; or Input where the oversize statement alone exceeds MAX_INPUT (PQZL M = 16 at k >= 36)
        let e = decode(&stmt::input(7, &st, &[1])).err();
        assert!(
            matches!(e, Some(Reject::Legs | Reject::Input)),
            "M = {m}: {e:?}"
        );
    }
    // recipientsHash and the memo of the fixture
    for (m, aud) in [(1, false), (8, true)] {
        let c = fixture::multi_case(&PQZL_ID, m, aud).unwrap();
        let s = stmt::parse_multi(&c.stmt).unwrap();
        let uas: Vec<Word> = (0..m).map(fixture::leg_ua).collect();
        assert_eq!(
            s.header[stmt::H_RECIPIENTS_HASH],
            fixture::recipients_hash(&uas)
        );
        assert_eq!(s.header[stmt::H_MEMO_HASH], selftest::keccak(&[&c.memo]));
        assert_eq!(c.memo.len(), memo::memo_len(m));
        let (a, legs) = memo::open(&fixture::MEMO_KEY_SEED, &s.header, &c.memo).unwrap();
        let want: Vec<(u64, Word)> = (0..m)
            .map(|j| (if j == m - 1 { fixture::VALUE } else { 0 }, uas[j]))
            .collect();
        assert_eq!((a, legs), (aud, want));
        assert_ne!(
            memo::open(&[0x4e; 32], &s.header, &c.memo).map(|x| x.1),
            Some((0..m).map(|j| (0, uas[j])).collect())
        );
        assert_eq!(
            memo::open(
                &fixture::MEMO_KEY_SEED,
                &s.header,
                &c.memo[..c.memo.len() - 1]
            ),
            None
        );
    }
}

#[test]
fn every_rejection() {
    let mut n = 0;
    for h in honest() {
        for (name, input, why) in negatives(h) {
            if let Some(r) = why {
                assert_eq!(decode(&input).err(), Some(r), "{} {name}", h.name());
            }
            assert_eq!(precompile(&input), Ok(INVALID), "{} {name}", h.name());
            n += 1;
        }
    }
    // framing and SELFTEST
    for (name, input) in framing(honest()) {
        assert_eq!(precompile(&input), Ok(INVALID), "{name}");
        n += 1;
    }
    assert_eq!(precompile(&vec![1; MAX_INPUT + 1]), Err(Error::Revert));
    assert_eq!(precompile(&vec![1; MAX_INPUT]), Ok(INVALID));
    eprintln!("rejection cases: {}", n + 2);
}

/// Specialised vs generic PQZL verifier through the FFI on honest and mutated proofs of all six forms and every built op 7 shape (plan R5): they
/// must agree on every input.
#[test]
fn pqzl_differential() {
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let (mut cases, mut accepted) = (0, 0);
    for h in honest().iter().filter(|h| h.pqzl()) {
        let op = h.op();
        let mut proofs = vec![h.proof.clone()];
        for k in 0..6 {
            let mut p = h.proof.clone();
            let i = next() as usize % p.len();
            match k {
                0..=2 => p[i] ^= 1 << (next() % 8),
                // a random byte, never the same one (set n2560-kmax16384: a draw equal to the byte left the proof
                // unchanged and accepted; every other draw is as before)
                3 => {
                    let b = next() as u8;
                    p[i] = if b == p[i] { !b } else { b };
                }
                4 => p.truncate(i.max(1)),
                _ => p[i..].iter_mut().for_each(|b| *b = 0),
            }
            proofs.push(p);
        }
        for p in proofs {
            let fast = verify_input(&stmt::input(op, &h.stmt, &p)).unwrap();
            let generic = pqzl::verify_generic(op, &h.stmt, &p).unwrap();
            assert_eq!(fast, generic, "{}", h.name());
            cases += 1;
            accepted += fast as usize;
        }
    }
    eprintln!("differential: {cases} cases, {accepted} accepted, 0 disagreements");
    assert_eq!(accepted, 16);
}

#[test]
fn c_abi_arguments() {
    let mut out = [0xEEu8; 32];
    let p = out.as_mut_ptr();
    unsafe {
        assert_eq!(pqz_precompile(std::ptr::null(), 5, p, 32), PQZ_FFI_BAD_ARGS);
        assert_eq!(
            pqz_precompile([6u8, 0, 0, 0, 0].as_ptr(), 5, std::ptr::null_mut(), 32),
            PQZ_FFI_BAD_ARGS
        );
        assert_eq!(
            pqz_precompile([6u8, 0, 0, 0, 0].as_ptr(), 5, p, 31),
            PQZ_FFI_BAD_ARGS
        );
        assert_eq!(out, [0xEE; 32], "nothing written");
        assert_eq!(pqz_precompile(std::ptr::null(), 0, p, 32), PQZ_FFI_OK);
        assert_eq!(out, INVALID);
        // over the cap: a 64-byte sentinel buffer given with its real length; the zero word, the rest untouched
        let big = vec![1u8; MAX_INPUT + 1];
        let mut o64 = [0xEEu8; 64];
        assert_eq!(
            pqz_precompile(big.as_ptr(), big.len(), o64.as_mut_ptr(), o64.len()),
            PQZ_FFI_REVERT
        );
        assert_eq!(o64[..32], INVALID);
        assert_eq!(o64[32..], [0xEE; 32]);
        assert_eq!(
            pqz_precompile([6u8, 0, 0, 0, 0].as_ptr(), 5, out.as_mut_ptr(), 32),
            PQZ_FFI_OK
        );
        assert_eq!(out, selftest::report().unwrap().hash);
    }
}

/// The Merkle hash plan, Task 3 (PQP-0054 "The native boundary"): the counted entry `pqz_precompile_bytes` answers
/// every word op as the 32-byte `pqz_precompile` does and as after Task 0: every honest input `…01`; every decoder
/// negative and framing row `…00`; op 6 the self-test hash; op 15 the pool digest (the zero word at a set without a
/// pool); at a pool set every stored positive `…01` and every negatives.json row `…00`; each status 0 with count 32
/// and nothing past the word.
#[test]
fn word_ops_unchanged() {
    let both = |inp: &[u8], want: Word, what: &str| {
        let mut out = [0xEEu8; 64];
        let mut n = usize::MAX;
        let rc = unsafe {
            pqz_precompile_bytes(inp.as_ptr(), inp.len(), out.as_mut_ptr(), out.len(), &mut n)
        };
        assert_eq!((rc, n), (PQZ_FFI_OK, 32), "{what}");
        assert_eq!(out[..32], want, "{what}");
        assert_eq!(out[32..], [0xEE; 32], "{what}: past the word");
        assert_eq!(call(inp), (PQZ_FFI_OK, want), "{what}: the 32-byte entry");
    };
    let mut k = 0;
    for h in honest() {
        both(&h.input(), VALID, &h.name());
        for (name, input, _) in negatives(h) {
            both(&input, INVALID, &format!("{} {name}", h.name()));
            k += 1;
        }
        k += 1;
    }
    for (name, input) in framing(honest()) {
        both(&input, INVALID, name);
        k += 1;
    }
    both(&[6, 0, 0, 0, 0], selftest::report().unwrap().hash, "op 6");
    both(&[15, 0, 0, 0, 0], selftest::pool_digest().unwrap(), "op 15");
    k += 2;
    if stmt::pool::HAS_POOL {
        use pool_common::{
            apply_edits, field, input, num, rows, stmt_rows_of, stored_proof_of, unhex,
        };
        let key = |r: &str| {
            format!(
                "{} {} {}",
                field(r, "relation"),
                field(r, "flags"),
                field(r, "matrix")
            )
        };
        let mut pos = Vec::new();
        for r in stmt_rows_of(stmt::SET) {
            let Some(pf) = stored_proof_of(stmt::SET, &r) else {
                continue;
            };
            let (op, st) = (num(&r, "op") as u8, unhex(field(&r, "stmt")));
            both(&input(op, &st, &pf), VALID, &key(&r));
            pos.push((key(&r), op, st, pf));
        }
        let ns = rows(stmt::SET, "negatives.json", "\"edits\":");
        for r in &ns {
            let (_, op0, st0, pf0) = pos.iter().find(|p| p.0 == key(r)).expect("its positive");
            let (mut op, mut st, mut pf) = (*op0, st0.clone(), pf0.clone());
            apply_edits(r, &mut op, &mut st, &mut pf);
            both(&input(op, &st, &pf), INVALID, field(r, "name"));
        }
        assert!(pos.len() >= 14 && ns.len() >= 16 * pos.len());
        k += pos.len() + ns.len();
    }
    eprintln!(
        "word ops through the counted entry: {k} inputs, each status 0, count 32, the same word"
    );
}

/// pqz_kat.py --check prints "A digest keccak256(A bytes) = f176b313…" (Python, independent of the C core); the v3 set
const A_DIGEST: &str = "f176b313331c898e11230c6addae3d44821413361e1416a6aedf9f26a7be3df0";

#[test]
fn selftest_report() {
    let r = selftest::report().unwrap();
    let hex = |w: &[u8]| w.iter().map(|b| format!("{b:02x}")).collect::<String>();
    eprintln!("selftest: {r:?}\nselftest hash {}", hex(&r.hash));
    if stmt::SET == "n2048-kmax1024" {
        assert_eq!(hex(&r.a_digest), A_DIGEST);
    }
    assert_eq!(r.fft_ok, PQZH);
    assert_eq!(r.m, selftest::digits(selftest::MSG_VALUE));
    assert_eq!(r.results, [true, false, PQZH, false]);
    assert_eq!(precompile(&[6, 0, 0, 0, 0]), Ok(r.hash));
    assert_eq!(selftest::report().unwrap(), r, "deterministic");
}

/// The compiled-in self-test proofs: regenerated (same RND, deterministic provers) they equal the embedded ones.
/// They are the REGISTER rows of smartcontracts/vectors/pqz/proof_*.json (build.rs); pqz-vectors rewrites them.
#[test]
fn selftest_vectors() {
    let key = pqzl::keygen(&selftest::SEED_KEY).unwrap();
    for (i, id) in ids().into_iter().enumerate() {
        let st = selftest::reg_statement(&id, &key.pk[..]);
        let proof = prove(3, &st, &fixture::wit_key(&key), &selftest::RND).unwrap();
        assert_eq!(
            proof,
            selftest::proofs()[i],
            "self-test proof {i}: regenerate the vectors (pqz-vectors), then rebuild"
        );
    }
}

/// The precompile path on a caller thread with a 1 MiB stack (a .NET thread-pool thread has 1.5 MiB on Linux).
#[test]
fn one_mib_stack() {
    let inputs: Vec<Vec<u8>> = honest().iter().map(|h| h.input()).collect();
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            for i in &inputs {
                assert_eq!(precompile(i), Ok(VALID));
            }
            assert_ne!(precompile(&[6, 0, 0, 0, 0]), Ok(INVALID));
        })
        .unwrap()
        .join()
        .unwrap();
}

/// The native half of the wasm32 byte-equality check: the digest lines of both ids and the self-test line, written to
/// `$PQZ_FFI_DIGESTS` when set (run.sh diffs them with wasm/run_wasm.mjs's output).
#[test]
fn digest_lines() {
    let s = fixture::digest_lines(&PQZL_ID, true)
        + &fixture::digest_lines(&PQZH_ID, true)
        + &fixture::selftest_line()
        + &fixture::pool_rows_line();
    // 8 forms + the op 7 shapes with M <= 4, each id; PQZL without the shapes above WASM_PQZL_MAX_LEGS (the C backend's
    // wasm32 refusal, printed natively as `Statement(Legs)`: fixture::digest_lines)
    let shapes = |id: &Word| {
        2 * [1, 2, 4]
            .iter()
            .filter(|&&m| *id != PQZL_ID || m <= pqzl::WASM_PQZL_MAX_LEGS)
            .count()
    };
    let valid: usize = ids().iter().map(|id| 8 + shapes(id)).sum();
    assert_eq!(s.matches("\"valid\": true").count(), valid, "{s}");
    assert_eq!(
        s.matches("\"proof\": \"Statement(Legs)\"").count(),
        ids().len() * 14 - valid,
        "{s}"
    );
    if let Ok(p) = std::env::var("PQZ_FFI_DIGESTS") {
        std::fs::write(p, s).unwrap();
    }
}

/// pqz-pool L1 Task 24 (PQP-0051): `pqz_pool_rows` writes this set's pool length table, one 37-byte row `u8(op) ‖ id ‖
/// be32(stmtLen)` per `pool::rows()` entry in its order, and returns the bytes written; a `cap` too small (or a null
/// `out`) writes nothing and returns `-needed`; a set without a pool has no row (0)
#[test]
fn pool_rows_c_abi() {
    let rows = pqz_ffi::pool::rows();
    let want: Vec<u8> = rows
        .iter()
        .flat_map(|r| {
            let mut b = vec![r.op];
            b.extend(r.id);
            b.extend((r.stmt_len as u32).to_be_bytes());
            b
        })
        .collect();
    assert_eq!(want.len(), 37 * rows.len());
    let n = want.len() as isize;
    // SAFETY: a null `out` with cap 0, then buffers of the stated capacity
    unsafe {
        assert_eq!(pqz_ffi::pqz_pool_rows(std::ptr::null_mut(), 0), -n);
        let mut buf = vec![0xeeu8; want.len() + 1];
        assert_eq!(pqz_ffi::pqz_pool_rows(buf.as_mut_ptr(), buf.len()), n);
        assert_eq!(&buf[..want.len()], &want[..]);
        assert_eq!(buf[want.len()], 0xee, "nothing past the rows");
        if n > 0 {
            let mut short = vec![0xeeu8; want.len() - 1];
            assert_eq!(pqz_ffi::pqz_pool_rows(short.as_mut_ptr(), short.len()), -n);
            assert!(
                short.iter().all(|&b| b == 0xee),
                "a short buffer is not written"
            );
        }
    }
    if pqz_stmt::pool::HAS_POOL {
        use pqz_stmt::pool::{
            is_pool_tax_id, op_tag, opening_only, stmt_len, variants, PQZH_POOL_AUD2_ID_MDS,
            PQZH_POOL_AUD2_ID_P2, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2, PQZH_POOL_TAX_AUD2_ID_MDS,
            PQZH_POOL_TAX_AUD2_ID_P2,
        };
        let mut keys: Vec<(u8, usize)> = variants()
            .filter(|&(n, f)| !opening_only(&op_tag(n, f)))
            .map(|(n, f)| (n.op(), stmt_len(n, f)))
            .collect();
        keys.sort();
        keys.dedup();
        assert_eq!(
            rows.len(),
            2 * keys.len(),
            "each (op, stmtLen) under each pool id"
        );
        // op 17 under the two tax pool ids alone, ops 20 to 22 under those of the second auditor, every other op under the
        // two pool ids
        for op in [17, 20, 21, 22] {
            assert!(rows.iter().any(|r| r.op == op), "op {op}");
        }
        assert!(rows.iter().all(|r| match r.op {
            17 => is_pool_tax_id(&r.id),
            20 | 21 => [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2].contains(&r.id),
            22 => [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2].contains(&r.id),
            _ => [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2].contains(&r.id),
        }));
    } else {
        assert_eq!(n, 0);
    }
}

/// pqz_ffi.h's constants are the crate's; the input limit is the library's `pqz_max_input()` = the set's MAX_INPUT (plan
/// 5h Task 8d: the node reads it, the header has no literal)
#[test]
fn header_matches() {
    let h = include_str!("../pqz_ffi.h");
    let def = |name: &str| -> i64 {
        let l = h
            .lines()
            .find(|l| l.starts_with(&format!("#define {name} ")))
            .unwrap_or_else(|| panic!("{name}"));
        l.split_whitespace().nth(2).unwrap().parse().unwrap()
    };
    assert_eq!(def("PQZ_FFI_OK"), PQZ_FFI_OK as i64);
    assert_eq!(def("PQZ_FFI_REVERT"), PQZ_FFI_REVERT as i64);
    assert_eq!(def("PQZ_FFI_BAD_ARGS"), PQZ_FFI_BAD_ARGS as i64);
    assert_eq!(def("PQZ_FFI_INTERNAL"), PQZ_FFI_INTERNAL as i64);
    assert_eq!(def("PQZ_FFI_NODE_FAULT"), PQZ_FFI_NODE_FAULT as i64);
    assert_eq!(def("PQZ_FFI_CAPACITY"), PQZ_FFI_CAPACITY as i64);
    assert!(!h.contains("#define PQZ_FFI_MAX_INPUT"));
    assert!(h.contains("size_t pqz_max_input (void);"));
    assert!(h.contains("ptrdiff_t pqz_pool_rows (uint8_t *out, size_t cap);"));
    assert_eq!(pqz_ffi::pqz_max_input(), MAX_INPUT);
    assert_eq!(MAX_INPUT, 524_288); // every set since the R0 review fix (owner 2026-10-25; n2048-kmax1024 was 393,216)
    assert_eq!(def("PQZ_FFI_OUT_BYTES"), 32);
    assert!(h.contains(
        "int pqz_precompile (const uint8_t *input, size_t len, uint8_t *out, size_t out_len);"
    ));
    assert!(h.contains(
        "int pqz_precompile_bytes (const uint8_t *input, size_t len, uint8_t *out, size_t cap, size_t *written);"
    ));
    // the Falcon verify export (fndsa-precompile FP-3; controller call 8): its three statuses and its prototype
    assert_eq!(
        def("PQZ_FNDSA_VERDICT_0"),
        pqz_ffi::fndsa::PQZ_FNDSA_VERDICT_0 as i64
    );
    assert_eq!(
        def("PQZ_FNDSA_VERDICT_1"),
        pqz_ffi::fndsa::PQZ_FNDSA_VERDICT_1 as i64
    );
    assert_eq!(
        def("PQZ_FNDSA_FAULT"),
        pqz_ffi::fndsa::PQZ_FNDSA_FAULT as i64
    );
    assert_eq!(
        (
            def("PQZ_FNDSA_VERDICT_0"),
            def("PQZ_FNDSA_VERDICT_1"),
            def("PQZ_FNDSA_FAULT")
        ),
        (0, 1, 2)
    );
    assert!(h.contains("int pqz_fndsa_verify (uint32_t logn, const uint8_t *input, size_t len);"));
    // review R4-C7: the decoder's MAX_PROOF_PQZL = the backends' buffers = the C core's PQZ_MAX_PROOF (the Rust core's
    // ::pqzl::MAX_PROOF is const-asserted in src/pqzl/rust.rs)
    let c = include_str!("../../pqzl/src/pqz.h");
    let l = c
        .lines()
        .find(|l| l.starts_with("#define PQZ_MAX_PROOF "))
        .expect("PQZ_MAX_PROOF");
    assert_eq!(
        l.split_whitespace()
            .nth(2)
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        stmt::MAX_PROOF_PQZL
    );
    assert_eq!(pqz_ffi::pqzl::MAX_PROOF, stmt::MAX_PROOF_PQZL);
    // the limit of the two ids with the second auditor (owner 2026-12-29), in each set's generated C header
    for h in [
        include_str!("../../params/sets/n2048-kmax1024/pqz_set.h"),
        include_str!("../../params/sets/n2304-kmax4096/pqz_set.h"),
        include_str!("../../params/sets/n2560-kmax16384/pqz_set.h"),
        include_str!("../../params/sets/n2816-kmax65536/pqz_set.h"),
    ] {
        assert!(h.contains("#define PQZ_MAX_PROOF_AUD2 147456 "));
    }
    assert_eq!(pqz_ffi::pqzl::MAX_PROOF_AUD2, 147_456);
    assert_eq!(stmt::aud2::MAX_PROOF_AUD2, 147_456);
}

/// Review 3w u3-4: `enc_multi` refuses any two equal keys of one statement (`pk_f`, every leg's, `pk_a`), as the
/// contract's KV-9 `_distinct`; within one group the cores refuse an equal key at an equal window as well, across
/// groups only `enc_multi`'s rule does. Distinct keys encrypt.
#[test]
fn enc_multi_refuses_equal_keys() {
    let s = stmt::legs_per_group(true);
    let k: Vec<_> = (1..=(s as u8 + 3))
        .map(|i| pqzl::keygen(&[i; 32]).unwrap().pk.clone())
        .collect();
    let (d, se) = ([1u8; 16], [5u8; 32]);
    let (f, a) = (&*k[0], &*k[1]);
    let legs = |ix: &[usize]| ix.iter().map(|&i| (&*k[i], d)).collect::<Vec<_>>();
    let other: Vec<usize> = (2..s + 3).collect(); // s + 1 distinct leg keys: two groups with the auditor on
    assert!(
        pqzl::enc_multi(f, d, &legs(&other), Some(a), &se)
            .unwrap()
            .is_some(),
        "distinct keys, two groups"
    );
    let mut cross = other.clone();
    cross[s] = cross[0]; // leg s (group 1) = leg 0 (group 0)
    for (ls, aud, what) in [
        (legs(&[2, 2]), Some(a), "leg = leg"),
        (vec![(&*k[2], d), (f, d)], Some(a), "leg = pk_f"),
        (vec![(&*k[2], d), (a, d)], Some(a), "leg = pk_a"),
        (legs(&[2, 3]), Some(f), "pk_a = pk_f"),
        (legs(&[2, 2]), None, "leg = leg, auditor off"),
        (legs(&cross), Some(a), "leg = leg in another group"),
    ] {
        assert!(
            pqzl::enc_multi(f, d, &ls, aud, &se).unwrap().is_none(),
            "{what}"
        );
    }
}

// ---------------------------------------------------------------- op 15: the pool self-test (pqz-pool L0 Task 21)
// PQP-0051: pool_digest = keccak256(pool_kat ‖ PQZH_POOL_ID_MDS ‖ PQZH_POOL_ID_P2 ‖ u8(mds_valid) ‖ u8(mds_invalid) ‖
// u8(p2_valid) ‖ u8(p2_invalid)), pool_kat = keccak256(P_mds(0, …, 15) ‖ P_p2(0, …, 15)); the pairs are
// smartcontracts/vectors/pqz-pool/<set>/selftest.json's source rows, compiled in by build.rs.

#[path = "../pool_selftest_src.rs"]
mod pool_src;

fn pool_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../smartcontracts/vectors/pqz-pool")
        .join(stmt::SET)
}

/// a `"key":"value"` (or `"key": "value"`) string field of a JSON text, its first occurrence
fn pool_field(text: &str, key: &str) -> String {
    let k = format!("\"{key}\":");
    let at = text.find(&k).unwrap_or_else(|| panic!("no {key}")) + k.len();
    let r = text[at..]
        .trim_start()
        .strip_prefix('"')
        .expect("a string value");
    r[..r.find('"').unwrap()].to_string()
}

fn pool_hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    b.iter().for_each(|x| s.push_str(&format!("{x:02x}")));
    s
}

fn pool_unhex(h: &str) -> Vec<u8> {
    let h = h.strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// `pool_digest()` equals selftest.json's digest, the four results are 1, 0, 1, 0; the preimage is 132 bytes with
/// `merkle_kat` at bytes 32 to 63 (the Merkle hash plan's Task 5); the zero word without a pool
#[test]
fn pool_selftest_vector() {
    if !stmt::pool::HAS_POOL {
        assert_eq!(selftest::pool_digest(), Ok([0; 32]));
        return;
    }
    let j = std::fs::read_to_string(pool_dir().join("selftest.json")).unwrap();
    let r = selftest::pool_report()
        .expect("no node fault")
        .expect("the pool self-test computes");
    assert_eq!(r.results, [true, false, true, false]);
    // the shape first (the Merkle hash plan's Task 5), then the recorded values
    assert_eq!(r.preimage.len(), 132, "op 15's preimage: 132 bytes");
    assert_eq!(
        &r.preimage[..32],
        &r.pool_kat[..],
        "pool_kat at bytes 0 to 31"
    );
    assert_eq!(
        &r.preimage[32..64],
        &selftest::merkle_kat()[..],
        "merkle_kat at bytes 32 to 63"
    );
    assert_eq!(
        pool_hex(&selftest::pool_digest().expect("no node fault")),
        pool_field(&j, "digest")
    );
    assert_eq!(pool_hex(&r.digest), pool_field(&j, "digest"));
    assert_eq!(pool_hex(&r.merkle_kat), pool_field(&j, "merkleKat"));
    assert_eq!(pool_hex(&r.preimage), pool_field(&j, "preimage"));
}

/// the four op 13 answers selftest.json records, in its order
fn merkle_answers(j: &str) -> [Vec<u8>; 4] {
    ["appendMds", "appendP2", "pathMds", "pathP2"].map(|k| pool_unhex(&pool_field(j, k)))
}

/// PQP-0054 "The self-test": the four recorded answers, hashed raw in the order `append_mds, append_p2, path_mds,
/// path_p2`, are the production `merkle_kat` in op 15's preimage (built by hand); one byte of `merkle_kat` changed, or
/// `append_p2` and `path_mds` exchanged in the hash, moves the digest
#[test]
fn pool_selftest_binds_merkle_kat() {
    use stmt::pool::{PQZH_POOL_ID_MDS as MDS, PQZH_POOL_ID_P2 as P2};
    if !stmt::pool::HAS_POOL {
        return;
    }
    let j = std::fs::read_to_string(pool_dir().join("selftest.json")).unwrap();
    let r = selftest::pool_report()
        .expect("no node fault")
        .expect("the pool self-test computes");
    let a = merkle_answers(&j);
    assert_eq!(
        a.iter().map(Vec::len).collect::<Vec<_>>(),
        [128, 128, 2048, 2048]
    );
    let mk = selftest::keccak(&[&a[0], &a[1], &a[2], &a[3]]);
    let hand = [&r.pool_kat[..], &mk, &MDS, &P2, &[1, 0, 1, 0]].concat();
    assert_eq!(
        hand, r.preimage,
        "the recorded answers' hash is op 15's merkle_kat"
    );
    let pinned = pool_unhex(&pool_field(&j, "digest"));
    assert_eq!(selftest::keccak(&[&hand]).to_vec(), pinned);
    let mut m = mk;
    m[7] ^= 1;
    let d = selftest::keccak(&[&selftest::pool_preimage(
        &r.pool_kat,
        &m,
        [&MDS, &P2],
        r.results,
    )]);
    assert_ne!(d.to_vec(), pinned, "merkle_kat changed, digest unchanged");
    let swapped = selftest::keccak(&[&a[0], &a[2], &a[1], &a[3]]);
    let d = selftest::keccak(&[&selftest::pool_preimage(
        &r.pool_kat,
        &swapped,
        [&MDS, &P2],
        r.results,
    )]);
    assert_ne!(
        d.to_vec(),
        pinned,
        "append_p2 and path_mds exchanged, digest unchanged"
    );
}

/// PQP-0054 "The self-test": the four inputs, built here from the word numbers of the rule (`index = 5`; the leaf words
/// `0 … 7`; `APPEND`'s level-0 node `8 … 15` and level-2 node `16 … 23`; `PATH`'s level-`i` sibling `8(i + 1) … 8(i + 1) +
/// 7`), are the library's, and op 13 answers them with selftest.json's recorded answers
#[test]
fn merkle_kat_inputs_are_the_specified_ones() {
    if !stmt::pool::HAS_POOL {
        return;
    }
    let j = std::fs::read_to_string(pool_dir().join("selftest.json")).unwrap();
    let words = |r: std::ops::Range<u64>| -> Vec<u8> { r.flat_map(u64::to_be_bytes).collect() };
    let header = |mx: u8, mode: u8| -> Vec<u8> {
        let mut h = vec![13, mx, mode];
        h.extend([0u8; 25]);
        h.extend(5u32.to_be_bytes());
        h
    };
    let append = |mx| [header(mx, 0), words(0..8), words(8..16), words(16..24)].concat();
    let path = |mx| {
        let mut b = [header(mx, 1), words(0..8)].concat();
        (0..32u64).for_each(|i| b.extend(words(8 * (i + 1)..8 * (i + 1) + 8)));
        b
    };
    let want = [append(0), append(1), path(0), path(1)];
    assert_eq!(selftest::merkle_kat_inputs(), want);
    let rec = merkle_answers(&j);
    for (k, x) in want.iter().enumerate() {
        let mut out = vec![0xa5u8; 2048];
        let mut n = 0usize;
        let rc = unsafe {
            pqz_precompile_bytes(x.as_ptr(), x.len(), out.as_mut_ptr(), out.len(), &mut n)
        };
        assert_eq!((rc, &out[..n]), (PQZ_FFI_OK, &rec[k][..]), "input {k}");
    }
}

/// L0 review group 6 (Codex R-10, E-1): each compiled self-test pair is RAGEQUIT-PUB C0 under its own slot's pool id;
/// the MDS statement in the P2 slot (a duplicated pair) and a C1 tag are refused
#[cfg(feature = "pqzh")]
#[test]
fn pool_pairs_checked_by_id() {
    use stmt::pool::{decode_pool, op_tag, Flags, PoolName};
    if !stmt::pool::HAS_POOL {
        return;
    }
    let [(mds, _), (p2, _)] = selftest::pool_pairs();
    assert!(
        selftest::pool_pair_ok(0, mds) && selftest::pool_pair_ok(1, p2),
        "the control: the compiled pairs"
    );
    assert!(
        !selftest::pool_pair_ok(1, mds),
        "the MDS statement in the P2 slot"
    );
    assert!(
        !selftest::pool_pair_ok(0, p2),
        "the P2 statement in the MDS slot"
    );
    let mut s = decode_pool(12, mds).expect("the compiled statement decodes");
    s.header.op_tag = op_tag(
        PoolName::RagequitPub,
        Flags {
            a: false,
            c: true,
            l: false,
            u: false,
        },
    );
    let c1 = s.encode().expect("C1 at the same shape");
    assert!(
        decode_pool(12, &c1).is_ok(),
        "the control: the C1 statement decodes"
    );
    assert!(
        !selftest::pool_pair_ok(0, &c1),
        "a C1 statement in the MDS slot"
    );
    let [m, q] = selftest::pool_pairs();
    assert!(
        selftest::pool_report_of([m, q]).is_ok_and(|r| r.is_some()),
        "the control: the compiled pairs report"
    );
    assert_eq!(
        selftest::pool_report_of([m, m]),
        Err(NodeFault),
        "the MDS pair in both slots"
    );
}

/// each invalid source statement is its valid one with only the last byte changed, and still decodes (canonical)
#[test]
fn pool_selftest_invalid_flips_amount() {
    if !stmt::pool::HAS_POOL {
        return;
    }
    let j = std::fs::read_to_string(pool_dir().join("selftest.json")).unwrap();
    let rows: Vec<&str> = j.lines().filter(|l| l.contains("\"matrix\":")).collect();
    assert_eq!(rows.len(), 4);
    for p in rows.chunks(2) {
        assert!(p[0].contains("\"valid\":true") && p[1].contains("\"valid\":false"));
        let (v, i) = (
            pool_unhex(&pool_field(p[0], "stmt")),
            pool_unhex(&pool_field(p[1], "stmt")),
        );
        assert_eq!(v.len(), i.len());
        let diff: Vec<usize> = (0..v.len()).filter(|&k| v[k] != i[k]).collect();
        assert_eq!(
            diff,
            [v.len() - 1],
            "only the last byte (the amount's) differs"
        );
        assert!(
            stmt::pool::decode_pool(12, &i).is_ok(),
            "the invalid statement is canonical"
        );
    }
}

/// build.rs's loader reads both valid source rows' proof bytes (the compiled-in pairs equal them); a row with only a
/// keccak256 is `SelftestRowWithoutBytes`, its control (the same copy with the stored row) loads
#[test]
fn pool_selftest_sources_load() {
    if !stmt::pool::HAS_POOL {
        assert!(selftest::pool_pairs()
            .iter()
            .all(|(s, p)| s.is_empty() && p.is_empty()));
        return;
    }
    let rows = pool_src::pool_sources(&pool_dir()).expect("the stored rows load");
    let got: Vec<(Vec<u8>, Vec<u8>)> = rows
        .iter()
        .map(|(_, s, p)| (s.clone(), p.clone()))
        .collect();
    let compiled: Vec<(Vec<u8>, Vec<u8>)> = selftest::pool_pairs()
        .iter()
        .map(|(s, p)| (s.to_vec(), p.to_vec()))
        .collect();
    assert_eq!(
        got, compiled,
        "the compiled-in pairs are selftest.json's: rebuild after the vectors move"
    );
    let t = std::env::temp_dir().join(format!("pqz-pool-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&t);
    std::fs::create_dir_all(t.join("proofs")).unwrap();
    let j = std::fs::read_to_string(pool_dir().join("selftest.json")).unwrap();
    for l in j.lines().filter(|l| l.contains("\"proofFile\":\"")) {
        let f = pool_field(l, "proofFile");
        std::fs::copy(pool_dir().join(&f), t.join(&f)).unwrap();
    }
    std::fs::write(t.join("selftest.json"), &j).unwrap();
    let control = pool_src::pool_sources(&t);
    let first = j.lines().find(|l| l.contains("\"matrix\":")).unwrap();
    let pf = format!("\"proofFile\":\"{}\"", pool_field(first, "proofFile"));
    let cut = first.replace(
        &pf,
        &format!("\"proofKeccak\":\"{}\"", pool_hex(&[0x11; 32])),
    );
    std::fs::write(t.join("selftest.json"), j.replacen(first, &cut, 1)).unwrap();
    let refused = pool_src::pool_sources(&t);
    let _ = std::fs::remove_dir_all(&t);
    assert!(control.is_ok(), "{control:?}");
    let e = refused.expect_err("a row without proof bytes is refused");
    assert!(e.contains("SelftestRowWithoutBytes"), "{e}");
}

/// L0 review group 14 (Codex E-9) and Fable V-6: build.rs's loader reads a row's proof only from the file name its
/// matrix implies (`proofs/RAGEQUIT-PUB-A0C0L0U0-<matrix>.bin.json`), a regular file, never a symlink; its hex reader
/// refuses an odd length and a non-hex digit (`+f`), each with an error, never a panic
#[cfg(unix)]
#[test]
fn pool_selftest_paths_and_hex_refused() {
    if !stmt::pool::HAS_POOL {
        return;
    }
    let j = std::fs::read_to_string(pool_dir().join("selftest.json")).unwrap();
    let first = j.lines().find(|l| l.contains("\"matrix\":")).unwrap();
    let (pf, st) = (pool_field(first, "proofFile"), pool_field(first, "stmt"));
    let t = std::env::temp_dir().join(format!("pqz-pool-paths-{}", std::process::id()));
    // L0+L1 review cx E-5: a linked parent (`proofs` a symlink to a directory outside `t`, the files regular there)
    let out = std::env::temp_dir().join(format!("pqz-pool-paths-out-{}", std::process::id()));
    // link: 0 none, 1 the proof file a symlink, 2 the `proofs` directory a symlink out of `t`
    let load = |text: &str, link: u8| {
        let _ = std::fs::remove_dir_all(&t);
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir_all(t.join("proofs")).unwrap();
        for l in j.lines().filter(|l| l.contains("\"proofFile\":\"")) {
            let f = pool_field(l, "proofFile");
            std::fs::copy(pool_dir().join(&f), t.join(&f)).unwrap();
        }
        std::fs::copy(pool_dir().join(&pf), t.join("other.bin.json")).unwrap();
        if link == 1 {
            std::fs::remove_file(t.join(&pf)).unwrap();
            std::os::unix::fs::symlink(t.join("other.bin.json"), t.join(&pf)).unwrap();
        }
        if link == 2 {
            std::fs::create_dir_all(&out).unwrap();
            std::fs::rename(t.join("proofs"), out.join("proofs")).unwrap();
            std::os::unix::fs::symlink(out.join("proofs"), t.join("proofs")).unwrap();
        }
        std::fs::write(t.join("selftest.json"), j.replacen(first, text, 1)).unwrap();
        std::panic::catch_unwind(|| pool_src::pool_sources(&t)).map_err(|_| "a panic")
    };
    let row = |from: &str, to: &str| first.replace(from, to);
    let control = load(first, 0);
    let escape = load(&row(&pf, "proofs/../other.bin.json"), 0);
    let link = load(first, 1);
    let parent = load(first, 2);
    let odd = load(&row(&st, &st[..st.len() - 1]), 0);
    let plus = load(&row(&st, &format!("0x+f{}", &st[4..])), 0);
    let _ = std::fs::remove_dir_all(&t);
    let _ = std::fs::remove_dir_all(&out);
    assert!(
        matches!(control, Ok(Ok(_))),
        "the control: {:?}",
        control.map(|x| x.map(|_| "loaded"))
    );
    for (what, r) in [
        ("a path out of proofs/", escape),
        ("a symlink", link),
        ("a linked proofs directory", parent),
        ("odd hex", odd),
        ("+f", plus),
    ] {
        assert!(
            matches!(r, Ok(Err(_))),
            "{what}: {:?}",
            r.map(|x| x.map(|_| "loaded"))
        );
    }
}

/// controller call 123: selftest.json's preimage is PQP-0051's concatenation, and changing one byte of either pool id
/// moves the digest
#[test]
fn pool_selftest_binds_ids() {
    use stmt::pool::{PQZH_POOL_ID_MDS as MDS, PQZH_POOL_ID_P2 as P2};
    if !stmt::pool::HAS_POOL {
        return;
    }
    let j = std::fs::read_to_string(pool_dir().join("selftest.json")).unwrap();
    let r = selftest::pool_report()
        .expect("no node fault")
        .expect("the pool self-test computes");
    let hand = [&r.pool_kat[..], &r.merkle_kat, &MDS, &P2, &[1, 0, 1, 0]].concat();
    assert_eq!(pool_hex(&hand), pool_field(&j, "preimage"));
    assert_eq!(
        selftest::pool_preimage(&r.pool_kat, &r.merkle_kat, [&MDS, &P2], r.results),
        hand
    );
    let pinned = pool_unhex(&pool_field(&j, "digest"));
    for k in 0..2 {
        let (mut m, mut p) = (MDS, P2);
        if k == 0 {
            m[7] ^= 1;
        } else {
            p[7] ^= 1;
        }
        let d = selftest::keccak(&[&selftest::pool_preimage(
            &r.pool_kat,
            &r.merkle_kat,
            [&m, &p],
            r.results,
        )]);
        assert_ne!(d.to_vec(), pinned, "id {k} changed, digest unchanged");
    }
}

/// Op 16, `R_TX_TAX` (PTX-0021): every form of the two tax ids proves and its proof verifies in the PQZL core; the precompile
/// path serves `PQZL_TAX_ID` only, and answers 0 for the split id's honest input. Each negative is one change of a valid
/// input: the decoder's name, or `None` where it decodes and the verifier refuses.
#[test]
#[cfg(feature = "prove")]
fn tax_every_rejection() {
    use stmt::tax::{OP_TRANSFER_TAX as OP, PQZL_TAX_ID, PQZL_TAX_SPLIT_ID, TAX_PPM};
    use stmt::{Form, H_AUDITOR_ON, H_FEE, H_SALT, MAX_PROOF_PQZL};
    let word = |i: usize, w: Word| (32 * i, w.to_vec());
    let num = |i: usize, x: u64| word(i, stmt::u64_word(x));
    let mut n = 0;
    for split in [false, true] {
        for c in fixture::tax_cases(split).expect("the taxed cases") {
            let pf =
                prove(OP, &c.stmt, &c.wit, &RND).unwrap_or_else(|e| panic!("{:?}: {e:?}", c.form));
            let ok = stmt::input(OP, &c.stmt, &pf);
            assert_eq!(
                pqzl::verify_fast(OP, &c.stmt, &pf),
                Ok(true),
                "{:?}",
                c.form
            );
            let served = if split { INVALID } else { VALID };
            assert_eq!(
                precompile(&ok),
                Ok(served),
                "{:?}: the honest input",
                c.form
            );
            assert_eq!(verify_input(&ok), Ok(!split), "{:?}", c.form);
            let (_, fee_leg, aud) = c.form;
            let end = c.stmt.len() - 8;
            let b = stmt::HEADER_BYTES / 32; // the rule block's first word
                                             // the block's payId and envHash are those of the reference the build sealed (fourth review OK-2)
            let at = |k: usize| &c.stmt[32 * (b + k)..32 * (b + k + 1)];
            let r = pqz_ffi::tax::Reference {
                salt: [0x5A; 32],
                pay_no: [0x9A; 32],
            };
            let env_hash = match (aud, split) {
                (false, _) => [0; 32],
                (true, true) => pqz_ffi::opening::keccak(&[&[1, 2], &c.sealed]),
                (true, false) => {
                    pqz_ffi::opening::keccak(&[&[1, 0], &c.sealed, &1u64.to_be_bytes()])
                }
            };
            let pay_id = if aud { r.pay_id() } else { [0; 32] };
            assert_eq!(
                (at(10), at(11)),
                (&pay_id[..], &env_hash[..]),
                "{:?}",
                c.form
            );
            assert_eq!(
                c.sealed.len(),
                [0, if split { 80 } else { 1680 }][aud as usize],
                "{:?}: what was sealed",
                c.form
            );
            let other = if split {
                PQZL_TAX_ID
            } else {
                PQZL_TAX_SPLIT_ID
            };
            let mut st: Vec<(&str, (usize, Vec<u8>), Option<Reject>)> = vec![
                (
                    "opTag",
                    word(0, Form::Transfer.op_tag()),
                    Some(Reject::OpTag),
                ),
                (
                    "the plain id",
                    word(1, PQZL_ID),
                    Some(Reject::ProofSystemId),
                ),
                (
                    "the plain split id",
                    word(1, stmt::PQZL_SPLIT_ID),
                    Some(Reject::ProofSystemId),
                ),
                ("the other tax id", word(1, other), Some(Reject::Length)),
                ("auditorOn 2", num(H_AUDITOR_ON, 2), Some(Reject::AuditorOn)),
                (
                    "auditorOn flipped",
                    num(H_AUDITOR_ON, !aud as u64),
                    Some(Reject::Length),
                ),
                ("fee 2^64", (32 * H_FEE + 23, vec![1]), Some(Reject::Fee)),
                ("fee + 1", num(H_FEE, fixture::FEE + 1), None),
                ("toUA", num(stmt::H_TO, 1), Some(Reject::MustBeZero("toUA"))),
                (
                    "amount",
                    num(stmt::H_AMOUNT, 1),
                    Some(Reject::MustBeZero("amount")),
                ),
                (
                    "recipient",
                    num(stmt::H_RECIPIENT, 1),
                    Some(Reject::MustBeZero("recipient")),
                ),
                ("salt", (32 * H_SALT, vec![1]), Some(Reject::Salt)),
                ("the payee", num(b, 7), None),
                (
                    "taxRateLo over 100 %",
                    num(b + 3, TAX_PPM + 1),
                    Some(Reject::TaxWord("taxRateLo")),
                ),
                ("taxRateLo - 1", num(b + 3, 99_999), None),
                ("taxCap + 1", num(b + 6, 1), None),
                ("minAmt - 1", num(b + 7, 499), None),
                ("payId", num(b + 10, 1), None),
                ("envHash", num(b + 11, 1), None),
                (
                    "coefficient = q",
                    (end, stmt::Q.to_be_bytes().to_vec()),
                    Some(Reject::Coefficient),
                ),
                (
                    "the last coefficient",
                    (end + 7, vec![c.stmt[end + 7] ^ 1]),
                    None,
                ),
            ];
            if fee_leg {
                st.push(("feePayee 0", num(b + 2, 0), Some(Reject::Length)));
            } else {
                st.push(("feePayee 1", num(b + 2, 1), Some(Reject::Length)));
                st.push((
                    "feeFloor 1",
                    num(b + 9, 1),
                    Some(Reject::MustBeZero("feeFloor")),
                ));
            }
            let mut inputs: Vec<(&str, Vec<u8>, Option<Reject>)> = st
                .into_iter()
                .map(|(name, (at, x), why)| {
                    let mut s = c.stmt.clone();
                    s[at..at + x.len()].copy_from_slice(&x);
                    assert_ne!(s, c.stmt, "{name}: a change");
                    (name, stmt::input(OP, &s, &pf), why)
                })
                .collect();
            let input = |s: &[u8], p: &[u8]| stmt::input(OP, s, p);
            let mut bit = pf.clone();
            bit[pf.len() / 2] ^= 8;
            inputs.extend([
                (
                    "statement - 1",
                    input(&c.stmt[..end + 7], &pf),
                    Some(Reject::Length),
                ),
                (
                    "statement + 1",
                    input(&[&c.stmt[..], &[0]].concat(), &pf),
                    Some(Reject::Length),
                ),
                ("op 7", stmt::input(7, &c.stmt, &pf), Some(Reject::OpTag)),
                (
                    "empty proof",
                    input(&c.stmt, &[]),
                    Some(Reject::ProofLength),
                ),
                (
                    "MAX_PROOF + 1",
                    input(&c.stmt, &vec![0; MAX_PROOF_PQZL + 1]),
                    Some(Reject::ProofLength),
                ),
                ("proof truncated", input(&c.stmt, &pf[..pf.len() - 1]), None),
                ("proof bit", input(&c.stmt, &bit), None),
            ]);
            for (name, x, why) in inputs {
                match (decode(&x), &why) {
                    (Err(e), Some(r)) => assert_eq!(e, *r, "{:?} {name}", c.form),
                    (Ok(i), None) => assert_eq!(
                        pqzl::verify_fast(OP, i.stmt_bytes, i.proof),
                        Ok(false),
                        "{:?} {name}: in the core",
                        c.form
                    ),
                    (d, _) => panic!("{:?} {name}: decoded {}, want {why:?}", c.form, d.is_ok()),
                }
                assert_eq!(precompile(&x), Ok(INVALID), "{:?} {name}", c.form);
                n += 1;
            }
        }
    }
    eprintln!("op 16 rejection cases: {n}");
}

/// The transcript binds the form: a taxed payment's proof for no other relation over like legs, and the reverse. An `R_TXM`
/// statement at `M = 2` decodes under op 7 only, so the proofs are crossed, each beside its own control.
#[test]
#[cfg(feature = "prove")]
fn tax_and_multi_proofs_do_not_cross() {
    use stmt::tax::OP_TRANSFER_TAX as OP;
    for aud in [false, true] {
        let m = fixture::multi_case(&PQZL_ID, 2, aud).expect("op 7, M = 2");
        let t = fixture::tax_case((false, false, aud)).expect("op 16");
        let pm = prove(7, &m.stmt, &m.wit, &RND).expect("prove op 7");
        let pt = prove(OP, &t.stmt, &t.wit, &RND).expect("prove op 16");
        let check = |op, st: &[u8], pf: &[u8]| verify_input(&stmt::input(op, st, pf));
        assert_eq!(check(7, &m.stmt, &pm), Ok(true), "control, op 7");
        assert_eq!(check(OP, &t.stmt, &pt), Ok(true), "control, op 16");
        assert_eq!(check(OP, &t.stmt, &pm), Ok(false), "op 7's proof on op 16");
        assert_eq!(check(7, &m.stmt, &pt), Ok(false), "op 16's proof on op 7");
    }
}
