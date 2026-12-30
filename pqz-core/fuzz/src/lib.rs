//! The oracles of the libFuzzer targets (P6e plan Task 10, D12, D15), called from `targets/<target>.c`.
//!
//! Every target runs on the precompile's production configuration: the Rust PQZL core (`pqz-ffi`'s default backend
//! since CTR-PQZ-0009, 2026-10-18) with every form's keys and tables built by a warm-up pass, as in a long-running node.
//! Mode `pqzl-diff` (feature, `PQZ_FUZZ_MODE=pqzl-diff build.sh`; pqzl-rust plan Task 11) also links the C core (ASan +
//! UBSan, on the verify-only arena `pqzl::c::ARENA_SMALL`, 2 GiB) and compares the two cores on every input.
//! On every input each target asserts (a failed assertion aborts: a libFuzzer crash):
//! - no panic anywhere (the panic hook aborts, so even the panics `pqz-ffi` and Ligero would catch are findings);
//! - the C ABI never returns status 3 (input-caused panic) or 4 (node fault); status 1 (revert) only above
//!   `MAX_INPUT`;
//! - the same input twice gives the same status and output;
//! - the verdict: `…01` exactly for the unmodified honest inputs (the pool's stored positives among them), the
//!   self-test hash for `06 00000000`, the pool self-test digest for `0f 00000000` (and for no other input; pqz-pool
//!   L1 Task 25; op 15 since the owner's numbering of 2026-12-08, op 13 before), `…00` for everything else (a
//!   modified input that verifies is a wrong accept or a malleable encoding);
//! - op 13 (`OP_POOL_MERKLE_HASH`, the Merkle hash plan's Task 7, PQP-0111): the expected answer is computed here from
//!   the reference compression (`pqzh_ligero::pool::hash::compress`, never the op's optimised one) and the tree rules,
//!   feature `pool` (build.sh sets it at a set with PQZH; without it every op 13 input is a refusal). Target
//!   `pool_merkle` (the counted entry, a 2,048-byte buffer): `PQZ_FFI_OK` with the 64-, 128- or 2,048-byte result, or
//!   the 32-byte zero word for a refusal, the rest of the buffer untouched; above `MAX_INPUT` the revert. Target
//!   `precompile` (32 bytes): a valid op 13 input is `PQZ_FFI_CAPACITY` with nothing written (the sentinel stays), a
//!   refusal the zero word;
//! - target `fndsa` (fndsa-precompile spec FP-8, the Merkle hash plan's Task 7c): the Falcon export
//!   `pqz_fndsa_verify` twice on one frame (the first input byte's low bit selects the degree): a verdict 0 or 1 both
//!   times, the same one (the fault status or any other value is a finding), and a verdict 1 only on a frame that
//!   passes the length and header checks; the summary counts per kind the verdicts 1 and the refusals after those checks;
//! - mode `pqzl-diff`: every input that decodes as PQZL gets the C core's specialised verdict = the precompile's (the
//!   Rust core's); every `pqz_test_mutate` (mutate mode 1, codec 4) gives the same bytes from both cores (decoded,
//!   changed, re-encoded); the C arena's high-water mark stays ≤ `ARENA_BOUND` = `ARENA_SMALL` / 1.5 = 1,365 MiB (the
//!   maximum seen is printed).
//!
//! The honest inputs (every form of both ids, the fee-0 forms, every built op 7 `(id, M, auditorOn)` and the inputs
//! of `regress/valid/`) come from the frozen vectors (`smartcontracts/vectors/pqz/`, written to `$PQZ_FUZZ_HONEST` by
//! `seeds.py`); the core never proves.
#[cfg(feature = "pqzl-diff")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;

use pqz_ffi::stmt::{self, Form};
use pqz_ffi::*;

/// The C core's verify-only arena's bound (mode `pqzl-diff`): 1.5 × margin below `ARENA_SMALL`.
#[cfg(feature = "pqzl-diff")]
pub const ARENA_BOUND: usize = pqzl::c::ARENA_SMALL / 3 * 2;

struct Honest {
    /// `None` for op 7 (`Stmt::Multi` has no `Form`)
    form: Option<Form>,
    op: u8,
    /// the `pqz_test_mutate` relation code (`rel`)
    rel: u8,
    pqzl: bool,
    stmt: Vec<u8>,
    proof: Vec<u8>,
    input: Vec<u8>,
}

static HONEST: OnceLock<Vec<Honest>> = OnceLock::new();
/// target `offchain`: the honest split inputs (PQZL_SPLIT_ID, proof_pqzl_split.json; `$PQZ_FUZZ_SPLIT` from seeds.py)
static SPLIT: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
static SELFTEST: OnceLock<Word> = OnceLock::new();
/// the pool's honest inputs (every stored positive of smartcontracts/vectors/pqz-pool/<set>/stmts.json;
/// `$PQZ_FUZZ_POOL` from seeds.py; empty at a set without a pool), kept apart from `HONEST` (whose indices the mutate and
/// codec targets use)
static POOL_HONEST: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
/// op 15's answer (PQP-0051): `pqz_ffi::selftest::pool_digest()`, the zero word at a set without a pool
static POOL_DIGEST: OnceLock<Word> = OnceLock::new();
static TARGET: OnceLock<String> = OnceLock::new();
#[cfg(feature = "pqzl-diff")]
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// mode `pqzl-diff`: PQZL inputs whose C verdict was compared with the Rust one, and test_mutate outputs compared
#[cfg(feature = "pqzl-diff")]
static CORE_DIFFS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "pqzl-diff")]
static CORE_MUTATES: AtomicU64 = AtomicU64::new(0);
static INPUTS: AtomicU64 = AtomicU64::new(0);
static DECODED: AtomicU64 = AtomicU64::new(0);
static VALIDS: AtomicU64 = AtomicU64::new(0);
static DIFFS: AtomicU64 = AtomicU64::new(0);
static CANON: AtomicU64 = AtomicU64::new(0);
static PQZL_INPUTS: AtomicU64 = AtomicU64::new(0);
/// op 7 (P6-ANON S5): inputs that decode as op 7 (precompile, mutate) / accepted over an op 7 base (codec), and
/// differentials on op 7
static MULTI: AtomicU64 = AtomicU64::new(0);
static MULTI_DIFFS: AtomicU64 = AtomicU64::new(0);
/// op 13 (module doc): valid results by kind (`APPEND` 128 bytes, `APPEND` 64 bytes, `PATH`), refusals, and the
/// generic target's capacity answers
static MERKLE_OK: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static MERKLE_REFUSED: AtomicU64 = AtomicU64::new(0);
static MERKLE_CAPACITY: AtomicU64 = AtomicU64::new(0);
/// target `fndsa` (fndsa-precompile spec FP-8; the Merkle hash plan's Task 7c): per kind (`fndsa512`, `fndsa1024`) the
/// verdict-1 answers and the refusals after the length and header checks (inputs that passed both and answered 0)
static FNDSA_ONE: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static FNDSA_LATE: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// target `fndsa_multi` (plan 2026-12-13-fndsa-multi-l01 Task 10): the `kat` inputs of fndsa-multi/vectors.json, and the
/// verdicts seen per refusal name (`Ok` first)
static FNDSA_MULTI_HONEST: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
static FNDSA_MULTI_SEEN: std::sync::Mutex<std::collections::BTreeMap<String, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn die(msg: &str) -> ! {
    eprintln!(
        "pqz-fuzz FINDING ({}): {msg}",
        TARGET.get().map_or("?", |s| s.as_str())
    );
    std::process::abort()
}

fn honest() -> &'static [Honest] {
    HONEST.get().unwrap_or_else(|| die("not initialised"))
}

/// whether `inp` is an unmodified honest input: one of `HONEST` or of `POOL_HONEST`
fn is_honest(inp: &[u8]) -> bool {
    honest().iter().any(|h| h.input == inp)
        || POOL_HONEST
            .get()
            .is_some_and(|p| p.iter().any(|x| x == inp))
}

/// the precompile's expected answer on `inp` (module doc): op 6's hash for exactly `06 00000000`, op 15's digest for
/// exactly `0f 00000000`, `…01` for an honest input, `…00` otherwise
fn expect(inp: &[u8]) -> Word {
    if inp == [6, 0, 0, 0, 0] {
        *SELFTEST.get().unwrap()
    } else if inp == [15, 0, 0, 0, 0] {
        *POOL_DIGEST.get().unwrap()
    } else if is_honest(inp) {
        VALID
    } else {
        INVALID
    }
}

/// the `be32(len) ‖ input` records of a seeds.py file
fn records(path: &str) -> Vec<Vec<u8>> {
    let mut b =
        &std::fs::read(path).unwrap_or_else(|e| die(&format!("{path}: {e} (run seeds.py)")))[..];
    let mut v = Vec::new();
    while b.len() >= 4 {
        let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
        v.push(b[4..4 + n].to_vec());
        b = &b[4 + n..];
    }
    v
}

fn record(input: Vec<u8>) -> Honest {
    let i = decode(&input)
        .unwrap_or_else(|e| die(&format!("cached honest input does not decode: {e:?}")));
    let (form, pqzl) = (i.stmt.form(), *i.stmt.proof_system_id().unwrap() == PQZL_ID);
    let (stmt, proof) = (i.stmt_bytes.to_vec(), i.proof.to_vec());
    Honest {
        form,
        op: i.op,
        rel: rel(&i.stmt),
        pqzl,
        stmt,
        proof,
        input,
    }
}

/// The honest inputs from `seeds.py`'s file (`be32(len) ‖ input` records, built from the frozen vectors): PQZL's 8
/// forms in `FORMS` order, PQZH's 8, the fee-0 rows of both ids, the op 7 rows of PQZL then PQZH, `regress/valid/`.
fn load(path: &str) -> Vec<Honest> {
    let mut b =
        &std::fs::read(path).unwrap_or_else(|e| die(&format!("{path}: {e} (run seeds.py)")))[..];
    let mut v = Vec::new();
    while b.len() >= 4 {
        let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
        v.push(record(b[4..4 + n].to_vec()));
        b = &b[4 + n..];
    }
    // PQZL's 8 forms, then (a build with PQZH: every set with it, plan 5h Task 8c part 2) PQZH's 8
    let n = if pqz_ffi::PQZH { 16 } else { 8 };
    let order = v.len() >= n
        && v.iter()
            .take(n)
            .enumerate()
            .all(|(i, h)| h.pqzl == (i < 8) && h.form == Some(stmt::FORMS[i % 8]));
    if !order {
        die(&format!(
            "{path}: expected PQZL then PQZH in FORMS order first"
        ));
    }
    v
}

/// The C ABI on one input: (status, out), `out` pre-filled with 0xEE.
fn call(inp: &[u8]) -> (i32, Word) {
    let mut out = [0xEEu8; 32];
    // SAFETY: valid input and output buffers
    let rc = unsafe { pqz_precompile(inp.as_ptr(), inp.len(), out.as_mut_ptr(), out.len()) };
    (rc, out)
}

/// Mode `pqzl-diff`: the C core's arena peak within its bound; nothing otherwise (the Rust core has no arena).
fn arena_check() {
    #[cfg(feature = "pqzl-diff")]
    arena_check_c();
}

#[cfg(feature = "pqzl-diff")]
fn arena_check_c() {
    let p = pqzl::c::arena_peak();
    if p > PEAK.fetch_max(p, Relaxed) {
        eprintln!("pqz-fuzz: arena peak {p} B (bound {ARENA_BOUND} B)");
    }
    if p > ARENA_BOUND {
        die(&format!("arena peak {p} B over the bound {ARENA_BOUND} B"));
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The precompile oracle (module doc) on one input given the C ABI's results of two calls; returns the verdict.
fn check(inp: &[u8], a: (i32, Word), b: (i32, Word)) -> bool {
    INPUTS.fetch_add(1, Relaxed);
    if a != b {
        die(&format!(
            "not deterministic: {} {} / {} {}",
            a.0,
            hex(&a.1),
            b.0,
            hex(&b.1)
        ));
    }
    let over = inp.len() > MAX_INPUT;
    // op 13 in a 32-byte buffer (targets/precompile.c prefills 0xEE): a valid input's result does not fit
    if !over && inp.first() == Some(&13) {
        if let Some(r) = merkle_ref(inp) {
            if a != (PQZ_FFI_CAPACITY, [0xEE; 32]) {
                die(&format!(
                    "op 13: a {}-byte result in 32 bytes answered status {} with {} (capacity, nothing written, expected)",
                    r.len(),
                    a.0,
                    hex(&a.1)
                ));
            }
            MERKLE_CAPACITY.fetch_add(1, Relaxed);
            return false;
        }
        MERKLE_REFUSED.fetch_add(1, Relaxed);
    }
    match a.0 {
        PQZ_FFI_REVERT if over && a.1 == INVALID => return false,
        PQZ_FFI_OK if !over => {}
        rc => die(&format!("status {rc} (input {} B)", inp.len())),
    }
    let expect = expect(inp);
    if a.1 != expect {
        die(&format!(
            "verdict {} for an input that should give {} ({} B)",
            hex(&a.1),
            hex(&expect),
            inp.len()
        ));
    }
    if let Ok(i) = decode(inp) {
        DECODED.fetch_add(1, Relaxed);
        MULTI.fetch_add((i.op == 7) as u64, Relaxed);
        #[cfg(feature = "pqzl-diff")]
        if [
            Some(&PQZL_ID),
            Some(&pqz_ffi::stmt::tax::PQZL_TAX_ID),
            Some(&pqz_ffi::stmt::aud2::PQZL_AUD2_ID),
        ]
        .contains(&i.stmt.proof_system_id())
        {
            let c = pqzl::c::verify_fast(i.op, i.stmt_bytes, i.proof)
                .unwrap_or_else(|_| die("node fault in the C core"));
            if c != (a.1 == VALID) {
                die(&format!(
                    "cores differ: C verdict {c}, Rust (precompile) {} (op {}, {} B)",
                    hex(&a.1),
                    i.op,
                    inp.len()
                ));
            }
            CORE_DIFFS.fetch_add(1, Relaxed);
        }
    }
    VALIDS.fetch_add((a.1 == VALID) as u64, Relaxed);
    arena_check();
    a.1 == VALID
}

/// `pqzl::test_mutate` (the backend's: the Rust core), and in mode `pqzl-diff` the same from the C core: equal bytes.
fn test_mutate(rel: u8, proof: &[u8], kind: u32, r1: u64, r2: u64) -> Option<Vec<u8>> {
    let r = pqzl::test_mutate(rel, proof, kind, r1, r2)
        .unwrap_or_else(|_| die("node fault in pqz_test_mutate"));
    #[cfg(feature = "pqzl-diff")]
    {
        let c = pqzl::c::test_mutate(rel, proof, kind, r1, r2)
            .unwrap_or_else(|_| die("node fault in the C core's pqz_test_mutate"));
        if c != r {
            die(&format!(
                "cores differ in pqz_test_mutate (rel {rel:#x}, kind {kind}, {} B): C {:?} B, Rust {:?} B",
                proof.len(),
                c.as_ref().map(|v| v.len()),
                r.as_ref().map(|v| v.len())
            ));
        }
        CORE_MUTATES.fetch_add(1, Relaxed);
    }
    r
}

extern "C" fn summary() {
    if TARGET.get().is_some_and(|t| t == "fndsa_multi") {
        let seen = FNDSA_MULTI_SEEN
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        eprintln!(
            "pqz-fuzz summary (fndsa_multi): {} inputs checked, verdicts {seen:?}",
            INPUTS.load(Relaxed)
        );
        return;
    }
    #[cfg(feature = "pqzl-diff")]
    let diff = format!(
        ", mode pqzl-diff: {} PQZL verdicts C = Rust, {} pqz_test_mutate C = Rust, C arena peak max {} B = {:.2} MiB (bound {} MiB, \
         ARENA_SMALL {} MiB)",
        CORE_DIFFS.load(Relaxed),
        CORE_MUTATES.load(Relaxed),
        PEAK.load(Relaxed),
        PEAK.load(Relaxed) as f64 / (1 << 20) as f64,
        ARENA_BOUND >> 20,
        pqzl::c::ARENA_SMALL >> 20
    );
    #[cfg(not(feature = "pqzl-diff"))]
    let diff = ", PQZL core: Rust";
    eprintln!(
        "pqz-fuzz summary ({}): {} inputs checked, {} decoded ({} op 7), {} valid (= unmodified honest; mutate skips those), \
         {} differential SV = generic ({} op 7), {} PQZL proof re-encodings equal; op 13: {} APPEND (128 B), {} APPEND \
         (64 B), {} PATH results, {} refusals, {} capacity answers; fndsa: fndsa512 {} verdict 1, {} refused after the \
         header checks, fndsa1024 {} verdict 1, {} refused after the header checks{diff}",
        TARGET.get().map_or("?", |s| s.as_str()),
        INPUTS.load(Relaxed),
        DECODED.load(Relaxed),
        MULTI.load(Relaxed),
        VALIDS.load(Relaxed),
        DIFFS.load(Relaxed),
        MULTI_DIFFS.load(Relaxed),
        CANON.load(Relaxed),
        MERKLE_OK[0].load(Relaxed),
        MERKLE_OK[1].load(Relaxed),
        MERKLE_OK[2].load(Relaxed),
        MERKLE_REFUSED.load(Relaxed),
        MERKLE_CAPACITY.load(Relaxed),
        FNDSA_ONE[0].load(Relaxed),
        FNDSA_LATE[0].load(Relaxed),
        FNDSA_ONE[1].load(Relaxed),
        FNDSA_LATE[1].load(Relaxed),
    );
}

extern "C" {
    fn atexit(f: extern "C" fn()) -> i32;
}

/// `LLVMFuzzerInitialize`: the panic hook, the honest inputs, (mode `pqzl-diff`) the C core on its verify-only arena,
/// a warm-up pass (every honest input valid, the self-test).
///
/// # Safety
/// `target` is a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn pqz_fuzz_init(target: *const std::ffi::c_char) {
    let target = std::ffi::CStr::from_ptr(target)
        .to_string_lossy()
        .into_owned();
    TARGET.set(target.clone()).ok();
    std::panic::set_hook(Box::new(|i| die(&format!("panic: {i}"))));
    if target == "fndsa_multi" {
        // its own inputs only (the crate's verify, not pqz-ffi): seeds.py's fndsa_multi_honest.bin, each valid
        let path = std::env::var("PQZ_FUZZ_FNDSA_MULTI")
            .unwrap_or_else(|_| "fndsa_multi_honest.bin".into());
        let v = records(&path);
        if v.is_empty() || v.iter().any(|x| fndsa_multi::verify(x) != Ok(())) {
            die(&format!("{path}: no kat input, or one not valid"));
        }
        eprintln!("pqz-fuzz init (fndsa_multi): {} kat inputs valid", v.len());
        FNDSA_MULTI_HONEST.set(v).ok();
        atexit(summary);
        return;
    }
    let path = std::env::var("PQZ_FUZZ_HONEST").unwrap_or_else(|_| "honest.bin".into());
    HONEST.set(load(&path)).ok();
    #[cfg(feature = "pqzl-diff")]
    if !pqzl::c::reinit(pqzl::c::ARENA_SMALL) {
        die("C core: reinit on the verify-only arena");
    }
    if target == "offchain" {
        // the honest split inputs: accepted off-chain, refused by the precompile (it never serves PQZL_SPLIT_ID)
        let path = std::env::var("PQZ_FUZZ_SPLIT").unwrap_or_else(|_| "honest_split.bin".into());
        let mut b = &std::fs::read(&path)
            .unwrap_or_else(|e| die(&format!("{path}: {e} (run seeds.py)")))[..];
        let mut v = Vec::new();
        while b.len() >= 4 {
            let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
            v.push(b[4..4 + n].to_vec());
            b = &b[4 + n..];
        }
        if v.is_empty() {
            die(&format!("{path}: no split input"));
        }
        for x in &v {
            if pqz_offchain::verify_offchain(x) != Ok(true) || call(x) != (PQZ_FFI_OK, INVALID) {
                die("honest split input: not valid off-chain, or not refused by the precompile");
            }
        }
        SPLIT.set(v).ok();
    }
    let st = call(&[6, 0, 0, 0, 0]);
    if st.0 != PQZ_FFI_OK {
        die("self-test status");
    }
    SELFTEST.set(st.1).ok();
    // the pool (pqz-pool L1 Task 25): op 15's digest from the library's own computation, its honest inputs valid
    let pd = pqz_ffi::selftest::pool_digest().unwrap_or_else(|_| die("pool self-test: node fault"));
    if call(&[15, 0, 0, 0, 0]) != (PQZ_FFI_OK, pd) {
        die("op 15 does not answer the pool self-test digest");
    }
    POOL_DIGEST.set(pd).ok();
    let path = std::env::var("PQZ_FUZZ_POOL").unwrap_or_else(|_| "pool_honest.bin".into());
    let pool = records(&path);
    if pool.is_empty() == pqz_ffi::stmt::pool::HAS_POOL {
        die(&format!(
            "{path}: {} pool inputs at a set with{} a pool",
            pool.len(),
            if pool.is_empty() { "" } else { "out" }
        ));
    }
    // op 16 (proof_pqzl_tax.json), then ops 18 and 19 and C's four disclosures (proof_pqzl_aud2.json): the forms of PQZL_TAX_ID
    // and PQZL_AUD2_ID, valid on both paths as the pool's
    let path = std::env::var("PQZ_FUZZ_TAX").unwrap_or_else(|_| "tax_honest.bin".into());
    let taxed = records(&path);
    let forms = stmt::aud2::AUD2_FORMS;
    let want = 4 + forms.iter().filter(|f| !f.split).count() + 4;
    if taxed.len() != want {
        die(&format!("{path}: {} inputs, not {want}", taxed.len()));
    }
    let mut pool = pool;
    pool.extend(taxed);
    for x in &pool {
        if call(x) != (PQZ_FFI_OK, VALID) || pqz_offchain::verify_offchain(x) != Ok(true) {
            die("honest pool, taxed or second-auditor input not valid");
        }
    }
    POOL_HONEST.set(pool).ok();
    for h in honest() {
        if call(&h.input) != (PQZ_FFI_OK, VALID) {
            die(&format!(
                "honest {:?} op {} rel {:#x} (PQZL {}) not valid",
                h.form, h.op, h.rel, h.pqzl
            ));
        }
        #[cfg(feature = "pqzl-diff")]
        if h.pqzl && pqzl::c::verify_fast(h.op, &h.stmt, &h.proof) != Ok(true) {
            die(&format!(
                "honest {:?} op {} rel {:#x}: not valid in the C core",
                h.form, h.op, h.rel
            ));
        }
    }
    arena_check();
    #[cfg(feature = "pqzl-diff")]
    let mode = format!(
        "mode pqzl-diff (Rust core = the precompile, C core compared): C verify-only arena {} MiB, used {} B, peak {} B",
        pqzl::c::ARENA_SMALL >> 20,
        pqzl::c::arena_used(),
        pqzl::c::arena_peak()
    );
    #[cfg(not(feature = "pqzl-diff"))]
    let mode = "PQZL core: Rust";
    eprintln!(
        "pqz-fuzz init ({target}): {} honest inputs valid, {} pool inputs valid, {} split inputs, self-test {}, pool \
         self-test {}, {mode}",
        honest().len(),
        POOL_HONEST.get().map_or(0, |p| p.len()),
        SPLIT.get().map_or(0, |s| s.len()),
        hex(&st.1),
        hex(&pd)
    );
    atexit(summary);
}

/// `precompile` target: the C caller made both calls (`targets/precompile.c`); this checks them.
///
/// # Safety
/// `data` points to `len` bytes, `out1` / `out2` to 32 bytes each.
#[no_mangle]
pub unsafe extern "C" fn pqz_fuzz_check(
    data: *const u8,
    len: usize,
    rc1: i32,
    out1: *const u8,
    rc2: i32,
    out2: *const u8,
) {
    let inp = if len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(data, len)
    };
    let w = |p: *const u8| -> Word { std::slice::from_raw_parts(p, 32).try_into().unwrap() };
    observe(inp, (rc1, w(out1)), (rc2, w(out2)));
    check(inp, (rc1, w(out1)), (rc2, w(out2)));
}

/// the runner's replay (run.sh's `pool_op15_seed_digest`, pqz-pool Merkle hash plan Task 0): with `PQZ_FUZZ_OBSERVE`
/// naming a file, each call appends what the callback saw, `<input hex> <rc1> <rc2> <out1 hex> <out2 hex>`; unset (a
/// campaign), nothing
fn observe(inp: &[u8], a: (i32, Word), b: (i32, Word)) {
    static PATH: OnceLock<Option<std::ffi::OsString>> = OnceLock::new();
    let Some(path) = PATH.get_or_init(|| std::env::var_os("PQZ_FUZZ_OBSERVE")) else {
        return;
    };
    use std::io::Write;
    let line = format!("{} {} {} {} {}\n", hex(inp), a.0, b.0, hex(&a.1), hex(&b.1));
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(line.as_bytes()))
        .unwrap_or_else(|e| die(&format!("PQZ_FUZZ_OBSERVE: {e}")));
}

/// `offchain` target (three-key spec K3-0004; `targets/offchain.c`): pqz-offchain's `verify_offchain` twice on the raw
/// input. Oracle: no panic (the hook aborts), no node fault, the same result twice, `true` exactly for an unmodified
/// honest input (the precompile's honest set) or an honest split input.
///
/// # Safety
/// `data` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn pqz_fuzz_offchain(data: *const u8, len: usize) {
    let inp = if len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(data, len)
    };
    INPUTS.fetch_add(1, Relaxed);
    let (a, b) = (
        pqz_offchain::verify_offchain(inp),
        pqz_offchain::verify_offchain(inp),
    );
    if a != b {
        die(&format!("offchain not deterministic: {a:?} / {b:?}"));
    }
    let v = a.unwrap_or_else(|_| die("offchain: node fault"));
    let split = SPLIT.get().is_some_and(|s| s.iter().any(|x| x == inp));
    let expect = split || is_honest(inp);
    if v != expect {
        die(&format!(
            "offchain verdict {v} for an input that should give {expect} ({} B)",
            inp.len()
        ));
    }
    if decode(inp).is_ok() {
        DECODED.fetch_add(1, Relaxed);
    }
    VALIDS.fetch_add(v as u64, Relaxed);
}

/// 4-byte edits `[off lo, mid, hi, x]` XOR `x` into `buf[region.start + off % region.len()]`; a trailing 1–3 bytes
/// truncate (1 byte), extend with zeros (2) or with 0xFF (3) the end of `buf` by their sum mod 64.
fn edit(buf: &mut Vec<u8>, region: std::ops::Range<usize>, s: &[u8]) {
    let mut i = 0;
    while i + 4 <= s.len() {
        let off = s[i] as usize | (s[i + 1] as usize) << 8 | (s[i + 2] as usize) << 16;
        if !region.is_empty() {
            buf[region.start + off % region.len()] ^= s[i + 3];
        }
        i += 4;
    }
    let t = &s[i..];
    let n = t.iter().map(|&x| x as usize).sum::<usize>() % 64;
    match t.len() {
        1 => buf.truncate(buf.len().saturating_sub(n)),
        2 => buf.resize(buf.len() + n, 0),
        3 => buf.resize(buf.len() + n, 0xFF),
        _ => {}
    }
}

fn le64(b: &[u8]) -> u64 {
    b.iter()
        .take(8)
        .enumerate()
        .fold(0, |a, (i, &x)| a | (x as u64) << (8 * i))
}

/// The `pqz_test_mutate` relation code of a statement (pqz_int.h: the op, `R_TX0` = 0x81, `R_TXS` / `R_TXS0` = 0x41 /
/// 0xc1, `R_TXM` = `PQZ_REL_TXM(log2 M, auditorOn)` = 0x70 | auditorOn << 3 | log2 M).
fn rel(s: &stmt::Stmt) -> u8 {
    match (s, s.form()) {
        (_, Some(Form::Transfer0)) => 0x81,
        (_, Some(Form::TransferSplit)) => 0x41,
        (_, Some(Form::TransferSplit0)) => 0xc1,
        (_, Some(f)) => f.op(),
        (stmt::Stmt::Multi(m), None) => {
            0x70 | (m.pk_a.is_some() as u8) << 3 | m.m.trailing_zeros() as u8
        }
        _ => 0,
    }
}

/// differential sampling: the generic verifier on every `DIFF_EVERY`-th mutated PQZL input that decodes (≈ 100× a
/// fast verify)
const DIFF_EVERY: u64 = 256;

/// `mutate` target. Input: byte 0 = the honest input (mod their number: PQZL forms 0..7, PQZH 8..15 in
/// `pqz_stmt::FORMS` order, the fee-0 rows, the op 7 rows, `regress/valid/`);
/// byte 1 % 4 = mode: 0 edits anywhere in the precompile input (op, length field, statement, proof), 1 PQZL: one
/// decoded proof field changed and re-encoded (`pqz_test_mutate` kind byte 2 % 14, r1 / r2 from bytes 3..19; PQZH:
/// as mode 3) then edits in the proof, 2 edits in the statement, 3 edits in the proof; then the edit script (`edit`).
/// Oracle: `check`, plus for PQZL, sampled, the specialised verifier (the precompile's verdict) = the generic one.
///
/// # Safety
/// `data` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn pqz_fuzz_mutate(data: *const u8, len: usize) {
    if len < 2 {
        return;
    }
    let d = std::slice::from_raw_parts(data, len);
    let h = &honest()[d[0] as usize % honest().len()];
    let (mut mode, mut script) = (d[1] % 4, &d[2..]);
    let mut inp = h.input.clone();
    let (s0, p0) = (5, 5 + h.stmt.len());
    if mode == 1 {
        if h.pqzl && d.len() >= 19 {
            let (kind, r1, r2) = (d[2] as u32 % 14, le64(&d[3..11]), le64(&d[11..19]));
            match test_mutate(h.rel, &h.proof, kind, r1, r2) {
                Some(p) => inp = stmt::input(h.op, &h.stmt, &p),
                None => die("the honest proof does not decode in pqz_test_mutate"),
            }
            script = &d[19..];
        }
        mode = 3;
    }
    let region = match mode {
        0 => 0..inp.len(),
        2 => s0..p0,
        _ => p0..inp.len(),
    };
    edit(&mut inp, region, script);
    if inp == h.input {
        return; // unmodified: the warm-up pass checked it (a third of the inputs otherwise)
    }
    let valid = check(&inp, call(&inp), call(&inp));
    if h.pqzl && PQZL_INPUTS.fetch_add(1, Relaxed) % DIFF_EVERY == DIFF_EVERY - 1 {
        if let Ok(i) = decode(&inp) {
            if *i.stmt.proof_system_id().unwrap() == PQZL_ID {
                let g = pqzl::verify_generic(i.op, i.stmt_bytes, i.proof)
                    .unwrap_or_else(|_| die("node fault in the generic verifier"));
                if g != valid {
                    die(&format!("differential: generic {g}, specialised {valid}"));
                }
                DIFFS.fetch_add(1, Relaxed);
                MULTI_DIFFS.fetch_add((i.op == 7) as u64, Relaxed);
            }
        }
    }
}

/// The `i`-th PQZL honest input (mod their number; the first 8 are the P6e forms, so `i` < 8 keeps P6e's choice).
fn pqzl_honest(i: usize) -> &'static Honest {
    let n = honest().iter().filter(|h| h.pqzl).count();
    honest().iter().filter(|h| h.pqzl).nth(i % n).unwrap()
}

/// `codec` target (D15: every decoder accepts exactly one encoding; accepted ⇒ re-encoding is the input). Input: byte
/// 0 % 5 = codec, the honest input `(byte 0 / 5) << 4 | byte 1 & 15` (mod their number; codec 4: mod the PQZL ones),
/// an op override (byte 1 bit 4: op = bits 5..7, 0..7), then the edit script over the codec's bytes:
/// 0 `pqz_stmt::parse(op, stmt)` ⇒ `encode` = the bytes, the form's op and length; 1 `decode_input(input)` ⇒
/// `input(op, stmt, proof)` = the bytes and `parse` agrees; 2 `legacy_parse_bundle(bundle)` ⇒ `encode` = the bytes; 3
/// `legacy_parse_opening(abi.encode(bundle, proof))` ⇒ `opening` = the bytes; 4 the PQZL proof decoder (`pqz_decproof`, via
/// `pqz_test_mutate` with no change) ⇒ the re-encoded proof (`encproof`) = the bytes. Each decoder twice: equal results.
///
/// # Safety
/// `data` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn pqz_fuzz_codec(data: *const u8, len: usize) {
    if len < 2 {
        return;
    }
    let d = std::slice::from_raw_parts(data, len);
    let (codec, sel, script) = (d[0] % 5, d[1], &d[2..]);
    let idx = (d[0] as usize / 5) << 4 | (sel & 15) as usize;
    let h = &honest()[idx % honest().len()];
    let hl = pqzl_honest(idx); // codec 4: a PQZL proof
    let op = if sel & 0x10 != 0 { sel >> 5 } else { h.op };
    INPUTS.fetch_add(1, Relaxed);
    let tr = &honest()[(sel & 1) as usize]; // PQZL Transfer / Transfer0: the bundle's u, v_t, [v_a]
    let bundle = || {
        let Ok(stmt::Stmt::Debit(t)) = stmt::parse(tr.op, &tr.stmt) else {
            die("honest transfer")
        };
        let b = stmt::LegacyBundle {
            salt: [0xA5; 16],
            u: t.u,
            v_t: t.v_t.unwrap(),
            v_a: t.v_a,
            to_ua: [0x22; 32],
        };
        b.encode().unwrap()
    };
    let mut b = match codec {
        0 => h.stmt.clone(),
        1 => h.input.clone(),
        2 => bundle(),
        3 => stmt::legacy_opening(&bundle(), &h.proof),
        _ => hl.proof.clone(),
    };
    let all = 0..b.len();
    edit(&mut b, all, script);
    let ok = match codec {
        0 => {
            let (r, r2) = (stmt::parse(op, &b), stmt::parse(op, &b));
            if r != r2 {
                die("parse not deterministic");
            }
            r.map(|s| {
                let shape = match (&s, s.form()) {
                    (_, Some(f)) => f.op() == op && f.stmt_len() == b.len(),
                    (stmt::Stmt::Multi(m), None) => {
                        op == 7 && stmt::multi_len(m.m, m.pk_a.is_some()) == b.len()
                    }
                    _ => op == 6 && b.is_empty(),
                };
                if s.encode().as_deref() != Ok(&b[..]) || !shape {
                    die(&format!(
                        "parse/encode round trip, op {op}, form {:?}, {} B",
                        s.form(),
                        b.len()
                    ));
                }
            })
            .is_ok()
        }
        1 => {
            let (r, r2) = (decode(&b), decode(&b));
            if r != r2 {
                die("decode_input not deterministic");
            }
            r.map(|i| {
                if stmt::input(i.op, i.stmt_bytes, i.proof) != b
                    || stmt::parse(i.op, i.stmt_bytes) != Ok(i.stmt.clone())
                {
                    die("decode_input/input round trip");
                }
            })
            .is_ok()
        }
        2 => {
            let (r, r2) = (stmt::legacy_parse_bundle(&b), stmt::legacy_parse_bundle(&b));
            if r != r2 {
                die("legacy_parse_bundle not deterministic");
            }
            r.map(|x| {
                if x.encode().as_deref() != Ok(&b[..]) {
                    die("bundle round trip");
                }
            })
            .is_ok()
        }
        3 => {
            let (r, r2) = (
                stmt::legacy_parse_opening(&b),
                stmt::legacy_parse_opening(&b),
            );
            if r != r2 {
                die("legacy_parse_opening not deterministic");
            }
            r.map(|(x, p)| {
                if stmt::legacy_opening(x, p) != b {
                    die("opening round trip");
                }
            })
            .is_ok()
        }
        _ => {
            let h = hl;
            let (r, r2) = (
                test_mutate(h.rel, &b, 99, 0, 0),
                test_mutate(h.rel, &b, 99, 0, 0),
            );
            if r != r2 {
                die("PQZL proof decoder not deterministic");
            }
            if let Some(e) = &r {
                if *e != b {
                    die(&format!("PQZL proof {:?} (rel {:#x}): decoded {} B, re-encoded {} B differ (non-canonical encoding accepted)", h.form, h.rel, b.len(), e.len()));
                }
                CANON.fetch_add(1, Relaxed);
            }
            r.is_some()
        }
    };
    if ok {
        DECODED.fetch_add(1, Relaxed);
        MULTI.fetch_add((if codec == 4 { hl.op } else { h.op } == 7) as u64, Relaxed);
    }
    arena_check();
}

/// op 13's expected answer (module doc; PQP-0054): `Some(result)` or `None`, a refusal. From the reference compression
/// and the tree rules alone: header `13 ‖ hashMatrix ‖ mode ‖ 25 zero bytes ‖ be4(index)`, digests of 8 `be8` words each
/// `< q`; `APPEND` (mode 0): the leaf, then the node of each set bit of `index` ascending, `z_i` at each zero bit; the
/// root, then the running node before the step at the lowest zero bit (none at `2^32 − 1`); `PATH` (mode 1): the leaf
/// and 32 siblings, the 32 running nodes
#[cfg(feature = "pool")]
fn merkle_ref(inp: &[u8]) -> Option<Vec<u8>> {
    use pqzh_ligero::fq::{Fq, Q};
    use pqzh_ligero::pool::hash::{compress, zeros, PoolMatrix, D8, DEPTH};
    static Z: OnceLock<[[D8; DEPTH + 1]; 2]> = OnceLock::new();
    if inp.len() < 32 || inp[0] != 13 || inp[3..28].iter().any(|&b| b != 0) {
        return None;
    }
    let (mi, m) = match inp[1] {
        0 => (0, PoolMatrix::Mds),
        1 => (1, PoolMatrix::P2),
        _ => return None,
    };
    let idx = u32::from_be_bytes(inp[28..32].try_into().unwrap());
    let nodes = match inp[2] {
        0 => idx.count_ones() as usize,
        1 => DEPTH,
        _ => return None,
    };
    if inp.len() != 32 + 64 * (1 + nodes) {
        return None;
    }
    let mut d = Vec::with_capacity(1 + nodes);
    for c in inp[32..].chunks(64) {
        let mut x = [Fq(0); 8];
        for (i, w) in c.chunks(8).enumerate() {
            let v = u64::from_be_bytes(w.try_into().unwrap());
            if v >= Q {
                return None;
            }
            x[i] = Fq(v);
        }
        d.push(x);
    }
    let z = &Z.get_or_init(|| [zeros(PoolMatrix::Mds), zeros(PoolMatrix::P2)])[mi];
    let enc = |x: &D8| -> Vec<u8> { x.iter().flat_map(|w| w.0.to_be_bytes()).collect() };
    let mut cur = d[0];
    if inp[2] == 0 {
        let low = (!idx).trailing_zeros() as usize;
        let (mut used, mut node) = (1, None);
        for (i, zi) in z.iter().enumerate().take(DEPTH) {
            if i == low {
                node = Some(cur);
            }
            cur = if (idx >> i) & 1 == 1 {
                used += 1;
                compress(m, &d[used - 1], &cur)
            } else {
                compress(m, &cur, zi)
            };
        }
        Some([enc(&cur), node.map_or(Vec::new(), |n| enc(&n))].concat())
    } else {
        let mut out = Vec::with_capacity(64 * DEPTH);
        for (i, s) in d[1..].iter().enumerate() {
            cur = if (idx >> i) & 1 == 1 {
                compress(m, s, &cur)
            } else {
                compress(m, &cur, s)
            };
            out.extend(enc(&cur));
        }
        Some(out)
    }
}

/// At a set without PQZH (feature `pool` off): every op 13 input is refused (controller call 6)
#[cfg(not(feature = "pool"))]
fn merkle_ref(_inp: &[u8]) -> Option<Vec<u8>> {
    None
}

/// `pool_merkle` target (`targets/pool_merkle.c`): the counted entry twice on `13 ‖ data`, each into a `cap`-byte buffer
/// prefilled with 0xA5. Oracle (module doc): both calls the same status, count and bytes; above `MAX_INPUT` the revert
/// (the zero word, count 32); else `PQZ_FFI_OK` with [`merkle_ref`]'s result, or the zero word, count 32, for a refusal;
/// the buffer past the count untouched.
///
/// # Safety
/// `data` points to `len` bytes, `out1` / `out2` to `cap` bytes each.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn pqz_fuzz_merkle(
    data: *const u8,
    len: usize,
    rc1: i32,
    out1: *const u8,
    n1: usize,
    rc2: i32,
    out2: *const u8,
    n2: usize,
    cap: usize,
) {
    INPUTS.fetch_add(1, Relaxed);
    let inp = std::slice::from_raw_parts(data, len);
    let (o1, o2) = (
        std::slice::from_raw_parts(out1, cap),
        std::slice::from_raw_parts(out2, cap),
    );
    if (rc1, n1) != (rc2, n2) || n1 > cap || o1 != o2 {
        die(&format!(
            "op 13 not deterministic: status {rc1} / {rc2}, count {n1} / {n2} ({} B)",
            len
        ));
    }
    if o1[n1..].iter().any(|&b| b != 0xA5) {
        die(&format!("op 13: bytes written past the count {n1}"));
    }
    let got = &o1[..n1];
    if len > MAX_INPUT {
        if (rc1, got) != (PQZ_FFI_REVERT, &INVALID[..]) {
            die(&format!("op 13 above MAX_INPUT: status {rc1}, count {n1}"));
        }
        return;
    }
    let want = merkle_ref(inp);
    let w = want.as_deref().unwrap_or(&INVALID[..]);
    if rc1 != PQZ_FFI_OK || got != w {
        die(&format!(
            "op 13: status {rc1}, {n1} bytes {}..., expected status 0, {} bytes {}... ({} B input)",
            hex(&got[..got.len().min(16)]),
            w.len(),
            hex(&w[..w.len().min(16)]),
            len
        ));
    }
    match want.as_ref().map(|r| r.len()) {
        Some(128) => MERKLE_OK[0].fetch_add(1, Relaxed),
        Some(64) => MERKLE_OK[1].fetch_add(1, Relaxed),
        Some(_) => MERKLE_OK[2].fetch_add(1, Relaxed),
        None => MERKLE_REFUSED.fetch_add(1, Relaxed),
    };
    VALIDS.fetch_add(want.is_some() as u64, Relaxed);
}

/// `fndsa` target (`targets/fndsa.c`): the Falcon export twice on one frame at degree `2^logn`. Oracle (FP-8): both
/// calls a verdict (0 or 1; the fault status or any other value is a finding), the same one; a verdict 1 only on a frame
/// of at least `PK + SIG` bytes with both headers right (the export's own checks, with the lengths written here, not
/// read from the export's table).
///
/// # Safety
/// `frame` points to `len` bytes (or is null with `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn pqz_fuzz_fndsa(
    frame: *const u8,
    len: usize,
    logn: u32,
    rc1: i32,
    rc2: i32,
) {
    INPUTS.fetch_add(1, Relaxed);
    if rc1 != rc2 {
        die(&format!(
            "fndsa not deterministic: status {rc1} / {rc2} (logn {logn}, {len} B)"
        ));
    }
    if rc1 != 0 && rc1 != 1 {
        die(&format!(
            "fndsa: status {rc1}, not a verdict (logn {logn}, {len} B)"
        ));
    }
    let f = if len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(frame, len)
    };
    let (k, pk, sig) = match logn {
        9 => (0, 897, 666),
        10 => (1, 1793, 1280),
        _ => die(&format!("fndsa: the target passed degree {logn}")),
    };
    let checked = f.len() >= pk + sig && u32::from(f[0]) == logn && u32::from(f[pk]) == 0x30 + logn;
    match (rc1, checked) {
        (1, false) => die(&format!("fndsa: verdict 1 on a frame its length and header checks refuse (logn {logn}, {len} B)")),
        (1, true) => FNDSA_ONE[k].fetch_add(1, Relaxed),
        (_, true) => FNDSA_LATE[k].fetch_add(1, Relaxed),
        _ => 0,
    };
}

/// `fndsa_multi` target (`targets/fndsa_multi.c`; plan 2026-12-13-fndsa-multi-l01 Task 10): the crate's `verify` twice
/// on one precompile input. Oracle: the same result both times; never `Fault` (a node fault, not a verdict); valid
/// (`Ok`) only on an unmodified `kat` input (an edited input that verifies is a wrong accept or a malleable encoding).
///
/// # Safety
/// `data` points to `len` bytes (or is null with `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn pqz_fuzz_fndsa_multi(data: *const u8, len: usize) {
    INPUTS.fetch_add(1, Relaxed);
    let inp = if len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(data, len)
    };
    let (r1, r2) = (fndsa_multi::verify(inp), fndsa_multi::verify(inp));
    if r1 != r2 {
        die(&format!(
            "fndsa_multi not deterministic: {r1:?} / {r2:?} ({len} B)"
        ));
    }
    let honest = FNDSA_MULTI_HONEST
        .get()
        .unwrap_or_else(|| die("not initialised"))
        .iter()
        .any(|h| h == inp);
    match r1 {
        Err(fndsa_multi::Refusal::Fault) => die(&format!("fndsa_multi: Fault ({len} B)")),
        Ok(()) if !honest => die(&format!("fndsa_multi: an edited input verifies ({len} B)")),
        Err(e) if honest => die(&format!("fndsa_multi: a kat input refused: {e:?}")),
        _ => {}
    }
    let name = match r1 {
        Ok(()) => "Ok".to_owned(),
        Err(fndsa_multi::Refusal::BadKey { .. }) => "BadKey".to_owned(),
        Err(e) => format!("{e:?}"),
    };
    *FNDSA_MULTI_SEEN
        .lock()
        .unwrap_or_else(|_| die("lock"))
        .entry(name)
        .or_default() += 1;
}

/// pqz-pool L1 Task 25: the oracle's expectation on op 15 (the pool self-test; op 13 until the owner's numbering of
/// 2026-12-08) is the digest for exactly `0f 00000000` and nothing wider, and `…00` for the old probe `0d 00000000`; a
/// wrong digest there is still a finding (`check` dies when the answer differs from `expect`)
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op15_expectation_exact() {
        HONEST.set(Vec::new()).ok();
        SELFTEST.set([6; 32]).ok();
        let d = [0xd1; 32];
        POOL_DIGEST.set(d).ok();
        assert_eq!(expect(&[15, 0, 0, 0, 0]), d);
        let mut wrong = d;
        wrong[31] ^= 1;
        assert_ne!(
            expect(&[15, 0, 0, 0, 0]),
            wrong,
            "a wrong digest is flagged"
        );
        assert_ne!(
            expect(&[15, 0, 0, 0, 0]),
            INVALID,
            "…00 for the exact input is flagged"
        );
        for x in [
            &[15, 0, 0, 0, 0, 0][..],
            &[15, 0, 0, 0, 1],
            &[15, 0, 0, 0],
            &[6, 0, 0, 0, 0, 15],
            &[13, 0, 0, 0, 0],
        ] {
            assert_eq!(expect(x), INVALID, "{x:?}");
        }
        assert_eq!(expect(&[6, 0, 0, 0, 0]), [6; 32]);
    }

    /// the Merkle hash plan's Task 7: the oracle's reference answer is every row of the set's merkle-op.json (a 32-byte
    /// row a refusal, `None`); feature `pool`, a set with PQZH (`PQZ_SET` names it, n2304-kmax4096 by default)
    #[cfg(feature = "pool")]
    #[test]
    fn merkle_ref_reproduces_the_rows() {
        let set = std::env::var("PQZ_SET").unwrap_or_else(|_| "n2304-kmax4096".into());
        let p = format!(
            "{}/../../smartcontracts/vectors/pqz-pool/{set}/merkle-op.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
        let unhex = |h: &str| -> Vec<u8> {
            (2..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect()
        };
        let field = |line: &str, k: &str| -> Option<String> {
            let at = line.find(&format!("\"{k}\":\""))? + k.len() + 4;
            Some(line[at..at + line[at..].find('"')?].to_string())
        };
        let (mut rows, mut valid) = (0, 0);
        for line in text.lines().filter(|l| l.contains("\"input\":\"0x0d")) {
            let (Some(i), Some(o)) = (field(line, "input"), field(line, "output")) else {
                continue;
            };
            let (i, o) = (unhex(&i), unhex(&o));
            let want = if o.len() == 32 { None } else { Some(o) };
            valid += want.is_some() as usize;
            assert_eq!(
                merkle_ref(&i),
                want,
                "{}",
                field(line, "name").unwrap_or_default()
            );
            rows += 1;
        }
        assert!(rows > 2000 && valid > 2000, "{rows} rows, {valid} valid");
    }
}
