// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The anonymity pool's one dispatch (pqz-pool L0 Task 16; PQP-0052, review X-4): [`verify`] is the single pool verify
//! that the precompile's `verify_input` and `pqz-offchain`'s `verify_offchain` both call (L1 Tasks 22, 23), so the two
//! paths cannot diverge. The relation is the statement's opTag and the matrix its pool id, never its length;
//! `pqzh_ligero::pool::rel::try_verify` owns the one decode (`pqz_stmt::pool::decode_pool`) and checks
//! `1 <= len(proof) <= max_proof_len(relation, set, matrix)` before any circuit is built (the bound from the variant's
//! row count, recorded by its first build), then runs Q2's verifier over the one circuit built from the decoded
//! statement and the transcript of its bytes. Any
//! refusal is `Ok(false)`; a verifier buffer not reserved is `Err(NodeFault)`, never `false`. A panic inside unwinds to
//! the caller's catch (`precompile`, `verify_offchain`). Feature `prove`: Q1's prover, its randomness drawn from the OS
//! here (controller call 2026-12-06). A set without PQZH (`n2816-kmax65536`) has no pool: every verify is `Ok(false)`.
//! UNAUDITED.

use pqz_stmt::Word;

use crate::NodeFault;

/// the pool hash of the three pool sets, in every build (PQP-0126, the PQZ L2 plan's Task 4b): the set and the matrix
/// named by the caller; a Rust API, no C ABI symbol
#[path = "pool_hash.rs"]
pub mod hash;

/// one row of the pool's length table (PQP-0051's schedule key): `(op, poolId, stmtLen)`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolRow {
    pub op: u8,
    pub id: Word,
    pub stmt_len: usize,
}

/// this set's length table, `pqz_stmt::pool::rows()` (both pool ids, sorted; empty without a pool)
pub fn rows() -> Vec<PoolRow> {
    pqz_stmt::pool::rows()
        .into_iter()
        .map(|(op, id, stmt_len)| PoolRow { op, id, stmt_len })
        .collect()
}

/// the witness of [`prove`] and the types inside it (pqz-pool L3 Task 12b: `ua-rs` builds one from named fields), with
/// [`d8`], a digest's eight words as the field words those fields hold. Each type wipes itself when dropped and its `Debug`
/// prints its name alone (`rel.rs`'s `secret!`). A field read out of one is a plain `Copy` word: neither holds for it.
/// `d8` checks nothing: a word `>= q` is [`prove`]'s `Pqzh("witness")`.
///
/// Two fields are not read, so a wrong value there is no error: `RagequitWit::v` when `out` is given (a hidden ragequit's
/// value is `out.digits`), and `ChangeWit::rho2` of a kept change of a note at `beta` 1.
#[cfg(feature = "pqzh")]
pub use pqzh_ligero::pool::rel::{
    d8, ChangeWit, Keys, LinkWit, NoteInWit, NoteOutWit, OutWit, Owner, RagequitWit, Wit,
    WithdrawWit,
};

/// test-hooks: the honest statements and witnesses of every pool relation, for this crate's and `pqz-offchain`'s tests
#[cfg(all(feature = "pqzh", feature = "test-hooks"))]
pub use pqzh_ligero::pool::{fixture, PoolMatrix};

/// the pool circuit cache's provider of this build: `preload`, `on-demand`, `file` or `off` (pqz-ffi's feature
/// `pool-circuit-cache-*`)
#[cfg(feature = "pqzh")]
pub use pqzh_ligero::pool::circuit_cache::MODE as CIRCUIT_CACHE_MODE;

/// The pool verify: `Ok(true)` only for a canonical pool statement of op `op` (8-12, 14, 17, 20-22) whose proof Q2's verifier
/// accepts within the relation's `max_proof_len`. The statement's `π` is not checked against its `chainUid` and `token`
/// (PQP-0005's `pool_dom`): a caller that does not take `π` from the pool itself checks it (L0 review Fable C-3).
#[cfg(feature = "pqzh")]
pub fn verify(op: u8, stmt: &[u8], proof: &[u8]) -> Result<bool, NodeFault> {
    // the pool circuit cache: no verdict while the cached circuits' provider has no shape (a node fault, never a verdict at another cost)
    if !ready() {
        return Err(NodeFault);
    }
    pqzh_ligero::pool::rel::try_verify(op, stmt, proof, &crate::pqzh::PARAMS).map_err(|_| NodeFault)
}

/// The pool circuit cache (owner 2026-12-07): makes the pool verifier's cached circuits once per process
/// (`pqzh_ligero::pool::circuit_cache`, its provider chosen by pqz-ffi's feature `pool-circuit-cache-{preload,on-demand,file,off}`, preload when
/// none is named): preload builds every variant of both matrices; file loads them from the file
/// named by the environment variable `PQZ_POOL_CIRCUIT_FILE` (its keccak256 pinned per set in the library; a set without a pin refuses before it opens the path); on-demand and off
/// make nothing here. Called by op 15 ([`crate::selftest::pool_digest`], the node plugin's start-up probe), so a node
/// holds them before any priced call. `Err(NodeFault)` if they could not be made: the pool verify then refuses every
/// input ([`ready`])
#[cfg(feature = "pqzh")]
pub fn init() -> Result<usize, NodeFault> {
    use pqzh_ligero::pool::circuit_cache;
    let ell = crate::pqzh::PARAMS.ell;
    if circuit_cache::MODE == "file" {
        // no pin, no file could pass: nothing is read (final review B-2)
        if circuit_cache::FILE_DIGEST.is_none() {
            return Err(NodeFault);
        }
        let path = std::env::var_os("PQZ_POOL_CIRCUIT_FILE").ok_or(NodeFault)?;
        let bytes = std::fs::read(path).map_err(|_| NodeFault)?;
        return circuit_cache::load(&bytes, ell).map_err(|_| NodeFault);
    }
    circuit_cache::init(ell).map_err(|_| NodeFault)
}

#[cfg(not(feature = "pqzh"))]
pub fn init() -> Result<usize, NodeFault> {
    Ok(0)
}

/// test-hooks: the pool verify no longer makes the cached circuits on first use (`tests/pool_init.rs`: the production
/// refusal before [`init`])
#[cfg(feature = "test-hooks")]
pub static NO_INIT_ON_FIRST_USE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(all(feature = "pqzh", feature = "test-hooks"))]
fn init_on_first_use() -> bool {
    !NO_INIT_ON_FIRST_USE.load(std::sync::atomic::Ordering::Relaxed) && init().is_ok()
}

#[cfg(all(feature = "pqzh", not(feature = "test-hooks")))]
fn init_on_first_use() -> bool {
    false
}

/// the pool verify may run: the cached circuits' provider answers every variant (preload, file: after [`init`]; on-demand, off:
/// always; a build without PQZH: nothing to verify). A test-hooks build makes them here on first use (unless
/// [`NO_INIT_ON_FIRST_USE`]); a production one never: its cost must not depend on a first call
pub fn ready() -> bool {
    #[cfg(feature = "pqzh")]
    {
        pqzh_ligero::pool::circuit_cache::ready(crate::pqzh::PARAMS.ell) || init_on_first_use()
    }
    #[cfg(not(feature = "pqzh"))]
    true
}

/// No pool in this build (a set without PQZH): every pool input is invalid
#[cfg(not(feature = "pqzh"))]
pub fn verify(_op: u8, _stmt: &[u8], _proof: &[u8]) -> Result<bool, NodeFault> {
    Ok(false)
}

/// `max_proof_len` of the relation named by `(op, opTag)` over the matrix of the pool id `psid` (Q4); `None` for a
/// pair that names no pool relation or an id that does not serve `op`: op 17 has the tax pool ids, ops 20 to 22 their own,
/// every other op the pool ids
pub fn max_proof_len(op: u8, op_tag: &Word, psid: &Word) -> Option<usize> {
    bound(op, op_tag, psid)
}

#[cfg(feature = "pqzh")]
fn bound(op: u8, op_tag: &Word, psid: &Word) -> Option<usize> {
    let (n, f) = pqz_stmt::pool::from_op_tag(op, op_tag)?;
    if !pqz_stmt::pool::id_serves(op, psid) {
        return None;
    }
    let m = pqzh_ligero::pool::rel::matrix(psid)?;
    Some(pqzh_ligero::pool::max_proof_len(n, f, m))
}

#[cfg(not(feature = "pqzh"))]
fn bound(_op: u8, _op_tag: &Word, _psid: &Word) -> Option<usize> {
    None
}

/// the build's set has no anonymity pool (`n2816-kmax65536`, a set without PQZH), so it has no sink key
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoPool;

/// the public seed of the pool's sink key on the chain `chain_uid` at this build's set (PQP-0005)
#[cfg(feature = "pqzh")]
pub fn sink_seed(chain_uid: &Word) -> Result<Word, NoPool> {
    Ok(pqzh_ligero::pool::sink::sink_seed(chain_uid))
}

/// the pool's sink key on the chain `chain_uid` at this build's set (PQP-0005), in the bytes the token stores a key in:
/// each coefficient in `[0, q)` as eight bytes, big-endian. The key and its seed are public
#[cfg(feature = "pqzh")]
pub fn sink_key(chain_uid: &Word) -> Result<Vec<u8>, NoPool> {
    use pqzh_ligero::fq::Fq;
    let key = pqzh_ligero::pool::sink::sink_key(chain_uid);
    let coefficients = key.iter().flatten();
    Ok(coefficients
        .flat_map(|c| Fq::from_i64(*c).0.to_be_bytes())
        .collect())
}

#[cfg(not(feature = "pqzh"))]
pub fn sink_seed(_chain_uid: &Word) -> Result<Word, NoPool> {
    Err(NoPool)
}

#[cfg(not(feature = "pqzh"))]
pub fn sink_key(_chain_uid: &Word) -> Result<Vec<u8>, NoPool> {
    Err(NoPool)
}

/// Q1 (PQP-0052): a proof of the pool statement `stmt` (op `op`) with the witness `wit`; the 32 bytes of randomness are
/// drawn from the OS here and hedged with the statement and the witness as PQZH's (CTR-PQZ-0019); the caller passes none.
/// ARCH-POS-0013: a proof whose success depends on a decryption goes to the key holder only. Panics are caught on native
/// builds (as [`crate::prove`]). Native targets only: a wasm32 build draws no OS randomness (the wallet module's loader
/// refuses imports; L0 review group 15, Fable V-2); there [`prove_with_host_randomness`] takes the host's.
#[cfg(all(feature = "prove", feature = "pqzh", not(target_arch = "wasm32")))]
pub fn prove(op: u8, stmt: &[u8], wit: &Wit) -> Result<Vec<u8>, crate::ProveError> {
    let mut rnd = [0u8; 32];
    getrandom::getrandom(&mut rnd).map_err(|_| crate::ProveError::Pqzh("OS randomness"))?;
    prove_rnd(op, stmt, wit, rnd)
}

/// [`prove_with_host_randomness`]: the host's source reported a failure
#[cfg(all(feature = "prove", feature = "pqzh", any(target_arch = "wasm32", test)))]
pub const HOST_RANDOMNESS_FAILED: &str = "host randomness failed";

/// [`prove_with_host_randomness`]: the host's source reported success and left the buffer all zero
#[cfg(all(feature = "prove", feature = "pqzh", any(target_arch = "wasm32", test)))]
pub const HOST_RANDOMNESS_ZERO: &str = "host randomness all zero";

/// wasm32 (owner 2026-12-07): [`prove`] for a browser or wallet module, which draws no OS randomness itself. `source`
/// fills the buffer with 32 fresh bytes of the host's CSPRNG (`crypto.getRandomValues`); it is called once per proof,
/// before any proving, and the bytes are hedged with the statement and the witness as [`prove`]'s (CTR-PQZ-0019). Its
/// error is `Pqzh(`[`HOST_RANDOMNESS_FAILED`]`)`; a buffer all zero after its success (a source that never wrote) is
/// `Pqzh(`[`HOST_RANDOMNESS_ZERO`]`)`. Not caught: a source that writes a fixed, reused or predictable non-zero value;
/// the same bytes with the same statement and witness give the same proof. ARCH-POS-0013 as [`prove`]. UNAUDITED
#[cfg(all(feature = "prove", feature = "pqzh", target_arch = "wasm32"))]
pub fn prove_with_host_randomness<E>(
    op: u8,
    stmt: &[u8],
    wit: &Wit,
    source: impl FnOnce(&mut [u8; 32]) -> Result<(), E>,
) -> Result<Vec<u8>, crate::ProveError> {
    prove_host(op, stmt, wit, source)
}

/// [`prove_with_host_randomness`]'s body, private and also in a native unit test build (`host_tests`)
#[cfg(all(feature = "prove", feature = "pqzh", any(target_arch = "wasm32", test)))]
fn prove_host<E>(
    op: u8,
    stmt: &[u8],
    wit: &Wit,
    source: impl FnOnce(&mut [u8; 32]) -> Result<(), E>,
) -> Result<Vec<u8>, crate::ProveError> {
    let mut rnd = [0u8; 32];
    source(&mut rnd).map_err(|_| crate::ProveError::Pqzh(HOST_RANDOMNESS_FAILED))?;
    // every byte read: the one branch tells only "all zero"
    if rnd.iter().fold(0, |a, b| a | b) == 0 {
        return Err(crate::ProveError::Pqzh(HOST_RANDOMNESS_ZERO));
    }
    prove_rnd(op, stmt, wit, rnd)
}

/// Q3 (feature `test-hooks`, never in a production build): [`prove`] with the caller's `rnd` (deterministic)
#[cfg(all(feature = "prove", feature = "pqzh", feature = "test-hooks"))]
pub fn prove_seeded(
    op: u8,
    stmt: &[u8],
    wit: &Wit,
    rnd: [u8; 32],
) -> Result<Vec<u8>, crate::ProveError> {
    prove_rnd(op, stmt, wit, rnd)
}

#[cfg(all(feature = "prove", feature = "pqzh"))]
fn prove_rnd(op: u8, stmt: &[u8], wit: &Wit, rnd: [u8; 32]) -> Result<Vec<u8>, crate::ProveError> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    // the decoder's own reject (L0 review group 8, Codex R-8); rel::prove decodes the same bytes again
    pqz_stmt::pool::decode_pool(op, stmt).map_err(crate::ProveError::Statement)?;
    catch_unwind(AssertUnwindSafe(|| {
        pqzh_ligero::pool::rel::prove(op, stmt, wit, rnd, &crate::pqzh::PARAMS)
            .map_err(crate::ProveError::Pqzh)
    }))
    .unwrap_or(Err(crate::ProveError::Panic))
}

/// the wasm32 entry's randomness rules on its native body ([`prove_host`])
#[cfg(all(test, feature = "prove", feature = "pqzh", feature = "test-hooks"))]
mod host_tests {
    use super::*;
    use crate::ProveError::Pqzh;
    use pqz_stmt::pool::{Flags, PoolName};

    type Source = fn(&mut [u8; 32]) -> Result<(), ()>;

    fn good(b: &mut [u8; 32]) -> Result<(), ()> {
        getrandom::getrandom(b).map_err(|_| ())
    }

    type Ran = (Result<Vec<u8>, crate::ProveError>, usize);

    fn run(source: Source) -> Ran {
        run_of(PoolName::RagequitPub, source)
    }

    /// a name's honest fixture through [`prove_host`]: the answer, a proof verified first, and the source's calls
    fn run_of(n: PoolName, source: Source) -> Ran {
        let f = Flags {
            a: false,
            c: false,
            l: false,
            u: false,
        };
        let x = fixture::honest(n, f, PoolMatrix::Mds);
        let (stmt, mut calls) = (x.bytes(), 0);
        let r = prove_host(x.op, &stmt, &x.wit, |b| {
            calls += 1;
            source(b)
        });
        if let Ok(p) = &r {
            assert_eq!(verify(x.op, &stmt, p), Ok(true));
        }
        (r, calls)
    }

    /// a failing source is its error and no proof, whatever it wrote before it failed
    #[test]
    fn failing_source_is_an_error() {
        let written: Source = |b| {
            good(b)?;
            Err(())
        };
        assert_eq!(run(written), (Err(Pqzh(HOST_RANDOMNESS_FAILED)), 1));
        assert_eq!(run(|_| Err(())).0, Err(Pqzh(HOST_RANDOMNESS_FAILED)));
        assert!(run(good).0.is_ok(), "the control");
    }

    /// op 17 takes the host's randomness by the same rules
    #[test]
    fn pool_tax_host_randomness() {
        let run = |s| run_of(PoolName::NoteOutTax, s);
        assert!(run(good).0.is_ok(), "the control");
        assert_eq!(run(|_| Err(())), (Err(Pqzh(HOST_RANDOMNESS_FAILED)), 1));
        assert_eq!(run(|_| Ok(())), (Err(Pqzh(HOST_RANDOMNESS_ZERO)), 1));
    }

    /// success without a write is refused; one non-zero byte anywhere is not all zero
    #[test]
    fn unfilled_buffer_is_refused() {
        assert_eq!(run(|_| Ok(())), (Err(Pqzh(HOST_RANDOMNESS_ZERO)), 1));
        let last: Source = |b| {
            b[31] = 1;
            Ok(())
        };
        assert!(run(last).0.is_ok(), "the control");
    }

    /// two proofs of one witness from a good source differ, both verify ([`run`]), one call each; the control: the same
    /// bytes twice give the same proof
    #[test]
    fn fresh_per_proof() {
        let (a, b) = (run(good), run(good));
        assert_eq!((a.1, b.1), (1, 1));
        assert_ne!(a.0.unwrap(), b.0.unwrap());
        let fixed: Source = |b| {
            b.fill(7);
            Ok(())
        };
        assert_eq!(run(fixed).0.unwrap(), run(fixed).0.unwrap());
    }
}
