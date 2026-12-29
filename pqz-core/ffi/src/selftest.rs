//! `OP_SELFTEST` (plan D13, pq-zero-knowledge.md §9.1): `keccak256(kat_digest ‖ u8(pqzl_valid) ‖ u8(pqzl_invalid) ‖
//! u8(pqzh_valid) ‖ u8(pqzh_invalid))`, computed at the first call in a process and cached.
//!
//! `kat_digest = keccak256(a_digest ‖ keccak256(pk) ‖ keccak256(u ‖ v) ‖ M ‖ keccak256(fft) ‖ u8(fft_ok))`:
//! - `a_digest` = keccak256 of A as `pqz_kat.py` writes it (A[0][0], A[0][1], …, 64 `be8` coefficients each), read
//!   from the core column by column (`pk = A·e_j`);
//! - `pk` = KeyGen(`SEED_KEY`); `u ‖ v` = Enc(pk, digits(`MSG_VALUE`), `SEED_ENC`); `M` = Dec(s, u ‖ v) as 16 bytes;
//! - `fft` = Ligero's forward FFT of a fixed vector over its 1,634-point domain, `fft_ok` = the inverse gives it back.
//!
//! The four results are the precompile's verify path on compiled-in `R_REG` vectors, one per id: the statement
//! `opTag ‖ id ‖ MESSAGE ‖ pk` (pk from `SEED_KEY`), the proof = the REGISTER row of
//! `smartcontracts/vectors/pqz/proof_<id>.json` (proved with `RND`; build.rs reads it, plan D9: no copy; written by
//! `pqz-vectors`, `tests/ffi.rs` `selftest_vectors` checks a fresh prove equals it); invalid = the same proof under the
//! statement with the last message byte flipped. Frozen with the vectors (`selftest.json`, P6e Task 11).
//! A build without PQZH (feature `pqzh` off: a parameter set without PQZH) has no
//! Ligero FFT (`fft` empty, `fft_ok` 0) and no PQZH proof (both PQZH results 0); the vectors of its set record that.
use std::sync::OnceLock;

use pqz_stmt::{Form, Register, Stmt, Word, PQZH_ID, PQZL_ID};
use sha3::{Digest, Keccak256};

use crate::{pqzh, pqzl, NodeFault};

pub const SEED_KEY: [u8; 32] = [0x51; 32];
pub const SEED_ENC: [u8; 32] = [0x52; 32];
pub const RND: [u8; 32] = [0x53; 32];
pub const MSG_VALUE: u64 = 123_456;
/// the R_REG message word: keccak256("SCAAS-PQZ-SELFTEST-V1")
pub fn message() -> Word {
    keccak(&[b"SCAAS-PQZ-SELFTEST-V1"])
}

static PQZL_PROOF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pqzl_reg.bin"));
/// empty when PQZH is compiled out (feature `pqzh` off): its two results are then 0, 0
static PQZH_PROOF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pqzh_reg.bin"));

/// The compiled-in R_REG proofs (PQZL, PQZH).
pub fn proofs() -> [&'static [u8]; 2] {
    [PQZL_PROOF, PQZH_PROOF]
}

pub fn keccak(parts: &[&[u8]]) -> Word {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

pub fn digits(x: u64) -> [u8; 16] {
    core::array::from_fn(|i| ((x >> (4 * i)) & 15) as u8)
}

/// The self-test's `R_REG` statement for `id` (its key: KeyGen(`SEED_KEY`)).
pub fn reg_statement(id: &Word, pk: &[u8]) -> Vec<u8> {
    let r = Register {
        words: [Form::Register.op_tag(), *id, message()],
        pk,
    };
    Stmt::Register(r).encode().unwrap_or_default()
}

/// Every input of the self-test hash (tests and `selftest.json` read the parts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub a_digest: Word,
    pub pk_hash: Word,
    pub ct_hash: Word,
    pub m: [u8; 16],
    pub fft_hash: Word,
    pub fft_ok: bool,
    pub kat_digest: Word,
    /// pqzl valid, pqzl invalid, pqzh valid, pqzh invalid
    pub results: [bool; 4],
    pub hash: Word,
}

/// A in `pqz_kat.py`'s order, from k calls `pk = A·e_j + 0`.
pub fn a_bytes() -> Option<Vec<u8>> {
    let k = pqz_stmt::K;
    let mut cols = Vec::with_capacity(k);
    for j in 0..k {
        let mut s = [0i8; pqzl::N];
        s[64 * j] = 1;
        cols.push(pqzl::keypair_from_secret(&s, &[0; pqzl::N])?);
    }
    let mut a = Vec::with_capacity(k * pqzl::PK_BYTES);
    for i in 0..k {
        cols.iter()
            .for_each(|c| a.extend_from_slice(&c[512 * i..512 * (i + 1)]));
    }
    Some(a)
}

pub fn report() -> Option<Report> {
    // core-l0 F-CPZ-2: every relation's specialised-verifier tables first; a relation whose setup refuses would make
    // every proof of it the verdict false (`verify_fast`), so it fails the self-test instead
    crate::pqzl::sv_setup_all().ok()?;
    let a_digest = keccak(&[&a_bytes()?]);
    let key = pqzl::keygen(&SEED_KEY)?;
    let c = pqzl::enc(&[&key.pk], &[digits(MSG_VALUE)], &SEED_ENC)?;
    let mut ct = Box::new([0u8; pqzl::CT_BYTES]);
    ct[..pqzl::PK_BYTES].copy_from_slice(&c.u[..]);
    ct[pqzl::PK_BYTES..].copy_from_slice(&c.vs[0]);
    let (m, _) = pqzl::dec(&key.s, &ct)?;
    let m: [u8; 16] = core::array::from_fn(|i| m[i] as u8);
    let (fft, fft_ok) = pqzh::fft_kat();
    let (pk_hash, ct_hash, fft_hash) =
        (keccak(&[&key.pk[..]]), keccak(&[&ct[..]]), keccak(&[&fft]));
    let kat_digest = keccak(&[
        &a_digest,
        &pk_hash,
        &ct_hash,
        &m,
        &fft_hash,
        &[fft_ok as u8],
    ]);
    let mut results = [false; 4];
    for (i, (id, proof)) in [(PQZL_ID, PQZL_PROOF), (PQZH_ID, PQZH_PROOF)]
        .into_iter()
        .enumerate()
    {
        let mut st = reg_statement(&id, &key.pk[..]);
        let mut input = pqz_stmt::input(3, &st, proof);
        results[2 * i] = crate::verify_input(&input).ok()?;
        st[95] ^= 1;
        input = pqz_stmt::input(3, &st, proof);
        results[2 * i + 1] = crate::verify_input(&input).ok()?;
    }
    let r = results.map(|b| b as u8);
    let hash = keccak(&[&kat_digest, &r]);
    Some(Report {
        a_digest,
        pk_hash,
        ct_hash,
        m,
        fft_hash,
        fft_ok,
        kat_digest,
        results,
        hash,
    })
}

static CACHE: OnceLock<Word> = OnceLock::new();

/// The `OP_SELFTEST` output, cached for the process. A computation that fails (a core call failed or panicked: its
/// inputs are fixed, so never the caller's input) is a node fault, not cached, retried at the next call.
pub fn selftest() -> Result<Word, crate::NodeFault> {
    if let Some(h) = CACHE.get() {
        return Ok(*h);
    }
    match std::panic::catch_unwind(report) {
        Ok(Some(r)) => Ok(*CACHE.get_or_init(|| r.hash)),
        _ => Err(crate::NodeFault),
    }
}

// ---------------------------------------------------------------- op 15: the pool self-test (PQP-0051; pqz-pool L0 Task 21)
// (op 13 until the owner's numbering of 2026-12-08: the Merkle hash takes op 13; no byte of the digest holds the op)
// `pool_digest = keccak256(pool_kat ‖ merkle_kat ‖ PQZH_POOL_ID_MDS ‖ PQZH_POOL_ID_P2 ‖ u8(mds_valid) ‖
// u8(mds_invalid) ‖ u8(p2_valid) ‖ u8(p2_invalid))` (PQP-0051's order, controller call 123; `merkle_kat` since the
// Merkle hash plan's Task 5, 132 bytes), `pool_kat = keccak256(P_mds(0, 1, …, 15) ‖ P_p2(0, 1, …, 15))` (16 `be8` words
// each), `merkle_kat = keccak256(append_mds ‖ append_p2 ‖ path_mds ‖ path_p2)` (PQP-0054 "The self-test": op 13's
// answers, computed by the dispatcher's own code, `merkle::hash`). The pairs: per pool id the `RAGEQUIT-PUB` C0 statement and its proof,
// from smartcontracts/vectors/pqz-pool/<set>/selftest.json's source rows (build.rs, D9: no copy); invalid = the same
// proof under the statement with its last byte (the amount's) flipped. At a set without a pool: the zero word.

static POOL_MDS_STMT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pool_mds_stmt.bin"));
static POOL_MDS_PROOF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pool_mds_proof.bin"));
static POOL_P2_STMT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pool_p2_stmt.bin"));
static POOL_P2_PROOF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pool_p2_proof.bin"));

/// The compiled-in pool pairs `(statement, proof)`, MDS first (empty at a set without a pool).
pub fn pool_pairs() -> [(&'static [u8], &'static [u8]); 2] {
    [
        (POOL_MDS_STMT, POOL_MDS_PROOF),
        (POOL_P2_STMT, POOL_P2_PROOF),
    ]
}

/// Every input of the pool self-test digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolReport {
    pub pool_kat: Word,
    pub merkle_kat: Word,
    /// mds valid, mds invalid, p2 valid, p2 invalid
    pub results: [bool; 4],
    pub preimage: Vec<u8>,
    pub digest: Word,
}

/// PQP-0051's preimage: `pool_kat ‖ merkle_kat ‖ id_mds ‖ id_p2 ‖ the four results as bytes` (132 bytes).
pub fn pool_preimage(
    pool_kat: &Word,
    merkle_kat: &Word,
    ids: [&Word; 2],
    results: [bool; 4],
) -> Vec<u8> {
    [
        &pool_kat[..],
        merkle_kat,
        ids[0],
        ids[1],
        &results.map(u8::from),
    ]
    .concat()
}

/// Op 13's self-test inputs (PQP-0054 "The self-test"), in `merkle_kat`'s order: `APPEND` MDS, `APPEND` Poseidon2,
/// `PATH` MDS, `PATH` Poseidon2, each at `index = 5`. The leaf is the words `0 … 7`; `APPEND`'s level-0 node the words
/// `8 … 15` and its level-2 node `16 … 23`; `PATH`'s level-`i` sibling the words `8(i + 1) … 8(i + 1) + 7`.
pub fn merkle_kat_inputs() -> [Vec<u8>; 4] {
    let words = |n: u64| -> Vec<u8> { (0..n).flat_map(u64::to_be_bytes).collect() };
    let input = |mx: u8, mode: u8, n: u64| {
        let mut b = vec![13, mx, mode];
        b.extend([0u8; 25]);
        b.extend(5u32.to_be_bytes());
        b.extend(words(n));
        b
    };
    [
        input(0, 0, 24),
        input(1, 0, 24),
        input(0, 1, 8 * 33),
        input(1, 1, 8 * 33),
    ]
}

/// Op 13's answers to [`merkle_kat_inputs`], computed by the code the dispatcher runs ([`crate::merkle::hash`]; a
/// refusal is the precompile's zero word), so a regression of a mode moves op 15's digest
pub fn merkle_kat_answers() -> [Vec<u8>; 4] {
    merkle_kat_inputs().map(|i| crate::merkle::hash(&i).unwrap_or_else(|| vec![0; 32]))
}

/// `merkle_kat = keccak256(append_mds ‖ append_p2 ‖ path_mds ‖ path_p2)` (PQP-0054 "The self-test")
pub fn merkle_kat() -> Word {
    let a = merkle_kat_answers();
    keccak(&[&a[0], &a[1], &a[2], &a[3]])
}

/// `keccak256(P_mds(0, …, 15) ‖ P_p2(0, …, 15))`
#[cfg(feature = "pqzh")]
pub fn pool_kat() -> Word {
    use pqzh_ligero::fq::Fq;
    use pqzh_ligero::pool::hash::{permute, PoolMatrix};
    let mut b = Vec::with_capacity(256);
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let mut s = core::array::from_fn(|i| Fq(i as u64));
        permute(m, &mut s);
        s.iter()
            .for_each(|f| b.extend_from_slice(&f.0.to_be_bytes()));
    }
    keccak(&[&b])
}

/// PQP-0051 (L0 review group 6: Codex R-10, E-1): the compiled pair of slot `i` (0 MDS, 1 P2) is `RAGEQUIT-PUB` C0
/// under that slot's pool id, so the four results test each matrix once, never one matrix twice
#[cfg(feature = "pqzh")]
pub fn pool_pair_ok(i: usize, stmt: &[u8]) -> bool {
    use pqz_stmt::pool::{decode_pool, from_op_tag, PoolName, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
    let Some(id) = [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2].get(i) else {
        return false;
    };
    decode_pool(12, stmt).is_ok_and(|s| {
        s.header.psid == *id
            && matches!(from_op_tag(12, &s.header.op_tag), Some((PoolName::RagequitPub, f)) if !f.c)
    })
}

/// The pool self-test's inputs and digest: `Ok(None)` at a set without a pool; `Err(NodeFault)` if its fixed
/// computation fails (a verifier buffer not had, or a compiled pair not of its slot: a broken build), never a panic
/// (L0 review group 6: Codex R-9)
#[cfg(feature = "pqzh")]
pub fn pool_report() -> Result<Option<PoolReport>, NodeFault> {
    pool_report_of(pool_pairs())
}

/// [`pool_report`] over the given `(statement, proof)` pairs, MDS slot first (the compiled ones in production; a test
/// passes a duplicated pair)
#[cfg(feature = "pqzh")]
pub fn pool_report_of(pairs: [(&[u8], &[u8]); 2]) -> Result<Option<PoolReport>, NodeFault> {
    use pqz_stmt::pool::{HAS_POOL, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
    if !HAS_POOL {
        return Ok(None);
    }
    let pool_kat = pool_kat();
    let merkle_kat = merkle_kat();
    let mut results = [false; 4];
    for (i, (stmt, proof)) in pairs.into_iter().enumerate() {
        if !pool_pair_ok(i, stmt) {
            return Err(NodeFault);
        }
        // each pair through the precompile's route (L0+L1 review cx R-4): `u8(12) ‖ be32(len) ‖ stmt ‖ proof` into
        // `verify_input`, its decoder and pre-checks first, as op 6; the digest does not move. The framed input is
        // reserved fallibly (a proof-sized buffer: an allocator that refuses it is a node fault, never an abort;
        // tests/pool_oom.rs)
        let mut inp = Vec::new();
        inp.try_reserve_exact(5 + stmt.len() + proof.len())
            .map_err(|_| NodeFault)?;
        inp.push(12);
        inp.extend_from_slice(
            &u32::try_from(stmt.len())
                .map_err(|_| NodeFault)?
                .to_be_bytes(),
        );
        inp.extend_from_slice(stmt);
        inp.extend_from_slice(proof);
        results[2 * i] = crate::verify_input(&inp)?;
        // invalid: the statement's last byte (the amount's) flipped, in place
        let last = inp.get_mut(4 + stmt.len()).ok_or(NodeFault)?;
        *last ^= 1;
        results[2 * i + 1] = crate::verify_input(&inp)?;
    }
    let preimage = pool_preimage(
        &pool_kat,
        &merkle_kat,
        [&PQZH_POOL_ID_MDS, &PQZH_POOL_ID_P2],
        results,
    );
    let digest = keccak(&[&preimage]);
    Ok(Some(PoolReport {
        pool_kat,
        merkle_kat,
        results,
        preimage,
        digest,
    }))
}

#[cfg(not(feature = "pqzh"))]
pub fn pool_report() -> Result<Option<PoolReport>, NodeFault> {
    Ok(None)
}

static POOL_CACHE: OnceLock<Word> = OnceLock::new();
/// Test hook (feature `test-hooks`): the times [`pool_digest`] computed the digest in this process
#[cfg(feature = "test-hooks")]
pub static POOL_COMPUTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// one computation at a time (L0+L1 review cx L-5 = E-4): callers that miss the cache together wait, then read it
static POOL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// op 15's output (PQP-0051): the zero word at a set without a pool. Its inputs are fixed, so a failing computation is
/// a node fault (`Err(NodeFault)`, never the caller's input and never a panic: a panic in it is caught, as op 6's
/// [`selftest`], L0+L1 review cx R-3); only a success is cached, once per process, so a fault is retried by the next
/// call (L0 review group 6: Codex R-9). The computation runs under a lock, the cache read again under it.
pub fn pool_digest() -> Result<Word, NodeFault> {
    if let Some(d) = POOL_CACHE.get() {
        return Ok(*d);
    }
    // a poisoned lock guards nothing (the cache is a OnceLock): take it back
    let _g = POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(d) = POOL_CACHE.get() {
        return Ok(*d);
    }
    #[cfg(feature = "test-hooks")]
    POOL_COMPUTES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // the pool circuit cache: the pool verifier's cached circuits, built here at the node's start (the plugin's op 15 probe), before any
    // priced call; not built = a node fault (the node does not start)
    crate::pool::init()?;
    match std::panic::catch_unwind(pool_report) {
        Ok(Ok(r)) => Ok(*POOL_CACHE.get_or_init(|| r.map_or([0; 32], |r| r.digest))),
        _ => Err(NodeFault),
    }
}
