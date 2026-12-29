// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The prover cost cases (see Cargo.toml): case `i` is built alone, so a fresh wasm32 instance per case measures its
//! own peak memory. Cases `0 .. 62` the pool variants (`OP_TAGS` order, MDS then P2; none at a set without a pool),
//! then per id (PQZL, PQZH) one per op 1-7 form, then its op 7 shapes; after them (2026-12-24, so the earlier numbers stay)
//! the taxed confidential payment (op 16, PQZL): its eight forms `S F A` (S an opening token's), then the pool's taxed
//! payout (op 17), each variant MDS then P2. UNAUDITED.

use pqz_ffi::fixture as ff;
use pqz_stmt::pool::{tax_variants, Flags, PoolName, HAS_POOL, OP_TAGS};
use pqz_stmt::{PQZH_ID, PQZL_ID};
use pqzh_ligero::pool::{fixture, rel, PoolMatrix};

pub struct Case {
    pub name: String,
    pub op: u8,
    pub stmt: Vec<u8>,
    wit: Wit,
}

enum Wit {
    Pool(rel::Wit),
    Bytes(Vec<u8>),
}

fn pool_n() -> usize {
    if HAS_POOL {
        OP_TAGS.len() * 2
    } else {
        0
    }
}

/// op 7's largest M per id: the wasm32 PQZL prover's own bound there
fn max_m() -> usize {
    if cfg!(target_arch = "wasm32") {
        pqz_ffi::pqzl::WASM_PQZL_MAX_LEGS
    } else {
        8
    }
}

/// the op 1-7 cases of one id: one per form, then its op 7 shapes
fn rest(id: &pqz_stmt::Word) -> Vec<Case> {
    let tag = if *id == PQZL_ID { "pqzl" } else { "pqzh" };
    let mut v: Vec<Case> = ff::cases(id)
        .unwrap_or_default()
        .into_iter()
        .map(|c| Case {
            name: format!("op {} {tag} {:?}", c.op(), c.form),
            op: c.op(),
            stmt: c.stmt,
            wit: Wit::Bytes(c.wit),
        })
        .collect();
    v.extend(
        ff::multi_cases(id, max_m())
            .unwrap_or_default()
            .into_iter()
            .map(|c| Case {
                name: format!("op 7 {tag} {}", c.name()),
                op: c.op(),
                stmt: c.stmt,
                wit: Wit::Bytes(c.wit),
            }),
    );
    v
}

/// op 16's forms `(S, F, A)`
const TAX_FORMS: usize = 8;

fn tax(k: usize) -> Option<Case> {
    let form = (k & 4 != 0, k & 2 != 0, k & 1 != 0);
    let c = ff::tax_case(form)?;
    let d = |x: bool| u8::from(x);
    Some(Case {
        name: format!("op 16 pqzl Tax{}{}{}", d(form.0), d(form.1), d(form.2)),
        op: 16,
        stmt: c.stmt,
        wit: Wit::Bytes(c.wit),
    })
}

/// the case numbers of the pool's operations and of the token's own
pub fn groups() -> [Vec<usize>; 2] {
    let tax = before_tax();
    [
        (0..pool_n()).chain(tax + TAX_FORMS..count()).collect(),
        (pool_n()..tax + TAX_FORMS).collect(),
    ]
}

/// the number of cases: the pool's, each id's, then the taxed ones
pub fn count() -> usize {
    before_tax()
        + TAX_FORMS
        + if HAS_POOL {
            2 * tax_variants().count()
        } else {
            0
        }
}

fn before_tax() -> usize {
    pool_n() + rest(&PQZL_ID).len() + rest(&PQZH_ID).len()
}

/// variant `n` `f` of the pool over MDS (`i` even) or P2
fn pool_case(n: PoolName, f: Flags, i: usize) -> Case {
    let m = if i.is_multiple_of(2) {
        PoolMatrix::Mds
    } else {
        PoolMatrix::P2
    };
    let x = fixture::honest(n, f, m);
    Case {
        name: format!("op {} {n:?} {f:?} {m:?}", x.op),
        op: x.op,
        stmt: x.bytes(),
        wit: Wit::Pool(x.wit),
    }
}

/// case `i` alone (`None` past the end)
pub fn case(i: usize) -> Option<Case> {
    if i < pool_n() {
        let (n, f) = OP_TAGS[i / 2];
        return Some(pool_case(n, f, i));
    }
    if let Some(k) = i.checked_sub(before_tax()) {
        if k < TAX_FORMS {
            return tax(k);
        }
        let k = k - TAX_FORMS;
        return tax_variants()
            .nth(k / 2)
            .filter(|_| HAS_POOL)
            .map(|(n, f)| pool_case(n, f, k));
    }
    let i = i - pool_n();
    let l = rest(&PQZL_ID);
    if i < l.len() {
        return l.into_iter().nth(i);
    }
    rest(&PQZH_ID).into_iter().nth(i - l.len())
}

/// the proof of `c` through pqz-ffi's product entries, or the error's text. `source` writes 32 fresh bytes of the
/// caller's CSPRNG (native: the OS's; wasm32: the JS host's `crypto.getRandomValues`), never a fixed value; its failure
/// or a buffer left all zero is an error, never a proof: the wasm32 pool entry's own rule, applied here for
/// `pqz_ffi::prove` (ops 1-7), which takes the bytes. The pool's native entry draws its own from the OS (`pool::prove`)
pub fn prove(
    c: &Case,
    source: impl FnOnce(&mut [u8; 32]) -> Result<(), ()>,
) -> Result<Vec<u8>, String> {
    match &c.wit {
        #[cfg(not(target_arch = "wasm32"))]
        Wit::Pool(w) => pqz_ffi::pool::prove(c.op, &c.stmt, w).map_err(|e| format!("{e:?}")),
        #[cfg(target_arch = "wasm32")]
        Wit::Pool(w) => pqz_ffi::pool::prove_with_host_randomness(c.op, &c.stmt, w, source)
            .map_err(|e| format!("{e:?}")),
        Wit::Bytes(w) => {
            let mut rnd = [0u8; 32];
            source(&mut rnd).map_err(|_| "randomness failed")?;
            if rnd == [0; 32] {
                return Err("randomness all zero".into());
            }
            pqz_ffi::prove(c.op, &c.stmt, w, &rnd).map_err(|e| format!("{e:?}"))
        }
    }
}

/// `c`'s precompile input with `proof`: op, u32 length, statement, proof
pub fn input(c: &Case, proof: &[u8]) -> Vec<u8> {
    let mut inp = vec![c.op];
    inp.extend((c.stmt.len() as u32).to_be_bytes());
    inp.extend(&c.stmt);
    inp.extend(proof);
    inp
}

/// the verdict on a precompile input: the precompile's `…01`; an opening token's taxed payment (its split id, which the
/// precompile never serves) by the same verifier, as pqz-offchain calls it
pub fn valid(input: &[u8]) -> bool {
    match pqz_ffi::decode(input) {
        Ok(i) if i.stmt.proof_system_id() == Some(&pqz_stmt::tax::PQZL_TAX_SPLIT_ID) => {
            matches!(
                pqz_ffi::pqzl::verify_fast(i.op, i.stmt_bytes, i.proof),
                Ok(true)
            )
        }
        Ok(_) => pqz_ffi::precompile(input) == Ok(pqz_ffi::VALID),
        Err(_) => false,
    }
}

/// `c`'s statement with `proof` is valid
pub fn verifies(c: &Case, proof: &[u8]) -> bool {
    valid(&input(c, proof))
}

// ---- wasm32 exports (run_wasm.mjs): a fresh instance per case ----

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::cell::RefCell;

    thread_local! {
        static CASE: RefCell<Option<super::Case>> = const { RefCell::new(None) };
        static PROOF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static TEXT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    // the module's one import: the host writes 32 fresh CSPRNG bytes at `p`; 1 = written, anything else a failure
    #[link(wasm_import_module = "host")]
    extern "C" {
        fn random32(p: *mut u8) -> u32;
    }

    fn host(b: &mut [u8; 32]) -> Result<(), ()> {
        // SAFETY: `b` is 32 writable bytes of linear memory for the whole call
        match unsafe { random32(b.as_mut_ptr()) } {
            1 => Ok(()),
            _ => Err(()),
        }
    }

    #[no_mangle]
    pub extern "C" fn count() -> u32 {
        super::count() as u32
    }

    /// builds case `i` (its fixture: keys, encryptions, witness); its name's length (0: no case)
    #[no_mangle]
    pub extern "C" fn load(i: u32) -> u32 {
        let c = super::case(i as usize);
        let n = c.as_ref().map_or(0, |c| c.name.len());
        TEXT.with(|t| *t.borrow_mut() = c.as_ref().map_or(vec![], |c| c.name.clone().into_bytes()));
        CASE.with(|x| *x.borrow_mut() = c);
        n as u32
    }

    /// the last text: `load`'s name, or `prove`'s error
    #[no_mangle]
    pub extern "C" fn name_ptr() -> *const u8 {
        TEXT.with(|t| t.borrow().as_ptr())
    }

    /// proves the loaded case, its randomness from [`random32`], asked once per proof; the proof length (0: no proof, the
    /// error's text at `name_ptr`, `err_len` bytes)
    #[no_mangle]
    pub extern "C" fn prove() -> u32 {
        let r = CASE.with(|c| match c.borrow().as_ref() {
            Some(c) => super::prove(c, host),
            None => Err("no case".into()),
        });
        let (p, e) = match r {
            Ok(p) => (p, String::new()),
            Err(e) => (vec![], e),
        };
        TEXT.with(|t| *t.borrow_mut() = e.into_bytes());
        PROOF.with(|x| {
            *x.borrow_mut() = p;
            x.borrow().len() as u32
        })
    }

    /// the last `prove`'s error text's length (0: it proved)
    #[no_mangle]
    pub extern "C" fn err_len() -> u32 {
        TEXT.with(|t| t.borrow().len() as u32)
    }

    /// the last proof's bytes (its length is `prove`'s answer)
    #[no_mangle]
    pub extern "C" fn proof_ptr() -> *const u8 {
        PROOF.with(|p| p.borrow().as_ptr())
    }

    /// the loaded case's op, statement bytes and length (the host writes the precompile input for a native check)
    #[no_mangle]
    pub extern "C" fn op() -> u32 {
        CASE.with(|c| c.borrow().as_ref().map_or(0, |c| c.op as u32))
    }

    #[no_mangle]
    pub extern "C" fn stmt_ptr() -> *const u8 {
        CASE.with(|c| {
            c.borrow()
                .as_ref()
                .map_or(std::ptr::null(), |c| c.stmt.as_ptr())
        })
    }

    #[no_mangle]
    pub extern "C" fn stmt_len() -> u32 {
        CASE.with(|c| c.borrow().as_ref().map_or(0, |c| c.stmt.len() as u32))
    }

    /// room for a precompile input of `n` bytes, for `verify_input`: a fresh instance that only verifies has the
    /// verifier's own peak memory (op_bench.mjs)
    #[no_mangle]
    pub extern "C" fn input_ptr(n: u32) -> *mut u8 {
        INPUT.with(|x| {
            *x.borrow_mut() = vec![0; n as usize];
            x.borrow_mut().as_mut_ptr()
        })
    }

    /// 1 if the input at `input_ptr` is valid
    #[no_mangle]
    pub extern "C" fn verify_input() -> u32 {
        INPUT.with(|x| super::valid(&x.borrow()) as u32)
    }

    /// 1 if the last proof verifies through the precompile
    #[no_mangle]
    pub extern "C" fn verify() -> u32 {
        CASE.with(|c| {
            PROOF.with(|p| {
                c.borrow()
                    .as_ref()
                    .is_some_and(|c| super::verifies(c, &p.borrow())) as u32
            })
        })
    }
}
