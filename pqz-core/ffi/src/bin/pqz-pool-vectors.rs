// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! pqz-pool-vectors (pqz-pool L0 Task 18, PQP-0119): the pool vector stages written by pqz-core, at this build's set
//! (pqz-ffi feature `set-<set>`). Stage `notes` writes `<dir>/<set>/notes.json` from the reference hash
//! (`pqzh_ligero::pool`) and ring (`ring::encrypt`) under fixed test secrets (each the 8 words `expand(<name>, 8)` of
//! its name, `pool::fixture::w8`): the key chain `ask → ak → o → a_k` with two addresses of one key set, precommitments,
//! leaves (`β` 0 and 1), commitments `c` (tag 11), nullifiers (both modes, two indices, two pools; `LINEAGE` with only
//! `nk` varied and `CREATOR` with only `ρ` varied, each beside the row recomputed with the original secret: G4, G5,
//! Codex U-9), R-1's old argument order and R-2's index-shifted `ρ` as negatives, `H_8`, pads and `vMemo` (one `ρ′`,
//! two nullifiers, two salts), `cw`, `linkCommit`, the roots after the inserts, per `hashMatrix`; and the step-1
//! ciphertext under the chain's `pk_pool` and a payout ciphertext under fixed test keys (the fixtures' fixed `r`, `e1`,
//! `e2`); and `fixtures`, each variant's honest statement (`pool::fixture::honest`, the proofs stage's) as the digest
//! (`PqzPoolDigest` w0, w1) and amount words of its entry struct's fields, for clientkeys' `ctx` rows (Task 19).
//! Field words are decimal strings. It reads `derive.json` (clientkeys, Task 17): its `π` and `pk_pool` digest
//! for the test chain must equal Rust's, else it refuses; `"inputs"` holds the sha256 of `hash-mds.json`,
//! `hash-p2.json` and `derive.json`. UNAUDITED.
//!
//!   pqz-pool-vectors notes [--dir DIR]   write DIR/<set>/notes.json (DIR: ../../smartcontracts/vectors/pqz-pool)
//!   pqz-pool-vectors merkle [--dir DIR]  write DIR/<set>/merkle-op.json: op 13's fixture-independent rows (the Merkle
//!                                        hash plan, Task 4; PQP-0054, PQP-0119 source 1), from hash-mds.json and
//!                                        hash-p2.json only
//!   pqz-pool-vectors --check [--dir DIR] every input's sha256 equal to notes.json's "inputs" (else STALE_INPUT <file>),
//!                                        then notes.json regenerated in memory, byte for byte; exit 1 on a difference;
//!                                        the same for merkle-op.json and the proofs stage's files (`--check notes`,
//!                                        `--check merkle`: that stage alone)
//!   pqz-pool-vectors aud2 [--dir DIR]    write the files of ops 20 to 22 (pqz-pool-vectors/aud2.rs); a full `--check` checks them
//!   pqz-pool-vectors entries [--tokens V,V] [--dir DIR]  write DIR/<set>/entries.json and entries/: the entry-bound
//!                                        rows of the forge fixture's tokens (L2 Task 9 Step 3b; `--tokens` the rows
//!                                        of those fixture variants only, for the tests); a full `--check` checks them
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pqz_stmt::pool::{
    op_tag, stmt_len, variants, Amount, Body, Flags, Payout, PoolName, OP_POOL_NOTE_OUT,
    OP_POOL_NOTE_OUT_TAX,
};
use pqz_stmt::SET;
use pqzh_ligero::fq::{Fq, Q};
use pqzh_ligero::merkle::keccak;
use pqzh_ligero::pool::fixture::tax::{Lie, Tax as TaxPay};
use pqzh_ligero::pool::fixture::{
    canon, digits_of, honest, honest_at, leaf, msg, out, sink_key, sink_seed, small, spent_note,
    v16, w8, words, At, NoteInAt, CHANGE, IDX, N_DEP, N_IN, SALT, SALT16, VALUE, W,
};
use pqzh_ligero::pool::hash::{self as h, empty_subtrees, PoolMatrix, Tree, D8, DEPTH};
use pqzh_ligero::ring::{centre, encrypt, polys, Poly, N};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

#[path = "pqz-pool-vectors/aud2.rs"]
mod aud2;

/// the pqz vectors of this set beside the pool directory `dir`: smartcontracts/vectors/pqz/<set>/, n2048-kmax1024's
/// at pqz/ itself (pqz_kat.py's layout since plan 5h Task 8d)
fn pqz_dir(dir: &Path) -> PathBuf {
    let p = dir.join("../../pqz");
    if SET == "n2048-kmax1024" {
        p
    } else {
        p.join(SET)
    }
}

/// step1.json's op-1 rows, read from pqz_dir
const STEP1_INPUTS: [&str; 2] = ["statement_transfer.json", "proof_pqzl_split.json"];
const INPUTS: [&str; 3] = ["hash-mds.json", "hash-p2.json", "derive.json"];
const MATRICES: [(PoolMatrix, &str); 2] = [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")];
const CHAIN: [u8; 32] = [7; 32];
const TOKEN: [u8; 20] = [0x11; 20];
/// the second pool: the same chain, another token
const TOKEN2: [u8; 20] = [0x22; 20];
const M32: u64 = 0xffff_ffff;
/// the second memo salt (each word `< q` at every set)
const SALT2: [u64; 2] = [0x02_4680_acef, 0x01_3579_bdf0];

fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn sha256(b: &[u8]) -> String {
    hex(&Sha256::digest(b))[2..].to_string()
}

/// field words as a JSON list of decimal strings
fn d(x: &[Fq]) -> String {
    let v: Vec<String> = x.iter().map(|f| format!("\"{}\"", f.0)).collect();
    format!("[{}]", v.join(","))
}

fn du(x: &[u64]) -> String {
    let v: Vec<String> = x.iter().map(|f| format!("\"{f}\"")).collect();
    format!("[{}]", v.join(","))
}

/// a coefficient vector's `PqzCt` bytes (8 bytes big-endian each), its keccak256
fn kk(c: &[u64]) -> String {
    let b: Vec<u8> = c.iter().flat_map(|x| x.to_be_bytes()).collect();
    hex(&keccak(&[&b]))
}

/// `(keccak, first 4, last 4)` of a long coefficient vector
fn long(c: &[u64]) -> String {
    format!(
        "\"keccak\":\"{}\",\"first4\":{},\"last4\":{}",
        kk(c),
        du(&c[..4]),
        du(&c[c.len() - 4..])
    )
}

fn obj(fields: &[(&str, String)]) -> String {
    let v: Vec<String> = fields.iter().map(|(k, x)| format!("\"{k}\":{x}")).collect();
    format!("{{{}}}", v.join(","))
}

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

fn section(name: &str, rows: &[String]) -> String {
    format!("  \"{name}\": [\n    {}\n  ]", rows.join(",\n    "))
}

/// op 15's four op 13 answers (PQP-0054 "The self-test"; the Merkle hash plan's Task 5), recomputed here from the
/// reference compression and the tree rules on `selftest::merkle_kat_inputs()`, and required equal to what op 13 (the
/// library's `merkle::hash`, which op 15 hashes) answers; `APPEND` MDS, `APPEND` Poseidon2, `PATH` MDS, `PATH` Poseidon2
fn merkle_kat_reference() -> Result<[Vec<u8>; 4], String> {
    let inputs = pqz_ffi::selftest::merkle_kat_inputs();
    let mut out: [Vec<u8>; 4] = Default::default();
    for (k, inp) in inputs.iter().enumerate() {
        let m = if inp[1] == 0 {
            PoolMatrix::Mds
        } else {
            PoolMatrix::P2
        };
        let idx = u32::from_be_bytes(inp[28..32].try_into().unwrap());
        let d: Vec<D8> = inp[32..].chunks(64).map(dec8).collect();
        let z = h::zeros(m);
        let want: Vec<u8> = if inp[2] == 0 {
            // APPEND: the frontier node of each set bit, ascending; z_i at each zero bit; the root, then `cur` before
            // the step at the lowest zero bit
            let low = (!idx).trailing_zeros() as usize;
            let (mut cur, mut used, mut node) = (d[0], 1, None);
            for i in 0..DEPTH {
                if i == low {
                    node = Some(cur);
                }
                cur = if (idx >> i) & 1 == 1 {
                    used += 1;
                    h::compress(m, &d[used - 1], &cur)
                } else {
                    h::compress(m, &cur, &z[i])
                };
            }
            [enc8(&cur), node.map_or(vec![], |n| enc8(&n))].concat()
        } else {
            // PATH: the 32 values of `cur`, levels 1 to 32
            let mut cur = d[0];
            (0..DEPTH)
                .flat_map(|i| {
                    cur = if (idx >> i) & 1 == 1 {
                        h::compress(m, &d[1 + i], &cur)
                    } else {
                        h::compress(m, &cur, &d[1 + i])
                    };
                    enc8(&cur)
                })
                .collect()
        };
        let (rc, got) = answer(inp);
        if rc != pqz_ffi::PQZ_FFI_OK || got != want {
            return Err(format!(
                "selftest: op 13 on merkle_kat input {k} is not the reference answer"
            ));
        }
        out[k] = want;
    }
    Ok(out)
}

/// a `"key":"value"` string field of one JSON line
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let k = format!("\"{key}\":\"");
    let at = line.find(&k)? + k.len();
    Some(&line[at..at + line[at..].find('"')?])
}

/// derive.json's `π` and sink key digest of the test chain equal Rust's
fn derive_agrees(derive: &str, pi: &h::Dom, key_keccak: &str) -> Result<(), String> {
    let (c, t) = (hex(&CHAIN), hex(&TOKEN));
    let pi_line = derive
        .lines()
        .find(|l| {
            field(l, "chainUid") == Some(&c)
                && field(l, "token") == Some(&t)
                && l.contains("\"pi\":[")
        })
        .ok_or("derive.json: no π row of the test chain")?;
    if !pi_line.contains(&format!("\"pi\":{}", d(pi))) {
        return Err("derive.json: π differs from Rust's pool_dom".into());
    }
    let sink = derive
        .lines()
        .find(|l| field(l, "chainUid") == Some(&c) && l.contains("\"keyKeccak\""))
        .ok_or("derive.json: no sink row of the test chain")?;
    if field(sink, "keyKeccak") != Some(key_keccak) {
        return Err("derive.json: pk_pool differs from Rust's expansion".into());
    }
    Ok(())
}

/// the rows of one matrix
fn matrix_rows(m: PoolMatrix, name: &str, s: &mut [Vec<String>; 11]) {
    let mq = q(name);
    let z6 = [Fq::ZERO; 6];
    let pi = h::pool_dom(&CHAIN, &TOKEN);
    let pi2 = h::pool_dom(&CHAIN, &TOKEN2);
    let (ask, nk, nk2, d1, d2) = (w8("ask"), w8("nk"), w8("nk2"), w8("d_k"), w8("d_k2"));
    let (rho, rho_b) = (w8("rho"), w8("rho_b"));
    // the key chain (PQP-0011): two addresses of one key set
    let ak = h::sponge(m, h::TAG_SPEND, &z6, &ask);
    let o = h::tcompress(m, h::TAG_IVK, &z6, &ak, &nk);
    let a1 = h::tcompress(m, h::TAG_ADDR, &z6, &o, &d1);
    let a2 = h::tcompress(m, h::TAG_ADDR, &z6, &o, &d2);
    s[0].push(obj(&[
        ("matrix", mq.clone()),
        ("ask", d(&ask)),
        ("nk", d(&nk)),
        ("ak", d(&ak)),
        ("o", d(&o)),
        ("d_k", format!("[{},{}]", d(&d1), d(&d2))),
        ("a_k", format!("[{},{}]", d(&a1), d(&a2))),
    ]));
    // precommitment, leaves and commitments, β 0 and 1
    let label = h::sponge(m, h::TAG_LABEL, &pi, &[Fq(u64::from(N_DEP))]);
    let p = h::tcompress(m, h::TAG_PRE, &pi, &a1, &rho);
    let mut leaves = Vec::new();
    for beta in [0u64, 1] {
        let lf = leaf(m, &pi, &label, VALUE, beta, &p);
        let mut bw = [Fq::ZERO; 8];
        bw[0] = Fq(beta);
        let c = h::tcompress(m, h::TAG_COMMIT, &pi, &p, &bw);
        s[1].push(obj(&[
            ("matrix", mq.clone()),
            ("pi", d(&pi)),
            ("a", d(&a1)),
            ("rho", d(&rho)),
            ("p", d(&p)),
            ("depositNo", N_DEP.to_string()),
            ("label", d(&label)),
            ("v", q(&VALUE.to_string())),
            ("beta", beta.to_string()),
            ("leaf", d(&lf)),
            ("c", d(&c)),
        ]));
        leaves.push(lf);
    }
    // nullifiers: both modes, two pools, two indices
    let lin = |pool: &h::Dom, idx: u32, nk: &D8, rho: &D8| h::nf_lineage(m, pool, idx, nk, rho);
    let cre =
        |pool: &h::Dom, idx: u32, rho: &D8| h::sponge(m, h::TAG_NF, &h::nf_dom(pool, idx), rho);
    for (pn, pool) in [(0, &pi), (1, &pi2)] {
        for idx in [IDX, IDX + 1] {
            s[2].push(obj(&[
                ("matrix", mq.clone()),
                ("pool", pn.to_string()),
                ("pi", d(pool)),
                ("idx", idx.to_string()),
                ("rho", d(&rho)),
                ("nk", d(&nk)),
                ("lineage", d(&lin(pool, idx, &nk, &rho))),
                ("creator", d(&cre(pool, idx, &rho))),
            ]));
        }
    }
    // G4 / G5: one secret varied, pool and index fixed, beside the original recomputed (the equality control)
    let (nf, nf_c) = (lin(&pi, IDX, &nk, &rho), cre(&pi, IDX, &rho));
    let (nf_nk2, nf_rho_b) = (lin(&pi, IDX, &nk2, &rho), cre(&pi, IDX, &rho_b));
    assert!(
        nf_nk2 != nf && nf_rho_b != nf_c,
        "a varied secret moves the nullifier"
    );
    s[3].push(obj(&[
        ("matrix", mq.clone()),
        ("mode", q("LINEAGE")),
        ("varied", q("nk")),
        ("idx", IDX.to_string()),
        ("rho", d(&rho)),
        ("nk", d(&nk2)),
        ("nf", d(&nf_nk2)),
        ("controlNk", d(&nk)),
        ("control", d(&lin(&pi, IDX, &nk, &rho))),
    ]));
    s[3].push(obj(&[
        ("matrix", mq.clone()),
        ("mode", q("CREATOR")),
        ("varied", q("rho")),
        ("idx", IDX.to_string()),
        ("rho", d(&rho_b)),
        ("nf", d(&nf_rho_b)),
        ("controlRho", d(&rho)),
        ("control", d(&cre(&pi, IDX, &rho))),
    ]));
    // R-1: the old argument order C_10(nk, ρ), the shift on the payer's ρ, differs from the row's
    let old =
        |idx: u32, rho: &D8| h::tcompress(m, h::TAG_NF_LINEAGE, &h::nf_dom(&pi, idx), &nk, rho);
    assert!(old(IDX, &rho) != nf);
    s[4].push(obj(&[
        ("matrix", mq.clone()),
        ("case", q("R-1 old order C_10(nk, rho)")),
        ("idx", IDX.to_string()),
        ("nf", d(&nf)),
        ("nfOldOrder", d(&old(IDX, &rho))),
    ]));
    // R-2: ρ's capacity-aligned word 2 shifted by the index difference: one nullifier under the old order, two now
    let mut rho_s = rho;
    rho_s[2] = Fq((rho[2].0 + Q - 1) % Q);
    let (n1, n2) = (lin(&pi, IDX, &nk, &rho), lin(&pi, IDX + 1, &nk, &rho_s));
    assert!(
        n1 != n2 && old(IDX, &rho) == old(IDX + 1, &rho_s),
        "R-2's pair"
    );
    s[4].push(obj(&[
        ("matrix", mq.clone()),
        ("case", q("R-2 rho word 2 shifted by idx - idx2")),
        ("idx", IDX.to_string()),
        ("rho", d(&rho)),
        ("idx2", (IDX + 1).to_string()),
        ("rho2", d(&rho_s)),
        ("nf", d(&n1)),
        ("nf2", d(&n2)),
        ("oldOrderEqual", d(&old(IDX, &rho))),
    ]));
    // H_8: under π, and under π + salt (a passed change)
    let rho_n = h::sponge(m, h::TAG_RHO_NEXT, &pi, &rho);
    let rho_ns = h::sponge(m, h::TAG_RHO_NEXT, &h::pad_dom(&pi, SALT.map(Fq)), &rho);
    s[5].push(obj(&[
        ("matrix", mq.clone()),
        ("rho", d(&rho)),
        ("rhoNext", d(&rho_n)),
        ("salt", du(&SALT)),
        ("salt16", q(&salt16())),
        ("rhoNextSalted", d(&rho_ns)),
    ]));
    // pads and vMemo: one ρ′, two nullifiers, two salts
    let nf2 = lin(&pi, IDX + 1, &nk, &rho);
    for (nfx, salt) in [(&nf, SALT), (&nf2, SALT), (&nf, SALT2)] {
        let pad = h::tcompress(m, h::TAG_PAD, &h::pad_dom(&pi, salt.map(Fq)), &rho_n, nfx);
        let memo = [Fq(CHANGE & M32) + pad[0], Fq(CHANGE >> 32) + pad[1]];
        s[6].push(obj(&[
            ("matrix", mq.clone()),
            ("rhoNext", d(&rho_n)),
            ("nf", d(nfx)),
            ("salt", du(&salt)),
            ("pad", d(&pad)),
            ("change", q(&CHANGE.to_string())),
            ("vMemo", d(&memo)),
        ]));
    }
    // cw and linkCommit
    let (rho_w, rho_l) = (w8("rho_w"), w8("rho_l"));
    let cw = h::sponge(
        m,
        h::TAG_CW,
        &pi,
        &[&[Fq(W & M32), Fq(W >> 32)][..], &rho_w].concat(),
    );
    let mut nw = [Fq::ZERO; 8];
    nw[0] = Fq(u64::from(N_DEP));
    let lc = h::tcompress(m, h::TAG_LINK, &pi, &rho_l, &nw);
    s[7].push(obj(&[
        ("matrix", mq.clone()),
        ("w", q(&W.to_string())),
        ("rhoW", d(&rho_w)),
        ("cw", d(&cw)),
        ("depositNo", N_DEP.to_string()),
        ("rhoL", d(&rho_l)),
        ("linkCommit", d(&lc)),
    ]));
    // the roots after the inserts: the two leaves, then a change leaf to a2 under ρ′
    leaves.push(leaf(
        m,
        &pi,
        &label,
        CHANGE,
        0,
        &h::tcompress(m, h::TAG_PRE, &pi, &a2, &rho_n),
    ));
    let mut t = Tree::new(m);
    let mut roots = vec![d(&t.root())];
    for lf in &leaves {
        t.insert(*lf).expect("room");
        roots.push(d(&t.root()));
    }
    s[8].push(obj(&[
        ("matrix", mq),
        (
            "leaves",
            format!(
                "[{}]",
                leaves.iter().map(|l| d(l)).collect::<Vec<_>>().join(",")
            ),
        ),
        ("roots", format!("[{}]", roots.join(","))),
    ]));
}

/// a digest as `PqzPoolDigest` (PQP-0008): `w0 = e0 << 192 | … | e3`, `w1` the same for `e4 … e7`, 0x 32-byte words
fn digest(x: &[u64; 8]) -> String {
    let w = |h: &[u64]| hex(&h.iter().flat_map(|e| e.to_be_bytes()).collect::<Vec<u8>>());
    format!("{{\"w0\":\"{}\",\"w1\":\"{}\"}}", w(&x[..4]), w(&x[4..]))
}

/// `vMemo`'s digest: lanes 0 and 1 the memo, lanes 2-7 zero (PQP-0026, Fable re-review R-7)
fn memo_digest(m: &[u64; 2]) -> String {
    digest(&[m[0], m[1], 0, 0, 0, 0, 0, 0])
}

/// the struct's `bytes16 salt` whose two statement words are `SALT` (PQP-0008: `be64(salt[0:8]) mod q`, `be64(salt[8:16])
/// mod q`; each half of `SALT16` above `q`, L0 review Fable X-1)
fn salt16() -> String {
    hex(&SALT16)
}

/// every variant and matrix, the stages' row order: the 31 per matrix, then op 17's per matrix; those of ops 20 to 22 have files
/// of their own (SAU-0074)
fn cases() -> impl Iterator<Item = (PoolMatrix, &'static str, PoolName, Flags)> {
    let of = |tax: bool| {
        MATRICES.into_iter().flat_map(move |(m, mname)| {
            variants()
                .filter(move |(n, _)| !n.aud2() && n.tax_form().is_some() == tax)
                .map(move |(n, f)| (m, mname, n, f))
        })
    };
    of(false).chain(of(true))
}

/// the honest fixture of every variant (pool::fixture::honest, the proofs stage's statements): the statement's digest
/// and amount words by the name of the entry struct's field each fills (PQP-0109), for clientkeys' `ctx` rows (Task 19,
/// controller call A); no ciphertext or key
fn fixture_rows() -> Vec<String> {
    let mut rows = Vec::new();
    for (m, mname, n, f) in cases() {
        let x = honest(n, f, m);
        let b = |v: bool| if v { '1' } else { '0' };
        let mut r = vec![
            ("relation", q(n.name())),
            (
                "flags",
                q(&format!("A{}C{}L{}U{}", b(f.a), b(f.c), b(f.l), b(f.u))),
            ),
            ("matrix", q(mname)),
            ("op", x.op.to_string()),
        ];
        let memo = |r: &mut Vec<(&str, String)>, vms: &Option<([u64; 2], [u64; 2])>| {
            if let Some((memo, salt)) = vms {
                assert_eq!(*salt, SALT);
                r.push(("vMemo", memo_digest(memo)));
                r.push(("salt", q(&salt16())));
            }
        };
        match &x.stmt.body {
            Body::NoteIn(ni) => {
                r.push(("depositNo", N_IN.to_string()));
                r.push(("leaf", digest(&ni.cm)));
                r.push(("label", digest(&ni.label)));
                r.push(("commitment", digest(&ni.c)));
            }
            Body::Withdraw(w) => {
                r.push(("root", digest(&w.root)));
                if let Some(a) = &w.asp_root {
                    r.push(("aspRoot", digest(a)));
                }
                r.push(("nullifier", digest(&w.nf)));
                r.push(("changeLeaf", digest(&w.change_leaf)));
                memo(&mut r, &w.v_memo_salt);
                match &w.amount {
                    Amount::Public(a) => r.push(("amount", q(&a.to_string()))),
                    Amount::Commit { cw, fee_b } => {
                        r.push(("cw", digest(cw)));
                        r.push(("feeB", q(&fee_b.to_string())));
                    }
                }
                r.push(("fee", q(&w.fee.to_string())));
                if let Some((lc, fee_l)) = &w.link {
                    r.push(("linkCommit", digest(lc)));
                    r.push(("feeL", q(&fee_l.to_string())));
                    r.push(("depositNo", N_DEP.to_string()));
                }
            }
            Body::WithdrawHidden(w) | Body::WithdrawHiddenAud2(w, _) => {
                r.push(("root", digest(&w.root)));
                r.push(("nullifier", digest(&w.nf)));
                r.push(("changeLeaf", digest(&w.change_leaf)));
                memo(&mut r, &w.v_memo_salt);
                r.push(("fee", q(&w.fee.to_string())));
            }
            Body::NoteOut(no) | Body::NoteOutAud2(no, _) => r.push(("cw", digest(&no.cw))),
            Body::NoteOutTax(t) | Body::NoteOutTaxAud2(t, _) => {
                r.push(("cw", digest(&t.cw)));
                let b = &t.block;
                for (k, w) in [
                    ("payee", &b.payee),
                    ("taxAccount", &b.tax_account),
                    ("feePayee", &b.fee_payee),
                    ("payId", &b.pay_id),
                    ("envHash", &b.env_hash),
                ] {
                    r.push((k, q(&hex(w))));
                }
                for (k, x) in [
                    ("taxRateLo", b.tax_rate_lo),
                    ("taxFloor", b.tax_floor),
                    ("taxRateHi", b.tax_rate_hi),
                    ("taxCap", b.tax_cap),
                    ("minAmt", b.min_amt),
                    ("feeRateLo", b.fee_rate_lo),
                    ("feeFloor", b.fee_floor),
                ] {
                    r.push((k, q(&x.to_string())));
                }
            }
            Body::Ragequit(rq) => {
                r.push(("depositor", q(&hex(&rq.depositor))));
                r.push(("depositNo", N_DEP.to_string()));
                r.push(("leafIndex", rq.idx.to_string()));
                r.push(("leaf", digest(&rq.cm)));
                r.push(("label", digest(&rq.label)));
                r.push(("nullifier", digest(&rq.nf)));
                let (kind, amount) = match &rq.payout {
                    Payout::Public(a) => (1, *a),
                    Payout::Hidden { .. } => (2, 0),
                };
                r.push(("payout", kind.to_string()));
                r.push(("amount", q(&amount.to_string())));
            }
            Body::Link(l) => {
                r.push(("linkCommit", digest(&l.link_commit)));
                r.push(("depositNo", N_DEP.to_string()));
                // the link ciphertext's fields expanded, the statement's be64 words (8N + 128 bytes); clientkeys packs
                // them itself to the stored form (PACK_BITS a coefficient, PQP-0027) for `linkHash =
                // keccak256(abi.encode(PqzPoolLink { bytes u; bytes v; }))` (PQP-0029; L0+L1 review cx V-1; the Merkle
                // hash plan's Task 6: never packed here)
                let be =
                    |w: &[u64]| hex(&w.iter().flat_map(|e| e.to_be_bytes()).collect::<Vec<u8>>());
                r.push(("linkU", q(&be(&l.u_l))));
                r.push(("linkV", q(&be(&l.v_l))));
            }
        }
        rows.push(obj(&r));
    }
    rows
}

/// notes.json's text (inputs from `dir`)
/// the step-1 ciphertext (PQP-0020): VALUE's digits under the chain's `pk_pool` (`key`, canonical), the op-8 fixture's
/// r, e1, e2
fn step1_ct(key: &[u64]) -> (Vec<Poly>, Vec<Poly>) {
    let pk = polys(&key.iter().map(|&c| centre(c)).collect::<Vec<_>>());
    let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
    let mut e2 = vec![0i64; 16];
    e2[3] = 5;
    e2[9] = -7;
    encrypt(
        &[&pk],
        &[msg(digits_of(VALUE))],
        &polys(&r),
        &polys(&e1),
        std::slice::from_ref(&e2),
    )
}

fn notes(dir: &Path) -> Result<String, String> {
    let read = |f: &str| fs::read(dir.join(f)).map_err(|_| format!("MISSING {f}"));
    let mut inputs = Vec::new();
    for f in INPUTS {
        inputs.push(format!("\"{f}\":\"{}\"", sha256(&read(f)?)));
    }
    let derive = String::from_utf8(read("derive.json")?).map_err(|_| "derive.json: not UTF-8")?;
    // the chain's pk_pool (PQP-0005)
    let seed = sink_seed(&CHAIN);
    let key: Vec<u64> = h::expand(&seed, N).iter().map(|f| f.0).collect();
    derive_agrees(&derive, &h::pool_dom(&CHAIN, &TOKEN), &kk(&key))?;
    let mut s: [Vec<String>; 11] = Default::default();
    for (m, name) in MATRICES {
        matrix_rows(m, name, &mut s);
    }
    let dg = digits_of(VALUE);
    let (u, vs) = step1_ct(&key);
    s[9].push(obj(&[
        ("kind", q("step1")),
        (
            "key",
            q("pk_pool of chainUid 0x07..07 (derive.json's sink row)"),
        ),
        ("pkSeed", q(&hex(&seed))),
        ("pk", format!("{{{}}}", long(&key))),
        ("value", q(&VALUE.to_string())),
        ("digits", du(&dg)),
        ("r", q("small(N, 4, 1)")),
        ("e1", q("small(N, 3, 2)")),
        ("e2", q("e2[3] = 5, e2[9] = -7, else 0")),
        ("u", format!("{{{}}}", long(&canon(&u)))),
        ("v", du(&v16(&vs[0]))),
    ]));
    // a payout: W's digits to pk_R and the auditor pk_a under one (r, e1) (op 10's fixture)
    let (pk_r, pk_a, u, v_r, v_a, _) = out(digits_of(W), true);
    s[9].push(obj(&[
        ("kind", q("payout")),
        ("key", q("pk_R = A s + e, s = small(N, 5, 1), e = small(N, 7, 1); pk_a: small(N, 6, 1), small(N, 9, 1)")),
        ("pkR", format!("{{{}}}", long(&pk_r))),
        ("pkA", format!("{{{}}}", long(&pk_a.expect("U1")))),
        ("value", q(&W.to_string())),
        ("digits", du(&digits_of(W))),
        ("r", q("small(N, 4, 1)")),
        ("e1", q("small(N, 3, 2)")),
        ("e2", q("e2_R[2] = 9, e2_a[5] = -11, else 0")),
        ("u", format!("{{{}}}", long(&u))),
        ("vR", du(&v_r)),
        ("vA", du(&v_a.expect("U1"))),
    ]));
    s[10] = fixture_rows();
    let names = [
        "keys",
        "notes",
        "nullifiers",
        "varied",
        "negatives",
        "rhoNext",
        "pads",
        "cwLink",
        "roots",
        "ciphertexts",
        "fixtures",
    ];
    let mut out = vec![
        "  \"generator\": \"pqz-core/ffi/src/bin/pqz-pool-vectors.rs notes\"".to_string(),
        "  \"status\": \"UNAUDITED; fixed test secrets: each named secret is expand(<name>, 8), field words decimal\"".into(),
        format!("  \"inputs\": {{{}}}", inputs.join(",")),
        format!("  \"set\": \"{SET}\""),
        format!("  \"q\": \"{Q}\""),
        format!("  \"chainUid\": \"{}\"", hex(&CHAIN)),
        format!("  \"tokens\": [\"{}\",\"{}\"]", hex(&TOKEN), hex(&TOKEN2)),
    ];
    for (n, rows) in names.iter().zip(&s) {
        out.push(section(n, rows));
    }
    Ok(format!("{{\n{}\n}}\n", out.join(",\n")))
}

/// the problems of `dir`'s notes.json, [] if none
fn check(dir: &Path) -> Vec<String> {
    let Ok(have) = fs::read_to_string(dir.join("notes.json")) else {
        return vec!["MISSING notes.json".into()];
    };
    let mut bad = Vec::new();
    for f in INPUTS {
        let want = field(&have, f).unwrap_or("");
        match fs::read(dir.join(f)) {
            Ok(b) if sha256(&b) == want => {}
            _ => bad.push(format!("STALE_INPUT {f}")),
        }
    }
    if !bad.is_empty() {
        return bad;
    }
    match notes(dir) {
        Ok(s) if s == have => {}
        Ok(_) => bad.push("notes.json differs".into()),
        Err(e) => bad.push(e),
    }
    bad
}

// ------------------------------------------------------------------ stage merkle (the Merkle hash plan, Task 4)
//
// merkle-op.json (PQP-0054 "Homes and gate", PQP-0119 source 1, controller call 1): op 13's fixture-independent rows,
// per hashMatrix, each with its full input and the precompile's answer through its counted entry (status, the count
// of bytes written, the bytes); the contract's scenarios (PQP-0007, PQP-0037) as synthetic trees over chosen leaves,
// with the inputs the token's logic sends, in call order. It reads no other stage's rows: only hash-mds.json and
// hash-p2.json, whose emptyRoot it compares with the op's z_32 ("inputs").

const MERKLE_INPUTS: [&str; 2] = ["hash-mds.json", "hash-p2.json"];
/// the `PATH` sample's seed (owner 2026-12-08), recorded in the file with its rule
const SAMPLE_SEED: &[u8] = b"SCAAS-PQZ-POOL-MERKLE-PATH-SAMPLE-V1";
const SAMPLE_RULE: &str = "0, 999, 2^k - 1 and 2^k for k = 1..9; then for ctr = 0, 1, ...: \
    be4(keccak256(seed || be4(ctr))[0..4]) mod 1000, kept when not yet in the sample, until 32 indices";
/// the empty tree's inserts
const SEQ: u32 = 1000;
/// the refusal rows' controls: index bits 0, 1 and 3 (`APPEND` supplies three nodes)
const NEG_IDX: u32 = 0b1011;
const ZERO8: D8 = [Fq::ZERO; 8];

/// splitmix64 field words below q (fixed seeds)
struct Rng(u64);

impl Rng {
    fn fq(&mut self) -> Fq {
        loop {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let v = z >> (Q - 1).leading_zeros();
            if v < Q {
                return Fq(v);
            }
        }
    }
    fn d8(&mut self) -> D8 {
        std::array::from_fn(|_| self.fq())
    }
}

fn enc8(d: &D8) -> Vec<u8> {
    d.iter().flat_map(|w| w.0.to_be_bytes()).collect()
}

fn dec8(b: &[u8]) -> D8 {
    std::array::from_fn(|i| Fq(u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap())))
}

fn mheader(mx: u8, mode: u8, idx: u32) -> Vec<u8> {
    let mut h = vec![13, mx, mode];
    h.extend([0u8; 25]);
    h.extend(idx.to_be_bytes());
    h
}

/// `APPEND`'s input: the leaf, then `front[i]` at each set bit `i` of `idx`, ascending
fn append_in(mx: u8, idx: u32, leaf: &D8, front: &[D8; DEPTH]) -> Vec<u8> {
    let mut b = mheader(mx, 0, idx);
    b.extend(enc8(leaf));
    for (i, f) in front.iter().enumerate() {
        if (idx >> i) & 1 == 1 {
            b.extend(enc8(f));
        }
    }
    b
}

/// `PATH`'s input: the leaf, then its 32 siblings, level 0 first
fn path_in(mx: u8, idx: u32, leaf: &D8, sib: &[D8; DEPTH]) -> Vec<u8> {
    let mut b = mheader(mx, 1, idx);
    b.extend(enc8(leaf));
    sib.iter().for_each(|s| b.extend(enc8(s)));
    b
}

/// the precompile's answer through its counted entry at a capacity of 2,048 bytes: status, the bytes written
fn answer(inp: &[u8]) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; 2048];
    let mut n = 0usize;
    // SAFETY: `inp`, `out` and `n` are valid for the lengths passed
    let rc = unsafe {
        pqz_ffi::pqz_precompile_bytes(inp.as_ptr(), inp.len(), out.as_mut_ptr(), out.len(), &mut n)
    };
    out.truncate(n);
    (rc, out)
}

/// the `PATH` sample of the 1,000-leaf tree (PQP-0054, owner 2026-12-08): `SAMPLE_RULE` over `SAMPLE_SEED`, ascending
fn path_sample() -> Vec<u32> {
    let mut s: Vec<u32> = vec![0, SEQ - 1];
    for k in 1..=9 {
        s.extend([(1 << k) - 1, 1 << k]);
    }
    let mut ctr = 0u32;
    while s.len() < 32 {
        let d = keccak(&[SAMPLE_SEED, &ctr.to_be_bytes()]);
        let i = u32::from_be_bytes(d[..4].try_into().unwrap()) % SEQ;
        if !s.contains(&i) {
            s.push(i);
        }
        ctr += 1;
    }
    s.sort_unstable();
    s
}

/// a depth-32 tree by its chosen leaves, every other leaf `0^8`, by the reference compression (a wallet's view)
struct Sparse {
    m: PoolMatrix,
    z: [D8; DEPTH + 1],
    leaves: std::collections::BTreeMap<u64, D8>,
}

impl Sparse {
    fn new(m: PoolMatrix, leaves: &[(u64, D8)]) -> Sparse {
        Sparse {
            m,
            z: h::zeros(m),
            leaves: leaves.iter().copied().collect(),
        }
    }
    fn node(&self, l: usize, i: u64) -> D8 {
        if self.leaves.range(i << l..(i + 1) << l).next().is_none() {
            return self.z[l];
        }
        if l == 0 {
            return self.leaves[&i];
        }
        h::compress(
            self.m,
            &self.node(l - 1, 2 * i),
            &self.node(l - 1, 2 * i + 1),
        )
    }
    fn leaf(&self, j: u64) -> D8 {
        self.leaves.get(&j).copied().unwrap_or(ZERO8)
    }
    fn siblings(&self, j: u64) -> [D8; DEPTH] {
        std::array::from_fn(|i| self.node(i, (j >> i) ^ 1))
    }
}

/// the rows of one matrix
struct Mx {
    mx: u8,
    name: &'static str,
    rows: Vec<String>,
    scenarios: Vec<String>,
}

impl Mx {
    /// one row: its input and the precompile's answer; the answer's bytes
    fn row(&mut self, class: &str, name: &str, inp: &[u8], extra: &[(&str, String)]) -> Vec<u8> {
        let (rc, out) = answer(inp);
        let mut f = vec![
            ("matrix", q(self.name)),
            ("class", q(class)),
            ("name", q(name)),
        ];
        f.extend(extra.iter().map(|(k, v)| (*k, v.clone())));
        f.extend([
            ("input", q(&hex(inp))),
            ("status", rc.to_string()),
            ("len", out.len().to_string()),
            ("output", q(&hex(&out))),
        ]);
        self.rows.push(obj(&f));
        out
    }

    /// `n` inserts from index `start` over the frontier `front` (the lazy rule, PQP-0007: the returned node stored at
    /// the lowest zero bit); `each` sees every leaf and root
    fn appends(
        &mut self,
        class: &str,
        start: u64,
        n: u64,
        front: &mut [D8; DEPTH],
        rng: &mut Rng,
        mut each: impl FnMut(&D8, &D8),
    ) {
        for k in start..start + n {
            let idx = k as u32;
            let leaf = rng.d8();
            let out = self.row(
                class,
                &format!("{class}-{k}"),
                &append_in(self.mx, idx, &leaf, front),
                &[],
            );
            let t = (!idx).trailing_zeros() as usize;
            if t < DEPTH {
                front[t] = dec8(&out[64..]);
            }
            each(&leaf, &dec8(&out));
        }
    }

    /// a scenario call row
    fn call(&mut self, sc: &str, calls: &mut Vec<String>, role: &str, inp: &[u8]) -> Vec<u8> {
        let n = format!("{sc}.{}.{role}", calls.len());
        let out = self.row("scenario", &n, inp, &[("scenario", q(sc))]);
        calls.push(n);
        out
    }

    /// a stored-node association tree (`poolAssocStep() = 2`, PQP-0007, PQP-0009) holding the leaves `pre`, then the
    /// writes `writes` in that order (a deposit's leaf, or `0^8` for the exclusion, PQP-0037): one `PATH` each, its 32
    /// siblings read from storage (`nodeAt`: the stored node, else `z_h`), its 32 nodes stored; no frontier repair
    fn stored(
        &mut self,
        m: PoolMatrix,
        sc: &str,
        kind: &str,
        next: u64,
        pre: &[(u64, D8)],
        writes: &[(u64, D8)],
    ) {
        let z = h::zeros(m);
        let t = Sparse::new(m, pre);
        let mut store = std::collections::HashMap::new();
        for &(j, lf) in pre {
            store.insert((0, j), lf);
            for l in 1..=DEPTH {
                store.insert((l, j >> l), t.node(l, j >> l));
            }
        }
        let mut calls = vec![];
        for &(j, lf) in writes {
            let sib: [D8; DEPTH] =
                std::array::from_fn(|i| *store.get(&(i, (j >> i) ^ 1)).unwrap_or(&z[i]));
            let out = self.call(
                sc,
                &mut calls,
                "path",
                &path_in(self.mx, j as u32, &lf, &sib),
            );
            store.insert((0, j), lf);
            for i in 0..DEPTH {
                store.insert((i + 1, j >> (i + 1)), dec8(&out[64 * i..]));
            }
        }
        let js: Vec<String> = writes.iter().map(|(j, _)| j.to_string()).collect();
        let mut stored = vec![
            ("matrix", q(self.name)),
            ("name", q(sc)),
            ("kind", q(kind)),
            ("next", next.to_string()),
            (
                "leafIndex",
                format!(
                    "[{}]",
                    pre.iter()
                        .map(|(j, _)| j.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            ),
            (
                "leafValue",
                format!(
                    "[{}]",
                    pre.iter()
                        .map(|(_, l)| q(&hex(&enc8(l))))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            ),
        ];
        if kind == "stored-deposits" {
            stored.push(("deposits", format!("[{}]", js.join(","))));
            stored.push((
                "depositLeaves",
                format!(
                    "[{}]",
                    writes
                        .iter()
                        .map(|(_, l)| q(&hex(&enc8(l))))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            ));
        } else {
            stored.push(("exclude", format!("[{}]", js.join(","))));
        }
        stored.extend([
            (
                "calls",
                format!(
                    "[{}]",
                    calls.iter().map(|c| q(c)).collect::<Vec<_>>().join(",")
                ),
            ),
            ("root", q(&hex(&enc8(&store[&(DEPTH, 0)])))),
        ]);
        self.scenarios.push(obj(&stored));
    }

    /// a frontier association tree (`poolAssocStep() = 1`) of `next` leaves, the chosen ones `leaves` and the others
    /// `0^8`; each exclusion of `exclude` in order (PQP-0037: a `PATH` from the leaf with the 32 siblings, its last node
    /// the stored root, then a `PATH` from `0^8` with the same siblings, then the frontier repair at
    /// `h = floor(log2(N XOR j))`); then below capacity the following `APPEND`, which reads the repaired frontier
    #[allow(clippy::too_many_arguments)]
    fn frontier(
        &mut self,
        m: PoolMatrix,
        sc: &str,
        next: u64,
        leaves: &[(u64, D8)],
        exclude: &[u64],
        rng: &mut Rng,
    ) {
        let mut t = Sparse::new(m, leaves);
        // the token's frontier: current at the set bits of next only
        let mut front: [D8; DEPTH] = std::array::from_fn(|i| {
            if (next >> i) & 1 == 1 {
                t.node(i, (next >> i) - 1)
            } else {
                ZERO8
            }
        });
        let mut root = t.node(DEPTH, 0);
        let (mut calls, mut rh, mut rn) = (vec![], vec![], vec![]);
        for &j in exclude {
            let sib = t.siblings(j);
            let o1 = self.call(
                sc,
                &mut calls,
                "path-old",
                &path_in(self.mx, j as u32, &t.leaf(j), &sib),
            );
            assert_eq!(
                dec8(&o1[64 * 31..]),
                root,
                "{sc}: the first PATH reproduces the stored root"
            );
            let o2 = self.call(
                sc,
                &mut calls,
                "path-new",
                &path_in(self.mx, j as u32, &ZERO8, &sib),
            );
            let h = 63 - (next ^ j).leading_zeros() as usize;
            rh.push(h.to_string());
            rn.push(match h {
                0 => {
                    front[0] = ZERO8;
                    q(&hex(&enc8(&ZERO8)))
                }
                1..=31 => {
                    front[h] = dec8(&o2[64 * (h - 1)..]);
                    q(&hex(&enc8(&front[h])))
                }
                _ => q("none"),
            });
            root = dec8(&o2[64 * 31..]);
            t.leaves.insert(j, ZERO8);
        }
        let append = if next < 1 << 32 {
            let leaf = rng.d8();
            let out = self.call(
                sc,
                &mut calls,
                "append",
                &append_in(self.mx, next as u32, &leaf, &front),
            );
            root = dec8(&out);
            q(&hex(&enc8(&leaf)))
        } else {
            q("none")
        };
        let list = |v: &[String]| format!("[{}]", v.join(","));
        self.scenarios.push(obj(&[
            ("matrix", q(self.name)),
            ("name", q(sc)),
            ("kind", q("frontier-exclusion")),
            ("next", next.to_string()),
            (
                "leafIndex",
                list(
                    &leaves
                        .iter()
                        .map(|(j, _)| j.to_string())
                        .collect::<Vec<_>>(),
                ),
            ),
            (
                "leafValue",
                list(
                    &leaves
                        .iter()
                        .map(|(_, l)| q(&hex(&enc8(l))))
                        .collect::<Vec<_>>(),
                ),
            ),
            (
                "exclude",
                list(&exclude.iter().map(|j| j.to_string()).collect::<Vec<_>>()),
            ),
            ("repairH", list(&rh)),
            ("repairNode", list(&rn)),
            ("append", append),
            (
                "calls",
                list(&calls.iter().map(|c| q(c)).collect::<Vec<_>>()),
            ),
            ("root", q(&hex(&enc8(&root)))),
        ]));
    }
}

/// the rows and scenarios of one matrix
fn merkle_matrix(m: PoolMatrix, mx: u8, name: &'static str) -> Mx {
    let mut x = Mx {
        mx,
        name,
        rows: vec![],
        scenarios: vec![],
    };
    let mut rng = Rng(0x6d65_726b_6c65_0000 + u64::from(mx));
    let z = h::zeros(m);
    // APPEND over an empty tree's first 1,000 inserts, each root against the reference tree
    let mut tree = Tree::new(m);
    let mut front = [ZERO8; DEPTH];
    x.appends(
        "append-seq",
        0,
        u64::from(SEQ),
        &mut front,
        &mut rng,
        |leaf, root| {
            tree.insert(*leaf).expect("below 2^32");
            assert_eq!(
                *root,
                tree.root(),
                "op 13's root differs from the reference tree's"
            );
        },
    );
    // PATH over the ruled sample of 32 leaves of that tree in its final state
    for i in path_sample() {
        let sib = tree.path(i);
        x.row(
            "path-sample",
            &format!("path-sample-{i}"),
            &path_in(mx, i, &tree.leaf(i), &sib),
            &[],
        );
    }
    // a carry across 2^20 (the spike's: a frontier of seeded digests at 2^20 - 5, ten inserts)
    let mut front: [D8; DEPTH] = std::array::from_fn(|_| rng.d8());
    x.appends(
        "append-carry",
        (1 << 20) - 5,
        10,
        &mut front,
        &mut rng,
        |_, _| {},
    );
    // the last three indices on the sparse tree whose earlier leaves are all 0^8 (its frontier the z_i), and PATH at
    // 2^32 - 1 on it: level 0 the leaf at 2^32 - 2, level 1 C(0^8, the leaf at 2^32 - 3), above z_i
    let mut front: [D8; DEPTH] = std::array::from_fn(|i| z[i]);
    let mut last = vec![];
    x.appends(
        "append-terminal",
        (1 << 32) - 3,
        3,
        &mut front,
        &mut rng,
        |leaf, _| last.push(*leaf),
    );
    let mut sib: [D8; DEPTH] = std::array::from_fn(|i| z[i]);
    sib[0] = last[1];
    sib[1] = h::compress(m, &z[0], &last[0]);
    x.row(
        "path-terminal",
        "path-terminal",
        &path_in(mx, u32::MAX, &last[2], &sib),
        &[],
    );
    // index 2^31 - 1 (31 set bits: the first write of the level-31 entry), seeded nodes
    let front: [D8; DEPTH] = std::array::from_fn(|_| rng.d8());
    let leaf = rng.d8();
    x.row(
        "append-31",
        "append-31",
        &append_in(mx, (1 << 31) - 1, &leaf, &front),
        &[],
    );
    // the all-(q - 1) compressions at index 1: every lane of the leaf and of the level-0 node (APPEND) or sibling
    // (PATH, siblings 1 to 31 0^8) q - 1, so each first compression reaches the external layer's largest sum
    let top = [Fq(Q - 1); 8];
    let mut f = [ZERO8; DEPTH];
    f[0] = top;
    x.row("bound", "bound-append", &append_in(mx, 1, &top, &f), &[]);
    x.row("bound", "bound-path", &path_in(mx, 1, &top, &f), &[]);
    // one negative per refusal and mode, each one change of its positive control
    for (mode, mn) in [(0u8, "append"), (1, "path")] {
        let leaf = rng.d8();
        let nodes: [D8; DEPTH] = std::array::from_fn(|_| rng.d8());
        let c = if mode == 0 {
            append_in(mx, NEG_IDX, &leaf, &nodes)
        } else {
            path_in(mx, NEG_IDX, &leaf, &nodes)
        };
        let cn = format!("neg-{mn}-control");
        x.row("control", &cn, &c, &[]);
        let mut negs = vec![
            ("short".to_string(), c[..c.len() - 1].to_vec()),
            ("long".to_string(), [&c[..], &[0]].concat()),
        ];
        if mode == 0 {
            // one node too many for its index
            negs.push(("extra-node".into(), [&c[..], &[0u8; 64]].concat()));
        }
        for (k, at, b) in [
            ("pad-first", 3, 1),
            ("pad-last", 27, 1),
            ("matrix-2", 1, 2),
            ("matrix-255", 1, 255),
            ("mode-2", 2, 2),
            ("mode-255", 2, 255),
        ] {
            let mut v = c.clone();
            v[at] = b;
            negs.push((k.into(), v));
        }
        // a word >= q in one lane of the leaf, the first and the last supplied node
        for (pos, off, lane) in [("leaf", 32, 0), ("first", 96, 3), ("last", c.len() - 64, 7)] {
            for (vn, w) in [("q", Q), ("max", u64::MAX)] {
                let mut v = c.clone();
                v[off + 8 * lane..off + 8 * lane + 8].copy_from_slice(&w.to_be_bytes());
                negs.push((format!("{pos}-{vn}"), v));
            }
        }
        for (k, v) in negs {
            x.row(
                "refusal",
                &format!("neg-{mn}-{k}"),
                &v,
                &[("control", q(&cn))],
            );
        }
    }
    // the contract's scenarios (PQP-0007, PQP-0037): stored-node writes, then the frontier exclusions
    let pre: Vec<(u64, D8)> = (0..4).map(|j| (j, rng.d8())).collect();
    let (d4, d5) = (rng.d8(), rng.d8());
    x.stored(
        m,
        "stored-deposits-ascending",
        "stored-deposits",
        6,
        &pre,
        &[(4, d4), (5, d5)],
    );
    x.stored(
        m,
        "stored-deposits-descending",
        "stored-deposits",
        6,
        &pre,
        &[(5, d5), (4, d4)],
    );
    let six: Vec<(u64, D8)> = (0..6).map(|j| (j, rng.d8())).collect();
    x.stored(
        m,
        "stored-exclusion",
        "stored-exclusion",
        6,
        &six,
        &[(2, ZERO8)],
    );
    let mut lv = |js: &[u64]| -> Vec<(u64, D8)> { js.iter().map(|&j| (j, rng.d8())).collect() };
    let (l0, l16, l31) = (lv(&[0]), lv(&[7, (1 << 16) + 2]), lv(&[5, 1 << 31]));
    let (l12, lcap) = (lv(&(0..12).collect::<Vec<_>>()), lv(&[3, (1 << 32) - 1]));
    x.frontier(m, "frontier-exclusion-h0", 1, &l0, &[0], &mut rng);
    x.frontier(
        m,
        "frontier-exclusion-h16",
        (1 << 16) + 3,
        &l16,
        &[7],
        &mut rng,
    );
    x.frontier(
        m,
        "frontier-exclusion-h31",
        (1 << 31) + 1,
        &l31,
        &[5],
        &mut rng,
    );
    x.frontier(
        m,
        "frontier-exclusions-consecutive",
        12,
        &l12,
        &[2, 9],
        &mut rng,
    );
    x.frontier(
        m,
        "frontier-exclusion-capacity",
        1 << 32,
        &lcap,
        &[3],
        &mut rng,
    );
    x
}

/// a hash row file's `"emptyRoot"`
fn empty_root(json: &str) -> Option<Vec<u64>> {
    let at = json.find("\"emptyRoot\": [")? + 14;
    json[at..at + json[at..].find(']')?]
        .split(',')
        .map(|x| x.trim().parse().ok())
        .collect()
}

fn merkle(dir: &Path) -> Result<String, String> {
    let mut inputs = Vec::new();
    for (f, (m, _)) in MERKLE_INPUTS.iter().zip(MATRICES) {
        let b = fs::read(dir.join(f)).map_err(|_| format!("MISSING {f}"))?;
        inputs.push(format!("\"{f}\":\"{}\"", sha256(&b)));
        let want: Vec<u64> = empty_subtrees(m)[DEPTH].iter().map(|w| w.0).collect();
        if empty_root(&String::from_utf8_lossy(&b)) != Some(want) {
            return Err(format!("{f}: emptyRoot differs from op 13's z_32"));
        }
    }
    let (mut rows, mut scs) = (vec![], vec![]);
    for (mx, (m, name)) in MATRICES.into_iter().enumerate() {
        let x = merkle_matrix(m, mx as u8, name);
        rows.extend(x.rows);
        scs.extend(x.scenarios);
    }
    let out = [
        "  \"generator\": \"pqz-core/ffi/src/bin/pqz-pool-vectors.rs merkle\"".to_string(),
        "  \"status\": \"UNAUDITED; op 13's fixture-independent rows (PQP-0054, PQP-0119 source 1): each row's full input \
         and the precompile's answer through its counted entry (status, len = the bytes written, output)\""
            .into(),
        format!("  \"inputs\": {{{}}}", inputs.join(",")),
        format!("  \"set\": \"{SET}\""),
        format!("  \"q\": \"{Q}\""),
        format!(
            "  \"sample\": {}",
            obj(&[("seed", q(&hex(SAMPLE_SEED))), ("rule", q(SAMPLE_RULE))])
        ),
        section("rows", &rows),
        section("scenarios", &scs),
    ];
    Ok(format!("{{\n{}\n}}\n", out.join(",\n")))
}

/// the problems of `dir`'s merkle-op.json, [] if none (its inputs' sha256 first: STALE_INPUT)
fn check_merkle(dir: &Path) -> Vec<String> {
    let Ok(have) = fs::read_to_string(dir.join("merkle-op.json")) else {
        return vec!["MISSING merkle-op.json".into()];
    };
    let mut bad = Vec::new();
    for f in MERKLE_INPUTS {
        let want = field(&have, f).unwrap_or("");
        match fs::read(dir.join(f)) {
            Ok(b) if sha256(&b) == want => {}
            _ => bad.push(format!("STALE_INPUT {f}")),
        }
    }
    if !bad.is_empty() {
        return bad;
    }
    match merkle(dir) {
        Ok(s) if s == have => {}
        Ok(s) => {
            // the first line that differs, named by its row or scenario
            let at = s.lines().zip(have.lines()).find(|(a, b)| a != b);
            let at = at.map_or("its length".to_string(), |(a, _)| {
                format!(
                    "{} {}",
                    field(a, "matrix").unwrap_or("-"),
                    field(a, "name").unwrap_or("a header line")
                )
            });
            bad.push(format!("merkle-op.json differs at {at}"));
        }
        Err(e) => bad.push(e),
    }
    bad
}

// ------------------------------------------------------------------ stage proofs (Task 20)

/// the fixed prover seed of every stored proof (test-hooks: not zero knowledge)
const SEED: [u8; 32] = [3; 32];
const PROOF_INPUTS: [&str; 2] = ["typed.json", "notes.json"];

fn flags_name(f: Flags) -> String {
    let d = |x: bool| if x { '1' } else { '0' };
    format!("A{}C{}L{}U{}", d(f.a), d(f.c), d(f.l), d(f.u))
}

/// item 12's dearest variant of `op` under `m`: the largest statement, then the most circuit rows, then the most
/// constraints (quadratic triples and linear rows; the rows tie for the ragequit's C0 / C1 at n2304-kmax4096, where
/// C0's key chain adds constraints)
fn dearest(op: u8, m: PoolMatrix) -> (PoolName, Flags) {
    dearest_of(m, |n, _| n.op() == op)
}

fn dearest_of(m: PoolMatrix, of: impl Fn(PoolName, Flags) -> bool) -> (PoolName, Flags) {
    let p = pqzh_ligero::Params::proven();
    let cost = |n, f| {
        let b =
            pqzh_ligero::pool::rel::build(&pqzh_ligero::pool::rel::zero_stmt(n, f, m), None, p.ell)
                .expect("a pool circuit");
        (stmt_len(n, f), b.m(), b.triples.len() + b.lin.len())
    };
    variants()
        .filter(|&(n, f)| of(n, f))
        .max_by_key(|&(n, f)| cost(n, f))
        .expect("an op of the table")
}

/// typed.json's ctx of one fixture
fn ctx_of(typed: &str, rel: &str, flags: &str, m: &str) -> Result<[u8; 32], String> {
    let line = typed
        .lines()
        .find(|l| {
            field(l, "relation") == Some(rel)
                && field(l, "flags") == Some(flags)
                && field(l, "matrix") == Some(m)
                && l.contains("\"ctx\":\"")
        })
        .ok_or(format!("typed.json: no ctx of {rel} {flags} {m}"))?;
    let h = field(line, "ctx").unwrap();
    Ok(std::array::from_fn(|i| {
        u8::from_str_radix(&h[2 + 2 * i..4 + 2 * i], 16).unwrap()
    }))
}

fn proof_file(name: &str, flags: &str, m: &str) -> String {
    format!("proofs/{name}-{flags}-{m}.bin.json")
}

/// every file of the stage, `(path under <set>, text)`
fn proofs(dir: &Path) -> Result<Vec<(String, String)>, String> {
    let read = |f: &str| fs::read(dir.join(f)).map_err(|_| format!("MISSING {f}"));
    let mut inputs = Vec::new();
    for f in PROOF_INPUTS {
        inputs.push(format!("\"{f}\":\"{}\"", sha256(&read(f)?)));
    }
    let typed = String::from_utf8(read("typed.json")?).map_err(|_| "typed.json: not UTF-8")?;
    let head = |gen: &str| {
        vec![
            format!("  \"generator\": \"pqz-core/ffi/src/bin/pqz-pool-vectors.rs proofs ({gen})\""),
            "  \"status\": \"UNAUDITED; fixed prover seed 32 x 0x03 under test-hooks: no proof here is zero knowledge\"".into(),
            format!("  \"inputs\": {{{}}}", inputs.join(",")),
            format!("  \"set\": \"{SET}\""),
        ]
    };
    let doc = |mut h: Vec<String>, secs: Vec<String>| {
        h.extend(secs);
        format!("{{\n{}\n}}\n", h.join(",\n"))
    };
    let mut files = Vec::new();
    let mut pos = Vec::new();
    let (mut rows, mut maxes, mut self_rows) = (Vec::new(), Vec::new(), Vec::new());
    let mut self_res = Vec::new();
    let dear = MATRICES.map(|(m, _)| POOL_OPS.map(|op| dearest(op, m)));
    for (m, mname, n, f) in cases() {
        let fl = flags_name(f);
        let mut x = honest(n, f, m);
        x.stmt.header.ctx = ctx_of(&typed, n.name(), &fl, mname)?;
        // op 8 (L0 review group 10; PQP-0005): the chain's sink key and notes.json's step-1 ciphertext under it
        if let Body::NoteIn(b) = &x.stmt.body {
            let key: Vec<u64> = h::expand(&sink_seed(&CHAIN), N)
                .iter()
                .map(|f| f.0)
                .collect();
            let (u, vs) = step1_ct(&key);
            if b.pk_pool != key || b.u != canon(&u) || b.v_t != v16(&vs[0]) {
                return Err(format!(
                    "NOTE-IN {fl} {mname}: pk_pool, u or v_t is not the step-1 row's (PQP-5)"
                ));
            }
        }
        let st = x.bytes();
        let pf = pqz_ffi::pool::prove_seeded(x.op, &st, &x.wit, SEED)
            .map_err(|_| format!("{} {fl} {mname}: the honest prover refused", n.name()))?;
        if !pqz_ffi::pool::verify(x.op, &st, &pf).unwrap_or(false) {
            return Err(format!(
                "{} {fl} {mname}: its proof does not verify",
                n.name()
            ));
        }
        let is_dear = dear[usize::from(m == PoolMatrix::P2)].contains(&(n, f));
        let selftest = n == PoolName::RagequitPub && !f.c;
        let every = SET == "n2304-kmax4096" && m == PoolMatrix::Mds;
        let max = pqz_ffi::pool::max_proof_len(x.op, &op_tag(n, f), &x.stmt.header.psid)
            .expect("a pool row");
        let mut r = vec![
            ("relation", q(n.name())),
            ("flags", q(&fl)),
            ("matrix", q(mname)),
            ("op", x.op.to_string()),
            ("opTag", q(&hex(&op_tag(n, f)))),
            ("psid", q(&hex(&x.stmt.header.psid))),
            ("ctx", q(&hex(&x.stmt.header.ctx))),
            ("stmtLen", st.len().to_string()),
            ("maxProofLen", max.to_string()),
            ("proofLen", pf.len().to_string()),
            ("proofKeccak", q(&hex(&keccak(&[&pf])))),
            ("dearest", is_dear.to_string()),
            ("zeroKnowledge", "false".into()),
        ];
        if every || is_dear || selftest {
            pos.push((n, fl.clone(), mname, x.op, st.clone(), pf.clone()));
            let pfile = proof_file(n.name(), &fl, mname);
            r.push(("proofFile", q(&pfile)));
            files.push((
                pfile,
                doc(
                    vec![
                        format!("  \"relation\": \"{}\"", n.name()),
                        format!("  \"flags\": \"{fl}\""),
                        format!("  \"matrix\": \"{mname}\""),
                        "  \"zeroKnowledge\": false".into(),
                        format!("  \"proofKeccak\": \"{}\"", hex(&keccak(&[&pf]))),
                    ],
                    vec![format!("  \"proof\": \"{}\"", hex(&pf))],
                ),
            ));
        }
        r.push(("stmt", q(&hex(&st))));
        maxes.push(obj(&[
            ("relation", q(n.name())),
            ("flags", q(&fl)),
            ("matrix", q(mname)),
            ("op", x.op.to_string()),
            ("maxProofLen", max.to_string()),
        ]));
        if selftest {
            // the self-test pair: valid, and the statement's last byte flipped (still canonical: the amount's low byte)
            let mut bad = st.clone();
            *bad.last_mut().unwrap() ^= 1;
            if pqz_stmt::pool::decode_pool(x.op, &bad).is_err()
                || pqz_ffi::pool::verify(x.op, &bad, &pf).unwrap_or(true)
            {
                return Err("the self-test's invalid statement: not canonical, or accepted".into());
            }
            // op 15's results (PQP-0051): the valid pair verifies, the flipped one does not, MDS first
            self_res.push(pqz_ffi::pool::verify(x.op, &st, &pf).unwrap_or(false));
            self_res.push(false);
            for (valid, s) in [(true, &st), (false, &bad)] {
                self_rows.push(obj(&[
                    ("matrix", q(mname)),
                    ("psid", q(&hex(&x.stmt.header.psid))),
                    ("relation", q(n.name())),
                    ("flags", q(&fl)),
                    ("op", x.op.to_string()),
                    ("valid", valid.to_string()),
                    ("proofFile", q(&proof_file(n.name(), &fl, mname))),
                    ("stmt", q(&hex(s))),
                ]));
            }
        }
        rows.push(obj(&r));
    }
    // the forced circuit (Task 15): WITHDRAW A1's circuit over WITHDRAW-COMMIT A0's opTag at the equal length
    let mut forced = Vec::new();
    for (m, mname) in MATRICES {
        let a1 = Flags {
            a: true,
            c: false,
            l: false,
            u: false,
        };
        let z = Flags { a: false, ..a1 };
        let mut x = honest(PoolName::Withdraw, a1, m);
        x.stmt.header.ctx = ctx_of(&typed, "WITHDRAW", "A1C0L0U0", mname)?;
        let s_a1 = x.bytes();
        let mut s_c0 = s_a1.clone();
        s_c0[..32].copy_from_slice(&op_tag(PoolName::WithdrawCommit, z));
        let p = pqzh_ligero::Params::proven();
        let pf = pqzh_ligero::pool::rel::prove_forced(x.op, &s_c0, &s_a1, &x.wit, SEED, &p)
            .map_err(|e| format!("the forced prover: {e}"))?;
        if pqz_ffi::pool::verify(x.op, &s_c0, &pf).unwrap_or(true) {
            return Err("the forced proof is accepted".into());
        }
        let row = |circuit: &str, tag: &str, reaches: &str, st: &[u8], pf: &[u8]| {
            obj(&[
                ("matrix", q(mname)),
                ("circuit", q(circuit)),
                ("opTag", q(tag)),
                ("op", x.op.to_string()),
                ("valid", "false".into()),
                ("zeroKnowledge", "false".into()),
                ("reaches", q(reaches)),
                ("proofKeccak", q(&hex(&keccak(&[pf])))),
                ("stmt", q(&hex(st))),
                ("proof", q(&hex(pf))),
            ])
        };
        forced.push(row(
            "WITHDRAW A1C0L0U0",
            "WITHDRAW-COMMIT A0C0L0U0",
            "length",
            &s_c0,
            &pf,
        ));
        // the control (L0 review Codex E-14): WITHDRAW-COMMIT A0's circuit over WITHDRAW A1's opTag, a proof within
        // A1's bound, so the refusal is the circuit verification's
        let mut y = honest(PoolName::WithdrawCommit, z, m);
        y.stmt.header.ctx = ctx_of(&typed, "WITHDRAW-COMMIT", "A0C0L0U0", mname)?;
        let s_z = y.bytes();
        let mut s_t = s_z.clone();
        s_t[..32].copy_from_slice(&op_tag(PoolName::Withdraw, a1));
        let pf = pqzh_ligero::pool::rel::prove_forced(y.op, &s_t, &s_z, &y.wit, SEED, &p)
            .map_err(|e| format!("the forced prover (control): {e}"))?;
        let max = pqz_ffi::pool::max_proof_len(
            y.op,
            &op_tag(PoolName::Withdraw, a1),
            s_t[32..64].try_into().unwrap(),
        );
        if !max.is_some_and(|b| pf.len() <= b)
            || pqz_ffi::pool::verify(y.op, &s_t, &pf).unwrap_or(true)
        {
            return Err(
                "the forced control does not reach the verification, or is accepted".into(),
            );
        }
        forced.push(row(
            "WITHDRAW-COMMIT A0C0L0U0",
            "WITHDRAW A1C0L0U0",
            "verify",
            &s_t,
            &pf,
        ));
    }
    // cheat.json (n2304-kmax4096 only, PQP-0119): every case of the relation tests' cheats, refused by the verifier
    if SET == "n2304-kmax4096" {
        let p = pqzh_ligero::Params::proven();
        let mut crow = Vec::new();
        let (mut killing, mut only) = (0usize, 0usize);
        for r in pqzh_ligero::pool::fixture::cheats::cheats() {
            let pf = pqzh_ligero::pool::rel::prove_cheat(r.op, &r.stmt, &r.wit, SEED, &p, r.cheat)
                .map_err(|e| format!("{}: the cheat prover: {e}", r.name))?;
            if pqz_ffi::pool::verify(r.op, &r.stmt, &pf).unwrap_or(true) {
                return Err(format!("{}: the cheat proof is accepted", r.name));
            }
            let file = format!("cheats/{}.bin.json", cheat_file(&r.name));
            let kk = hex(&keccak(&[&pf]));
            if r.refusal_only {
                only += 1;
            } else {
                killing += 1;
            }
            crow.push(obj(&[
                ("name", q(&r.name)),
                ("op", r.op.to_string()),
                (
                    "cheat",
                    r.cheat.map_or("null".into(), |c| q(&format!("{c:?}"))),
                ),
                ("refusalOnly", r.refusal_only.to_string()),
                ("valid", "false".into()),
                ("zeroKnowledge", "false".into()),
                ("stmtLen", r.stmt.len().to_string()),
                ("proofLen", pf.len().to_string()),
                ("proofKeccak", q(&kk)),
                ("proofFile", q(&file)),
                ("stmt", q(&hex(&r.stmt))),
            ]));
            files.push((
                file,
                doc(
                    vec![
                        format!("  \"name\": \"{}\"", r.name),
                        "  \"zeroKnowledge\": false".into(),
                        format!("  \"proofKeccak\": \"{kk}\""),
                    ],
                    vec![format!("  \"proof\": \"{}\"", hex(&pf))],
                ),
            ));
        }
        let mut h = head("cheat");
        // L0 review Codex E-12: what "killing" credits (the stored bytes are only replayed against the real verifier)
        h.push("  \"killing\": \"a row whose cheat test kills its drop-the-constraint mutant with a fresh proof (the mutant runner; \
                ARCH-POS-23); the stored proof is replayed against the real verifier only, never against a mutant\"".into());
        h.push(format!(
            "  \"counts\": {{\"rows\":{},\"killing\":{killing},\"refusalOnly\":{only}}}",
            crow.len()
        ));
        files.push(("cheat.json".into(), doc(h, vec![section("rows", &crow)])));
    }
    files.push((
        "stmts.json".into(),
        doc(head("stmts"), vec![section("rows", &rows)]),
    ));
    files.push((
        "max-proof-len.json".into(),
        doc(head("max-proof-len"), vec![section("rows", &maxes)]),
    ));
    // op 15's digest (PQP-0051, Task 21): pool_kat ‖ merkle_kat ‖ the two pool ids ‖ the four results, as
    // selftest::pool_digest (merkle_kat since the Merkle hash plan's Task 5, PQP-0054 "The self-test")
    let results: [bool; 4] = self_res
        .try_into()
        .map_err(|_| "selftest: not one pair per pool id".to_string())?;
    let kat = pqz_ffi::selftest::pool_kat();
    let answers = merkle_kat_reference()?;
    let mkat = pqz_ffi::selftest::merkle_kat();
    if keccak(&[&answers[0], &answers[1], &answers[2], &answers[3]]) != mkat {
        return Err("selftest: merkle_kat is not keccak256 of the four reference answers".into());
    }
    let pre = pqz_ffi::selftest::pool_preimage(
        &kat,
        &mkat,
        [
            &pqz_stmt::pool::PQZH_POOL_ID_MDS,
            &pqz_stmt::pool::PQZH_POOL_ID_P2,
        ],
        results,
    );
    let res: Vec<String> = results.iter().map(|&b| u8::from(b).to_string()).collect();
    files.push((
        "selftest.json".into(),
        doc(
            head("selftest"),
            vec![
                section("sources", &self_rows),
                format!("  \"poolKat\": \"{}\"", hex(&kat)),
                format!("  \"merkleKat\": \"{}\"", hex(&mkat)),
                format!(
                    "  \"merkleAnswers\": {}",
                    obj(&[
                        ("appendMds", q(&hex(&answers[0]))),
                        ("appendP2", q(&hex(&answers[1]))),
                        ("pathMds", q(&hex(&answers[2]))),
                        ("pathP2", q(&hex(&answers[3]))),
                    ])
                ),
                format!("  \"results\": [{}]", res.join(",")),
                format!("  \"preimage\": \"{}\"", hex(&pre)),
                format!("  \"digest\": \"{}\"", hex(&keccak(&[pre.as_slice()]))),
            ],
        ),
    ));
    // negatives.json (PQP-0119 kind (a)): named byte mutations of every positive that stores its proof
    let mut nrows = Vec::new();
    for (n, fl, mname, op, st, pf) in &pos {
        for (what, edits) in mutations(*op, st, pf) {
            let (mut o, mut s2, mut p2) = (*op, st.clone(), pf.clone());
            for e in &edits {
                e.apply(&mut o, &mut s2, &mut p2);
            }
            let why = reason(o, &s2, &p2);
            if why == "ACCEPTED" {
                return Err(format!("{} {fl} {mname}: {what}: accepted", n.name()));
            }
            let mut input = vec![o];
            input.extend((s2.len() as u32).to_be_bytes());
            input.extend(&s2);
            input.extend(&p2);
            let ej: Vec<String> = edits.iter().map(Edit::json).collect();
            nrows.push(obj(&[
                ("name", q(&format!("{} {fl} {mname}: {what}", n.name()))),
                ("relation", q(n.name())),
                ("flags", q(fl)),
                ("matrix", q(mname)),
                ("op", op.to_string()),
                ("proofFile", q(&proof_file(n.name(), fl, mname))),
                ("edits", format!("[{}]", ej.join(","))),
                ("inputBytes", input.len().to_string()),
                (
                    "inputSha3",
                    q(&hex(&<Sha3_256 as sha3::Digest>::digest(&input))),
                ),
                ("expect", q("0")),
                ("reason", q(&why)),
            ]));
        }
    }
    let mut h = head("negatives");
    h.push(
        "  \"description\": \"PQP-119 kind (a): each row is the honest precompile input u8(op) || be32(len(stmt)) || stmt || proof of a positive (its statement in stmts.json, its proof in proofFile) with edits applied in order, in negative.json's vocabulary: op = the op byte; stmt_set / proof_set [offset, hex] overwrite; stmt_resize / proof_resize truncate or zero-extend; stmt_flip / proof_flip [byte, bit]. inputSha3 = SHA3-256 (FIPS 202) of the edited input. expect: every reader refuses it (0). reason: pqz-stmt's decode_pool Reject, ProofLength (outside 1..=max_proof_len), or verify (decoded, the pool verifier refuses)\"".into(),
    );
    h.push(format!(
        "  \"counts\": {{\"positives\":{},\"rows\":{}}}",
        pos.len(),
        nrows.len()
    ));
    files.push((
        "negatives.json".into(),
        doc(h, vec![section("rows", &nrows)]),
    ));
    files.push(("step1.json".into(), step1(dir, &typed)?));
    files.push((
        "forced.json".into(),
        doc(head("forced"), vec![section("rows", &forced)]),
    ));
    Ok(files)
}

// ------------------------------------------------------------------ step1.json (Task 20d, PQP-0020)

/// one row of a pqz vector file (`"form": "<form>"` up to the next row's `"form"`), as text
fn pqz_row<'a>(txt: &'a str, form: &str) -> Result<&'a str, String> {
    let k = format!("\"form\": \"{form}\",");
    let at = txt.find(&k).ok_or(format!("no {form} row"))?;
    let rest = &txt[at + k.len()..];
    // the next row starts with its `"form"` key (a nested `"base": {.., "form": ..}` is not the first key)
    let end = rest
        .match_indices("\"form\": \"")
        .find(|(i, _)| rest[..*i].trim_end().ends_with('{'))
        .map_or(rest.len(), |(i, _)| i);
    Ok(&rest[..end])
}

/// a `"key": "hex"` string of a pretty-printed row (its first occurrence after `after`)
fn pqz_str<'a>(row: &'a str, after: &str, key: &str) -> &'a str {
    let r = &row[row.find(after).unwrap()..];
    let k = format!("\"{key}\": \"");
    let at = r.find(&k).unwrap() + k.len();
    &r[at..at + r[at..].find('"').unwrap()]
}

/// a `"values": [..]` list after `after`
fn pqz_values(row: &str, after: &str) -> Vec<u64> {
    let r = &row[row.find(after).unwrap()..];
    let at = r.find("\"values\": [").unwrap() + 11;
    r[at..at + r[at..].find(']').unwrap()]
        .split(',')
        .map(|x| x.trim().parse().unwrap())
        .collect()
}

fn unhex32(h: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
}

fn unhexv(h: &str) -> Vec<u8> {
    let h = h.strip_prefix("0x").unwrap_or(h);
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// op 1's digits of `v` (16 base-16 digits, least significant first)
fn op1_digits(v: u64) -> [u8; 16] {
    std::array::from_fn(|i| ((v >> (4 * i)) & 15) as u8)
}

/// one encryption (pqzl's `pqz_enc_seed`): `u` and the `v`s
fn op1_enc(pks: &[&[u8]], values: &[u64], seed: &[u8; 32]) -> Vec<u8> {
    let pks: Vec<&[u8; pqz_stmt::PK_BYTES]> =
        pks.iter().map(|p| (*p).try_into().unwrap()).collect();
    let msgs: Vec<[u8; 16]> = values.iter().map(|&v| op1_digits(v)).collect();
    let c = pqz_ffi::pqzl::enc(&pks, &msgs, seed).expect("pqz enc");
    let mut out = c.u.to_vec();
    c.vs.iter().for_each(|v| out.extend(v));
    out
}

/// step 1 of a hidden deposit (PQP-0020) per op-1 class: the class's op-1 statement row of the set's pqz vectors (pqz_dir)
/// (statement_transfer.json's TRANSFER / TRANSFER0, proof_pqzl_split.json's TRANSFER-SPLIT) with `toUA = POOL_SINK`,
/// `chainUid` the pool chain's (0x07..07), `pk_t = pk_pool` of that chain, the outputs re-encrypted to it from the row's
/// seeds, and the `memoHash` word typed.json's fold row 0 (clientkeys: m1, the commitment, the empty delivery); PQZH op 1
/// is R_TX's statement under PQZH_ID. Statements only (no proof).
fn step1(dir: &Path, typed: &str) -> Result<String, String> {
    use pqz_stmt::{H_CHAIN_UID, H_MEMO_HASH, H_TO, PK_BYTES, V_BYTES};
    let pqz = pqz_dir(dir);
    let rd = |f: &str| fs::read(pqz.join(f)).map_err(|_| format!("MISSING pqz/{f} of {SET}"));
    let (st_b, sp_b) = (rd(STEP1_INPUTS[0])?, rd(STEP1_INPUTS[1])?);
    let (st_t, sp_t) = (
        String::from_utf8_lossy(&st_b),
        String::from_utf8_lossy(&sp_b),
    );
    let fold = typed
        .lines()
        .find(|l| l.contains("\"m1\":"))
        .ok_or("typed.json: no fold row")?;
    let (m1, folded) = (field(fold, "m1").unwrap(), field(fold, "memoHash").unwrap());
    let sink: [u8; 32] = keccak(&[b"scaas.pqz.pool.sink.v1"]);
    let key: Vec<u64> = h::expand(&sink_seed(&CHAIN), N)
        .iter()
        .map(|f| f.0)
        .collect();
    let pk_pool: Vec<u8> = key.iter().flat_map(|c| c.to_be_bytes()).collect();
    let kg = |row: &str, k: &str| -> Vec<u8> {
        let seed = unhex32(pqz_str(row, &format!("\"{k}\": {{"), "keygen"));
        pqz_ffi::pqzl::keygen(&seed)
            .expect("pqz keygen")
            .pk
            .to_vec()
    };
    let word = |st: &mut [u8], i: usize, w: &[u8; 32]| st[32 * i..32 * i + 32].copy_from_slice(w);
    // R_TX / R_TX0: header words, pk_t, and `out` re-encrypted to [pk_pool, pk_f, (pk_a)]
    let build = |form: &str| -> Result<Vec<u8>, String> {
        let row = pqz_row(&st_t, form)?;
        let aud = form == "TRANSFER";
        let mut st = unhexv(pqz_str(row, "\"stmt_bytes\"", "stmt"));
        // the fold's m1 is the base row's own memoHash word (PQP-0020; L0 review V-5)
        if hex(&st[32 * H_MEMO_HASH..32 * H_MEMO_HASH + 32]) != m1 {
            return Err(format!(
                "step1 {form}: typed.json's fold m1 is not the row's memoHash"
            ));
        }
        let (pk_f, pk_a) = (kg(row, "pk_f"), aud.then(|| kg(row, "pk_a")));
        word(&mut st, H_TO, &sink);
        word(&mut st, H_CHAIN_UID, &CHAIN);
        word(&mut st, H_MEMO_HASH, &unhex32(&folded[2..]));
        st[640 + PK_BYTES..640 + 2 * PK_BYTES].copy_from_slice(&pk_pool);
        let mut pks: Vec<&[u8]> = vec![&pk_pool, &pk_f];
        pks.extend(pk_a.as_deref());
        let out = op1_enc(
            &pks,
            &pqz_values(row, "\"out\": {"),
            &unhex32(pqz_str(row, "\"out\": {", "seed_enc")),
        );
        let pre = 640 + if aud { 4 } else { 3 } * PK_BYTES + V_BYTES;
        let n = st.len();
        st.truncate(pre);
        st.extend(out);
        if st.len() != n {
            return Err(format!("step1 {form}: length {} != {n}", st.len()));
        }
        Ok(st)
    };
    let tx = build("TRANSFER")?;
    let tx0 = build("TRANSFER0")?;
    let mut pqzh = tx.clone();
    pqzh[32..64].copy_from_slice(&pqz_stmt::PQZH_ID);
    // R_TXS: R_TX's prefix under PQZL_SPLIT_ID, the leg to [pk_pool, pk_a] from seed_leg, the sender's own Enc
    let srow = pqz_row(&sp_t, "TRANSFER-SPLIT")?;
    let base = pqz_row(&st_t, "TRANSFER")?;
    let own_seed = unhex32(pqz_str(srow, "\"own\": {", "seed_enc"));
    let mut sl = shake::Shake256::default();
    for p in [
        &b"SCAAS-PQZ-ENC-LEG-V1"[..],
        &own_seed,
        &[0; 4],
        &sink,
        &keccak(&[&pk_pool]),
    ] {
        shake::Update::update(&mut sl, p);
    }
    let mut seed_leg = [0u8; 32];
    shake::XofReader::read(
        &mut shake::ExtendableOutput::finalize_xof(sl),
        &mut seed_leg,
    );
    let (pk_f, pk_a) = (kg(base, "pk_f"), kg(base, "pk_a"));
    let leg = op1_enc(
        &[&pk_pool, &pk_a],
        &pqz_values(srow, "\"leg\": {"),
        &seed_leg,
    );
    let own = op1_enc(&[&pk_f], &pqz_values(srow, "\"own\": {"), &own_seed);
    let pre = 640 + 4 * PK_BYTES + V_BYTES;
    let (u, vs) = leg.split_at(PK_BYTES);
    let (uf, vf) = own.split_at(PK_BYTES);
    let mut txs = tx[..pre].to_vec();
    txs[32..64].copy_from_slice(&pqz_stmt::PQZL_SPLIT_ID);
    txs.extend(u);
    txs.extend(&vs[..V_BYTES]);
    txs.extend(vf);
    txs.extend(&vs[V_BYTES..]);
    txs.extend(uf);
    let mut rows = Vec::new();
    for (class, form, id, st, base) in [
        (
            "R_TX",
            "TRANSFER",
            "pqzl",
            &tx,
            "statement_transfer.json TRANSFER",
        ),
        (
            "R_TX0",
            "TRANSFER0",
            "pqzl",
            &tx0,
            "statement_transfer.json TRANSFER0",
        ),
        (
            "R_TXS",
            "TRANSFER-SPLIT",
            "pqzl_split",
            &txs,
            "proof_pqzl_split.json TRANSFER-SPLIT",
        ),
        (
            "PQZH op 1",
            "TRANSFER",
            "pqzh",
            &pqzh,
            "statement_transfer.json TRANSFER",
        ),
    ] {
        pqz_stmt::parse(1, st)
            .map_err(|e| format!("step1 {class}: the decoder refuses it: {e:?}"))?;
        let w = |i: usize| hex(&st[32 * i..32 * i + 32]);
        rows.push(obj(&[
            ("class", q(class)),
            ("form", q(form)),
            ("id", q(id)),
            ("base", q(base)),
            ("toUA", q(&w(H_TO))),
            ("chainUid", q(&w(H_CHAIN_UID))),
            (
                "pk_t",
                q("pk_pool of chainUid 0x07..07 (derive.json's sink row)"),
            ),
            (
                "fold",
                format!("{{\"typedRow\":0,\"m1\":\"{m1}\",\"memoHash\":\"{folded}\"}}"),
            ),
            ("memoHash", q(&w(H_MEMO_HASH))),
            ("stmtBytes", st.len().to_string()),
            ("stmtKeccak", q(&hex(&keccak(&[st])))),
            ("stmt", q(&hex(st))),
        ]));
    }
    let inputs = [
        ("typed.json", sha256(typed.as_bytes())),
        ("pqz/statement_transfer.json", sha256(&st_b)),
        ("pqz/proof_pqzl_split.json", sha256(&sp_b)),
    ];
    let inl: Vec<String> = inputs
        .iter()
        .map(|(f, h)| format!("\"{f}\":\"{h}\""))
        .collect();
    Ok(format!(
        "{{\n{}\n}}\n",
        [
            "  \"generator\": \"pqz-core/ffi/src/bin/pqz-pool-vectors.rs proofs (step1)\""
                .to_string(),
            "  \"status\": \"UNAUDITED; statements only\"".into(),
            format!("  \"inputs\": {{{}}}", inl.join(",")),
            format!("  \"set\": \"{SET}\""),
            section("rows", &rows),
        ]
        .join(",\n")
    ))
}

/// one named byte mutation of PQP-0119's kind (a), in negative.json's edit vocabulary
enum Edit {
    Op(u8),
    StmtSet(usize, Vec<u8>),
    StmtResize(usize),
    StmtFlip(usize, u8),
    ProofResize(usize),
    ProofFlip(usize, u8),
}

impl Edit {
    fn json(&self) -> String {
        match self {
            Edit::Op(o) => format!("{{\"op\":{o}}}"),
            Edit::StmtSet(at, b) => format!("{{\"stmt_set\":[{at},\"{}\"]}}", hex(b)),
            Edit::StmtResize(l) => format!("{{\"stmt_resize\":{l}}}"),
            Edit::StmtFlip(at, bit) => format!("{{\"stmt_flip\":[{at},{bit}]}}"),
            Edit::ProofResize(l) => format!("{{\"proof_resize\":{l}}}"),
            Edit::ProofFlip(at, bit) => format!("{{\"proof_flip\":[{at},{bit}]}}"),
        }
    }
    fn apply(&self, op: &mut u8, st: &mut Vec<u8>, pf: &mut Vec<u8>) {
        match self {
            Edit::Op(o) => *op = *o,
            Edit::StmtSet(at, b) => st[*at..at + b.len()].copy_from_slice(b),
            Edit::StmtResize(l) => st.resize(*l, 0),
            Edit::StmtFlip(at, bit) => st[*at] ^= 1 << bit,
            Edit::ProofResize(l) => pf.resize(*l, 0),
            Edit::ProofFlip(at, bit) => pf[*at] ^= 1 << bit,
        }
    }
}

/// the pool ops, in order
const POOL_OPS: [u8; 7] = [8, 9, 10, 11, 12, 14, OP_POOL_NOTE_OUT_TAX];

/// the kind (a) mutations of one positive: dispatch (PQP-0119), the pre-checks (PQP-0050) and the transcript binding
fn mutations(op: u8, st: &[u8], pf: &[u8]) -> Vec<(String, Vec<Edit>)> {
    use pqz_stmt::pool::{
        OP_POOL_NOTE_OUT_AUD2, OP_POOL_NOTE_OUT_TAX_AUD2, OP_POOL_WITHDRAW_HIDDEN_AUD2,
        PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2, PQZH_POOL_TAX_AUD2_ID_MDS,
        PQZH_POOL_TAX_AUD2_ID_P2,
    };
    use pqz_stmt::pool::{
        PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2, PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2,
    };
    let tax = [OP_POOL_NOTE_OUT_TAX, OP_POOL_NOTE_OUT_TAX_AUD2].contains(&op);
    // the six ops of one pool id in a ring; op 17's neighbour is the untaxed step B, that of an op with the second auditor its
    // twin without
    let next = match op {
        OP_POOL_NOTE_OUT_TAX | OP_POOL_NOTE_OUT_AUD2 => OP_POOL_NOTE_OUT,
        OP_POOL_WITHDRAW_HIDDEN_AUD2 => 10,
        OP_POOL_NOTE_OUT_TAX_AUD2 => OP_POOL_NOTE_OUT_TAX,
        14 => 8,
        _ => POOL_OPS[POOL_OPS.iter().position(|&o| o == op).unwrap() + 1],
    };
    let (on, of) = variants().find(|(m, _)| m.op() == next).unwrap();
    let psid: [u8; 32] = st[32..64].try_into().unwrap();
    let (plain, taxed) = (
        [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2],
        [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2],
    );
    let ids = match op {
        OP_POOL_NOTE_OUT_TAX => taxed,
        OP_POOL_NOTE_OUT_AUD2 | OP_POOL_WITHDRAW_HIDDEN_AUD2 => {
            [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2]
        }
        OP_POOL_NOTE_OUT_TAX_AUD2 => [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2],
        _ => plain,
    };
    let other = ids[usize::from(psid == ids[0])];
    // the first field word: `π`'s first lane (after the depositor word in a ragequit)
    let fw = if op == 12 { 224 } else { 192 };
    let max = pqz_ffi::pool::max_proof_len(op, st[..32].try_into().unwrap(), &psid).unwrap();
    let e = |s: &str, v: Vec<Edit>| (s.to_string(), v);
    let mut v = vec![
        e("op byte: the next pool op", vec![Edit::Op(next)]),
        e("op byte: 3", vec![Edit::Op(3)]),
        e(
            "the other matrix's pool id",
            vec![Edit::StmtSet(32, other.to_vec())],
        ),
        e(
            "PQZH_ID",
            vec![Edit::StmtSet(32, pqz_stmt::PQZH_ID.to_vec())],
        ),
        e(
            "PQZL_ID",
            vec![Edit::StmtSet(32, pqz_stmt::PQZL_ID.to_vec())],
        ),
        e(
            "the next pool op's opTag",
            vec![Edit::StmtSet(0, op_tag(on, of).to_vec())],
        ),
        e("statement length - 1", vec![Edit::StmtResize(st.len() - 1)]),
        e(
            "statement length + 32",
            vec![Edit::StmtResize(st.len() + 32)],
        ),
        e(
            "a field word = q",
            vec![Edit::StmtSet(fw, pqz_stmt::Q.to_be_bytes().to_vec())],
        ),
        e("ctx bit flipped", vec![Edit::StmtFlip(191, 0)]),
        e(
            "statement last bit flipped",
            vec![Edit::StmtFlip(st.len() - 1, 0)],
        ),
        e("proof empty", vec![Edit::ProofResize(0)]),
        e(
            "proof one byte short",
            vec![Edit::ProofResize(pf.len() - 1)],
        ),
        e("proof over max_proof_len", vec![Edit::ProofResize(max + 1)]),
        e(
            "proof over MAX_PROOF_PQZH",
            vec![Edit::ProofResize(pqz_stmt::MAX_PROOF_PQZH + 1)],
        ),
        e("proof bit flipped", vec![Edit::ProofFlip(pf.len() / 2, 0)]),
    ];
    // PQP-0052's decoder rules, one named row each where the layout carries the field (L0 review Fable V-1, Codex E-15)
    let (n, f) = pqz_stmt::pool::from_op_tag(op, st[..32].try_into().unwrap()).unwrap();
    let mut at = 0;
    let offs: Vec<(&str, usize)> = pqz_stmt::pool::layout(n, f)
        .iter()
        .map(|&(name, w)| {
            at += w;
            (name, at - w)
        })
        .collect();
    let off = |p: &dyn Fn(&str) -> bool| offs.iter().find(|x| p(x.0)).map(|x| x.1);
    v.push(e(
        "the token word's byte 0 = 1",
        vec![Edit::StmtSet(96, vec![1])],
    ));
    if let Some(o) = off(&|x| x == "idx") {
        v.push(e(
            "idx = 2^32",
            vec![Edit::StmtSet(o, (1u64 << 32).to_be_bytes().to_vec())],
        ));
    }
    if let Some(o) = off(&|x| x.starts_with("pk_") || x == "u" || x == "u_l") {
        v.push(e(
            "the first coefficient = q",
            vec![Edit::StmtSet(o, pqz_stmt::Q.to_be_bytes().to_vec())],
        ));
    }
    if let Some(o) = off(&|x| x == "salt") {
        v.push(e(
            "the salt's first word = q",
            vec![Edit::StmtSet(o, pqz_stmt::Q.to_be_bytes().to_vec())],
        ));
    }
    if tax {
        let at = |name: &str| off(&|x| x == name).expect("a word of the block");
        let word = |x: u64| [[0; 24].to_vec(), x.to_be_bytes().to_vec()].concat();
        v.push(e(
            "the untaxed pool id",
            vec![Edit::StmtSet(32, PQZH_POOL_ID_MDS.to_vec())],
        ));
        // each range of the block (PTX-0001): one word above it, or a fee word against the fee payee
        for (what, field) in [
            ("taxRateLo = 1,000,001", "taxRateLo"),
            ("taxRateHi = 1,000,001", "taxRateHi"),
            ("feeRateLo = 1,000,001", "feeRateLo"),
        ] {
            v.push(e(what, vec![Edit::StmtSet(at(field), word(1_000_001))]));
        }
        for (what, field) in [
            ("taxFloor = 2^64", "taxFloor"),
            ("taxCap = 2^64", "taxCap"),
            ("minAmt = 2^64", "minAmt"),
            ("feeFloor = 2^64", "feeFloor"),
        ] {
            v.push(e(what, vec![Edit::StmtSet(at(field) + 23, vec![1])]));
        }
        v.push(if offs.iter().all(|x| x.0 != "pk_fee") {
            e(
                "a fee payee without a fee leg",
                vec![Edit::StmtSet(at("feePayee"), vec![1])],
            )
        } else {
            e(
                "no fee payee with a fee leg",
                vec![Edit::StmtSet(at("feePayee"), vec![0; 32])],
            )
        });
        // the transcript and the public constants bind every word: one unit of each
        for (what, field) in [
            ("taxFloor + 1", "taxFloor"),
            ("minAmt + 1", "minAmt"),
            ("another payee", "payee"),
            ("another tax account", "taxAccount"),
            ("another payId", "payId"),
            ("another envHash", "envHash"),
        ] {
            v.push(e(what, vec![Edit::StmtFlip(at(field) + 31, 0)]));
        }
    }
    if n.aud2() {
        // the twin's id for this matrix, and one unit in each of the second auditor's two fields
        let twin = if tax { taxed } else { plain }[usize::from(psid == ids[1])];
        v.push(e(
            "the id of the payout without the second auditor",
            vec![Edit::StmtSet(32, twin.to_vec())],
        ));
        for (what, field) in [("another pk_c", "pk_c"), ("another v_c", "v_c")] {
            let at = off(&|x| x.starts_with(field)).expect("the second auditor's field");
            v.push(e(what, vec![Edit::StmtFlip(at + 7, 0)]));
        }
    }
    v
}

/// why the readers refuse `(op, stmt, proof)`: decode_pool's Reject (a named word without quotes: `TaxWord(taxRateLo)`, as
/// pqz-vectors writes it), ProofLength, verify; `ACCEPTED` if they do not
fn reason(op: u8, st: &[u8], pf: &[u8]) -> String {
    match pqz_stmt::pool::decode_pool(op, st) {
        Err(e) => format!("{e:?}").replace('"', ""),
        Ok(s) => match pqz_ffi::pool::max_proof_len(op, &s.header.op_tag, &s.header.psid) {
            Some(max) if (1..=max).contains(&pf.len()) => {
                if pqz_ffi::pool::verify(op, st, pf).unwrap_or(true) {
                    "ACCEPTED".into()
                } else {
                    "verify".into()
                }
            }
            _ => "ProofLength".into(),
        },
    }
}

/// a cheat row's file name: its name with every other character than `[A-Za-z0-9_]` as `-`
fn cheat_file(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// the stage's problems in `dir`, [] if none (its inputs' sha256 first: STALE_INPUT)
fn check_proofs(dir: &Path) -> Vec<String> {
    let Ok(have) = fs::read_to_string(dir.join("stmts.json")) else {
        return vec!["MISSING stmts.json".into()];
    };
    let mut bad = Vec::new();
    for f in PROOF_INPUTS {
        let want = field(&have, f).unwrap_or("");
        match fs::read(dir.join(f)) {
            Ok(b) if sha256(&b) == want => {}
            _ => bad.push(format!("STALE_INPUT {f}")),
        }
    }
    // step1.json's inputs outside this directory (the op-1 rows it starts from)
    let s1 = fs::read_to_string(dir.join("step1.json")).unwrap_or_default();
    for f in STEP1_INPUTS {
        let want = field(&s1, &format!("pqz/{f}")).unwrap_or("");
        match fs::read(pqz_dir(dir).join(f)) {
            Ok(b) if sha256(&b) == want => {}
            _ => bad.push(format!("STALE_INPUT pqz/{f}")),
        }
    }
    if !bad.is_empty() {
        return bad;
    }
    let files = match proofs(dir) {
        Ok(x) => x,
        Err(e) => return vec![e],
    };
    for (path, text) in &files {
        if fs::read_to_string(dir.join(path)).ok().as_deref() != Some(text.as_str()) {
            bad.push(format!("{path} differs"));
        }
    }
    // a proof file this stage does not write
    for sub in ["proofs", "cheats"] {
        if let Ok(rd) = fs::read_dir(dir.join(sub)) {
            for e in rd.flatten() {
                let p = format!("{sub}/{}", e.file_name().to_string_lossy());
                if !files.iter().any(|(x, _)| *x == p) {
                    bad.push(format!("{p} not written by this stage"));
                }
            }
        }
    }
    if SET != "n2304-kmax4096" && dir.join("cheat.json").exists() {
        bad.push("cheat.json at a set other than n2304-kmax4096".into());
    }
    bad
}

// ------------------------------------------------------------------ stage `entries` (pqz-pool L2 Task 9 Step 3b)
//
// The plan's controller call 5, second step: reads `<set>/entries-fixture.json` (the forge fixture's tokens, written by
// smartcontracts/evm/test/pqz/pool/PqzPoolEntriesFixture.t.sol; its fields `entries-fixture.schema.json`, checked here
// both ways), and writes `<set>/entries.json` (per fixture token an ordered script of calls, deposits first, each row
// with its named arguments, the statement and the proof) and the row files `<set>/entries/<token>-<k>.json`. Every
// statement is built from the fixture (the token's chain words, address, π, sink key, the depositor's op-1 account, the
// UAs' keys) and the script's own state (its note tree, deposit numbers, the depositor's account after each step 1);
// each proof is made under the fixed seed and verified by pqz-ffi's verify. `ctx` is the EIP-712 hashStruct of the
// entry's struct (PQP-0109), its type string read from typed.json (clientkeys' stage, whose ctx rows check this
// encoder first). UNAUDITED.

/// a parsed JSON value (the fixture's subset: no escapes, integers only; object keys in file order)
#[derive(Clone, Debug, PartialEq)]
enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(o) => o.iter().find(|(x, _)| x == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn at(&self, k: &str) -> Result<&J, String> {
        self.get(k).ok_or(format!("MISSING {k}"))
    }
    fn s(&self, k: &str) -> Result<&str, String> {
        match self.at(k)? {
            J::Str(s) => Ok(s),
            _ => Err(format!("{k}: not a string")),
        }
    }
    fn n(&self, k: &str) -> Result<u64, String> {
        match self.at(k)? {
            J::Num(s) | J::Str(s) => s.parse().map_err(|_| format!("{k}: not a u64")),
            _ => Err(format!("{k}: not a number")),
        }
    }
    fn arr(&self, k: &str) -> Result<&[J], String> {
        match self.at(k)? {
            J::Arr(a) => Ok(a),
            _ => Err(format!("{k}: not an array")),
        }
    }
    fn b(&self, k: &str) -> Result<Vec<u8>, String> {
        let s = self.s(k)?;
        let h = s.strip_prefix("0x").ok_or(format!("{k}: not 0x hex"))?;
        if h.len() % 2 != 0 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{k}: not hex"));
        }
        Ok(unhexv(h))
    }
    fn w(&self, k: &str) -> Result<[u8; 32], String> {
        self.b(k)?
            .try_into()
            .map_err(|_| format!("{k}: not 32 bytes"))
    }
}

/// JSON text: a value, at most 16 levels deep (a decode bounded by length and depth)
fn jparse(s: &str) -> Result<J, String> {
    let b = s.as_bytes();
    let mut i = 0;
    let v = jval(b, &mut i, 0)?;
    jws(b, &mut i);
    if i != b.len() {
        return Err(format!("JSON: trailing bytes at {i}"));
    }
    Ok(v)
}

fn jws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b" \n\r\t".contains(&b[*i]) {
        *i += 1;
    }
}

fn jval(b: &[u8], i: &mut usize, depth: usize) -> Result<J, String> {
    if depth > 16 {
        return Err("JSON: deeper than 16".into());
    }
    jws(b, i);
    let lit = |i: &mut usize, w: &[u8], v: J| -> Result<J, String> {
        if b[*i..].starts_with(w) {
            *i += w.len();
            Ok(v)
        } else {
            Err(format!("JSON: bad literal at {i}"))
        }
    };
    match b.get(*i).copied() {
        Some(b'{') | Some(b'[') => {
            let obj = b[*i] == b'{';
            *i += 1;
            let (mut o, mut a) = (Vec::new(), Vec::new());
            jws(b, i);
            let close = if obj { b'}' } else { b']' };
            if b.get(*i) == Some(&close) {
                *i += 1;
            } else {
                loop {
                    if obj {
                        let J::Str(k) = jval(b, i, depth + 1)? else {
                            return Err(format!("JSON: a key at {i}"));
                        };
                        jws(b, i);
                        if b.get(*i) != Some(&b':') {
                            return Err(format!("JSON: ':' at {i}"));
                        }
                        *i += 1;
                        let v = jval(b, i, depth + 1)?;
                        if o.iter().any(|(x, _)| *x == k) {
                            return Err(format!("JSON: duplicate key {k}"));
                        }
                        o.push((k, v));
                    } else {
                        a.push(jval(b, i, depth + 1)?);
                    }
                    jws(b, i);
                    match b.get(*i) {
                        Some(b',') => *i += 1,
                        Some(&c) if c == close => {
                            *i += 1;
                            break;
                        }
                        _ => return Err(format!("JSON: ',' or close at {i}")),
                    }
                }
            }
            Ok(if obj { J::Obj(o) } else { J::Arr(a) })
        }
        Some(b'"') => {
            *i += 1;
            let st = *i;
            while *i < b.len() && b[*i] != b'"' {
                if b[*i] == b'\\' {
                    return Err(format!("JSON: an escape at {i} (none in these files)"));
                }
                *i += 1;
            }
            if *i == b.len() {
                return Err("JSON: an unterminated string".into());
            }
            let s = std::str::from_utf8(&b[st..*i]).map_err(|_| "JSON: not UTF-8")?;
            *i += 1;
            Ok(J::Str(s.to_string()))
        }
        Some(b't') => lit(i, b"true", J::Bool(true)),
        Some(b'f') => lit(i, b"false", J::Bool(false)),
        Some(b'n') => lit(i, b"null", J::Null),
        Some(c) if c.is_ascii_digit() => {
            let st = *i;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            Ok(J::Num(String::from_utf8_lossy(&b[st..*i]).into()))
        }
        _ => Err(format!("JSON: a value at {i}")),
    }
}

/// `v` as JSON text (compact; the writer of the row files' args)
fn jtext(v: &J) -> String {
    match v {
        J::Null => "null".into(),
        J::Bool(x) => x.to_string(),
        J::Num(s) => s.clone(),
        J::Str(s) => q(s),
        J::Arr(a) => format!("[{}]", a.iter().map(jtext).collect::<Vec<_>>().join(",")),
        J::Obj(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, x)| format!("\"{k}\":{}", jtext(x)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

// ------------------------------------------------------------------ the fixture's schema (both ways)

fn is_hex(s: &str, bytes: Option<usize>) -> bool {
    s.strip_prefix("0x").is_some_and(|h| {
        h.len() % 2 == 0
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            && bytes.is_none_or(|n| h.len() == 2 * n)
    })
}

fn type_ok(v: &J, ty: &str) -> bool {
    let uint = |s: &str, bits: u32| s.parse::<u128>().is_ok_and(|x| x < 1u128 << bits);
    let dec = |s: &str| {
        !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
    };
    match (ty, v) {
        ("uint8", J::Num(s)) => uint(s, 8),
        ("uint16", J::Num(s)) => uint(s, 16),
        ("uint32", J::Num(s)) => uint(s, 32),
        ("uint64", J::Num(s)) => uint(s, 64),
        ("uint256", J::Str(s)) => dec(s) && s.len() <= 78,
        ("bytes32", J::Str(s)) => is_hex(s, Some(32)),
        ("address", J::Str(s)) => is_hex(s, Some(20)),
        ("bytes", J::Str(s)) => is_hex(s, None),
        ("bool", J::Bool(_)) | ("string", J::Str(_)) => true,
        ("uint64[]", J::Arr(a)) => a.iter().all(|x| type_ok(x, "uint64")),
        ("uint256[]", J::Arr(a)) => a.len() == 6 && a.iter().all(|x| type_ok(x, "uint256")),
        ("bytes[]", J::Arr(a)) => a.iter().all(|x| type_ok(x, "bytes")),
        ("Token[]" | "UA[]", J::Arr(a)) => {
            !a.is_empty() && a.iter().all(|x| matches!(x, J::Obj(_)))
        }
        // empty on a PRECOMPILE token; each object by its own section (T10-7)
        ("HolderKey[]", J::Arr(a)) => a.iter().all(|x| matches!(x, J::Obj(_))),
        ("PoolConfig" | "Account", J::Obj(_)) => true,
        _ => false,
    }
}

/// `o` holds exactly the fields of the schema's section `sec` (none missing, none unknown), each of its type
fn schema_obj(o: &J, sch: &J, sec: &str, at: &str) -> Result<(), String> {
    let rows = sch.arr(sec)?;
    let J::Obj(fields) = o else {
        return Err(format!("SCHEMA {at}: not an object"));
    };
    let names: Vec<&str> = rows.iter().map(|r| r.s("name")).collect::<Result<_, _>>()?;
    if let Some((k, _)) = fields.iter().find(|(k, _)| !names.contains(&k.as_str())) {
        return Err(format!("SCHEMA {at}.{k}: unknown field"));
    }
    for r in rows {
        let (name, ty) = (r.s("name")?, r.s("type")?);
        let v = o.get(name).ok_or(format!("SCHEMA {at}.{name}: missing"))?;
        if !type_ok(v, ty) {
            return Err(format!("SCHEMA {at}.{name}: not of type {ty}"));
        }
    }
    Ok(())
}

/// the whole fixture against the schema file
fn schema_check(fix: &J, sch: &J) -> Result<(), String> {
    schema_obj(fix, sch, "top", "top")?;
    for (i, t) in fix.arr("tokens")?.iter().enumerate() {
        let at = format!("tokens[{i}]");
        schema_obj(t, sch, "Token", &at)?;
        schema_obj(
            t.at("poolConfig")?,
            sch,
            "PoolConfig",
            &format!("{at}.poolConfig"),
        )?;
        schema_obj(
            t.at("depositor")?,
            sch,
            "Account",
            &format!("{at}.depositor"),
        )?;
        for (k, hk) in t.arr("holderKeys")?.iter().enumerate() {
            schema_obj(hk, sch, "HolderKey", &format!("{at}.holderKeys[{k}]"))?;
        }
    }
    for (i, u) in fix.arr("uas")?.iter().enumerate() {
        schema_obj(u, sch, "UA", &format!("uas[{i}]"))?;
    }
    Ok(())
}

// ------------------------------------------------------------------ EIP-712 (PQP-0109), driven by the type strings

/// a type string's structs: name -> its fields `(type, name)`
struct Types(Vec<(String, Vec<(String, String)>)>);

impl Types {
    /// every struct of typed.json's type strings
    fn of(typed: &J) -> Result<Types, String> {
        let mut t: Vec<(String, Vec<(String, String)>)> = Vec::new();
        for row in typed.arr("typehashes")? {
            let mut s = row.s("typeString")?;
            while let Some(open) = s.find('(') {
                let close = s.find(')').ok_or("typeString: no ')'")?;
                let name = s[..open].to_string();
                let fields = s[open + 1..close]
                    .split(',')
                    .filter(|f| !f.is_empty())
                    .map(|f| {
                        let (ty, n) = f.split_once(' ').ok_or("typeString: a field")?;
                        Ok((ty.to_string(), n.to_string()))
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                if !t.iter().any(|(x, _)| *x == name) {
                    t.push((name, fields));
                }
                s = &s[close + 1..];
            }
        }
        Ok(Types(t))
    }
    fn fields(&self, name: &str) -> Option<&[(String, String)]> {
        self.0
            .iter()
            .find(|(x, _)| x == name)
            .map(|(_, f)| f.as_slice())
    }
    /// the type string of `name`: its fields, then every struct it references (transitively), sorted by name
    fn type_string(&self, name: &str) -> Result<String, String> {
        let mut refs = Vec::new();
        self.refs(name, &mut refs)?;
        refs.retain(|r| r != name);
        refs.sort();
        let one = |n: &str| -> Result<String, String> {
            let f = self.fields(n).ok_or(format!("EIP-712: no struct {n}"))?;
            let list: Vec<String> = f.iter().map(|(t, x)| format!("{t} {x}")).collect();
            Ok(format!("{n}({})", list.join(",")))
        };
        let mut s = one(name)?;
        for r in refs {
            s.push_str(&one(&r)?);
        }
        Ok(s)
    }
    fn refs(&self, name: &str, out: &mut Vec<String>) -> Result<(), String> {
        if out.iter().any(|x| x == name) {
            return Ok(());
        }
        out.push(name.to_string());
        let f = self
            .fields(name)
            .ok_or(format!("EIP-712: no struct {name}"))?;
        for (t, _) in f {
            if self.fields(t).is_some() {
                self.refs(t, out)?;
            }
        }
        Ok(())
    }
    /// `hashStruct(name, v)`: `v` the struct's value as typed.json writes it (field names, numbers as JSON numbers or
    /// decimal strings, hex strings, nested objects)
    fn hash_struct(&self, name: &str, v: &J) -> Result<[u8; 32], String> {
        let th = keccak(&[self.type_string(name)?.as_bytes()]);
        let mut enc = th.to_vec();
        for (ty, f) in self
            .fields(name)
            .ok_or(format!("EIP-712: no struct {name}"))?
        {
            enc.extend(self.enc_field(ty, v.at(f).map_err(|e| format!("{name}: {e}"))?, f)?);
        }
        Ok(keccak(&[&enc]))
    }
    fn enc_field(&self, ty: &str, v: &J, f: &str) -> Result<[u8; 32], String> {
        if self.fields(ty).is_some() {
            return self.hash_struct(ty, v);
        }
        let mut w = [0u8; 32];
        let hexs = |v: &J| -> Result<Vec<u8>, String> {
            match v {
                J::Str(s) if is_hex(s, None) => Ok(unhexv(s)),
                _ => Err(format!("{f}: not hex")),
            }
        };
        match ty {
            "bytes" => return Ok(keccak(&[&hexs(v)?])),
            "string" => match v {
                J::Str(s) => return Ok(keccak(&[s.as_bytes()])),
                _ => return Err(format!("{f}: not a string")),
            },
            "bool" => w[31] = u8::from(*v == J::Bool(true)),
            "address" => {
                let b = hexs(v)?;
                if b.len() != 20 {
                    return Err(format!("{f}: not an address"));
                }
                w[12..].copy_from_slice(&b);
            }
            t if t.starts_with("bytes") => {
                let b = hexs(v)?;
                let n: usize = t[5..].parse().map_err(|_| format!("{f}: {t}"))?;
                if b.len() != n || n > 32 {
                    return Err(format!("{f}: not {t}"));
                }
                w[..n].copy_from_slice(&b);
            }
            t if t.starts_with("uint") => match v {
                J::Num(s) | J::Str(s) if !s.starts_with("0x") => {
                    let x: u128 = s.parse().map_err(|_| format!("{f}: not a number"))?;
                    w[16..].copy_from_slice(&x.to_be_bytes());
                }
                J::Str(s) => {
                    let b = hexs(&J::Str(s.clone()))?;
                    w[32 - b.len()..].copy_from_slice(&b);
                }
                _ => return Err(format!("{f}: not a number")),
            },
            _ => return Err(format!("{f}: type {ty} unsupported")),
        }
        Ok(w)
    }
}

// ------------------------------------------------------------------ the fixture tokens and the script

const ENTRY_VALID_UNTIL: u64 = 1_000_000;
/// `POOL_SINK` (PQP-0005)
fn pool_sink() -> [u8; 32] {
    keccak(&[b"scaas.pqz.pool.sink.v1"])
}
/// `POOL_DEPOSIT_TAG` (PQP-0020)
fn pool_deposit_tag() -> [u8; 32] {
    keccak(&[b"SCAAS-PQZ-POOL-DEPOSIT-V1"])
}

/// the depositor's op-1 account as the script carries it (controller Q3: read from the fixture, then moved by the
/// script's own step-1 debits): `T` at `p` (`acc` plus the pending window `[rolled, p)`), its value, the counter
struct Acct {
    ua: [u8; 32],
    kv: u64,
    counter: u64,
    p: u64,
    t: Vec<u8>,
    bal: u64,
}

/// one fixture token as the stage reads it
struct Tok {
    variant: String,
    addr: [u8; 20],
    off: bool,
    m: PoolMatrix,
    mname: &'static str,
    f: Flags,
    form: u8,
    assoc: u8,
    assoc_step: u8,
    /// the first denomination; none on a `DEFAULT` token (its public deposit refused, PQP-0024)
    denom: Option<u64>,
    pi: h::Dom,
    psid: [u8; 32],
    value_psid: [u8; 32],
    verifier_fee: u64,
    auditor: [u8; 32],
    dep: Acct,
    /// the keys an `OFFCHAIN` token reads (`holderKeys`, PqzCore._keyOf: the scoped records), `(ua, key, version)`;
    /// empty on a `PRECOMPILE` token, whose holders' keys are `Fx::uas` (T10-7)
    keys: Vec<([u8; 32], Vec<u8>, u64)>,
    /// the form of its taxed step B (PPX-0040), named by the variant's suffix; `None` a token without the taxed script
    tax: Option<PoolName>,
    epoch: u64,
}

/// the fixture's chain words and UAs
struct Fx {
    chain_id: u64,
    chain_uid: [u8; 32],
    registry: [u8; 20],
    tokens: Vec<Tok>,
    /// `(ua, PQZ key bytes, key version)`
    uas: Vec<([u8; 32], Vec<u8>, u64)>,
}

impl Fx {
    /// the key and version token `t` reads for `ua` (PqzCore._keyOf, CTR-PQZ-0037): its `holderKeys` on an `OFFCHAIN`
    /// token, else the registry key of `uas[]` (T10-7)
    fn key<'a>(&'a self, t: &'a Tok, ua: &[u8; 32]) -> Result<(&'a [u8], u64), String> {
        let table = if t.off { &t.keys } else { &self.uas };
        table
            .iter()
            .find(|(u, _, _)| u == ua)
            .map(|(_, k, v)| (k.as_slice(), *v))
            .ok_or(format!("FIXTURE {}: no key of UA {}", t.variant, hex(ua)))
    }
    /// the payout recipient: the first UA that is no token's depositor, auditor or ASP
    fn recipient(&self, fix: &J) -> Result<[u8; 32], String> {
        let mut busy: Vec<[u8; 32]> = Vec::new();
        for t in fix.arr("tokens")? {
            busy.push(t.at("depositor")?.w("ua")?);
            busy.push(t.w("auditorUA")?);
            busy.push(t.at("poolConfig")?.w("aspUA")?);
        }
        self.uas
            .iter()
            .map(|(u, _, _)| *u)
            .find(|u| !busy.contains(u))
            .ok_or("FIXTURE: no UA free to receive".into())
    }
}

fn be8s(b: &[u8]) -> Vec<u64> {
    b.chunks(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
        .collect()
}

fn from_be8s(c: &[u64]) -> Vec<u8> {
    c.iter().flat_map(|x| x.to_be_bytes()).collect()
}

/// a ± b mod q of two `u ‖ v` ciphertexts
fn ct_sum(a: &[u8], b: &[u8]) -> Vec<u8> {
    let c: Vec<u64> = be8s(a)
        .iter()
        .zip(be8s(b))
        .map(|(&x, y)| (x + y) % Q)
        .collect();
    from_be8s(&c)
}

/// the value of a `u = 0` ciphertext (a sum of TRIVIAL entries: `v_i = Δ·c_i`); any other needs the owner's key
fn trivial_value(t: &[u8]) -> Result<u64, String> {
    let c = be8s(t);
    let (u, v) = c.split_at(c.len() - 16);
    if u.iter().any(|&x| x != 0) {
        return Err(
            "NONTRIVIAL_T: the depositor's T has u != 0; its value needs the depositor's key"
                .into(),
        );
    }
    let delta = pqz_stmt::DELTA as u64;
    let mut x: u128 = 0;
    for (i, &vi) in v.iter().enumerate() {
        if vi % delta != 0 {
            return Err("NONTRIVIAL_T: a v lane is not a multiple of Δ".into());
        }
        x += u128::from(vi / delta) << (4 * i);
    }
    u64::try_from(x).map_err(|_| "NONTRIVIAL_T: the value is over 2^64".into())
}

/// the fixture: its schema, then every token's words checked against what they must be (π of its chain uid and address,
/// the sink key of its chain uid, the set's pool id of its matrix)
fn fixture_of(fix: &J) -> Result<Fx, String> {
    if fix.s("set")? != SET {
        return Err(format!("FIXTURE: set {} is not {SET}", fix.s("set")?));
    }
    let chain_uid = fix.w("chainUid")?;
    let registry: [u8; 20] = fix.b("registry")?.try_into().map_err(|_| "registry")?;
    let mut uas = Vec::new();
    for u in fix.arr("uas")? {
        uas.push((u.w("ua")?, u.b("pqzKey")?, u.n("pqzKeyVersion")?));
    }
    let sink: Vec<u8> = from_be8s(&canon(&sink_key(&chain_uid)));
    let mut tokens = Vec::new();
    for t in fix.arr("tokens")? {
        let variant = t.s("variant")?.to_string();
        let e = |m: &str| format!("FIXTURE {variant}: {m}");
        let addr: [u8; 20] = t.b("address")?.try_into().map_err(|_| e("address"))?;
        let c = t.at("poolConfig")?;
        let m = match c.n("hashMatrix")? {
            0 => PoolMatrix::Mds,
            1 => PoolMatrix::P2,
            _ => return Err(e("hashMatrix")),
        };
        let pi = h::pool_dom(&chain_uid, &addr);
        let pis = t.arr("pi")?;
        for (i, w) in pis.iter().enumerate() {
            let J::Str(s) = w else { return Err(e("pi")) };
            if s.parse::<u64>().ok() != Some(pi[i].0) {
                return Err(e("pi is not pool_dom(chainUid, address)"));
            }
        }
        if t.w("sinkPointerDataHash")? != keccak(&[&sink]) {
            return Err(e("the sink key is not sink_key(chainUid)"));
        }
        let psid = t.w("poolPsid")?;
        let want = match m {
            PoolMatrix::Mds => pqz_stmt::pool::PQZH_POOL_ID_MDS,
            PoolMatrix::P2 => pqz_stmt::pool::PQZH_POOL_ID_P2,
        };
        if psid != want {
            return Err(e("poolPsid is not the set's pool id of its matrix"));
        }
        let d = t.at("depositor")?;
        let (rolled, pc) = (d.n("rolled")?, d.n("pendingCount")?);
        let pend = d.arr("pending")?;
        if pend.len() as u64 != pc - rolled {
            return Err(e("depositor.pending is not [rolled, pendingCount)"));
        }
        let ct = pqz_stmt::CT_BYTES;
        let mut tt = d.b("acc")?;
        if tt.is_empty() {
            tt = vec![0; ct];
        }
        // each length before any decoding: a sum over zipped lanes drops what the shorter one lacks (review D-5)
        if tt.len() != ct {
            return Err(e("depositor: acc is not a ciphertext"));
        }
        for x in pend {
            let J::Str(s) = x else {
                return Err(e("pending"));
            };
            if s.len() != 2 + 2 * ct {
                return Err(e("depositor: a pending entry is not a ciphertext"));
            }
            tt = ct_sum(&tt, &unhexv(s));
        }
        let aud_mode = t.n("auditorMode")?;
        let tax = PoolName::TAX
            .into_iter()
            .find(|n| variant.ends_with(&n.name()["NOTE-OUT".len()..]));
        // an opening token's step 1 is R_TXS with its split randomness and openings: not scripted here (fail closed); a
        // taxed one's script has the public deposit alone, and its form is the fee group of its own (PPX-0012)
        let open = t.at("opening")? != &J::Bool(false);
        if open != (tax == Some(PoolName::NoteOutTaxFee2)) {
            return Err(e(
                "STEP1_OPENING_TOKEN: an opening token's step 1 (R_TXS) is not scripted",
            ));
        }
        // T10-7: an OFFCHAIN token reads its holders' scoped keys, one row per uas[] UA in order, of scope the token or
        // 0; a PRECOMPILE token none (the registry keys of uas[])
        let off = t.n("verifyMode")? == 1;
        let mut keys = Vec::new();
        for hk in t.arr("holderKeys")? {
            let sc = hk.b("scope")?;
            if sc != addr.as_slice() && sc != [0u8; 20].as_slice() {
                return Err(e("holderKeys: a scope neither the token nor 0"));
            }
            keys.push((hk.w("ua")?, hk.b("pqzKey")?, hk.n("pqzKeyVersion")?));
        }
        let want_uas: Vec<[u8; 32]> = if off {
            uas.iter().map(|(u, _, _)| *u).collect()
        } else {
            Vec::new()
        };
        if keys.iter().map(|(u, _, _)| *u).collect::<Vec<_>>() != want_uas {
            return Err(e(
                "holderKeys: not one row per uas[] UA on OFFCHAIN, none on PRECOMPILE",
            ));
        }
        let dep_ua = d.w("ua")?;
        let dep_kv = d.n("keyVersion")?;
        if let Some((_, _, v)) = keys.iter().find(|(u, _, _)| *u == dep_ua) {
            if *v != dep_kv {
                return Err(e("depositor.keyVersion is not its holderKeys version"));
            }
        }
        tokens.push(Tok {
            addr,
            off,
            m,
            mname: if m == PoolMatrix::Mds { "mds" } else { "p2" },
            f: Flags {
                a: c.n("associationMode")? != 0,
                c: c.n("ragequitMode")? == 1,
                l: c.at("auditorLink")? == &J::Bool(true),
                u: aud_mode != 0,
            },
            form: t.n("withdrawForm")? as u8,
            assoc: c.n("associationMode")? as u8,
            assoc_step: t.n("assocStep")? as u8,
            denom: match c.arr("denominations")?.first() {
                Some(J::Num(x)) => Some(x.parse().map_err(|_| e("denominations"))?),
                None => None,
                _ => return Err(e("denominations")),
            },
            pi,
            psid,
            value_psid: t.w("valuePsid")?,
            verifier_fee: t.n("verifierFee")?,
            auditor: t.w("auditorUA")?,
            keys,
            tax,
            epoch: t.n("auditorEpoch")?,
            dep: Acct {
                ua: dep_ua,
                kv: dep_kv,
                counter: d.n("sendCounter")?,
                p: pc,
                bal: trivial_value(&tt).map_err(|x| e(&x))?,
                t: tt,
            },
            variant,
        });
    }
    Ok(Fx {
        chain_id: fix.n("chainId")?,
        chain_uid,
        registry,
        tokens,
        uas,
    })
}

fn takes(t: &Tok, n: PoolName) -> bool {
    match n {
        PoolName::WithdrawHidden => t.form == 1,
        PoolName::WithdrawCommit | PoolName::NoteOut => t.form == 2,
        PoolName::Link => t.f.l,
        // op 17's rows are their own section's; ops 20 to 22 have none yet
        n if n.aud2() || n.tax_form().is_some() => false,
        _ => true,
    }
}

/// a token's spends and its named refusals
type Spends = (Vec<PoolName>, Vec<PoolName>);

/// per token: its one spend and its named refusal (owner 2026-12-14: one row per entry kind per token, the minimum the
/// forge tests, the clients and `--check` need). Within each matrix, a token takes the first spend kind of
/// [`SPEND_KINDS`] its form takes and no earlier token of the matrix took; a linked token takes a withdraw while the link
/// is not yet on a token of the matrix (its link follows); a token left with every kind taken takes its form's hidden
/// withdraw. Its refusal: the other form's hidden withdraw (`PoolWithdrawForm`). A taxed token takes part in no
/// assignment: the two-step withdraw always, so every other token's rows stay as they are without it.
fn plan(toks: &[Tok]) -> Result<Vec<Spends>, String> {
    let mut out = Vec::new();
    let mut seen: Vec<(PoolMatrix, PoolName)> = Vec::new();
    for t in toks {
        if t.tax.is_some() {
            out.push((
                vec![PoolName::WithdrawCommit],
                vec![PoolName::WithdrawHidden],
            ));
            continue;
        }
        let free =
            |n: PoolName, seen: &[(PoolMatrix, PoolName)]| takes(t, n) && !seen.contains(&(t.m, n));
        let link_free = t.f.l && !seen.contains(&(t.m, PoolName::Link));
        let n = if link_free {
            [PoolName::Withdraw, PoolName::WithdrawCommit]
                .into_iter()
                .find(|&n| free(n, &seen))
                .unwrap_or(PoolName::WithdrawCommit)
        } else {
            SPEND_KINDS
                .into_iter()
                .find(|&n| free(n, &seen))
                .unwrap_or(if t.form == 1 {
                    PoolName::WithdrawHidden
                } else {
                    PoolName::WithdrawCommit
                })
        };
        seen.push((t.m, n));
        if t.f.l {
            seen.push((t.m, PoolName::Link));
        }
        let refusal = if t.form == 1 {
            PoolName::WithdrawCommit
        } else {
            PoolName::WithdrawHidden
        };
        out.push((vec![n], vec![refusal]));
    }
    Ok(out)
}

/// the spend kinds in the order tokens take them
const SPEND_KINDS: [PoolName; 5] = [
    PoolName::WithdrawHidden,
    PoolName::RagequitHid,
    PoolName::RagequitPub,
    PoolName::Withdraw,
    PoolName::WithdrawCommit,
];

fn digest_j(d: &[u64; 8]) -> J {
    let w = |s: &[u64]| {
        let mut b = [0u8; 32];
        for (i, x) in s.iter().enumerate() {
            b[8 * i..8 * i + 8].copy_from_slice(&x.to_be_bytes());
        }
        J::Str(hex(&b))
    };
    J::Obj(vec![("w0".into(), w(&d[..4])), ("w1".into(), w(&d[4..]))])
}

fn obj_j(f: &[(&str, J)]) -> J {
    J::Obj(f.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn num_j(x: u64) -> J {
    J::Num(x.to_string())
}

fn hex_j(b: &[u8]) -> J {
    J::Str(hex(b))
}

fn empty_delivery() -> J {
    obj_j(&[
        ("kemScheme", num_j(0)),
        ("kemCt", hex_j(&[])),
        ("sealedNote", hex_j(&[])),
        ("creatorMemo", hex_j(&[])),
    ])
}

/// `keccak256(abi.encode(delivery))` of the empty delivery: the tuple's offset, its head and three empty `bytes`
fn empty_delivery_hash() -> [u8; 32] {
    let mut b = vec![0u8; 32 * 8];
    for (i, x) in [0x20u8, 0, 0x80, 0xa0, 0xc0].iter().enumerate() {
        b[32 * i + 31] = *x;
    }
    keccak(&[&b])
}

/// PQP-0020's folded `memoHash`: `keccak256(abi.encode(m1, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))))`
fn fold_memo(m1: &[u8; 32], commitment: &[u64; 8], delivery: &[u8; 32]) -> [u8; 32] {
    let c: Vec<u8> = commitment.iter().flat_map(|x| x.to_be_bytes()).collect();
    keccak(&[m1, &pool_deposit_tag(), &c, delivery])
}

/// a direct call's binding word (`PqzCore._bindMode` with binding 0, mode BUNDLE: a single transfer runs on a BUNDLE
/// token only): `PRECOMPILE` `keccak256(abi.encode(TAG_DIRECT_MODE, 1))`, `OFFCHAIN` `keccak256(abi.encode(TAG_DIRECT_MODE_VF,
/// 1, verifierFee))`
fn direct_binding(off: bool, fee: u64) -> [u8; 32] {
    let w = |x: u64| {
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&x.to_be_bytes());
        b
    };
    if off {
        keccak(&[&keccak(&[b"SCAAS-PQZ-DIRECT-MODE-VF-V1"]), &w(1), &w(fee)])
    } else {
        keccak(&[&keccak(&[b"SCAAS-PQZ-DIRECT-MODE-V1"]), &w(1)])
    }
}

/// `keccak256(abi.encode(PqzPoolLink { bytes u; bytes v; }))` of two packed parts (PQP-0029)
fn link_hash(u: &[u8], v: &[u8]) -> [u8; 32] {
    let pad = |n: usize| n.div_ceil(32) * 32;
    let word = |x: usize| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&(x as u64).to_be_bytes());
        w
    };
    let mut b = Vec::new();
    b.extend(word(0x20));
    b.extend(word(0x40));
    b.extend(word(0x40 + 32 + pad(u.len())));
    for x in [u, v] {
        b.extend(word(x.len()));
        b.extend(x);
        b.extend(vec![0u8; pad(x.len()) - x.len()]);
    }
    keccak(&[&b])
}

fn polys_of(key: &[u8]) -> Vec<Poly> {
    polys(&be8s(key).iter().map(|&c| centre(c)).collect::<Vec<_>>())
}

/// a token's depth-32 tree as the token writes it (PQP-0007; Step 3c): on a `PRECOMPILE` token by op 13, `APPEND` over
/// its frontier (the lazy rule: the returned node stored at the lowest zero bit) and `PATH` over the siblings, each call
/// answered by pqz-ffi's precompile entry (`answer`, never a second implementation of the hash) and recorded; the
/// reference `Tree` of its leaves beside it, every returned root required equal to the reference's
struct Tr {
    m: PoolMatrix,
    name: &'static str,
    leaves: Vec<D8>,
    tree: Tree,
    front: [D8; DEPTH],
    /// a leaf was set after it was appended (an exclusion): the frontier is not repaired here, no later APPEND
    set: bool,
}

impl Tr {
    fn new(m: PoolMatrix, name: &'static str) -> Tr {
        Tr {
            m,
            name,
            leaves: vec![],
            tree: Tree::new(m),
            front: [ZERO8; DEPTH],
            set: false,
        }
    }
    fn root(&self) -> D8 {
        self.tree.root()
    }
    fn path(&self, i: u32) -> [D8; DEPTH] {
        self.tree.path(i)
    }
    /// the reference only (the ASP's off-chain tree, or an `OFFCHAIN` token's)
    fn insert(&mut self, leaf: D8) -> Result<u32, String> {
        self.leaves.push(leaf);
        self.tree
            .insert(leaf)
            .map_err(|_| format!("{}: tree full", self.name))
    }
    fn call(&self, mode: &str, inp: &[u8], calls: &mut Vec<J>) -> Result<Vec<u8>, String> {
        let (rc, out) = answer(inp);
        if rc != 0 {
            return Err(format!("{} {mode}: op 13 refused (status {rc})", self.name));
        }
        calls.push(obj_j(&[
            ("tree", J::Str(self.name.into())),
            ("mode", J::Str(mode.into())),
            ("input", hex_j(inp)),
            ("status", num_j(0)),
            ("len", num_j(out.len() as u64)),
            ("output", hex_j(&out)),
        ]));
        Ok(out)
    }
    fn mx(&self) -> u8 {
        u8::from(self.m != PoolMatrix::Mds)
    }
    /// one `APPEND` at the next index
    fn append(&mut self, leaf: D8, calls: &mut Vec<J>, rec: bool) -> Result<u32, String> {
        if self.set {
            return Err(format!(
                "{}: an APPEND after an exclusion (no frontier repair here)",
                self.name
            ));
        }
        let idx = self.leaves.len() as u32;
        let inp = append_in(self.mx(), idx, &leaf, &self.front);
        self.insert(leaf)?;
        if rec {
            let out = self.call("APPEND", &inp, calls)?;
            if dec8(&out) != self.root() {
                return Err(format!(
                    "{} APPEND {idx}: the op's root is not the tree's",
                    self.name
                ));
            }
            let t = (!idx).trailing_zeros() as usize;
            if t < DEPTH {
                self.front[t] = dec8(&out[64..]);
            }
        }
        Ok(idx)
    }
    /// `PATH` of `leaf` at `i` over the stored siblings; its last node, required to be `want`
    fn path_call(
        &self,
        i: u32,
        leaf: &D8,
        want: &D8,
        calls: &mut Vec<J>,
    ) -> Result<Vec<u8>, String> {
        let out = self.call("PATH", &path_in(self.mx(), i, leaf, &self.path(i)), calls)?;
        if dec8(&out[64 * (DEPTH - 1)..]) != *want {
            return Err(format!(
                "{} PATH {i}: the op's root is not the tree's",
                self.name
            ));
        }
        Ok(out)
    }
    /// the leaf at index `i` by one `PATH` over the stored nodes (`poolAssocStep` 2's stored-node write at the deposit's
    /// number): the next index is [`Tr::path_insert`]; another fills the unwritten leaves below it with `0^8` (an
    /// unwritten node reads `z_h`) or writes an unwritten one (step 2s landing out of order; the chain script)
    fn path_put(&mut self, i: u32, leaf: D8, calls: &mut Vec<J>, rec: bool) -> Result<u32, String> {
        let at = i as usize;
        if at == self.leaves.len() {
            return self.path_insert(leaf, calls, rec);
        }
        if at < self.leaves.len() && self.leaves[at] != ZERO8 {
            return Err(format!("{}: the leaf at {i} is written", self.name));
        }
        if at > self.leaves.len() {
            self.leaves.resize(at + 1, ZERO8);
        }
        self.leaves[at] = leaf;
        self.tree = Tree::new(self.m);
        for l in &self.leaves {
            self.tree.insert(*l).map_err(|_| "tree full")?;
        }
        if rec {
            self.path_call(i, &leaf, &self.root(), calls)?;
        }
        Ok(i)
    }
    /// the next leaf inserted by one `PATH` over its stored siblings (`poolAssocStep` 2)
    fn path_insert(&mut self, leaf: D8, calls: &mut Vec<J>, rec: bool) -> Result<u32, String> {
        let i = self.insert(leaf)?;
        if rec {
            self.path_call(i, &leaf, &self.root(), calls)?;
        }
        Ok(i)
    }
    /// the exclusion of the leaf at `i` (PQP-0037): `two` (poolAssocStep 1) first `PATH` of `leaf` against the current
    /// root, then `PATH` of `0^8` (the new root); else the one `PATH` of `0^8`
    fn exclude(
        &mut self,
        i: u32,
        leaf: D8,
        two: bool,
        calls: &mut Vec<J>,
        rec: bool,
    ) -> Result<(), String> {
        if self.leaves.get(i as usize) != Some(&leaf) {
            return Err(format!("{}: no leaf at {i} to exclude", self.name));
        }
        if rec && two {
            self.path_call(i, &leaf, &self.root(), calls)?;
        }
        self.leaves[i as usize] = ZERO8;
        self.tree = Tree::new(self.m);
        for l in &self.leaves {
            self.tree.insert(*l).map_err(|_| "tree full")?;
        }
        if !two {
            return if rec {
                self.path_call(i, &ZERO8, &self.root(), calls).map(|_| ())
            } else {
                Ok(())
            };
        }
        // the frontier's repair as the token's (PqzPoolTree.excludeFrontier): at h = floor(log2(N xor i)), N the next
        // index, frontier[0] = 0^8 at 0, frontier[h] = the second PATH's node at level h from 1 to 31; a later APPEND
        // then reads it (the chain script's deposit after an exclusion)
        if rec {
            let out = self.path_call(i, &ZERO8, &self.root(), calls)?;
            let (mut h, mut x) = (0usize, (self.leaves.len() as u64) ^ u64::from(i));
            while x > 1 {
                h += 1;
                x >>= 1;
            }
            if h == 0 {
                self.front[0] = ZERO8;
            } else if h < DEPTH {
                self.front[h] = dec8(&out[64 * (h - 1)..]);
            }
        }
        Ok(())
    }
}

/// A token's chain script (owner ruling 2026-12-17, the pool L2 plan's controller call 27): the chain drivers' flows the
/// one-spend plan does not take, read from `entries --script FILE` (an object keyed by variant). Never in the committed
/// vectors: without `--script` every token takes [`plan`]'s spend and the stage's output is unchanged.
/// `spends`: the spend kinds by name (`WITHDRAW`, …), each `@public` (the public deposit's note) and / or `+relay` (the
/// paid relayer's form: `relayer`, the fee to `feeRecipient`); `public`: false for no public deposit (a `DEFAULT`
/// token); `excluded`: a ragequit kind, deposit 0's, spent after the exclusions; `depositAfterExclusion`: a public
/// deposit after each exclusion; `outOfOrder`: the first two step 2s swapped.
#[derive(Clone)]
struct Sc {
    spends: Vec<(PoolName, bool, bool)>,
    public: bool,
    excluded: Option<PoolName>,
    after_exclusion: bool,
    out_of_order: bool,
    relayer: [u8; 20],
    fee_recipient: [u8; 32],
}

impl Default for Sc {
    fn default() -> Sc {
        Sc {
            spends: vec![],
            public: true,
            excluded: None,
            after_exclusion: false,
            out_of_order: false,
            relayer: [0; 20],
            fee_recipient: [0; 32],
        }
    }
}

fn pool_name(s: &str) -> Result<PoolName, String> {
    PoolName::ALL
        .into_iter()
        .find(|n| n.name() == s)
        .ok_or(format!("--script: no spend kind {s}"))
}

/// the `--script` file: `(variant, script)` rows; unknown keys refused
fn scripts_of(j: &J) -> Result<Vec<(String, Sc)>, String> {
    let J::Obj(o) = j else {
        return Err("--script: not an object".into());
    };
    let flag = |v: &J, k: &str| -> Result<bool, String> {
        match v.get(k) {
            None => Ok(false),
            Some(J::Bool(b)) => Ok(*b),
            _ => Err(format!("--script {k}: not a bool")),
        }
    };
    let mut out = Vec::new();
    for (variant, v) in o {
        let J::Obj(f) = v else {
            return Err(format!("--script {variant}: not an object"));
        };
        const KEYS: [&str; 7] = [
            "spends",
            "public",
            "excluded",
            "depositAfterExclusion",
            "outOfOrder",
            "relayer",
            "feeRecipient",
        ];
        if let Some((k, _)) = f.iter().find(|(k, _)| !KEYS.contains(&k.as_str())) {
            return Err(format!("--script {variant}: unknown key {k}"));
        }
        let mut sc = Sc::default();
        for x in v.arr("spends").unwrap_or(&[]) {
            let J::Str(x) = x else {
                return Err(format!("--script {variant}: a spend is not a string"));
            };
            let relay = x.ends_with("+relay");
            let x = x.trim_end_matches("+relay");
            let public = x.ends_with("@public");
            sc.spends
                .push((pool_name(x.trim_end_matches("@public"))?, public, relay));
        }
        if sc.spends.iter().filter(|x| x.1).count() > 1 {
            return Err(format!("--script {variant}: more than one @public spend"));
        }
        sc.public = v.get("public").is_none() || flag(v, "public")?;
        if let Ok(x) = v.s("excluded") {
            sc.excluded = Some(pool_name(x)?);
        }
        sc.after_exclusion = flag(v, "depositAfterExclusion")?;
        sc.out_of_order = flag(v, "outOfOrder")?;
        if v.get("relayer").is_some() {
            sc.relayer = v
                .b("relayer")?
                .try_into()
                .map_err(|_| "--script relayer: not 20 bytes")?;
            sc.fee_recipient = v.w("feeRecipient")?;
        }
        if sc.spends.iter().any(|x| x.2) && sc.relayer == [0; 20] {
            return Err(format!(
                "--script {variant}: a +relay spend without a relayer"
            ));
        }
        out.push((variant.clone(), sc));
    }
    Ok(out)
}

/// one row of the script: the entry, its named arguments, the statement and proof (none for a refusal or step 1's op 1)
struct Row {
    entry: &'static str,
    relation: String,
    op: u8,
    args: J,
    stmt: Option<Vec<u8>>,
    wit: Option<pqzh_ligero::pool::rel::Wit>,
    after: Vec<(&'static str, J)>,
    /// the op 13 calls the token makes for this entry, in order (Step 3c; none on an `OFFCHAIN` token)
    calls: Vec<J>,
    /// more fields of the row file alone (the taxed step B's output and blobs)
    file: Vec<(&'static str, J)>,
}

/// every row of one token's script (deposits first), statements built, no proof yet
fn script(
    fx: &Fx,
    t: &Tok,
    spends: &[PoolName],
    refusals: &[PoolName],
    types: &Types,
    recipient: &[u8; 32],
    sc: Option<&Sc>,
) -> Result<Vec<Row>, String> {
    let sc0 = Sc::default();
    let scripted = sc.is_some();
    let sc = sc.unwrap_or(&sc0);
    let e = |m: String| format!("{}: {m}", t.variant);
    let (m, mname) = (t.m, t.mname);
    let mut cid = [0u8; 32];
    cid[24..].copy_from_slice(&fx.chain_id.to_be_bytes());
    let at0 = At::of(cid, t.addr, fx.chain_uid);
    let common = |name: &'static str, f: Vec<(&str, J)>| -> J {
        let mut v = vec![
            ("chainUid", hex_j(&fx.chain_uid)),
            ("token", hex_j(&t.addr)),
        ];
        v.extend(f);
        let _ = name;
        obj_j(&v)
    };
    let with_until = |mut j: J| {
        if let J::Obj(o) = &mut j {
            o.push(("validUntilBlock".into(), num_j(ENTRY_VALID_UNTIL)));
        }
        j
    };
    let ctx = |name: &str, v: &J| types.hash_struct(name, v).map_err(e);
    let (pk_f, _) = fx.key(t, &t.dep.ua)?;
    let (pk_rec, kv_rec) = fx.key(t, recipient)?;
    let pk_aud = if t.f.u {
        Some(fx.key(t, &t.auditor)?.0.to_vec())
    } else {
        None
    };
    let pk_pool = from_be8s(&canon(&at0.pk_pool));
    let mut rows = Vec::new();
    // the note tree and the association tree as the token writes them (op 13 on a PRECOMPILE token, recorded); under
    // NAMED_ASP the association tree is the ASP's, off chain (no call)
    let rec = !t.off;
    let mut tree = Tr::new(m, "note");
    let mut asp = Tr::new(m, "assoc");
    let mut calls: Vec<J> = Vec::new();
    let asp_leaf = |n: u64| {
        let label = h::sponge(m, h::TAG_LABEL, &t.pi, &[Fq(n)]);
        h::sponge(m, h::TAG_ASP, &t.pi, &label)
    };
    let chain1 = t.assoc == 1 && t.assoc_step == 1;
    let chain2 = t.assoc == 1 && t.assoc_step == 2;
    let mut acct = Acct {
        ua: t.dep.ua,
        kv: t.dep.kv,
        counter: t.dep.counter,
        p: t.dep.p,
        t: t.dep.t.clone(),
        bal: t.dep.bal,
    };
    // the deposits: one per spend, step 1 (op 1 to the sink) then step 2 (op 8); a chain script's: one per spend of a
    // hidden note, the excluded depositor's ragequit first, the step 2s of the first two swapped when it asks
    let hid: Vec<(PoolName, bool)> = if scripted {
        sc.excluded
            .iter()
            .map(|&n| (n, false))
            .chain(sc.spends.iter().filter(|x| !x.1).map(|x| (x.0, x.2)))
            .collect()
    } else {
        spends.iter().map(|&n| (n, false)).collect()
    };
    let mut notes = Vec::new();
    // step 2 of one deposit (the note APPEND; CHAIN_DERIVED at poolAssocStep 2 its association PATH at its number)
    macro_rules! step2 {
        ($n:expr, $dep_no:expr, $x2:expr, $cm:expr, $relay:expr) => {{
            let (n, dep_no, mut x2, cm, relay) = ($n, $dep_no, $x2, $cm, $relay);
            let leaf_ix = tree.append(cm.map(Fq), &mut calls, rec)?;
            let mut after2 = vec![];
            if chain2 {
                asp.path_put(dep_no as u32, asp_leaf(dep_no), &mut calls, rec)?;
                after2.push(("assocRoot", digest_j(&words(&asp.root()))));
            }
            let args = with_until(common(
                "PqzPoolNoteIn",
                vec![("depositNo", num_j(dep_no)), ("leaf", digest_j(&cm))],
            ));
            x2.stmt.header.ctx = ctx("PqzPoolNoteIn", &args)?;
            rows.push(Row {
                calls: std::mem::take(&mut calls),
                file: vec![],
                entry: "mtxPoolDepositComplete",
                relation: "NOTE-IN".into(),
                op: 8,
                args,
                stmt: Some(x2.bytes()),
                wit: Some(x2.wit),
                after: vec![
                    ("leafIndex", num_j(u64::from(leaf_ix))),
                    ("root", digest_j(&words(&tree.root()))),
                ]
                .into_iter()
                .chain(after2)
                .collect(),
            });
            notes.push((n, dep_no, leaf_ix, relay));
        }};
    }
    let mut pend = Vec::new();
    for (k, &(n, relay)) in hid.iter().enumerate() {
        let (v, p) = spent_note(n, t.f, m, &at0).ok_or(e("a spend without a note".into()))?;
        let dep_no = k as u64;
        // step 1: the debit's outputs to [pk_pool, pk_f, (pk_a)] from a seed per deposit
        let seed = keccak(&[
            b"SCAAS-PQZ-L2-ENTRIES-STEP1",
            &t.addr,
            &dep_no.to_be_bytes(),
        ]);
        let aud_on = t.f.u;
        let mut pks: Vec<&[u8; pqz_stmt::PK_BYTES]> = vec![
            pk_pool.as_slice().try_into().unwrap(),
            pk_f.try_into().map_err(|_| e("pk_f".into()))?,
        ];
        if let Some(a) = &pk_aud {
            pks.push(a.as_slice().try_into().map_err(|_| e("pk_a".into()))?);
        }
        // the header's public fee (`PqzCore`): no beneficiary, so the OFFCHAIN token's verifier fee alone (review F-6)
        let fee = if t.off { t.verifier_fee } else { 0 };
        let Some(rest) = acct.bal.checked_sub(v).and_then(|x| x.checked_sub(fee)) else {
            return Err(e(format!(
                "the depositor's balance {} is below the deposit {v} and the fee {fee}",
                acct.bal
            )));
        };
        let mut vals = vec![op1_digits(v), op1_digits(rest)];
        if aud_on {
            vals.push(op1_digits(v));
        }
        let enc = pqz_ffi::pqzl::enc(&pks, &vals, &seed).ok_or(e("step 1: enc".into()))?;
        // step 2's note: its value and p, the step-1 sink leg's (r, e1, e2)
        let mut at = at0.clone();
        at.n_in = dep_no as u32;
        at.note_in = NoteInAt {
            value: v,
            p,
            r: enc.r.iter().map(|&x| i64::from(x)).collect(),
            e1: enc.e1.iter().map(|&x| i64::from(x)).collect(),
            e2: enc.e2[0].iter().map(|&x| i64::from(x)).collect(),
        };
        let x2 = honest_at(PoolName::NoteIn, t.f, m, &at);
        let Body::NoteIn(b2) = &x2.stmt.body else {
            unreachable!()
        };
        if b2.u != be8s(&enc.u[..])
            || b2.v_t.to_vec() != be8s(&enc.vs[0])
            || b2.pk_pool != be8s(&pk_pool)
        {
            return Err(e(format!(
                "deposit {dep_no}: op 8's u, v_t or pk_pool is not step 1's"
            )));
        }
        let (commitment, cm) = (b2.c, b2.cm);
        // step 1's statement: op 1's (R_TX / R_TX0) with `to = POOL_SINK`, `pk_t = pk_pool` and the folded memoHash
        let form = if aud_on {
            pqz_stmt::Form::Transfer
        } else {
            pqz_stmt::Form::Transfer0
        };
        let mut hd = pqz_stmt::Debit::header(form, &t.value_psid);
        let u64w = |x: u64| {
            let mut w = [0u8; 32];
            w[24..].copy_from_slice(&x.to_be_bytes());
            w
        };
        let a20 = |a: &[u8; 20]| {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(a);
            w
        };
        let salt16: [u8; 16] = keccak(&[b"SCAAS-PQZ-L2-ENTRIES-SALT", &seed])[..16]
            .try_into()
            .unwrap();
        let mut saltw = [0u8; 32];
        saltw[16..].copy_from_slice(&salt16);
        let own_tag = [0u8; 32];
        let m1 = keccak(&[&own_tag]);
        let memo = fold_memo(&m1, &commitment, &empty_delivery_hash());
        hd[pqz_stmt::H_CHAIN_ID] = u64w(fx.chain_id);
        hd[pqz_stmt::H_TOKEN] = a20(&t.addr);
        hd[pqz_stmt::H_REGISTRY] = a20(&fx.registry);
        hd[pqz_stmt::H_FROM] = acct.ua;
        hd[pqz_stmt::H_TO] = pool_sink();
        hd[pqz_stmt::H_SEND_COUNTER] = u64w(acct.counter);
        hd[pqz_stmt::H_P] = u64w(acct.p);
        hd[pqz_stmt::H_VALID_UNTIL] = u64w(ENTRY_VALID_UNTIL);
        hd[pqz_stmt::H_FEE] = u64w(fee);
        hd[pqz_stmt::H_CHAIN_UID] = fx.chain_uid;
        hd[pqz_stmt::H_ENVELOPE] = direct_binding(t.off, t.verifier_fee);
        hd[pqz_stmt::H_SALT] = saltw;
        hd[pqz_stmt::H_MEMO_HASH] = memo;
        let st1 = pqz_stmt::Stmt::Debit(pqz_stmt::Debit {
            form,
            header: hd,
            pk_f,
            pk_t: Some(&pk_pool),
            pk_a: pk_aud.as_deref(),
            t: &acct.t,
            u: &enc.u[..],
            v_t: Some(&enc.vs[0]),
            v_f: &enc.vs[1],
            v_a: if aud_on { Some(&enc.vs[2]) } else { None },
            u_f: None,
        })
        .encode()
        .map_err(|x| e(format!("step 1: {x:?}")))?;
        pqz_stmt::parse(1, &st1)
            .map_err(|x| e(format!("step 1: the decoder refuses it: {x:?}")))?;
        let args = obj_j(&[
            (
                "t",
                obj_j(&[
                    ("p", num_j(acct.p)),
                    ("validUntilBlock", num_j(ENTRY_VALID_UNTIL)),
                    ("shieldIn", num_j(0)),
                    ("fromUA", hex_j(&acct.ua)),
                    ("keyVersion", num_j(acct.kv)),
                    ("toUA", hex_j(&pool_sink())),
                    ("beneficiaryUA", hex_j(&[0; 32])),
                    ("salt", hex_j(&salt16)),
                    ("ownTag", hex_j(&own_tag)),
                    ("u", hex_j(&enc.u[..])),
                    ("vTo", hex_j(&enc.vs[0])),
                    ("vFrom", hex_j(&enc.vs[1])),
                    ("vAuditor", hex_j(if aud_on { &enc.vs[2][..] } else { &[] })),
                    ("uFrom", hex_j(&[])),
                    ("sealedMemo", hex_j(&[])),
                ]),
            ),
            ("commitment", digest_j(&commitment)),
            ("delivery", empty_delivery()),
        ]);
        // step 1's association write (CHAIN_DERIVED, poolAssocStep 1: APPEND); NAMED_ASP's leaf in the ASP's tree
        let mut after1 = vec![];
        if chain1 {
            asp.append(asp_leaf(dep_no), &mut calls, rec)?;
            after1.push(("assocRoot", digest_j(&words(&asp.root()))));
        } else if t.assoc == 2 {
            asp.insert(asp_leaf(dep_no))?;
        }
        rows.push(Row {
            calls: std::mem::take(&mut calls),
            file: vec![],
            entry: "mtxPoolDepositHidden",
            relation: "op 1".into(),
            op: 1,
            args,
            stmt: Some(st1),
            wit: None,
            after: vec![
                ("depositNo", num_j(dep_no)),
                ("m1", hex_j(&m1)),
                ("memoHash", hex_j(&memo)),
            ]
            .into_iter()
            .chain(after1)
            .collect(),
        });
        // the account after the debit: acc = (u, v_f), rolled = p, the counter advanced
        acct.t = [&enc.u[..], &enc.vs[1][..]].concat();
        acct.bal = rest;
        acct.counter += 1;
        pend.push((n, dep_no, x2, cm, relay));
        if !sc.out_of_order {
            let (n, d, x2, cm, r) = pend.pop().unwrap();
            step2!(n, d, x2, cm, r);
        }
    }
    if sc.out_of_order {
        if pend.len() < 2 {
            return Err(e("outOfOrder: fewer than two hidden deposits".into()));
        }
        pend.swap(0, 1);
        for (n, d, x2, cm, r) in pend {
            step2!(n, d, x2, cm, r);
        }
    }
    // the public deposit (PQP-0024, no proof): the first denomination, passed 0, a fixed precommitment; the note APPEND
    // and the association write of its kind. A chain script's: none (a `DEFAULT` token), or the note one of its spends
    // takes (its precommitment and value, the token's denomination required equal), and one after each exclusion.
    macro_rules! public {
        ($no:expr, $pre:expr, $denom:expr, $batch:expr) => {{
            let (no, pre, denom, batch): (u64, D8, u64, u64) = ($no, $pre, $denom, $batch);
            let label = h::sponge(m, h::TAG_LABEL, &t.pi, &[Fq(no)]);
            let leaf_d = leaf(m, &t.pi, &label, denom, 0, &pre);
            let mut after = vec![("depositNo", num_j(no))];
            // the token's order (`PqzPoolLayer._mtxPoolDepositPublicBody`): the note, then the association write
            let ix = tree.append(leaf_d, &mut calls, rec)?;
            if chain1 {
                asp.append(asp_leaf(no), &mut calls, rec)?;
            } else if chain2 {
                asp.path_put(no as u32, asp_leaf(no), &mut calls, rec)?;
            } else if t.assoc == 2 {
                asp.insert(asp_leaf(no))?;
            }
            after.push(("leafIndex", num_j(u64::from(ix))));
            after.push(("leaf", digest_j(&words(&leaf_d))));
            after.push(("root", digest_j(&words(&tree.root()))));
            if t.assoc == 1 {
                after.push(("assocRoot", digest_j(&words(&asp.root()))));
            }
            rows.push(Row {
                calls: std::mem::take(&mut calls),
                file: vec![],
                entry: "mtxPoolDepositPublic",
                relation: "none".into(),
                op: 0,
                args: with_until(common(
                    "PqzPoolPublicDeposit",
                    vec![
                        ("depositor", hex_j(&acct.ua)),
                        ("denomination", num_j(denom)),
                        ("passed", num_j(0)),
                        ("precommitment", digest_j(&words(&pre))),
                        ("salt", hex_j(&[0; 16])),
                        ("delivery", empty_delivery()),
                        ("batch", num_j(batch)),
                        ("nonce", num_j(0)),
                    ],
                )),
                stmt: None,
                wit: None,
                after,
            });
            ix
        }};
    }
    let pub_no = notes.len() as u64;
    let mut next_no = pub_no;
    let fixed_pre = w8("entries-public-precommitment");
    let no_denom = || e("no denomination: the public deposit needs one".into());
    let pub_spend = sc.spends.iter().find(|x| x.1).copied();
    let mut pub_note = None;
    if !scripted || sc.public {
        let (denom, pre) = match pub_spend {
            Some((n, _, relay)) => {
                let (v, p) =
                    spent_note(n, t.f, m, &at0).ok_or(e("a spend without a note".into()))?;
                if t.denom != Some(v) {
                    return Err(e(format!(
                        "{}@public: the token's first denomination must be the note's value {v}",
                        n.name()
                    )));
                }
                pub_note = Some((n, relay));
                (v, p)
            }
            None => (t.denom.ok_or_else(no_denom)?, fixed_pre),
        };
        let ix = public!(pub_no, pre, denom, 0);
        next_no += 1;
        if let Some((n, relay)) = pub_note {
            notes.push((n, pub_no, ix, relay));
        }
    } else if pub_spend.is_some() || t.assoc == 1 {
        return Err(e(
            "public: none, but a spend or an exclusion needs the public deposit".into(),
        ));
    }
    // NAMED_ASP: the ASP posts its tree's root (the deposits' association leaves at their numbers)
    if t.assoc == 2 {
        rows.push(Row {
            calls: std::mem::take(&mut calls),
            file: vec![],
            entry: "mtxPoolPostAspRoot",
            relation: "none".into(),
            op: 0,
            args: with_until(common(
                "PqzPoolAspRoot",
                vec![
                    ("root", digest_j(&words(&asp.root()))),
                    ("batch", num_j(0)),
                    ("nonce", num_j(0)),
                ],
            )),
            stmt: None,
            wit: None,
            after: vec![],
        });
    }
    // the spends, step B after step A, the link after the first linked withdraw
    let zero = [0u64; 8];
    let mut linked = false;
    // the order: the spends, under CHAIN_DERIVED the exclusions, then the excluded depositor's ragequit (a chain script)
    enum It {
        Spend(PoolName, u64, u32, bool),
        Exclusions,
    }
    // the excluded depositor's note is deposit 0's (the exclusion's direct row), wherever its step 2 put it
    let late = |d: u64| sc.excluded.is_some() && d == 0;
    let mut items: Vec<It> = notes
        .iter()
        .filter(|x| !late(x.1))
        .map(|&(n, d, i, r)| It::Spend(n, d, i, r))
        .collect();
    items.push(It::Exclusions);
    items.extend(
        notes
            .iter()
            .filter(|x| late(x.1))
            .map(|&(n, d, i, r)| It::Spend(n, d, i, r)),
    );
    let (relayer_j, fee_to_j) = (hex_j(&sc.relayer), hex_j(&sc.fee_recipient));
    for it in items {
        let (n, dep_no, leaf_ix, relay) = match it {
            It::Spend(n, d, i, r) => (n, d, i, r),
            It::Exclusions => {
                // CHAIN_DERIVED: the exclusions (PQP-0037, no proof), direct of deposit 0, relayed (the GovernanceRouter's
                // mtxPqzPoolExclude) of the public deposit; poolAssocStep 1 sends the 32 siblings and makes two PATH calls (the
                // leaf against the stored root, then 0^8), 2 none and one PATH over its stored nodes
                if t.assoc == 1 {
                    for (x, (entry, n)) in [("poolExclude", 0u64), ("mtxPqzPoolExclude", pub_no)]
                        .into_iter()
                        .enumerate()
                    {
                        let sib = asp.path(n as u32);
                        let path: Vec<J> = if chain1 {
                            sib.iter().map(|d| digest_j(&words(d))).collect()
                        } else {
                            vec![]
                        };
                        asp.exclude(n as u32, asp_leaf(n), chain1, &mut calls, rec)?;
                        rows.push(Row {
                            calls: std::mem::take(&mut calls),
                            file: vec![],
                            entry,
                            relation: "none".into(),
                            op: 0,
                            args: obj_j(&[
                                ("depositNo", num_j(n)),
                                (
                                    "ref",
                                    hex_j(&keccak(&[
                                        b"SCAAS-PQZ-L2-ENTRIES-EXCLUDE",
                                        &n.to_be_bytes(),
                                    ])),
                                ),
                                ("path", J::Arr(path)),
                                ("chainUid_", hex_j(&fx.chain_uid)),
                            ]),
                            stmt: None,
                            wit: None,
                            after: vec![("assocRoot", digest_j(&words(&asp.root())))],
                        });
                        if sc.after_exclusion {
                            public!(
                                next_no,
                                fixed_pre,
                                t.denom.ok_or_else(no_denom)?,
                                1 + x as u64
                            );
                            next_no += 1;
                        }
                    }
                }
                continue;
            }
        };
        // the paid relayer's form (a chain script): `relayer` the sender, the fee to its UA
        let (rl, fr) = if relay {
            (relayer_j.clone(), fee_to_j.clone())
        } else {
            (hex_j(&[0; 20]), hex_j(recipient))
        };
        let mut at = at0.clone();
        (at.idx, at.n_dep, at.path) = (leaf_ix, dep_no as u32, tree.path(leaf_ix));
        if t.assoc != 0 {
            at.asp = (dep_no as u32, asp.path(dep_no as u32));
        }
        at.depositor = acct.ua;
        at.pk_r = polys_of(if matches!(n, PoolName::RagequitHid) {
            pk_f
        } else {
            pk_rec
        });
        if let Some(a) = &pk_aud {
            at.pk_a = polys_of(a);
        }
        let mut x = honest_at(n, t.f, m, &at);
        // PPX-0042: no public `feeB` beside a hidden fee leg, so step A pays that part as its own fee
        if t.tax.is_some_and(|k| k != PoolName::NoteOutTax) {
            if let Body::Withdraw(b) = &mut x.stmt.body {
                if let Amount::Commit { fee_b, .. } = &mut b.amount {
                    b.fee += std::mem::take(fee_b);
                }
            }
        }
        let rel = n.name().to_string();
        let (entry, name, args, after) = match &x.stmt.body {
            Body::Withdraw(b) => {
                if b.root != words(&tree.root()) {
                    return Err(e(format!("{rel}: the root is not the tree's")));
                }
                if b.asp_root.is_some_and(|r| r != words(&asp.root())) {
                    return Err(e(format!("{rel}: the association root is not the tree's")));
                }
                let (vmemo, salt) = match b.v_memo_salt {
                    Some((mm, _)) => ([mm[0], mm[1], 0, 0, 0, 0, 0, 0], SALT16.to_vec()),
                    None => (zero, vec![0u8; 16]),
                };
                let (lc, fee_l) = b.link.unwrap_or((zero, 0));
                let mut f = vec![
                    ("root", digest_j(&b.root)),
                    ("aspRoot", digest_j(&b.asp_root.unwrap_or(zero))),
                    ("nullifier", digest_j(&b.nf)),
                    ("changeLeaf", digest_j(&b.change_leaf)),
                    ("vMemo", digest_j(&vmemo)),
                    ("salt", hex_j(&salt)),
                    ("recipient", hex_j(recipient)),
                ];
                let step_a = matches!(b.amount, Amount::Commit { .. });
                match b.amount {
                    Amount::Public(w) => {
                        f.push(("amount", num_j(w)));
                        f.extend([
                            ("relayer", rl.clone()),
                            ("fee", num_j(b.fee)),
                            ("feeRecipient", fr.clone()),
                        ]);
                    }
                    Amount::Commit { cw, fee_b } => {
                        f.push(("cw", digest_j(&cw)));
                        let memo = w_memo(&fx.chain_uid, &t.addr, &b.nf, &salt, W);
                        // the wallet's recovery: the pad off, then checked against `cw`
                        let got = u64::from_be_bytes(w_memo(
                            &fx.chain_uid,
                            &t.addr,
                            &b.nf,
                            &salt,
                            u64::from_be_bytes(memo),
                        ));
                        let x = [&[Fq(got & M32), Fq(got >> 32)][..], &w8("rho_w")].concat();
                        if words(&h::sponge(m, h::TAG_CW, &t.pi, &x)) != cw {
                            return Err(e("wMemo does not recover cw's w".into()));
                        }
                        f.push(("wMemo", hex_j(&memo)));
                        f.extend([
                            ("relayer", rl.clone()),
                            ("fee", num_j(b.fee)),
                            ("feeRecipient", fr.clone()),
                        ]);
                        f.push(("feeB", num_j(fee_b)));
                    }
                }
                f.extend([
                    ("delivery", empty_delivery()),
                    ("linkCommit", digest_j(&lc)),
                    ("feeL", num_j(fee_l)),
                ]);
                let name = if step_a {
                    "PqzPoolWithdrawStepA"
                } else {
                    "PqzPoolWithdraw"
                };
                let entry = if step_a {
                    "mtxPoolWithdrawStepA"
                } else {
                    "mtxPoolWithdraw"
                };
                let ix = tree.append(b.change_leaf.map(Fq), &mut calls, rec)?;
                (
                    entry,
                    name,
                    with_until(common(name, f)),
                    vec![
                        ("changeIndex", num_j(u64::from(ix))),
                        ("root", digest_j(&words(&tree.root()))),
                    ],
                )
            }
            Body::WithdrawHidden(b) => {
                if b.root != words(&tree.root()) {
                    return Err(e(format!("{rel}: the root is not the tree's")));
                }
                let (vmemo, salt) = match b.v_memo_salt {
                    Some((mm, _)) => ([mm[0], mm[1], 0, 0, 0, 0, 0, 0], SALT16.to_vec()),
                    None => (zero, vec![0u8; 16]),
                };
                let f = vec![
                    ("root", digest_j(&b.root)),
                    ("nullifier", digest_j(&b.nf)),
                    ("changeLeaf", digest_j(&b.change_leaf)),
                    ("vMemo", digest_j(&vmemo)),
                    ("salt", hex_j(&salt)),
                    ("recipient", hex_j(recipient)),
                    ("recipientKeyVersion", num_j(kv_rec)),
                    ("relayer", rl.clone()),
                    ("fee", num_j(b.fee)),
                    ("feeRecipient", fr.clone()),
                    ("openingsHash", hex_j(&[0; 32])),
                    ("delivery", empty_delivery()),
                ];
                let ix = tree.append(b.change_leaf.map(Fq), &mut calls, rec)?;
                (
                    "mtxPoolWithdrawHidden",
                    "PqzPoolWithdrawHidden",
                    with_until(common("PqzPoolWithdrawHidden", f)),
                    vec![
                        ("changeIndex", num_j(u64::from(ix))),
                        ("root", digest_j(&words(&tree.root()))),
                    ],
                )
            }
            Body::Ragequit(b) => {
                let (payout, amount) = match b.payout {
                    Payout::Public(a) => (1, a),
                    Payout::Hidden { .. } => (2, 0),
                };
                let f = vec![
                    ("depositor", hex_j(&b.depositor)),
                    ("depositNo", num_j(dep_no)),
                    ("leafIndex", num_j(u64::from(b.idx))),
                    ("nullifier", digest_j(&b.nf)),
                    ("payout", num_j(payout)),
                    ("amount", num_j(amount)),
                    ("keyVersion", num_j(acct.kv)),
                    ("salt", hex_j(&[0; 16])),
                    ("openingsHash", hex_j(&[0; 32])),
                ];
                (
                    "mtxPoolRagequit",
                    "PqzPoolRagequit",
                    with_until(common("PqzPoolRagequit", f)),
                    vec![],
                )
            }
            _ => return Err(e(format!("{rel}: not a spend"))),
        };
        x.stmt.header.ctx = ctx(name, &args)?;
        let nf = args.at("nullifier")?.clone();
        rows.push(Row {
            calls: std::mem::take(&mut calls),
            file: vec![],
            entry,
            relation: rel.clone(),
            op: x.op,
            args,
            stmt: Some(x.bytes()),
            wit: Some(x.wit),
            after,
        });
        // step B completes step A's commitment
        if let (PoolName::WithdrawCommit, Some(k)) = (n, t.tax) {
            rows.push(tax_row(fx, t, k, &at, &rows[rows.len() - 1].args, &ctx)?);
        } else if n == PoolName::WithdrawCommit {
            let mut y = honest_at(PoolName::NoteOut, t.f, m, &at);
            let Body::NoteOut(b) = &y.stmt.body else {
                unreachable!()
            };
            let Body::Withdraw(a) = &honest_at(n, t.f, m, &at).stmt.body else {
                unreachable!()
            };
            if let Amount::Commit { cw, .. } = a.amount {
                if cw != b.cw {
                    return Err(e("step B's cw is not step A's".into()));
                }
            }
            let args = with_until(common(
                "PqzPoolWithdrawStepB",
                vec![
                    ("nullifier", nf.clone()),
                    ("recipientKeyVersion", num_j(kv_rec)),
                    ("openingsHash", hex_j(&[0; 32])),
                    ("relayer", rl.clone()),
                    ("feeRecipient", fr.clone()),
                ],
            ));
            y.stmt.header.ctx = ctx("PqzPoolWithdrawStepB", &args)?;
            rows.push(Row {
                calls: std::mem::take(&mut calls),
                file: vec![],
                entry: "mtxPoolWithdrawStepB",
                relation: "NOTE-OUT".into(),
                op: y.op,
                args,
                stmt: Some(y.bytes()),
                wit: Some(y.wit),
                after: vec![],
            });
        }
        // the link of the first linked withdraw
        if t.f.l && !linked && matches!(n, PoolName::Withdraw | PoolName::WithdrawCommit) {
            linked = true;
            let mut z = honest_at(PoolName::Link, t.f, m, &at);
            let Body::Link(b) = &z.stmt.body else {
                unreachable!()
            };
            let lh = link_hash(
                &pqz_ffi::opening::pack(&from_be8s(&b.u_l)),
                &pqz_ffi::opening::pack(&from_be8s(&b.v_l)),
            );
            let args = with_until(common(
                "PqzPoolLinkOpen",
                vec![
                    ("nullifier", nf),
                    ("linkHash", hex_j(&lh)),
                    ("relayer", rl.clone()),
                    ("feeRecipient", fr.clone()),
                ],
            ));
            z.stmt.header.ctx = ctx("PqzPoolLinkOpen", &args)?;
            rows.push(Row {
                calls: std::mem::take(&mut calls),
                file: vec![],
                entry: "mtxPoolLink",
                relation: "LINK".into(),
                op: z.op,
                args,
                stmt: Some(z.bytes()),
                wit: Some(z.wit),
                after: vec![],
            });
        }
    }
    // the named refusals: the entry the form refuses (no statement, no proof)
    for &n in refusals {
        let entry = match n {
            PoolName::WithdrawHidden => "mtxPoolWithdrawHidden",
            PoolName::WithdrawCommit => "mtxPoolWithdrawStepA",
            PoolName::NoteOut => "mtxPoolWithdrawStepB",
            _ => {
                return Err(e(format!(
                    "{}: a refusal of an op no form refuses",
                    n.name()
                )))
            }
        };
        rows.push(Row {
            calls: std::mem::take(&mut calls),
            file: vec![],
            entry,
            relation: n.name().into(),
            op: n.op(),
            args: J::Null,
            stmt: None,
            wit: None,
            after: vec![("refusal", J::Str(format!("PoolWithdrawForm({})", t.form)))],
        });
    }
    let _ = (mname, &t.psid, t.off);
    Ok(rows)
}

// ------------------------------------------------------------------ the taxed step B (PPX-0040; the pqz-tax plan, Task PC6)

/// class 1 of the fixture's taxed tokens: `T1` at 8 %, `minAmt` 10, the fee floors (1 %, 0) with a fee leg
const TAX_RATE: u64 = 80_000;
const TAX_MIN: u64 = 10;
const TAX_FEE_RATE: u64 = 10_000;

/// `N, T[, F]` of `w` under those terms: the exact split, or the fee leg taking what the rounding leaves
fn tax_split(w: u64, fee: bool) -> Option<Vec<u64>> {
    let at = |x: u64, rate: u64| (u128::from(x) * u128::from(rate) / 1_000_000) as u64;
    let all = 1_000_000 + TAX_RATE + if fee { TAX_FEE_RATE } else { 0 };
    let n = (u128::from(w) * 1_000_000 / u128::from(all)) as u64;
    if fee {
        let t = at(n, TAX_RATE);
        return Some(vec![n, t, w - n - t]);
    }
    let n = [n, n + 1].into_iter().find(|&n| n + at(n, TAX_RATE) == w)?;
    Some(vec![n, w - n])
}

/// `len` filler bytes of `label` on `t` (an opening's parts: the token checks their lengths and their hash alone)
fn filler(t: &Tok, label: &str, len: usize) -> Vec<u8> {
    let block = |i: u32| {
        let seed: &[u8] = b"SCAAS-PQZ-POOL-ENTRIES-TAX";
        keccak(&[seed, &t.addr, label.as_bytes(), &i.to_be_bytes()])
    };
    let mut b: Vec<u8> = (0..len.div_ceil(32) as u32).flat_map(block).collect();
    b.truncate(len);
    b
}

/// an opening's parts (`mlkemCt`, `x25519Eph`, `sealedSeed`); empty where the form lacks it
type Open = [Vec<u8>; 3];

/// `keccak256(abi.encode(openingPayee, openingTax, openingAuditor, openingFee, openingFeeAuditor))` (PPX-0041)
fn openings_hash(o: &[Open; 5]) -> [u8; 32] {
    let word = |x: usize| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&(x as u64).to_be_bytes());
        w
    };
    let bytes = |b: &[u8]| {
        let mut v = word(b.len()).to_vec();
        v.extend(b);
        v.resize(v.len().next_multiple_of(32), 0);
        v
    };
    let (mut head, mut tail) = (vec![], vec![]);
    for [ct, eph, seed] in o {
        head.extend(word(32 * 5 + tail.len()));
        let ct = bytes(ct);
        tail.extend(word(96));
        tail.extend(if eph.is_empty() {
            vec![0; 32]
        } else {
            eph.clone()
        });
        tail.extend(word(96 + ct.len()));
        tail.extend(ct);
        tail.extend(bytes(seed));
    }
    keccak(&[&head, &tail])
}

/// a call struct's `ctx` word by its name and named fields
type Ctx<'a> = dyn Fn(&str, &J) -> Result<[u8; 32], String> + 'a;

/// step A's obligation completed by the taxed step B of form `k`: the payee step A's recipient, no envelope and no
/// reference. After it: the entry's id, the blobs (PPX-0043) by
/// length and hash, their record (PPX-0044); the output and the blobs themselves in the row file.
fn tax_row(fx: &Fx, t: &Tok, k: PoolName, at: &At, a: &J, ctx: &Ctx) -> Result<Row, String> {
    let e = |m: &str| format!("{}: {m}", t.variant);
    let payee = a.w("recipient")?;
    let (feeleg, groups) = k.tax_form().ok_or(e("not a taxed form"))?;
    let (open, shared) = (groups == 2, feeleg && groups == 1);
    // the fixture's `carol`, the tax account its taxed tokens name: the last of `uas[]` with no other part here
    let taken = [payee, t.auditor, t.dep.ua];
    let tax_account = (fx.uas.iter().rev())
        .map(|u| u.0)
        .find(|u| !taken.contains(u))
        .ok_or(e("no UA free for the tax account"))?;
    // the depositor's own UA receives the fee: a holder with a key, and no other party of the payment
    let fee_payee = if feeleg { t.dep.ua } else { [0; 32] };
    let (pk_r, kv_r) = fx.key(t, &payee)?;
    let (pk_t, kv_t) = fx.key(t, &tax_account)?;
    let mut at = at.clone();
    (at.pk_r, at.pk_tax) = (polys_of(pk_r), polys_of(pk_t));
    let (mut kv_f, mut kv_a) = (0, 0);
    if feeleg {
        let (pk, v) = fx.key(t, &fee_payee)?;
        (at.pk_fee, kv_f) = (polys_of(pk), v);
    }
    if t.f.u {
        kv_a = fx.key(t, &t.auditor)?.1;
    }
    let pay_id = keccak(&[b"SCAAS-PQZ-POOL-ENTRIES-TAX-PAY-ID", &t.addr]);
    let block = pqz_stmt::tax::TaxBlock {
        payee,
        tax_account,
        fee_payee,
        tax_rate_lo: TAX_RATE,
        tax_floor: 0,
        tax_rate_hi: TAX_RATE,
        tax_cap: 0,
        min_amt: TAX_MIN,
        fee_rate_lo: if feeleg { TAX_FEE_RATE } else { 0 },
        fee_floor: 0,
        pay_id,
        env_hash: [0; 32],
    };
    let amounts = tax_split(W, feeleg).ok_or(e("no split of W under the class"))?;
    let mut y = TaxPay {
        name: k,
        aud: t.f.u,
        m: t.m,
        block,
        amounts,
    }
    .build(&at, Lie::None);
    let Body::NoteOutTax(b) = &y.stmt.body else {
        unreachable!()
    };
    if digest_j(&b.cw) != *a.at("cw")? {
        return Err(e("the taxed step B's cw is not step A's"));
    }
    let salt = &keccak(&[b"SCAAS-PQZ-POOL-ENTRIES-TAX-SALT", &t.addr])[..16];
    let opening = |on: bool, label: &str| -> Open {
        if on {
            [("ct", 1_568), ("eph", 32), ("seed", 48)]
                .map(|(p, n)| filler(t, &format!("{label}-{p}"), n))
        } else {
            Default::default()
        }
    };
    let opens = [
        opening(open, "payee"),
        opening(open, "tax"),
        opening(open && t.f.u, "auditor"),
        opening(open, "fee"),
        opening(open && t.f.u, "fee-auditor"),
    ];
    let args = obj_j(&[
        ("chainUid", hex_j(&fx.chain_uid)),
        ("token", hex_j(&t.addr)),
        ("nullifier", a.at("nullifier")?.clone()),
        ("salt", hex_j(salt)),
        ("taxAccount", hex_j(&tax_account)),
        ("feePayee", hex_j(&fee_payee)),
        ("payeeKeyVersion", num_j(kv_r)),
        ("taxKeyVersion", num_j(kv_t)),
        ("feeKeyVersion", num_j(kv_f)),
        ("taxClass", num_j(1)),
        ("taxRateLo", num_j(block.tax_rate_lo)),
        ("taxFloor", num_j(block.tax_floor)),
        ("taxRateHi", num_j(block.tax_rate_hi)),
        ("taxCap", num_j(block.tax_cap)),
        ("minAmt", num_j(block.min_amt)),
        ("feeRateLo", num_j(block.fee_rate_lo)),
        ("feeFloor", num_j(block.fee_floor)),
        ("payId", hex_j(&pay_id)),
        (
            "openingsHash",
            hex_j(&if open { openings_hash(&opens) } else { [0; 32] }),
        ),
        ("relayer", hex_j(&[0; 20])),
        (
            "feeRecipient",
            hex_j(&if a.n("feeB")? != 0 { payee } else { [0; 32] }),
        ),
        ("validUntilBlock", num_j(ENTRY_VALID_UNTIL)),
    ]);
    // the output in the packed wire form, and the blobs of PPX-0043 from it
    let pack = |c: &[u64]| pqz_ffi::opening::pack(&from_be8s(c));
    let (u_pay, u_fee) = (pack(&b.u[0]), b.u.get(1).map_or(vec![], |u| pack(u)));
    let legs: Vec<(Vec<u8>, Vec<u8>)> = b
        .legs
        .iter()
        .map(|l| (pack(&l.v), l.v_a.as_ref().map_or(vec![], |v| pack(v))))
        .collect();
    let who = [payee, tax_account, fee_payee];
    let leg = |j: usize| [&legs[j].0[..], &legs[j].1, &who[j]].concat();
    let stored = |r: std::ops::Range<usize>| opens[r].concat().concat();
    let nf = {
        let d = a.at("nullifier")?;
        [d.w("w0")?, d.w("w1")?].concat()
    };
    // `kv ‖ origin ‖ u8(n)` (PFS-0003, `PqzPoolWithdrawLib._tailOf`): a pool payout's origin is the nullifier and the kind 2
    let tail = |kv: &[u64]| [&from_be8s(kv)[..], &nf, &[2, kv.len() as u8]].concat();
    let mut kv = vec![kv_r, kv_t];
    let mut main = [salt, &u_pay, &leg(0), &leg(1)].concat();
    if shared {
        main.extend(leg(2));
        kv.push(kv_f);
    }
    kv.extend(t.f.u.then_some(kv_a));
    main.extend(pay_id);
    let w32 = |x: u64| (x as u32).to_be_bytes();
    main.extend(w32(block.tax_rate_lo));
    main.extend(block.tax_floor.to_be_bytes());
    main.extend(w32(block.tax_rate_hi));
    main.extend(block.tax_cap.to_be_bytes());
    main.extend(block.min_amt.to_be_bytes());
    main.extend(w32(block.fee_rate_lo));
    main.extend(block.fee_floor.to_be_bytes());
    main.extend(stored(0..3));
    main.extend([0; 32]);
    main.extend(tail(&kv));
    let mut fee_blob = vec![];
    if open {
        let mut kv = vec![kv_f];
        kv.extend(t.f.u.then_some(kv_a));
        fee_blob = [u_fee.clone(), leg(2), stored(3..5), tail(&kv)].concat();
    }
    let none = (vec![], vec![]);
    let fee_leg = legs.get(2).unwrap_or(&none);
    let mut out = vec![
        ("uPay", hex_j(&u_pay)),
        ("uFee", hex_j(&u_fee)),
        ("vNet", hex_j(&legs[0].0)),
        ("vNetAuditor", hex_j(&legs[0].1)),
        ("vTax", hex_j(&legs[1].0)),
        ("vTaxAuditor", hex_j(&legs[1].1)),
        ("vFee", hex_j(&fee_leg.0)),
        ("vFeeAuditor", hex_j(&fee_leg.1)),
    ];
    for (name, [ct, eph, seed]) in [
        "openingPayee",
        "openingTax",
        "openingAuditor",
        "openingFee",
        "openingFeeAuditor",
    ]
    .into_iter()
    .zip(&opens)
    {
        let eph = if eph.is_empty() { &vec![0; 32] } else { eph };
        out.push((
            name,
            obj_j(&[
                ("mlkemCt", hex_j(ct)),
                ("x25519Eph", hex_j(eph)),
                ("sealedSeed", hex_j(seed)),
            ]),
        ));
    }
    let entry_ref = {
        let s = b"SCAAS-PQZ-POOL-ENTRY-V1";
        let (mut off, mut len, mut text, mut tok) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
        (off[31], len[31]) = (32 * 5, s.len() as u8);
        text[..s.len()].copy_from_slice(s);
        tok[12..].copy_from_slice(&t.addr);
        keccak(&[&off, &fx.chain_uid, &tok, &nf, &len, &text])
    };
    let flag = J::Bool;
    let record = obj_j(&[
        ("part", num_j(1)),
        ("pool", flag(true)),
        ("feeShared", flag(shared)),
        ("opening", flag(open)),
        ("auditorOn", flag(t.f.u)),
        ("feeLeg", flag(feeleg)),
        ("envelope0", flag(false)),
        ("envelope1", flag(false)),
        ("sealedRef", flag(false)),
        ("taxClass", num_j(1)),
        ("auditorEpoch", num_j(if t.f.u { t.epoch } else { 0 })),
        ("auditorUA", hex_j(&if t.f.u { t.auditor } else { [0; 32] })),
    ]);
    let after = vec![
        ("payee", hex_j(&payee)),
        ("entryRef", hex_j(&entry_ref)),
        ("mainBlobLen", num_j(main.len() as u64)),
        ("mainBlobKeccak", hex_j(&keccak(&[&main]))),
        ("feeBlobLen", num_j(fee_blob.len() as u64)),
        ("feeBlobKeccak", hex_j(&keccak(&[&fee_blob]))),
        ("record", record),
    ];
    y.stmt.header.ctx = ctx("PqzPoolPayWithTax", &args)?;
    Ok(Row {
        entry: "mtxPoolPayWithTax",
        relation: k.name().into(),
        op: y.op,
        args,
        stmt: Some(y.bytes()),
        wit: Some(y.wit),
        after,
        calls: vec![],
        file: vec![
            ("out", obj_j(&out)),
            ("mainBlob", hex_j(&main)),
            ("feeBlob", hex_j(&fee_blob)),
        ],
    })
}

const ENTRY_INPUTS: [&str; 3] = [
    "entries-fixture.json",
    "../entries-fixture.schema.json",
    "typed.json",
];

/// the test viewing seed of the fixtures' `wMemo` (`fvkSeed`, PQP-0090): fixed, no wallet's
const FVK_SEED: [u8; 32] = *b"SCAAS-PQZ-POOL-TEST-FVK-SEED-V1!";

/// PQP-0028's `wMemo`: `w XOR HKDF-SHA256(ikm = fvkSeed, salt = none, "SCAAS-PQZ-POOL-WMEMO-V1" ‖ chainUid ‖ token ‖ nf
/// (8 x u64be) ‖ salt, 8)`; its own inverse
fn w_memo(chain_uid: &[u8; 32], token: &[u8; 20], nf: &[u64; 8], salt: &[u8], w: u64) -> [u8; 8] {
    let info = [
        b"SCAAS-PQZ-POOL-WMEMO-V1".as_slice(),
        chain_uid,
        token,
        &from_be8s(nf),
        salt,
    ]
    .concat();
    let mut pad = [0u8; 8];
    hkdf::Hkdf::<Sha256>::new(None, &FVK_SEED)
        .expand(&info, &mut pad)
        .expect("8 bytes");
    (w ^ u64::from_be_bytes(pad)).to_be_bytes()
}

/// the order a token's rows land in, by `k`: the script's, but a linked step A's link before its step B, which is
/// refused until the link has landed (`PoolLinkPending`, PQP-0036; review F-7)
fn order_of(rows: &[Row]) -> Vec<usize> {
    let mut o: Vec<usize> = (0..rows.len()).collect();
    for i in 1..o.len() {
        let at = |k: usize| (rows[k].entry, rows[k].stmt.is_some());
        if at(o[i]) == ("mtxPoolLink", true) && at(o[i - 1]) == ("mtxPoolWithdrawStepB", true) {
            o.swap(i - 1, i);
        }
    }
    o
}

/// the row file of token `v`'s row `k`
fn entry_file(v: &str, k: usize) -> String {
    format!("entries/{}-{k}.json", cheat_file(v))
}

/// the stage: `entries.json` and the row files; `only` (the tests' `--tokens`) restricts the rows written to those
/// variants, the assignment of variants to tokens made over the whole fixture as without it
fn entries(
    dir: &Path,
    only: Option<&[String]>,
    scr: Option<&[(String, Sc)]>,
) -> Result<Vec<(String, String)>, String> {
    let read = |f: &str| fs::read(dir.join(f)).map_err(|_| format!("MISSING {f}"));
    let mut inputs = Vec::new();
    for f in ENTRY_INPUTS {
        inputs.push(format!("\"{f}\":\"{}\"", sha256(&read(f)?)));
    }
    let text = |f: &str| -> Result<J, String> {
        jparse(&String::from_utf8(read(f)?).map_err(|_| format!("{f}: not UTF-8"))?)
            .map_err(|e| format!("{f}: {e}"))
    };
    let (fix, sch, typed) = (
        text(ENTRY_INPUTS[0])?,
        text(ENTRY_INPUTS[1])?,
        text(ENTRY_INPUTS[2])?,
    );
    schema_check(&fix, &sch)?;
    let types = Types::of(&typed)?;
    // the encoder first reproduces every ctx row of typed.json (clientkeys' stage)
    for r in typed.arr("ctx")? {
        if types.hash_struct(r.s("struct")?, r.at("value")?)? != r.w("ctx")? {
            return Err(format!(
                "EIP-712: typed.json's ctx row {} {} differs",
                r.s("relation")?,
                r.s("flags")?
            ));
        }
    }
    let fx = fixture_of(&fix)?;
    let recipient = fx.recipient(&fix)?;
    let plans = plan(&fx.tokens)?;
    if let Some(o) = only {
        if let Some(v) = o
            .iter()
            .find(|v| !fx.tokens.iter().any(|t| t.variant == **v))
        {
            return Err(format!("--tokens: no fixture token {v}"));
        }
    }
    if let Some((v, _)) = scr
        .unwrap_or(&[])
        .iter()
        .find(|(v, _)| !fx.tokens.iter().any(|t| t.variant == *v))
    {
        return Err(format!("--script: no fixture token {v}"));
    }
    let mut files = Vec::new();
    let mut toks = Vec::new();
    for (t, (spends, refusals)) in fx.tokens.iter().zip(&plans) {
        if only.is_some_and(|o| !o.contains(&t.variant)) {
            continue;
        }
        // a taxed token's script: its first denomination is the note of its two-step withdraw, deposited in public
        let tax_sc = t.tax.map(|_| Sc {
            spends: vec![(PoolName::WithdrawCommit, true, false)],
            ..Sc::default()
        });
        let sc = scr
            .and_then(|s| s.iter().find(|(v, _)| *v == t.variant).map(|x| &x.1))
            .or(tax_sc.as_ref());
        let rows = script(&fx, t, spends, refusals, &types, &recipient, sc)?;
        let names: Vec<String> = match sc {
            Some(sc) => sc
                .excluded
                .iter()
                .map(|n| q(n.name()))
                .chain(sc.spends.iter().map(|x| {
                    q(&format!(
                        "{}{}{}",
                        x.0.name(),
                        if x.1 { "@public" } else { "" },
                        if x.2 { "+relay" } else { "" }
                    ))
                }))
                .collect(),
            None => spends.iter().map(|n| q(n.name())).collect(),
        };
        let mut out = Vec::new();
        let order = order_of(&rows);
        for (k, r) in rows.into_iter().enumerate() {
            let mut f: Vec<(&str, String)> = vec![
                ("k", k.to_string()),
                ("entry", q(r.entry)),
                ("relation", q(&r.relation)),
                ("op", r.op.to_string()),
                ("args", jtext(&r.args)),
            ];
            for (name, v) in &r.after {
                f.push((name, jtext(v)));
            }
            f.push(("merkle", jtext(&J::Arr(r.calls))));
            if let Some(st) = &r.stmt {
                let file = entry_file(&t.variant, k);
                let mut body = vec![
                    format!("  \"variant\": \"{}\"", t.variant),
                    format!("  \"k\": {k}"),
                    format!("  \"stmt\": \"{}\"", hex(st)),
                ];
                f.push(("stmtLen", st.len().to_string()));
                f.push(("stmtKeccak", q(&hex(&keccak(&[st])))));
                body.extend(
                    r.file
                        .iter()
                        .map(|(k, v)| format!("  \"{k}\": {}", jtext(v))),
                );
                if let Some(w) = &r.wit {
                    let pf = pqz_ffi::pool::prove_seeded(r.op, st, w, SEED).map_err(|_| {
                        format!(
                            "{} row {k} {}: the honest prover refused",
                            t.variant, r.relation
                        )
                    })?;
                    if !pqz_ffi::pool::verify(r.op, st, &pf).unwrap_or(false) {
                        return Err(format!(
                            "{} row {k} {}: its proof does not verify",
                            t.variant, r.relation
                        ));
                    }
                    f.push(("proofLen", pf.len().to_string()));
                    f.push(("proofKeccak", q(&hex(&keccak(&[&pf])))));
                    // the plan's controller call 5: the fixed prover seed, and the statement's ctx from the call's struct
                    f.push(("zeroKnowledge", "false".into()));
                    f.push(("ctxSource", q("call")));
                    body.push("  \"zeroKnowledge\": false,\n  \"ctxSource\": \"call\"".into());
                    body.push(format!("  \"proof\": \"{}\"", hex(&pf)));
                    // PPX-0042: the verdict of a taxed step B names the pool's tax id; the untaxed id is refused
                    if t.tax.is_some() && t.off && r.op == OP_POOL_NOTE_OUT_TAX {
                        let v = |id: &[u8]| {
                            vec![
                                ("proofSystemId", hex_j(id)),
                                ("statementHash", hex_j(&keccak(&[st]))),
                                ("proofHash", hex_j(&keccak(&[&pf]))),
                            ]
                        };
                        let mut no = v(&t.psid);
                        no.push(("refusal", J::Str("PqzVerdictMismatch(2)".into())));
                        f.push(("verdict", jtext(&obj_j(&v(&st[32..64])))));
                        f.push(("refusedVerdict", jtext(&obj_j(&no))));
                    }
                } else {
                    // step 1's op-1 statement only (as step1.json): its proof is op 1's, under the depositor's key
                    f.push(("proof", "null".into()));
                }
                f.push(("rowFile", q(&file)));
                files.push((file, format!("{{\n{}\n}}\n", body.join(",\n"))));
            }
            out.push(obj(&f));
        }
        toks.push(format!(
            "    {{\"variant\":\"{}\",\"address\":\"{}\",\"verifyMode\":{},\"associationMode\":{},\"assocStep\":{},\"spends\":[{}],\"refusals\":[{}],\"order\":[{}],\"rows\":[\n      {}\n    ]}}",
            t.variant,
            hex(&t.addr),
            u8::from(t.off),
            t.assoc,
            t.assoc_step,
            names.join(","),
            refusals.iter().map(|n| q(n.name())).collect::<Vec<_>>().join(","),
            order.iter().map(usize::to_string).collect::<Vec<_>>().join(","),
            out.join(",\n      ")
        ));
    }
    let taxed = if fx.tokens.iter().any(|t| t.tax.is_some()) {
        " A token named -TAX, -TAX-FEE or -TAX-FEE2 (a taxed token, one per tag of op 17): the public deposit of its note, \
         step A, then the taxed step B of that form (class 1 at 8 %, minAmt 10, the fee floor 1 %, no envelope, no \
         reference; filler openings on an opening token), the entry's id, its blobs and their record after it, the output and \
         the blobs in the row file; on an OFFCHAIN token the verdict under the pool's tax id beside the refused one."
    } else {
        ""
    };
    let doc = format!(
        "{{\n{}\n}}\n",
        [
            "  \"generator\": \"pqz-core/ffi/src/bin/pqz-pool-vectors.rs entries (pqz-pool L2 Task 9 Step 3b)\"".to_string(),
            "  \"status\": \"UNAUDITED; fixed prover seed 32 x 0x03 under test-hooks: no proof here is zero knowledge\"".into(),
            format!("  \"inputs\": {{{}}}", inputs.join(",")),
            format!("  \"set\": \"{SET}\""),
            format!(
                "  \"comment\": \"Per fixture token an ordered script of entries on a fresh token (empty trees, deposit count 0): \
                 one hidden deposit for its one spend (step 1, the token's op-1 statement to POOL_SINK from the fixture's depositor \
                 account, direct call, BUNDLE, the folded memoHash, no proof here; step 2, NOTE-IN), one public deposit (the first \
                 denomination), the ASP root under NAMED_ASP, then the spend (step B after step A, the link after a linked \
                 withdraw), under CHAIN_DERIVED the exclusions (direct of deposit 0, relayed of the public \
                 one), then the entries the token's form refuses. order: the k of each row in the order they land (a linked \
                 step A's link before its step B). wMemo: PQP-0028's pad under a fixed test viewing seed. Each row's merkle list: the op 13 calls a PRECOMPILE \
                 token makes for it (contract spec section 10.1), in order, each answered by pqz-ffi's precompile entry \
                 (status, len, output); none on an OFFCHAIN token. One row per entry kind per token (owner 2026-12-14): the spend \
                 kinds spread over each matrix's tokens, the token's own letters. Payout recipient and fee recipient {}, relayer 0, validUntilBlock {ENTRY_VALID_UNTIL}, empty \
                 delivery. ctx is the EIP-712 hashStruct of the entry's struct (PQP-0109).{taxed}\"",
                hex(&recipient)
            ),
            format!("  \"tokens\": [\n{}\n  ]", toks.join(",\n")),
        ]
        .join(",\n")
    );
    files.push(("entries.json".into(), doc));
    Ok(files)
}

/// the stage's problems in `dir`, [] if none (its inputs' sha256 first: STALE_INPUT)
fn check_entries(dir: &Path) -> Vec<String> {
    let Ok(have) = fs::read_to_string(dir.join("entries.json")) else {
        return vec!["MISSING entries.json".into()];
    };
    let mut bad = Vec::new();
    for f in ENTRY_INPUTS {
        let want = field(&have, f).unwrap_or("");
        match fs::read(dir.join(f)) {
            Ok(b) if sha256(&b) == want => {}
            _ => bad.push(format!("STALE_INPUT {f}")),
        }
    }
    if !bad.is_empty() {
        return bad;
    }
    let files = match entries(dir, None, None) {
        Ok(x) => x,
        Err(e) => return vec![e],
    };
    for (path, text) in &files {
        if fs::read_to_string(dir.join(path)).ok().as_deref() != Some(text.as_str()) {
            bad.push(format!("{path} differs"));
        }
    }
    if let Ok(rd) = fs::read_dir(dir.join("entries")) {
        for e in rd.flatten() {
            let p = format!("entries/{}", e.file_name().to_string_lossy());
            if !files.iter().any(|(x, _)| *x == p) {
                bad.push(format!("{p} not written by this stage"));
            }
        }
    }
    bad
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let base = match args.iter().position(|a| a == "--dir") {
        Some(i) => PathBuf::from(&args[i + 1]),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors/pqz-pool"),
    };
    let dir = base.join(SET);
    match args.first().map(String::as_str) {
        Some("notes") => match notes(&dir) {
            Ok(s) => {
                fs::write(dir.join("notes.json"), s).expect("write notes.json");
                println!("pqz-pool-vectors notes: wrote {SET}/notes.json");
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("pqz-pool-vectors notes: {e}");
                ExitCode::FAILURE
            }
        },
        Some("merkle") => match merkle(&dir) {
            Ok(s) => {
                fs::write(dir.join("merkle-op.json"), s).expect("write merkle-op.json");
                println!("pqz-pool-vectors merkle: wrote {SET}/merkle-op.json");
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("pqz-pool-vectors merkle: {e}");
                ExitCode::FAILURE
            }
        },
        Some("dearest") => {
            // item 12's selection as this generator makes it (proof_rows_follow_selection compares it)
            for (m, mname) in MATRICES {
                for op in POOL_OPS {
                    let (n, f) = dearest(op, m);
                    println!("{op} {mname} {} {}", n.name(), flags_name(f));
                }
            }
            ExitCode::SUCCESS
        }
        Some("aud2") => match aud2::files() {
            Ok(files) => {
                fs::create_dir_all(dir.join("proofs-aud2")).expect("the directory");
                for (path, text) in &files {
                    fs::write(dir.join(path), text).expect("write a file of the stage");
                }
                println!(
                    "pqz-pool-vectors aud2: wrote {} files under {SET}/",
                    files.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("pqz-pool-vectors aud2: {e}");
                ExitCode::FAILURE
            }
        },
        Some("proofs") => match proofs(&dir) {
            Ok(files) => {
                fs::create_dir_all(dir.join("proofs")).expect("the proofs directory");
                if SET == "n2304-kmax4096" {
                    fs::create_dir_all(dir.join("cheats")).expect("the cheats directory");
                }
                for (path, text) in &files {
                    fs::write(dir.join(path), text).expect("write a proofs-stage file");
                }
                println!(
                    "pqz-pool-vectors proofs: wrote {} files under {SET}/",
                    files.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("pqz-pool-vectors proofs: {e}");
                ExitCode::FAILURE
            }
        },
        Some("entries") => {
            let only: Option<Vec<String>> = args
                .iter()
                .position(|a| a == "--tokens")
                .map(|i| args[i + 1].split(',').map(String::from).collect());
            let scr = match args.iter().position(|a| a == "--script") {
                Some(i) => match fs::read_to_string(&args[i + 1])
                    .map_err(|_| format!("--script: cannot read {}", args[i + 1]))
                    .and_then(|x| jparse(&x))
                    .and_then(|j| scripts_of(&j))
                {
                    Ok(x) => Some(x),
                    Err(e) => {
                        println!("pqz-pool-vectors entries: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            match entries(&dir, only.as_deref(), scr.as_deref()) {
                Ok(files) => {
                    fs::create_dir_all(dir.join("entries")).expect("the entries directory");
                    for (path, text) in &files {
                        fs::write(dir.join(path), text).expect("write an entries-stage file");
                    }
                    println!(
                        "pqz-pool-vectors entries: wrote {} files under {SET}/",
                        files.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("pqz-pool-vectors entries: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("--check") => {
            let only = args
                .get(1)
                .map(String::as_str)
                .filter(|a| !a.starts_with("--"));
            // `--check notes` and `--check merkle` check that stage alone; any other `--check` every stage
            let full = !matches!(only, Some("notes" | "merkle"));
            let (mut bad, mut done) = (vec![], vec![]);
            if only != Some("merkle") {
                bad.extend(check(&dir));
                done.push("notes.json");
            }
            if only != Some("notes") {
                bad.extend(check_merkle(&dir));
                done.push("merkle-op.json");
            }
            // stage proofs: a full --check reads every stage, so typed.json (clientkeys' stage typed) is required; `--check
            // notes` checks the notes stage alone (L0 review V-6, Fable V-4; PQP-0119, controller call 5)
            if full && !dir.join("typed.json").exists() {
                bad.push("MISSING typed.json (a full --check reads every stage; `--check notes` the notes stage)".into());
            }
            if full && bad.is_empty() {
                bad.extend(check_proofs(&dir));
                done.extend([
                    "stmts.json",
                    "proofs/",
                    "max-proof-len.json",
                    "selftest.json",
                    "forced.json",
                    "negatives.json",
                    "step1.json",
                ]);
                if SET == "n2304-kmax4096" {
                    done.extend(["cheat.json", "cheats/"]);
                }
                bad.extend(aud2::check(&dir));
                done.push("the files of stage aud2");
                // stage entries (L2 Task 9 Step 3b): from the forge fixture of this set
                bad.extend(check_entries(&dir));
                done.extend(["entries.json", "entries/"]);
            }
            if bad.is_empty() {
                println!(
                    "pqz-pool-vectors --check: {SET}: {} byte-identical, inputs current",
                    done.join(", ")
                );
                ExitCode::SUCCESS
            } else {
                println!("pqz-pool-vectors --check: {SET}: {}", bad.join(", "));
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!(
                "usage: pqz-pool-vectors notes | merkle | proofs | aud2 | entries [--tokens V,V] [--script FILE] | dearest | --check [notes | merkle] [--dir DIR]"
            );
            ExitCode::from(2)
        }
    }
}

/// The chain scripts of `entries --script` (owner ruling 2026-12-17, the pool L2 plan's controller call 27), on a copy
/// of the committed forge fixture: each test names the property and fails without it. UNAUDITED.
#[cfg(test)]
mod script_tests {
    use super::*;

    /// a temp copy of this set's stage inputs, the fixture changed by `edit`
    fn inputs(name: &str, edit: impl Fn(&mut String)) -> PathBuf {
        let src =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors/pqz-pool");
        let d = std::env::temp_dir().join(format!("ppv-script-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join(SET)).unwrap();
        fs::copy(
            src.join("entries-fixture.schema.json"),
            d.join("entries-fixture.schema.json"),
        )
        .unwrap();
        fs::copy(
            src.join(SET).join("typed.json"),
            d.join(SET).join("typed.json"),
        )
        .unwrap();
        let mut fx = fs::read_to_string(src.join(SET).join("entries-fixture.json")).unwrap();
        edit(&mut fx);
        fs::write(d.join(SET).join("entries-fixture.json"), fx).unwrap();
        d
    }

    /// the rows of `variant` under `script` (a JSON object text): `(entry, args, after)` per row
    fn rows(dir: &Path, variant: &str, script: &str) -> Result<Vec<J>, String> {
        let scr = scripts_of(&jparse(script)?)?;
        let files = entries(&dir.join(SET), Some(&[variant.to_string()]), Some(&scr))?;
        let doc = &files.iter().find(|(p, _)| p == "entries.json").unwrap().1;
        let j = jparse(doc)?;
        let t = &j.arr("tokens")?[0];
        Ok(t.arr("rows")?.to_vec())
    }

    fn at_set() -> bool {
        // the committed fixture's chain tokens are this set's (the stage's own committed rows)
        SET == "n2304-kmax4096"
    }

    #[test]
    fn script_refuses_unknown_key_and_kind() {
        assert!(scripts_of(&jparse(r#"{"v":{"spend":["WITHDRAW"]}}"#).unwrap()).is_err());
        assert!(scripts_of(&jparse(r#"{"v":{"spends":["WITHDRAWX"]}}"#).unwrap()).is_err());
        assert!(scripts_of(&jparse(r#"{"v":{"spends":["WITHDRAW+relay"]}}"#).unwrap()).is_err());
        assert!(scripts_of(&jparse(r#"{"v":{"spends":["WITHDRAW"]}}"#).unwrap()).is_ok());
    }

    #[test]
    fn script_out_of_order_step2_and_excluded_ragequit_last() {
        if !at_set() {
            return;
        }
        let d = inputs("ooo", |_| {});
        let v = "k12-precompile-p2-chain-A1C1L0U1";
        let r = rows(
            &d,
            v,
            r#"{"k12-precompile-p2-chain-A1C1L0U1":{"spends":["WITHDRAW","RAGEQUIT-PUB"],"excluded":"RAGEQUIT-PUB","outOfOrder":true,"depositAfterExclusion":true}}"#,
        )
        .unwrap();
        let e: Vec<&str> = r.iter().map(|x| x.s("entry").unwrap()).collect();
        // the step 2s: deposit 1 first, at leaf 0; deposit 0 second, at leaf 1
        let s2: Vec<(u64, u64)> = r
            .iter()
            .filter(|x| x.s("entry").unwrap() == "mtxPoolDepositComplete")
            .map(|x| {
                (
                    x.at("args").unwrap().n("depositNo").unwrap(),
                    x.n("leafIndex").unwrap(),
                )
            })
            .collect();
        assert_eq!(s2, vec![(1, 0), (0, 1), (2, 2)]);
        // a public deposit after each exclusion; deposit 0's ragequit after both
        let ex = e.iter().position(|x| *x == "poolExclude").unwrap();
        assert_eq!(e[ex + 1], "mtxPoolDepositPublic");
        assert_eq!(e[ex + 2], "mtxPqzPoolExclude");
        assert_eq!(e[ex + 3], "mtxPoolDepositPublic");
        assert_eq!(e[ex + 4], "mtxPoolRagequit");
        assert_eq!(r[ex + 4].at("args").unwrap().n("depositNo").unwrap(), 0);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn script_deposit_after_exclusion_reads_repaired_frontier() {
        if !at_set() {
            return;
        }
        // poolAssocStep 1: the deposit after an exclusion APPENDs over the repaired frontier; the stage checks op 13's
        // root against the reference tree, so a frontier left stale fails the run
        let d = inputs("front", |_| {});
        let r = rows(
            &d,
            "k12-precompile-mds-chain-A1C1L1U1",
            r#"{"k12-precompile-mds-chain-A1C1L1U1":{"spends":["WITHDRAW-COMMIT"],"excluded":"RAGEQUIT-PUB","depositAfterExclusion":true}}"#,
        )
        .unwrap();
        let n = r
            .iter()
            .filter(|x| x.s("entry").unwrap() == "mtxPoolDepositPublic")
            .count();
        assert_eq!(n, 3);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn script_public_note_needs_its_value_and_relays() {
        if !at_set() {
            return;
        }
        let v = "k4-precompile-mds-all-A0C0L0U1";
        let sc = r#"{"k4-precompile-mds-all-A0C0L0U1":{"spends":["WITHDRAW@public+relay"],"relayer":"0xabababababababababababababababababababab","feeRecipient":"0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}}"#;
        // the fixture's denomination is not the note's value: refused by name
        let d = inputs("pubno", |_| {});
        let err = rows(&d, v, sc).err().unwrap();
        assert!(
            err.contains("the token's first denomination must be the note's value"),
            "{err}"
        );
        let _ = fs::remove_dir_all(d);
        // with it: the public deposit, then the relayed public withdraw of its note
        let want = W + 12_345 + CHANGE;
        let src =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors/pqz-pool");
        let mut fx =
            jparse(&fs::read_to_string(src.join(SET).join("entries-fixture.json")).unwrap())
                .unwrap();
        if let J::Obj(o) = &mut fx {
            for (k, x) in o.iter_mut() {
                if k == "tokens" {
                    if let J::Arr(ts) = x {
                        for t in ts.iter_mut() {
                            if t.s("variant").unwrap() == v {
                                if let J::Obj(f) = t {
                                    for (k, pc) in f.iter_mut() {
                                        if k == "poolConfig" {
                                            if let J::Obj(c) = pc {
                                                for (k, dn) in c.iter_mut() {
                                                    if k == "denominations" {
                                                        *dn = J::Arr(vec![num_j(want)]);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let d = inputs("pub2", |f| *f = jtext(&fx));
        let r = rows(&d, v, sc).unwrap();
        assert_eq!(r[0].s("entry").unwrap(), "mtxPoolDepositPublic");
        assert_eq!(r[0].at("args").unwrap().n("denomination").unwrap(), want);
        assert_eq!(r[1].s("entry").unwrap(), "mtxPoolWithdraw");
        let a = r[1].at("args").unwrap();
        assert_eq!(
            a.s("relayer").unwrap(),
            "0xabababababababababababababababababababab"
        );
        assert_eq!(
            a.s("feeRecipient").unwrap(),
            &format!("0x{}", "cd".repeat(32))
        );
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn script_none_public_on_default() {
        if !at_set() {
            return;
        }
        let d = inputs("nopub", |_| {});
        let r = rows(
            &d,
            "k4-precompile-mds-all-A0C0L0U0",
            r#"{"k4-precompile-mds-all-A0C0L0U0":{"spends":["WITHDRAW-HIDDEN","RAGEQUIT-PUB","RAGEQUIT-HID"],"public":false}}"#,
        )
        .unwrap();
        assert!(!r
            .iter()
            .any(|x| x.s("entry").unwrap() == "mtxPoolDepositPublic"));
        let rq: Vec<u64> = r
            .iter()
            .filter(|x| x.s("entry").unwrap() == "mtxPoolRagequit")
            .map(|x| x.at("args").unwrap().n("payout").unwrap())
            .collect();
        assert_eq!(rq, vec![1, 2]);
        let _ = fs::remove_dir_all(d);
    }

    /// the stage's files of one variant, the fixture changed by `edit`
    fn files(
        name: &str,
        v: &str,
        edit: impl Fn(&mut String),
    ) -> Result<Vec<(String, String)>, String> {
        let d = inputs(name, edit);
        let r = entries(&d.join(SET), Some(&[v.to_string()]), None);
        let _ = fs::remove_dir_all(d);
        r
    }

    /// review D-5: an accumulator or a pending ciphertext of another length is refused before any lane is summed: one
    /// extra lane, one lane short, half a lane
    #[test]
    fn entries_refuses_misfitting_ciphertexts() {
        if !at_set() {
            return;
        }
        let v = "k4-precompile-mds-all-A0C0L0U0";
        let hexlen = 2 * pqz_stmt::CT_BYTES;
        let edit = |acc: bool, to: usize| {
            move |f: &mut String| {
                let t = f.find(&format!("\"variant\": \"{v}\"")).unwrap();
                let key = if acc { "\"acc\"" } else { "\"pending\"" };
                let a = t + f[t..].find(key).unwrap() + key.len();
                let a = a + f[a..].find("\"0x").unwrap() + 3;
                let z = a + f[a..].find('"').unwrap();
                let old = f[a..z].to_string();
                assert_eq!(old.len(), hexlen, "the committed ciphertext");
                let mut new = old;
                new.truncate(to);
                while new.len() < to {
                    new.push('0');
                }
                f.replace_range(a..z, &new);
            }
        };
        for to in [hexlen + 16, hexlen - 16, hexlen + 8] {
            let e = files("ct-pend", v, edit(false, to)).err().unwrap();
            assert!(e.contains("a pending entry is not a ciphertext"), "{e}");
            let e = files("ct-acc", v, edit(true, to)).err().unwrap();
            assert!(e.contains("acc is not a ciphertext"), "{e}");
        }
    }

    /// review F-6: an `OFFCHAIN` token's verifier fee is in step 1's header and out of the depositor's rest: the
    /// statement's `v_f` encrypts `balance - v - fee`
    #[test]
    fn entries_step1_pays_the_verifier_fee() {
        if !at_set() {
            return;
        }
        let v = "k4-offchain-mds-all-A0C0L0U0";
        let fee = 12_345u64;
        let with = |f: &mut String| {
            let t = f.find(&format!("\"variant\": \"{v}\"")).unwrap();
            let a = t + f[t..].find("\"verifierFee\": 0").unwrap();
            f.replace_range(
                a..a + "\"verifierFee\": 0".len(),
                &format!("\"verifierFee\": {fee}"),
            );
        };
        let d = inputs("fee", with);
        let fix =
            jparse(&fs::read_to_string(d.join(SET).join("entries-fixture.json")).unwrap()).unwrap();
        let fx = fixture_of(&fix).unwrap();
        let t = fx.tokens.iter().find(|t| t.variant == v).unwrap();
        assert_eq!(t.verifier_fee, fee);
        let out = entries(&d.join(SET), Some(&[v.to_string()]), None).unwrap();
        let _ = fs::remove_dir_all(d);
        let file = &out.iter().find(|(p, _)| *p == entry_file(v, 0)).unwrap().1;
        let st = unhexv(jparse(file).unwrap().s("stmt").unwrap());
        let word = |i: usize| u64::from_be_bytes(st[32 * i + 24..32 * i + 32].try_into().unwrap());
        assert_eq!(word(pqz_stmt::H_FEE), fee, "the header's public fee");
        let seed = keccak(&[b"SCAAS-PQZ-L2-ENTRIES-STEP1", &t.addr, &0u64.to_be_bytes()]);
        let (h, pk) = (pqz_stmt::HEADER_BYTES, pqz_stmt::PK_BYTES);
        let pks: [&[u8; pqz_stmt::PK_BYTES]; 2] = [
            st[h + pk..h + 2 * pk].try_into().unwrap(),
            st[h..h + pk].try_into().unwrap(),
        ];
        let mut cid = [0u8; 32];
        cid[24..].copy_from_slice(&fx.chain_id.to_be_bytes());
        let at = At::of(cid, t.addr, fx.chain_uid);
        let (note, _) = spent_note(PoolName::WithdrawCommit, t.f, t.m, &at).unwrap(); // the token's one spend
        let enc = |rest: u64| {
            pqz_ffi::pqzl::enc(&pks, &[op1_digits(note), op1_digits(rest)], &seed)
                .unwrap()
                .vs[1]
                .to_vec()
        };
        let v_f = &st[st.len() - enc(0).len()..];
        assert_eq!(v_f, enc(t.dep.bal - note - fee), "the rest pays the fee");
        assert_ne!(v_f, enc(t.dep.bal - note), "control: the rest without it");
    }

    /// review F-5, F-7, D-4: a linked step A's `wMemo` is `w` under the pad, its link lands before its step B in `order`
    /// (the row ids kept), and every proof row says it is no zero knowledge and takes `ctx` from the call
    #[test]
    fn entries_step_a_memo_order_and_provenance() {
        if !at_set() {
            return;
        }
        let v = "k12-precompile-mds-chain-A1C1L1U1";
        let out = files("linked", v, |_| {}).unwrap();
        let doc = jparse(&out.iter().find(|(p, _)| p == "entries.json").unwrap().1).unwrap();
        let t = &doc.arr("tokens").unwrap()[0];
        let rows = t.arr("rows").unwrap();
        let at = |e: &str| {
            rows.iter()
                .position(|r| r.s("entry").unwrap() == e && r.at("stmtLen").is_ok())
                .unwrap()
        };
        let (a, b, l) = (
            at("mtxPoolWithdrawStepA"),
            at("mtxPoolWithdrawStepB"),
            at("mtxPoolLink"),
        );
        assert!(a < b && b < l, "the row ids are the script's");
        let order: Vec<usize> = t
            .arr("order")
            .unwrap()
            .iter()
            .map(|x| jtext(x).parse().unwrap())
            .collect();
        let pos = |k: usize| order.iter().position(|&x| x == k).unwrap();
        assert_eq!(order.len(), rows.len());
        assert!(
            pos(a) < pos(l) && pos(l) < pos(b),
            "the link lands before step B"
        );
        let args = rows[a].at("args").unwrap();
        let wm: [u8; 8] = args.b("wMemo").unwrap().try_into().unwrap();
        assert_ne!(wm, W.to_be_bytes(), "the amount is under the pad");
        let nf = args.at("nullifier").unwrap();
        let mut w = Vec::new();
        for k in ["w0", "w1"] {
            w.extend(be8s(&nf.w(k).unwrap()));
        }
        let got = w_memo(
            &args.w("chainUid").unwrap(),
            &args.b("token").unwrap().try_into().unwrap(),
            &w.try_into().unwrap(),
            &args.b("salt").unwrap(),
            u64::from_be_bytes(wm),
        );
        assert_eq!(u64::from_be_bytes(got), W, "the viewing seed recovers w");
        for (k, r) in rows.iter().enumerate() {
            if r.at("proofLen").is_err() {
                continue;
            }
            let f = &out.iter().find(|(p, _)| *p == entry_file(v, k)).unwrap().1;
            for x in [r, &jparse(f).unwrap()] {
                assert_eq!(x.at("zeroKnowledge").unwrap(), &J::Bool(false), "row {k}");
                assert_eq!(x.s("ctxSource").unwrap(), "call", "row {k}");
            }
        }
    }
}
