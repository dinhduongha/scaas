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
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pqz_stmt::pool::{op_tag, stmt_len, Amount, Body, Flags, Payout, PoolName, OP_TAGS};
use pqz_stmt::SET;
use pqzh_ligero::fq::{Fq, Q};
use pqzh_ligero::merkle::keccak;
use pqzh_ligero::pool::fixture::{
    canon, digits_of, honest, leaf, msg, out, sink_seed, small, v16, w8, CHANGE, IDX, N_DEP, N_IN,
    SALT, SALT16, VALUE, W,
};
use pqzh_ligero::pool::hash::{self as h, empty_subtrees, PoolMatrix, Tree, D8, DEPTH};
use pqzh_ligero::ring::{centre, encrypt, polys, Poly, N};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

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

/// the honest fixture of every variant (pool::fixture::honest, the proofs stage's statements): the statement's digest
/// and amount words by the name of the entry struct's field each fills (PQP-0109), for clientkeys' `ctx` rows (Task 19,
/// controller call A); no ciphertext or key
fn fixture_rows() -> Vec<String> {
    let mut rows = Vec::new();
    for (m, mname) in MATRICES {
        for (n, f) in OP_TAGS {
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
                Body::WithdrawHidden(w) => {
                    r.push(("root", digest(&w.root)));
                    r.push(("nullifier", digest(&w.nf)));
                    r.push(("changeLeaf", digest(&w.change_leaf)));
                    memo(&mut r, &w.v_memo_salt);
                    r.push(("fee", q(&w.fee.to_string())));
                }
                Body::NoteOut(no) => r.push(("cw", digest(&no.cw))),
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
                    let be = |w: &[u64]| {
                        hex(&w.iter().flat_map(|e| e.to_be_bytes()).collect::<Vec<u8>>())
                    };
                    r.push(("linkU", q(&be(&l.u_l))));
                    r.push(("linkV", q(&be(&l.v_l))));
                }
            }
            rows.push(obj(&r));
        }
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
    let p = pqzh_ligero::Params::proven();
    let cost = |n, f| {
        let b =
            pqzh_ligero::pool::rel::build(&pqzh_ligero::pool::rel::zero_stmt(n, f, m), None, p.ell)
                .expect("a pool circuit");
        (stmt_len(n, f), b.m(), b.triples.len() + b.lin.len())
    };
    OP_TAGS
        .iter()
        .copied()
        .filter(|(n, _)| n.op() == op)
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
    for (m, mname) in MATRICES {
        let dear: Vec<(PoolName, Flags)> = [8u8, 9, 10, 11, 12, 14]
            .iter()
            .map(|&op| dearest(op, m))
            .collect();
        for (n, f) in OP_TAGS {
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
            let is_dear = dear.contains(&(n, f));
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
                    return Err(
                        "the self-test's invalid statement: not canonical, or accepted".into(),
                    );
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
const POOL_OPS: [u8; 6] = [8, 9, 10, 11, 12, 14];

/// the kind (a) mutations of one positive: dispatch (PQP-0119), the pre-checks (PQP-0050) and the transcript binding
fn mutations(op: u8, st: &[u8], pf: &[u8]) -> Vec<(String, Vec<Edit>)> {
    use pqz_stmt::pool::{PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
    let next = POOL_OPS[(POOL_OPS.iter().position(|&o| o == op).unwrap() + 1) % POOL_OPS.len()];
    let (on, of) = OP_TAGS
        .iter()
        .copied()
        .find(|(m, _)| m.op() == next)
        .unwrap();
    let psid: [u8; 32] = st[32..64].try_into().unwrap();
    let other = if psid == PQZH_POOL_ID_MDS {
        PQZH_POOL_ID_P2
    } else {
        PQZH_POOL_ID_MDS
    };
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
    v
}

/// why the readers refuse `(op, stmt, proof)`: decode_pool's Reject, ProofLength, verify; `ACCEPTED` if they do not
fn reason(op: u8, st: &[u8], pf: &[u8]) -> String {
    match pqz_stmt::pool::decode_pool(op, st) {
        Err(e) => format!("{e:?}"),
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
                for op in [8u8, 9, 10, 11, 12, 14] {
                    let (n, f) = dearest(op, m);
                    println!("{op} {mname} {} {}", n.name(), flags_name(f));
                }
            }
            ExitCode::SUCCESS
        }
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
                "usage: pqz-pool-vectors notes | merkle | proofs | dearest | --check [notes | merkle] [--dir DIR]"
            );
            ExitCode::from(2)
        }
    }
}
