// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! pqz-pool-vectors (pqz-pool L0 Task 18, PQP-119): the pool vector stages written by pqz-core, at this build's set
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
//!   pqz-pool-vectors --check [--dir DIR] every input's sha256 equal to notes.json's "inputs" (else STALE_INPUT <file>),
//!                                        then notes.json regenerated in memory, byte for byte; exit 1 on a difference
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pqz_stmt::pool::{op_tag, stmt_len, Amount, Body, Flags, Payout, PoolName, OP_TAGS};
use pqz_stmt::SET;
use pqzh_ligero::fq::{Fq, Q};
use pqzh_ligero::merkle::keccak;
use pqzh_ligero::pool::fixture::{
    canon, digits_of, honest, leaf, msg, out, small, v16, w8, CHANGE, IDX, N_DEP, N_IN, SALT,
    VALUE, W,
};
use pqzh_ligero::pool::hash::{self as h, PoolMatrix, Tree, D8};
use pqzh_ligero::ring::{centre, encrypt, polys, N};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;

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

/// the sink key's public seed (PQP-5): keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid, keccak256(set name)))
fn sink_seed(chain: &[u8; 32]) -> [u8; 32] {
    let s = b"SCAAS-PQZ-POOL-SINK-V1";
    let mut head = [0u8; 32];
    head[31] = 0x60;
    let mut len = [0u8; 32];
    len[24..].copy_from_slice(&(s.len() as u64).to_be_bytes());
    let mut data = [0u8; 32];
    data[..s.len()].copy_from_slice(s);
    keccak(&[&head, chain, &keccak(&[SET.as_bytes()]), &len, &data])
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
    // the key chain (PQP-11): two addresses of one key set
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

/// a digest as `PqzPoolDigest` (PQP-8): `w0 = e0 << 192 | … | e3`, `w1` the same for `e4 … e7`, 0x 32-byte words
fn digest(x: &[u64; 8]) -> String {
    let w = |h: &[u64]| hex(&h.iter().flat_map(|e| e.to_be_bytes()).collect::<Vec<u8>>());
    format!("{{\"w0\":\"{}\",\"w1\":\"{}\"}}", w(&x[..4]), w(&x[4..]))
}

/// `vMemo`'s digest: lanes 0 and 1 the memo, lanes 2-7 zero (PQP-26, Fable re-review R-7)
fn memo_digest(m: &[u64; 2]) -> String {
    digest(&[m[0], m[1], 0, 0, 0, 0, 0, 0])
}

/// the struct's `bytes16 salt` whose two statement words are `SALT` (PQP-8: `be64(salt[0:8]) mod q`, `be64(salt[8:16])
/// mod q`; each word of `SALT` below `q`)
fn salt16() -> String {
    hex(&[SALT[0].to_be_bytes(), SALT[1].to_be_bytes()].concat())
}

/// the honest fixture of every variant (pool::fixture::honest, the proofs stage's statements): the statement's digest
/// and amount words by the name of the entry struct's field each fills (PQP-109), for clientkeys' `ctx` rows (Task 19,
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
                }
            }
            rows.push(obj(&r));
        }
    }
    rows
}

/// notes.json's text (inputs from `dir`)
fn notes(dir: &Path) -> Result<String, String> {
    let read = |f: &str| fs::read(dir.join(f)).map_err(|_| format!("MISSING {f}"));
    let mut inputs = Vec::new();
    for f in INPUTS {
        inputs.push(format!("\"{f}\":\"{}\"", sha256(&read(f)?)));
    }
    let derive = String::from_utf8(read("derive.json")?).map_err(|_| "derive.json: not UTF-8")?;
    // the chain's pk_pool (PQP-5)
    let seed = sink_seed(&CHAIN);
    let key: Vec<u64> = h::expand(&seed, N).iter().map(|f| f.0).collect();
    derive_agrees(&derive, &h::pool_dom(&CHAIN, &TOKEN), &kk(&key))?;
    let mut s: [Vec<String>; 11] = Default::default();
    for (m, name) in MATRICES {
        matrix_rows(m, name, &mut s);
    }
    // the step-1 ciphertext: VALUE's digits under pk_pool, the op-8 fixture's r, e1, e2
    let pk = polys(&key.iter().map(|&c| centre(c)).collect::<Vec<_>>());
    let (r, e1) = (small(N, 4, 1), small(N, 3, 2));
    let mut e2 = vec![0i64; 16];
    e2[3] = 5;
    e2[9] = -7;
    let dg = digits_of(VALUE);
    let (u, vs) = encrypt(
        &[&pk],
        &[msg(dg)],
        &polys(&r),
        &polys(&e1),
        std::slice::from_ref(&e2),
    );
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
    for (m, mname) in MATRICES {
        let dear: Vec<(PoolName, Flags)> = [8u8, 9, 10, 11, 12, 14]
            .iter()
            .map(|&op| dearest(op, m))
            .collect();
        for (n, f) in OP_TAGS {
            let fl = flags_name(f);
            let mut x = honest(n, f, m);
            x.stmt.header.ctx = ctx_of(&typed, n.name(), &fl, mname)?;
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
        forced.push(obj(&[
            ("matrix", q(mname)),
            ("circuit", q("WITHDRAW A1C0L0U0")),
            ("opTag", q("WITHDRAW-COMMIT A0C0L0U0")),
            ("op", x.op.to_string()),
            ("valid", "false".into()),
            ("zeroKnowledge", "false".into()),
            ("proofKeccak", q(&hex(&keccak(&[&pf])))),
            ("stmt", q(&hex(&s_c0))),
            ("proof", q(&hex(&pf))),
        ]));
    }
    // cheat.json (n2304-kmax4096 only, PQP-119): every case of the relation tests' cheats, refused by the verifier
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
    files.push((
        "selftest.json".into(),
        doc(
            head("selftest; the digest is Task 21's"),
            vec![section("sources", &self_rows)],
        ),
    ));
    // negatives.json (PQP-119 kind (a)): named byte mutations of every positive that stores its proof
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
    files.push((
        "forced.json".into(),
        doc(head("forced"), vec![section("rows", &forced)]),
    ));
    Ok(files)
}

/// one named byte mutation of PQP-119's kind (a), in negative.json's edit vocabulary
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

/// the kind (a) mutations of one positive: dispatch (PQP-119), the pre-checks (PQP-50) and the transcript binding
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
    vec![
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
    ]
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
            let mut bad = check(&dir);
            let mut done = vec!["notes.json"];
            // stage proofs: required beside a typed.json (clientkeys' stage typed)
            if only != Some("notes") && bad.is_empty() && dir.join("typed.json").exists() {
                bad.extend(check_proofs(&dir));
                done.extend([
                    "stmts.json",
                    "proofs/",
                    "max-proof-len.json",
                    "selftest.json",
                    "forced.json",
                    "negatives.json",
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
                "usage: pqz-pool-vectors notes | proofs | dearest | --check [notes] [--dir DIR]"
            );
            ExitCode::from(2)
        }
    }
}
