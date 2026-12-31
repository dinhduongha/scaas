// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! pqz-ffi's one pool dispatch (pqz-pool L0 Task 16; PQP-0052, review X-4): prove and verify per relation, the relation
//! by opTag not length, the matrix by pool id, the transcript binding `ctx` and the public words, Q1's fresh
//! randomness, and U-1's PQZL half. The fixtures are `pqzh_ligero::pool::fixture`'s honest cases. Mutants
//! `POOL_TASK=16`. UNAUDITED.

#[cfg(feature = "pqzh")]
mod with_pool {
    use pqz_ffi::pool;
    use pqz_ffi::{PQZH_ID, PQZL_ID};
    use pqz_stmt::pool::{
        op_tag, Amount, Body, Flags, Payout, PoolName, PoolStmt, PQZH_POOL_ID_P2,
    };
    use pqzh_ligero::pool::fixture::{honest, Fixture};
    use pqzh_ligero::pool::{rel, PoolMatrix};

    const Z: Flags = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };

    fn proof(x: &Fixture) -> Vec<u8> {
        pool::prove_seeded(x.op, &x.bytes(), &x.wit, [3; 32]).expect("the honest prover")
    }

    /// L0 review group 4 (Codex C-8, R-5, E-3; Fable R-4, X-3): an empty or over-long proof is refused before any
    /// circuit is built (the variant's row count known), and a verify builds its circuit once
    #[test]
    fn length_refusal_builds_no_circuit() {
        let builds = || rel::BUILDS.with(|c| c.get());
        let x = honest(PoolName::Withdraw, Z, PoolMatrix::Mds);
        let (st, pf) = (x.bytes(), proof(&x));
        // the bound from a build of its own (rows_of records nothing): the verify alone must record the row count
        let p = pqzh_ligero::Params::proven();
        let max = p.max_len_rows(rel::rows_of(x.op, &st, &p).expect("a pool relation"));
        // the per-call build first (circuit-cache-off's path): preload's init below records every variant's row count
        let rebuild = |pf: &[u8]| rel::try_verify_rebuild(x.op, &st, pf, &p).unwrap();
        let b0 = builds();
        assert!(rebuild(&pf), "the control: the honest proof verifies");
        assert_eq!(builds() - b0, 1, "a verify builds its circuit once");
        assert!(!rebuild(&[]) && !rebuild(&vec![0; max + 1]));
        assert_eq!(builds() - b0, 1, "a length refusal builds no circuit");
        // the cached circuits (the pool circuit cache) are built once per process, outside any verify: here before the count
        pqzh_ligero::pool::circuit_cache::init(p.ell).expect("the cached circuits");
        let b0 = builds();
        assert!(
            pool::verify(x.op, &st, &pf).unwrap(),
            "the control: the honest proof verifies"
        );
        assert_eq!(builds() - b0, 1, "a verify builds its circuit once");
        let b1 = builds();
        assert!(!pool::verify(x.op, &st, &[]).unwrap());
        assert!(!pool::verify(x.op, &st, &vec![0; max + 1]).unwrap());
        assert_eq!(builds() - b1, 0, "a length refusal builds no circuit");
    }

    /// L0 review group 8 (Codex R-7, R-8, E-7; Fable R-2, R-3, R-7): a malformed typed witness is the named
    /// `Pqzh("witness")` (never a panic, never a circuit of another shape), and a statement that does not decode is the
    /// decoder's own `Statement(Reject)`
    #[test]
    fn malformed_input_is_named() {
        use pqz_ffi::ProveError::{Pqzh, Statement};
        use rel::{ChangeWit, Owner, Wit};
        let w = Err(Pqzh("witness"));
        let run = |x: &Fixture, f: &dyn Fn(&mut Wit)| {
            let mut wit = x.wit.clone();
            f(&mut wit);
            pool::prove_seeded(x.op, &x.bytes(), &wit, [3; 32])
        };
        let a1 = honest(PoolName::Withdraw, Flags { a: true, ..Z }, PoolMatrix::Mds);
        assert!(
            run(&a1, &|_| ()).is_ok(),
            "the control: the honest A1 witness"
        );
        let asp = |w: &mut Wit| {
            if let Wit::Withdraw(w) = w {
                w.asp = None;
            }
        };
        assert_eq!(run(&a1, &asp), w, "A1 without its association path");
        // Fable R-3: a LINEAGE statement whose change leaf is made from rho' = 0, the value a passed change proved
        let mut c0 = honest(PoolName::Withdraw, Z, PoolMatrix::Mds);
        if let (Body::Withdraw(s), Wit::Withdraw(w)) = (&mut c0.stmt.body, &mut c0.wit) {
            use pqzh_ligero::fq::Fq;
            use pqzh_ligero::pool::{fixture, hash as h};
            let (m, pi) = (PoolMatrix::Mds, s.pi.map(Fq));
            let p2 = h::tcompress(m, h::TAG_PRE, &pi, &w.keys.addr(m), &[Fq::ZERO; 8]);
            let cl = fixture::leaf(m, &pi, &w.label, fixture::CHANGE, 0, &p2);
            s.change_leaf = cl.map(|f| f.0);
            w.change = ChangeWit::Kept {
                rho2: [Fq::ZERO; 8],
            };
        }
        assert!(run(&c0, &|_| ()).is_ok(), "the control: kept with rho' = 0");
        let passed = |w: &mut Wit| {
            if let Wit::Withdraw(w) = w {
                w.change = ChangeWit::Passed { a2: w.label };
            }
        };
        assert_eq!(run(&c0, &passed), w, "a passed change under LINEAGE");
        let u1 = honest(
            PoolName::WithdrawHidden,
            Flags { u: true, ..Z },
            PoolMatrix::Mds,
        );
        let no_e2a = |w: &mut Wit| {
            if let Wit::Withdraw(w) = w {
                w.out.as_mut().expect("HID").e2_a = None;
            }
        };
        assert_eq!(run(&u1, &no_e2a), w, "U1 without the auditor leg's e2");
        let ni = honest(PoolName::NoteIn, Z, PoolMatrix::Mds);
        let short = |w: &mut Wit| {
            if let Wit::NoteIn(w) = w {
                w.r.pop();
            }
        };
        let long = |w: &mut Wit| {
            if let Wit::NoteIn(w) = w {
                w.e1.push(0);
            }
        };
        let e2 = |w: &mut Wit| {
            if let Wit::NoteIn(w) = w {
                w.e2.truncate(15);
            }
        };
        let digit = |w: &mut Wit| {
            if let Wit::NoteIn(w) = w {
                w.digits[0] = 16;
            }
        };
        assert_eq!(run(&ni, &short), w, "r one short");
        assert_eq!(run(&ni, &long), w, "e1 one long");
        assert_eq!(run(&ni, &e2), w, "e2 one short");
        assert_eq!(run(&ni, &digit), w, "a digit of 16");
        let other = |w: &mut Wit| *w = rel::Wit::Link(rel::LinkWit::zero());
        assert_eq!(run(&ni, &other), w, "another relation's witness");
        let rq = honest(PoolName::RagequitPub, Z, PoolMatrix::Mds);
        let addr = |w: &mut Wit| {
            if let Wit::Ragequit(w) = w {
                w.owner = Owner::Addr(w.rho);
            }
        };
        assert_eq!(run(&rq, &addr), w, "an address owner under C0");
        let st = ni.bytes();
        let cut = &st[..st.len() - 1];
        let r = pqz_stmt::pool::decode_pool(ni.op, cut).expect_err("a short statement");
        assert_eq!(
            pool::prove_seeded(ni.op, cut, &ni.wit, [3; 32]),
            Err(Statement(r)),
            "the decoder's own reject"
        );
    }

    /// pqz-pool L3 Task 12b: the witness fields the word check leaves out by design (`rel.rs` `not_below_q`), each moved by
    /// `q`, beside its honest witness. The amounts `v`, `change_v` and step A's `w` are `u64`s bound as two 32-bit limbs:
    /// `"witness"`, no bytes. The short vectors `r`, `e1`, `e2` enter the field reduced, so moved by `q` they are the same
    /// witness: the proof verifies on its own statement and on no other; moved out of their range they are `"witness"`.
    /// `beta` is not read under `C0` (the constant 0), the same way; under `C1` a word that is no bit is `"witness"`. `idx`
    /// and the link's `n` are `u32` by type.
    #[test]
    fn fields_left_out_of_the_word_check_prove_no_other_statement() {
        use pool::Wit;
        type Edit = fn(&mut Wit);
        const Q: u64 = pqzh_ligero::fq::Q;
        const QI: i64 = Q as i64;
        fn wd(w: &mut Wit) -> &mut pool::WithdrawWit {
            match w {
                Wit::Withdraw(w) => w,
                _ => unreachable!(),
            }
        }
        fn ni(w: &mut Wit) -> &mut pool::NoteInWit {
            match w {
                Wit::NoteIn(w) => w,
                _ => unreachable!(),
            }
        }
        fn no(w: &mut Wit) -> &mut pool::OutWit {
            match w {
                Wit::NoteOut(w) => &mut w.out,
                _ => unreachable!(),
            }
        }
        fn li(w: &mut Wit) -> &mut pool::LinkWit {
            match w {
                Wit::Link(w) => w,
                _ => unreachable!(),
            }
        }
        fn rq(w: &mut Wit) -> &mut pool::RagequitWit {
            match w {
                Wit::Ragequit(w) => w,
                _ => unreachable!(),
            }
        }
        let u = Flags { u: true, ..Z };
        let c1 = Flags { c: true, ..Z };
        // (relation, flags, the edits refused, the edits that leave the witness the same)
        type Case<'a> = (
            PoolName,
            Flags,
            &'a [(&'a str, Edit)],
            &'a [(&'a str, Edit)],
        );
        let cases: [Case; 7] = [
            (
                PoolName::Withdraw,
                Z,
                &[
                    ("v + q", |w| wd(w).v += Q),
                    ("change_v + q", |w| wd(w).change_v += Q),
                    ("v + q and change_v + q", |w| {
                        wd(w).v += Q;
                        wd(w).change_v += Q;
                    }),
                ],
                &[],
            ),
            (
                PoolName::WithdrawCommit,
                Z,
                &[("w + q", |w| wd(w).cw.as_mut().expect("step A").0 += Q)],
                &[],
            ),
            (
                PoolName::RagequitPub,
                Z,
                &[("v + q", |w| rq(w).v += Q)],
                &[("beta 1", |w| rq(w).beta = 1)],
            ),
            (
                PoolName::RagequitPub,
                c1,
                &[("beta 2", |w| rq(w).beta = 2)],
                &[],
            ),
            (
                PoolName::NoteIn,
                Z,
                &[
                    ("r out", |w| ni(w).r[0] = QI / 2),
                    ("e1 out", |w| ni(w).e1[0] = QI / 2),
                    ("e2 out", |w| ni(w).e2[0] = QI / 2),
                ],
                &[
                    ("r + q", |w| ni(w).r[0] += QI),
                    ("e1 + q", |w| ni(w).e1[0] += QI),
                    ("e2 + q", |w| ni(w).e2[0] += QI),
                ],
            ),
            (
                PoolName::NoteOut,
                u,
                &[
                    ("r out", |w| no(w).r[0] = QI / 2),
                    ("e1 out", |w| no(w).e1[0] = QI / 2),
                    ("e2_r out", |w| no(w).e2_r[0] = QI / 2),
                    ("e2_a out", |w| no(w).e2_a.as_mut().expect("U1")[0] = QI / 2),
                ],
                &[
                    ("r + q", |w| no(w).r[0] += QI),
                    ("e1 + q", |w| no(w).e1[0] += QI),
                    ("e2_r + q", |w| no(w).e2_r[0] += QI),
                    ("e2_a + q", |w| no(w).e2_a.as_mut().expect("U1")[0] += QI),
                ],
            ),
            (
                PoolName::Link,
                Z,
                &[
                    ("r out", |w| li(w).r[0] = QI / 2),
                    ("e1 out", |w| li(w).e1[0] = QI / 2),
                    ("e2 out", |w| li(w).e2[0] = QI / 2),
                ],
                &[
                    ("r + q", |w| li(w).r[0] += QI),
                    ("e1 + q", |w| li(w).e1[0] += QI),
                    ("e2 + q", |w| li(w).e2[0] += QI),
                ],
            ),
        ];
        for (n, f, refused, same) in cases {
            let x = honest(n, f, PoolMatrix::Mds);
            let stmt = x.bytes();
            let mut other = stmt.clone();
            other[64] ^= 1; // `ctx`
            let run = |edit: Edit| {
                let mut w = x.wit.clone();
                edit(&mut w);
                pool::prove(x.op, &stmt, &w)
            };
            assert!(run(|_| ()).is_ok(), "{n:?}: control");
            for (what, edit) in refused {
                // compared as a flag: a proof is 200 kB of `Debug`
                let r = run(*edit);
                assert!(
                    r == Err(pqz_ffi::ProveError::Pqzh("witness")),
                    "{n:?} {what}: proved"
                );
            }
            for (what, edit) in same {
                let pf = run(*edit).unwrap_or_else(|e| panic!("{n:?} {what}: {e:?}"));
                assert!(pool::verify(x.op, &stmt, &pf).unwrap(), "{n:?} {what}");
                assert!(!pool::verify(x.op, &other, &pf).unwrap(), "{n:?} {what}");
            }
        }
    }

    /// pqz-pool L3 Task 12b: every exported witness type, built alone with nonzero secrets inside, prints its name and
    /// nothing else (`rel.rs`'s `secret!`, L0's: this test holds that macro, no line of pqz-ffi)
    #[test]
    fn witness_types_print_their_name_only() {
        use pool::{
            d8, ChangeWit, Keys, LinkWit, NoteInWit, NoteOutWit, OutWit, Owner, RagequitWit, Wit,
            WithdrawWit,
        };
        let s = d8(&[7; 8]);
        let keys = || Keys {
            ask: s,
            nk: s,
            d_k: s,
        };
        let out = || OutWit {
            digits: [7; 16],
            r: vec![7],
            e1: vec![7],
            e2_r: vec![7],
            e2_a: Some(vec![7]),
            e2_c: None,
        };
        let note_in = || NoteInWit {
            r: vec![7],
            e1: vec![7],
            e2: vec![7],
            digits: [7; 16],
            beta: 1,
            p: s,
        };
        let change = ChangeWit::Kept { rho2: s };
        let (change_s, passed_s) = (
            format!("{change:?}"),
            format!("{:?}", ChangeWit::Passed { a2: s }),
        );
        let withdraw = WithdrawWit {
            keys: keys(),
            rho: s,
            v: 7,
            beta: 1,
            label: s,
            idx: 7,
            path: [s; 32],
            asp: Some((7, [s; 32])),
            change_v: 7,
            change,
            link: Some((7, s)),
            cw: Some((7, s)),
            out: Some(out()),
        };
        let note_out = NoteOutWit {
            rho_w: s,
            out: out(),
        };
        let ragequit = RagequitWit {
            v: 7,
            beta: 1,
            rho: s,
            owner: Owner::Keys(keys()),
            out: Some(out()),
        };
        let link = LinkWit {
            digits: [7; 16],
            rho_l: s,
            r: vec![7],
            e1: vec![7],
            e2: vec![7],
        };
        for (got, name) in [
            (format!("{:?}", keys()), "Keys"),
            (change_s, "ChangeWit"),
            (passed_s, "ChangeWit"),
            (format!("{withdraw:?}"), "WithdrawWit"),
            (format!("{withdraw:#?}"), "WithdrawWit"),
            (format!("{:?}", note_in()), "NoteInWit"),
            (format!("{:?}", out()), "OutWit"),
            (format!("{note_out:?}"), "NoteOutWit"),
            (format!("{:?}", Owner::Keys(keys())), "Owner"),
            (format!("{:?}", Owner::Addr(s)), "Owner"),
            (format!("{ragequit:?}"), "RagequitWit"),
            (format!("{link:?}"), "LinkWit"),
            (format!("{:?}", Wit::NoteIn(note_in())), "Wit"),
        ] {
            assert_eq!(got, format!("{name}(..)"));
        }
    }

    fn ok(op: u8, stmt: &PoolStmt, pf: &[u8]) -> bool {
        pool::verify(op, &stmt.encode().expect("canonical"), pf).expect("no node fault")
    }

    /// the fixture of each of PQP-0041's eight names (the match is exhaustive: a name without a fixture fails to build)
    fn named(n: PoolName) -> Fixture {
        match n {
            PoolName::NoteIn
            | PoolName::Withdraw
            | PoolName::WithdrawCommit
            | PoolName::WithdrawHidden
            | PoolName::NoteOut
            | PoolName::RagequitPub
            | PoolName::RagequitHid
            | PoolName::Link
            | PoolName::NoteOutTax
            | PoolName::NoteOutTaxFee
            | PoolName::NoteOutTaxFee2
            | PoolName::NoteOutAud2
            | PoolName::WithdrawHiddenAud2
            | PoolName::NoteOutTaxAud2
            | PoolName::NoteOutTaxFeeAud2
            | PoolName::NoteOutTaxFee2Aud2
            | PoolName::NoteOutTaxSplitAud2
            | PoolName::NoteOutTaxFeeSplitAud2 => honest(n, Z, PoolMatrix::Mds),
        }
    }

    #[test]
    fn roundtrip_every_relation() {
        for n in PoolName::ALL {
            let x = named(n);
            let stmt = x.bytes();
            let pf = pool::prove(x.op, &stmt, &x.wit).expect("the honest prover");
            assert!(pool::verify(x.op, &stmt, &pf).unwrap(), "{n:?}");
        }
    }

    /// Q1: two `prove` calls draw fresh OS randomness (PQP-0052)
    #[test]
    fn fresh_differs() {
        let x = named(PoolName::RagequitPub);
        let stmt = x.bytes();
        let a = pool::prove(x.op, &stmt, &x.wit).unwrap();
        let b = pool::prove(x.op, &stmt, &x.wit).unwrap();
        assert!(pool::verify(x.op, &stmt, &a).unwrap() && pool::verify(x.op, &stmt, &b).unwrap());
        assert_ne!(a, b);
    }

    /// Task 15's forced proof: the `WITHDRAW A1` circuit over its own bytes under `WITHDRAW-COMMIT A0`'s opTag (the same
    /// length) is refused; over its own statement accepted
    #[test]
    fn dispatch_by_tag_not_length() {
        let a1 = Flags { a: true, ..Z };
        let x = honest(PoolName::Withdraw, a1, PoolMatrix::Mds);
        let s_a1 = x.bytes();
        let mut s_c0 = s_a1.clone();
        s_c0[..32].copy_from_slice(&op_tag(PoolName::WithdrawCommit, Z));
        assert!(pqz_stmt::pool::decode_pool(x.op, &s_c0).is_ok());
        let p = pqz_ffi::pqzh::PARAMS;
        let own = rel::prove_forced(x.op, &s_a1, &s_a1, &x.wit, [3; 32], &p).unwrap();
        assert!(pool::verify(x.op, &s_a1, &own).unwrap());
        let pf = rel::prove_forced(x.op, &s_c0, &s_a1, &x.wit, [3; 32], &p).unwrap();
        assert!(!pool::verify(x.op, &s_c0, &pf).unwrap());
    }

    /// a `mds` proof under the `p2` id is refused
    #[test]
    fn other_matrix_id_refused() {
        let x = named(PoolName::Withdraw);
        let pf = proof(&x);
        assert!(ok(x.op, &x.stmt, &pf));
        let mut s = x.stmt.clone();
        s.header.psid = PQZH_POOL_ID_P2;
        assert!(!ok(x.op, &s, &pf));
    }

    /// a genuine `p2` statement and proof (Q3's deterministic prover over a `p2` fixture, independent of the `mds` ones)
    /// is accepted; the variant has more rows under `p2` than under `mds`
    #[test]
    fn p2_proof_verifies() {
        let x = honest(PoolName::Withdraw, Z, PoolMatrix::P2);
        let pf = proof(&x);
        assert!(ok(x.op, &x.stmt, &pf));
        let mds = pool::max_proof_len(
            x.op,
            &x.stmt.header.op_tag,
            &pqz_stmt::pool::PQZH_POOL_ID_MDS,
        );
        assert!(
            pf.len() > mds.unwrap(),
            "p2's proof is longer than mds's bound"
        );
    }

    #[test]
    fn pool_ops_refuse_non_pool_ids() {
        for n in PoolName::ALL {
            let x = named(n);
            let pf = proof(&x);
            assert!(ok(x.op, &x.stmt, &pf), "{n:?}");
            for id in [PQZH_ID, PQZL_ID] {
                // the encoder refuses such an id: the word written into the canonical bytes
                let mut b = x.bytes();
                b[32..64].copy_from_slice(&id);
                assert!(!pool::verify(x.op, &b, &pf).unwrap(), "{n:?}");
            }
        }
    }

    /// one public amount or fee word of the statement changed, where it carries one
    fn public_word(s: &mut PoolStmt) -> bool {
        match &mut s.body {
            Body::Withdraw(w) => {
                match &mut w.amount {
                    Amount::Public(a) => *a += 1,
                    Amount::Commit { fee_b, .. } => *fee_b += 1,
                }
                true
            }
            Body::WithdrawHidden(w) | Body::WithdrawHiddenAud2(w, _) => {
                w.fee += 1;
                true
            }
            Body::Ragequit(r) => match &mut r.payout {
                Payout::Public(a) => {
                    *a += 1;
                    true
                }
                Payout::Hidden { .. } => false,
            },
            Body::NoteOutTax(b) | Body::NoteOutTaxAud2(b, _) => {
                b.block.min_amt += 1;
                true
            }
            Body::NoteIn(_) | Body::NoteOut(_) | Body::NoteOutAud2(..) | Body::Link(_) => false,
        }
    }

    /// A6's exercise: each name's honest proof is accepted under its statement, refused under it with `ctx` changed
    /// (only the transcript binds `ctx`) and with a public amount or fee word changed (Fable F13-1, Codex AC-2, AC-5)
    #[test]
    fn retarget_refused() {
        for n in PoolName::ALL {
            let x = named(n);
            let pf = proof(&x);
            assert!(ok(x.op, &x.stmt, &pf), "{n:?}");
            let mut s = x.stmt.clone();
            s.header.ctx[31] ^= 1;
            assert!(!ok(x.op, &s, &pf), "{n:?} ctx");
            let mut s = x.stmt.clone();
            if public_word(&mut s) {
                assert!(!ok(x.op, &s, &pf), "{n:?} amount or fee");
            }
        }
    }

    /// Op 17 at every variant of this set and both matrices: `prove` draws fresh randomness and verifies; the bound is the
    /// relation's exact one, and no answer under an id that does not serve the op
    #[test]
    fn pool_tax_dispatch() {
        use pqz_stmt::pool::{self as sp, tax_variants, OP_POOL_NOTE_OUT_TAX};
        let p = pqz_ffi::pqzh::PARAMS;
        let mut bounds = std::collections::BTreeSet::new();
        for (n, f) in tax_variants() {
            for (m, own, foreign) in [
                (
                    PoolMatrix::Mds,
                    sp::PQZH_POOL_TAX_ID_MDS,
                    sp::PQZH_POOL_ID_MDS,
                ),
                (PoolMatrix::P2, sp::PQZH_POOL_TAX_ID_P2, sp::PQZH_POOL_ID_P2),
            ] {
                let x = honest(n, f, m);
                let st = x.bytes();
                assert_eq!((x.op, x.stmt.header.psid), (OP_POOL_NOTE_OUT_TAX, own));
                let prove = || pool::prove(x.op, &st, &x.wit).expect("the honest prover");
                let (a, b) = (prove(), prove());
                assert_ne!(a, b, "{n:?} {m:?}: fresh randomness");
                assert_eq!(pool::verify(x.op, &st, &a), Ok(true), "{n:?} {m:?}");
                assert_eq!(pool::verify(x.op, &st, &b), Ok(true), "{n:?} {m:?}");
                let tag = &x.stmt.header.op_tag;
                let max = pool::max_proof_len(x.op, tag, &own).expect("a relation");
                let exact = p.max_len_rows(rel::rows_of(x.op, &st, &p).expect("a relation"));
                assert_eq!(max, exact, "{n:?} {m:?}: the bound");
                assert!(a.len() <= max && b.len() <= max);
                bounds.insert(max);
                assert_eq!(pool::max_proof_len(x.op, tag, &foreign), None);
                let w = sp::op_tag(PoolName::Withdraw, Z);
                let withdraw = PoolName::Withdraw.op();
                assert_eq!(pool::max_proof_len(withdraw, &w, &own), None);
                assert!(pool::max_proof_len(withdraw, &w, &foreign).is_some());
                let mut s = st.clone();
                s[32..64].copy_from_slice(&foreign);
                let r = pool::prove(x.op, &s, &x.wit).err();
                assert_eq!(
                    r,
                    Some(pqz_ffi::ProveError::Statement(pqz_stmt::Reject::Id))
                );
            }
        }
        assert!(bounds.len() > 3, "a bound per shape and matrix: {bounds:?}");
    }

    /// U-1's PQZL half: the PQZL relations `R_TX`, `R_TX0`, `R_TXS` prove the bounds `pqzl::{BETA_S, BETA_E, BETA_2}` (its
    /// keygen, encryption and proving thresholds), which equal `set.rs`'s that PQZH op 1 and `R_NOTE_IN` prove
    /// (the Rust crate's constants: `PQZL=c` builds no `pqzl` crate, L0 review group 9, Codex R-13)
    #[cfg(feature = "pqzl-rust")]
    #[test]
    fn pqzl_op1_bounds_equal_note_in() {
        use pqzh_ligero::set;
        assert_eq!(
            (pqzl::BETA_S, pqzl::BETA_E, pqzl::BETA_2),
            (set::BETA_S, set::BETA_E, set::BETA_2)
        );
    }
}

/// a set without PQZH (`n2816-kmax65536`) has no pool: every call is `Ok(false)`
#[cfg(not(feature = "pqzh"))]
#[test]
fn no_pool_every_call_false() {
    for op in 0..=u8::MAX {
        assert!(matches!(
            pqz_ffi::pool::verify(op, &[0; 300], &[1; 64]),
            Ok(false)
        ));
    }
    assert!(pqz_ffi::pool::rows().is_empty());
}
