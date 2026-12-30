//! Unit tests: round trip of every form, and one rejection per D15 / R6 rule (P6e plan Task 5).
use super::*;
use alloc::vec;

/// `n` coefficients < q, distinct per `seed`
fn poly_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * n);
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    for _ in 0..n {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.extend_from_slice(&(x.wrapping_mul(2_685_821_657_736_338_717) % Q).to_be_bytes());
    }
    out
}

struct Objs {
    pk: Vec<u8>,
    pk2: Vec<u8>,
    pk3: Vec<u8>,
    ct: Vec<u8>,
    u: Vec<u8>,
    v1: Vec<u8>,
    v2: Vec<u8>,
    v3: Vec<u8>,
}

fn objs() -> Objs {
    Objs {
        pk: poly_bytes(K * D, 1),
        pk2: poly_bytes(K * D, 2),
        pk3: poly_bytes(K * D, 3),
        ct: poly_bytes(K * D + 16, 4),
        u: poly_bytes(K * D, 5),
        v1: poly_bytes(16, 6),
        v2: poly_bytes(16, 7),
        v3: poly_bytes(16, 8),
    }
}

/// this set's ids: PQZL and, where the set has PQZH (`HAS_PQZH`), PQZH
fn ids() -> Vec<Word> {
    if HAS_PQZH {
        vec![PQZL_ID, PQZH_ID]
    } else {
        vec![PQZL_ID]
    }
}
/// the second id the tests mix in: PQZH, or PQZL at a set without PQZH (`n2816-kmax65536`)
const ID2: Word = if HAS_PQZH { PQZH_ID } else { PQZL_ID };

/// A valid statement of `form` (both ids alternate with `id`).
fn build(form: Form, o: &Objs, id: &Word) -> Vec<u8> {
    let s = match form {
        Form::Register => Stmt::Register(Register {
            words: [form.op_tag(), *id, [7u8; 32]],
            pk: &o.pk,
        }),
        Form::DiscloseSender
        | Form::DiscloseReceiver
        | Form::DiscloseAuditor
        | Form::DiscloseAuditor2 => {
            let mut words = Disclose::words(form, id);
            words[2] = u64_word(22776);
            words[DW_AMOUNT] = u64_word(123_456);
            Stmt::Disclose(Disclose {
                form,
                words,
                pk: &o.pk,
                u: &o.u,
                v: &o.v1,
            })
        }
        _ => {
            let mut header = Debit::header(form, id);
            header[H_FEE] = u64_word(7);
            header[H_AMOUNT] = u64_word(if form == Form::Burn { 99 } else { 0 });
            if form.transfer() {
                header[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
                header[H_TO] = [0x77; 32];
            } else if form == Form::Burn {
                header[H_RECIPIENT] = u64_word(0xBEEF);
            }
            let (tr, aud) = (form.transfer(), form.audited());
            Stmt::Debit(Debit {
                form,
                header,
                pk_f: &o.pk,
                pk_t: tr.then_some(&o.pk2[..]),
                pk_a: aud.then_some(&o.pk3[..]),
                t: &o.ct,
                u: &o.u,
                v_t: tr.then_some(&o.v1[..]),
                v_f: &o.v2,
                v_a: aud.then_some(&o.v3[..]),
                u_f: form.split().then_some(&o.pk2[..]),
            })
        }
    };
    s.encode().unwrap()
}

#[test]
fn lengths_and_constants() {
    // every set: the lengths from k (PK = 512 k); the v3 set's numbers pinned
    let (pk, v) = (PK_BYTES, V_BYTES);
    assert_eq!((pk, N), (512 * K, 64 * K));
    let want = [
        640 + 5 * pk + 4 * v,
        640 + 4 * pk + 3 * v,
        640 + 3 * pk + 2 * v,
        640 + 3 * pk + 2 * v,
        96 + pk,
        288 + 2 * pk + v,
        288 + 2 * pk + v,
        288 + 2 * pk + v,
    ];
    for (f, n) in FORMS.iter().zip(want) {
        assert_eq!(f.stmt_len(), n, "{f:?}");
    }
    assert_eq!(
        (Form::Transfer0.wit_len(), Form::Transfer.wit_len()),
        (6 * N + 96, 6 * N + 128)
    );
    // R_TXS / R_TXS0 (K3-0004): + r_f (int8) and e1_f (int16)
    assert_eq!(
        (
            Form::TransferSplit0.wit_len(),
            Form::TransferSplit.wit_len()
        ),
        (9 * N + 96, 9 * N + 128)
    );
    assert_eq!(
        (LEGACY_BUNDLE_BYTES, LEGACY_BUNDLE0_BYTES),
        (16 + pk + 2 * v + 32, 16 + pk + v + 32)
    );
    if SET == "n2048-kmax1024" {
        let want = [
            83_072, 66_560, 50_048, 50_048, 16_480, 33_184, 33_184, 33_184,
        ];
        for (f, n) in FORMS.iter().zip(want) {
            assert_eq!(f.stmt_len(), n, "{f:?}");
        }
        assert_eq!(Form::Transfer0.wit_len(), 12_384);
        assert_eq!(Form::Transfer.wit_len(), 12_416);
        assert_eq!(
            (LEGACY_BUNDLE_BYTES, LEGACY_BUNDLE0_BYTES),
            (16_688, 16_560)
        );
        assert_eq!(5 + Form::Transfer.stmt_len() + MAX_PROOF_PQZH, 410_757);
    }
    const { assert!(345_221 <= MAX_INPUT) };
    assert_eq!(max_proof(&PQZL_ID), Some(98_304));
    // PQZH at every set but n2816-kmax65536 (none of the current Ligero radices divides its q - 1; owner ruling: no PQZH):
    // there PQZH_ID is the zero word, refused
    assert_eq!(HAS_PQZH, SET != "n2816-kmax65536");
    if HAS_PQZH {
        assert_eq!(max_proof(&PQZH_ID), Some(327_680)); // every PQZH set since the R0 review fix (owner 2026-10-25)
    } else {
        assert_eq!((PQZH_ID, MAX_PROOF_PQZH, PQZH_LABEL), ([0; 32], 0, ""));
        assert_eq!(max_proof(&PQZH_ID), None);
        assert!(built_legs(&PQZH_ID).is_empty());
        let rg = build(Form::Register, &objs(), &PQZH_ID);
        assert_eq!(parse(OP_REGISTER, &rg).err(), Some(Reject::ProofSystemId));
        assert_eq!(
            parse_multi(&build_multi(&PQZH_ID, 1, true, 0)).err(),
            Some(Reject::ProofSystemId)
        );
    }
    assert_eq!(MAX_INPUT, 524_288); // every set since the R0 review fix (owner 2026-10-25; n2048-kmax1024 was 393,216)
    assert_eq!(max_proof(&[0; 32]), None);
    // PQZL v2, v3, the four v4, the four v5, the four v6, the four split-v1 (owner 2026-12-02); PQZH v1, the three v2,
    // the three v3; the STARK backup's
    assert_eq!(RETIRED_IDS.len(), 26);
    for id in retired() {
        assert_eq!(max_proof(&id), None);
    }
}

/// the retired ids (gen_set.py RETIRED, decisions CTR-PQZ-0009: PQZL v2, forgeable, lazer#28 / F9; PQZL v3 and PQZH v1;
/// the per-set PQZL v4 / PQZH v2 of plan 5h Task 8d, retired by the R0 review fix; the STARK backup's) are unknown ids:
/// refused by every parser, never this set's
fn retired() -> impl Iterator<Item = Word> {
    RETIRED_IDS.iter().map(|r| r.1)
}

/// a proof of one set never verifies under another set's id (plan 5h Task 8d): every other set's ids (gen_set.py's
/// `ALL_IDS`, from every set.toml) are unknown ids at this set, refused like the retired ones (review 8d1 M6)
#[test]
fn other_sets_ids_refused() {
    let o = objs();
    let mine: Vec<_> = ALL_IDS
        .iter()
        .filter(|(s, _, _)| *s == SET)
        .map(|(_, k, id)| (*k, *id))
        .collect();
    let want = if HAS_PQZH {
        vec![
            ("pqzl", PQZL_ID),
            ("pqzl_split", PQZL_SPLIT_ID),
            ("pqzl_tax", tax::PQZL_TAX_ID),
            ("pqzl_tax_split", tax::PQZL_TAX_SPLIT_ID),
            ("pqzl_aud2", aud2::PQZL_AUD2_ID),
            ("pqzl_aud2_split", aud2::PQZL_AUD2_SPLIT_ID),
            ("pqzh", PQZH_ID),
            ("pool_tax_mds", set::PQZH_POOL_TAX_ID_MDS),
            ("pool_tax_p2", set::PQZH_POOL_TAX_ID_P2),
            ("pool_aud2_mds", pool::PQZH_POOL_AUD2_ID_MDS),
            ("pool_aud2_p2", pool::PQZH_POOL_AUD2_ID_P2),
            ("pool_tax_aud2_mds", pool::PQZH_POOL_TAX_AUD2_ID_MDS),
            ("pool_tax_aud2_p2", pool::PQZH_POOL_TAX_AUD2_ID_P2),
        ]
    } else {
        vec![
            ("pqzl", PQZL_ID),
            ("pqzl_split", PQZL_SPLIT_ID),
            ("pqzl_tax", tax::PQZL_TAX_ID),
            ("pqzl_tax_split", tax::PQZL_TAX_SPLIT_ID),
            ("pqzl_aud2", aud2::PQZL_AUD2_ID),
            ("pqzl_aud2_split", aud2::PQZL_AUD2_SPLIT_ID),
        ]
    };
    assert_eq!(mine, want, "this set's ids in ALL_IDS");
    let others: Vec<_> = ALL_IDS.iter().filter(|(s, _, _)| *s != SET).collect();
    assert!(others.len() >= 5, "{} other ids", others.len());
    for (s, k, id) in others {
        assert!(
            *id != PQZL_ID && *id != PQZH_ID && *id != PQZL_SPLIT_ID,
            "{s} {k}"
        );
        assert_eq!(max_proof(id), None, "{s} {k}");
        assert!(forms(id).is_empty(), "{s} {k}");
        for f in FORMS.iter().chain(&SPLIT_FORMS).copied() {
            assert_eq!(
                parse(f.op(), &build(f, &o, id)).err(),
                Some(Reject::ProofSystemId),
                "{s} {k} {f:?}"
            );
        }
        assert_eq!(
            parse_multi(&build_multi(id, 2, true, 0)).err(),
            Some(Reject::ProofSystemId),
            "{s} {k} op 7"
        );
        assert_eq!(
            decode_input(&input(3, &build(Form::Register, &o, id), &[1])).err(),
            Some(Reject::ProofSystemId)
        );
    }
}

#[test]
fn retired_ids_refused() {
    let o = objs();
    assert!(
        !retired().any(|r| r == PQZL_ID || r == PQZH_ID || r == PQZL_SPLIT_ID)
            && PQZL_ID != PQZH_ID
    );
    for id in retired() {
        for f in FORMS.iter().chain(&SPLIT_FORMS).copied() {
            assert_eq!(
                parse(f.op(), &build(f, &o, &id)).err(),
                Some(Reject::ProofSystemId),
                "{f:?}"
            );
        }
        for (m, aud) in [(1, true), (4, false)] {
            assert_eq!(
                parse_multi(&build_multi(&id, m, aud, 0)).err(),
                Some(Reject::ProofSystemId),
                "M = {m}"
            );
        }
        assert_eq!(
            decode_input(&input(3, &build(Form::Register, &o, &id), &[1])).err(),
            Some(Reject::ProofSystemId)
        );
    }
}

#[test]
fn round_trip_every_form_both_ids() {
    let o = objs();
    for id in ids() {
        for f in FORMS {
            let b = build(f, &o, &id);
            assert_eq!(b.len(), f.stmt_len(), "{f:?}");
            let s = parse(f.op(), &b).unwrap_or_else(|e| panic!("{f:?}: {e:?}"));
            assert_eq!(s.form(), Some(f));
            assert_eq!(s.proof_system_id(), Some(&id));
            assert_eq!(s.encode().unwrap(), b, "{f:?}: encode(parse(x)) != x");
        }
    }
    for f in SPLIT_FORMS {
        let b = build(f, &o, &PQZL_SPLIT_ID);
        assert_eq!(b.len(), f.stmt_len(), "{f:?}");
        let s = parse(f.op(), &b).unwrap_or_else(|e| panic!("split {f:?}: {e:?}"));
        assert_eq!(
            (s.form(), s.proof_system_id()),
            (Some(f), Some(&PQZL_SPLIT_ID))
        );
        assert_eq!(s.encode().unwrap(), b, "split {f:?}: encode(parse(x)) != x");
    }
}

/// K3-0004: `PQZL_SPLIT_ID` serves the split transfer, burn, refresh and the sender disclosure, and nothing else; the
/// other ids never serve the split transfer. Positive controls: the round trips above.
#[test]
fn split_id_serves_its_forms_only() {
    let o = objs();
    assert_eq!(forms(&PQZL_SPLIT_ID), &SPLIT_FORMS[..]);
    assert_eq!(forms(&PQZL_ID), &FORMS[..]);
    assert_eq!(max_proof(&PQZL_SPLIT_ID), Some(MAX_PROOF_PQZL));
    assert!(built_legs(&PQZL_SPLIT_ID).is_empty());
    assert!(PQZL_SPLIT_ID != PQZL_ID && PQZL_SPLIT_ID != PQZH_ID);
    assert!(PQZL_SPLIT_LABEL.ends_with("/split-v2") && PQZL_LABEL.ends_with("/v7"));
    let refused = [
        (Form::Transfer, Reject::Length), // an R_TX-length op 1 is no split length
        (Form::Transfer0, Reject::Length),
        (Form::Register, Reject::ProofSystemId), // R_REG: scoped proofs are made under PQZL_ID (K3-0003)
        (Form::DiscloseReceiver, Reject::ProofSystemId), // R_DR (§8: one disclosure kind on opening tokens)
        (Form::DiscloseAuditor, Reject::ProofSystemId),
    ];
    for (f, want) in refused {
        assert!(!SPLIT_FORMS.contains(&f));
        assert_eq!(
            parse(f.op(), &build(f, &o, &PQZL_SPLIT_ID)).err(),
            Some(want),
            "{f:?} under the split id"
        );
    }
    assert_eq!(
        parse_multi(&build_multi(&PQZL_SPLIT_ID, 1, true, 0)).err(),
        Some(Reject::ProofSystemId),
        "op 7"
    );
    // a split statement under PQZL_ID / PQZH_ID: no op 1 length of theirs
    for id in ids() {
        for f in [Form::TransferSplit, Form::TransferSplit0] {
            let b = build(f, &o, &PQZL_SPLIT_ID);
            assert_eq!(
                parse(OP_TRANSFER, &with(&b, 32, &id)).err(),
                Some(Reject::Length),
                "{f:?} under {id:x?}"
            );
        }
    }
    // the precompile input: the split id's register refused, its transfer accepted with a proof up to MAX_PROOF_PQZL
    let rg = with(&build(Form::Register, &o, &PQZL_ID), 32, &PQZL_SPLIT_ID);
    assert_eq!(
        decode_input(&input(3, &rg, &[1])).err(),
        Some(Reject::ProofSystemId)
    );
    let ts = build(Form::TransferSplit, &o, &PQZL_SPLIT_ID);
    assert!(decode_input(&input(1, &ts, &[1])).is_ok());
    // encode: u_f exactly on the split forms
    let mut d = match parse(OP_TRANSFER, &ts).unwrap() {
        Stmt::Debit(d) => d,
        _ => panic!(),
    };
    assert_eq!(d.u_f, Some(&o.pk2[..]));
    d.u_f = None;
    assert_eq!(Stmt::Debit(d.clone()).encode().err(), Some(Reject::Length));
    d.form = Form::Transfer;
    d.u_f = Some(&o.pk2[..]);
    assert_eq!(Stmt::Debit(d).encode().err(), Some(Reject::Length));
}

/// K3-0004 (pinned): the op 1 lengths of the two PQZL ids never collide, so the length picks the form under each id; the
/// split forms append `u_f` and keep every earlier offset
#[test]
fn split_lengths_pinned() {
    let o = objs();
    let op1 = [
        Form::Transfer,
        Form::Transfer0,
        Form::TransferSplit,
        Form::TransferSplit0,
    ]
    .map(Form::stmt_len);
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(op1[i], op1[j], "op 1 lengths {i} / {j}");
        }
    }
    assert_eq!(
        Form::TransferSplit.stmt_len(),
        Form::Transfer.stmt_len() + PK_BYTES
    );
    assert_eq!(
        Form::TransferSplit0.stmt_len(),
        Form::Transfer0.stmt_len() + PK_BYTES
    );
    let want = match SET {
        "n2048-kmax1024" => (99_456, 82_944),
        "n2304-kmax4096" => (111_744, 93_184),
        "n2560-kmax16384" => (124_032, 103_424),
        "n2816-kmax65536" => (136_320, 113_664),
        s => panic!("no pinned split lengths for {s}"),
    };
    assert_eq!(
        (
            Form::TransferSplit.stmt_len(),
            Form::TransferSplit0.stmt_len()
        ),
        want
    );
    for (f, g) in [
        (Form::Transfer, Form::TransferSplit),
        (Form::Transfer0, Form::TransferSplit0),
    ] {
        let (a, b) = (build(f, &o, &PQZL_ID), build(g, &o, &PQZL_SPLIT_ID));
        assert_eq!(a[..32], b[..32]);
        assert_eq!(a[64..], b[64..a.len()], "{g:?}: earlier offsets moved");
        assert_eq!(&b[a.len()..], &o.pk2[..], "{g:?}: u_f last");
    }
}

#[test]
fn fields_land_where_the_spec_says() {
    let o = objs();
    let b = build(Form::Transfer, &o, &PQZL_ID);
    assert_eq!(&b[256 + 24..288], &7u64.to_be_bytes()); // fee word at 256
    assert_eq!(b[448 + 31], 1); // auditorOn at 448
    assert_eq!(&b[640..640 + PK_BYTES], &o.pk[..]); // pk_f
    assert_eq!(&b[640 + 2 * PK_BYTES..640 + 3 * PK_BYTES], &o.pk3[..]); // pk_a
    assert_eq!(&b[b.len() - V_BYTES..], &o.v3[..]); // v_a last
    let b0 = build(Form::Transfer0, &o, &PQZL_ID);
    assert_eq!(b0[448 + 31], 0);
    assert_eq!(&b0[b0.len() - V_BYTES..], &o.v2[..]); // v_f last
    match parse(OP_TRANSFER, &b0).unwrap() {
        Stmt::Debit(d) => {
            assert_eq!((d.fee(), d.amount()), (7, 0));
            assert!(d.pk_a.is_none() && d.v_a.is_none());
            assert_eq!(d.pk_t.unwrap(), &o.pk2[..]);
            assert_eq!(d.t, &o.ct[..]);
        }
        _ => panic!(),
    }
    let d = build(Form::DiscloseAuditor, &o, &PQZL_ID);
    assert_eq!(&d[224 + 24..256], &123_456u64.to_be_bytes()); // amount at 224
    assert_eq!(&d[288..288 + PK_BYTES], &o.pk[..]); // pk at 288
    let r = build(Form::Register, &o, &PQZL_ID);
    assert_eq!(&r[64..96], &[7u8; 32]);
}

fn with(b: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    v[at..at + bytes.len()].copy_from_slice(bytes);
    v
}

#[test]
fn every_d15_r6_rule_rejects() {
    let o = objs();
    let t = build(Form::Transfer, &o, &PQZL_ID);
    let t0 = build(Form::Transfer0, &o, &PQZL_ID);
    let bu = build(Form::Burn, &o, &PQZL_ID);
    let rf = build(Form::Refresh, &o, &ID2);
    let ds = build(Form::DiscloseSender, &o, &PQZL_ID);
    let dr = build(Form::DiscloseReceiver, &o, &ID2);
    let da = build(Form::DiscloseAuditor, &o, &PQZL_ID);
    let rg = build(Form::Register, &o, &ID2);
    let cases: Vec<(&str, u8, Vec<u8>, Reject)> = vec![
        (
            "coefficient = q",
            1,
            with(&t, 640, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = 2^LOG2Q",
            1,
            with(&t, 640, &(1u64 << LOG2Q).to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = q in v_a",
            1,
            with(&t, t.len() - 8, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = q in R_TX0",
            1,
            with(&t0, 700, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = q in pk (register)",
            3,
            with(&rg, 96, &u64::MAX.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = q in v (disclose)",
            4,
            with(&ds, ds.len() - 8, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        ("fee top byte != 0", 1, with(&t, 256, &[1]), Reject::Fee),
        ("fee = 2^64", 1, with(&t, 256 + 23, &[1]), Reject::Fee),
        (
            "burn amount >= 2^64",
            2,
            with(&bu, 288 + 5, &[0x80]),
            Reject::Amount,
        ),
        (
            "disclosure amount >= 2^64",
            4,
            with(&ds, 224, &[1]),
            Reject::Amount,
        ),
        // kind = OpeningKind + 256 w (R0-1): w = 0 for SENDER_S / RECEIVER_X, w < S_AUD for AUDITOR, the word < 2^16
        (
            "SENDER_S kind window 1",
            4,
            with(&ds, 256 + 30, &[1]),
            Reject::Kind,
        ),
        (
            "RECEIVER_X kind window 1",
            5,
            with(&dr, 256 + 30, &[1]),
            Reject::Kind,
        ),
        (
            "AUDITOR kind window S_AUD",
            5,
            with(&da, 256 + 30, &[S_AUD as u8]),
            Reject::Kind,
        ),
        (
            "AUDITOR kind window 255",
            5,
            with(&da, 256 + 30, &[0xff]),
            Reject::Kind,
        ),
        (
            "kind word >= 2^16",
            5,
            with(&da, 256 + 29, &[1]),
            Reject::Kind,
        ),
        ("kind word >= 2^64", 4, with(&ds, 256, &[1]), Reject::Kind),
        // T-36: the low byte is the form's OpeningKind (SENDER_S 0, RECEIVER_X 1, AUDITOR 2); positive controls: the
        // round trips (each form with its own byte) and the AUDITOR windows below
        (
            "SENDER_S low byte 1",
            4,
            with(&ds, 256 + 31, &[1]),
            Reject::Kind,
        ),
        (
            "SENDER_S low byte 2",
            4,
            with(&ds, 256 + 31, &[2]),
            Reject::Kind,
        ),
        (
            "RECEIVER_X low byte 0",
            5,
            with(&dr, 256 + 31, &[0]),
            Reject::Kind,
        ),
        (
            "RECEIVER_X low byte 2",
            5,
            with(&dr, 256 + 31, &[2]),
            Reject::Kind,
        ),
        (
            "AUDITOR low byte 1 (window 1)",
            5,
            with(&da, 256 + 30, &[1, 1]),
            Reject::Kind,
        ),
        (
            "AUDITOR low byte 0",
            5,
            with(&da, 256 + 31, &[0]),
            Reject::Kind,
        ),
        (
            "AUDITOR low byte 3",
            5,
            with(&da, 256 + 31, &[3]),
            Reject::Kind,
        ),
        (
            "transfer amount >= 2^64 (decoder stricter than R_TX)",
            1,
            with(&t, 288, &[1]),
            Reject::Amount,
        ),
        (
            "salt word top byte set",
            1,
            with(&t, 576, &[1]),
            Reject::Salt,
        ),
        (
            "salt word byte 15 set (R_TX0)",
            1,
            with(&t0, 591, &[0x80]),
            Reject::Salt,
        ),
        (
            "burn salt word byte 0 set",
            2,
            with(&bu, 576, &[0xff]),
            Reject::Salt,
        ),
        (
            "transfer amount != 0",
            1,
            with(&t, 288 + 31, &[1]),
            Reject::MustBeZero("amount"),
        ),
        (
            "transfer recipient != 0",
            1,
            with(&t, 320 + 12, &[1]),
            Reject::MustBeZero("recipient"),
        ),
        (
            "R_TX0 recipient != 0",
            1,
            with(&t0, 351, &[1]),
            Reject::MustBeZero("recipient"),
        ),
        (
            "burn toUA != 0",
            2,
            with(&bu, 192 + 31, &[1]),
            Reject::MustBeZero("toUA"),
        ),
        (
            "burn auditorOn != 0",
            2,
            with(&bu, 448 + 31, &[1]),
            Reject::MustBeZero("auditorOn"),
        ),
        (
            "burn salt != 0 (low half)",
            2,
            with(&bu, 607, &[1]),
            Reject::MustBeZero("salt"),
        ),
        (
            "refresh toUA != 0",
            2,
            with(&rf, 200, &[1]),
            Reject::MustBeZero("toUA"),
        ),
        (
            "refresh amount != 0",
            2,
            with(&rf, 319, &[1]),
            Reject::MustBeZero("amount"),
        ),
        (
            "refresh recipient != 0",
            2,
            with(&rf, 340, &[1]),
            Reject::MustBeZero("recipient"),
        ),
        (
            "refresh auditorOn != 0",
            2,
            with(&rf, 479, &[1]),
            Reject::MustBeZero("auditorOn"),
        ),
        (
            "refresh salt != 0 (low half)",
            2,
            with(&rf, 600, &[1]),
            Reject::MustBeZero("salt"),
        ),
        (
            "auditorOn = 2",
            1,
            with(&t, 448 + 31, &[2]),
            Reject::AuditorOn,
        ),
        (
            "auditorOn = 0 on 83,072 B (dummy auditor)",
            1,
            with(&t, 448 + 31, &[0]),
            Reject::AuditorOn,
        ),
        (
            "auditorOn = 1 on 66,560 B",
            1,
            with(&t0, 448 + 31, &[1]),
            Reject::AuditorOn,
        ),
        (
            "auditorOn high byte",
            1,
            with(&t, 448, &[1]),
            Reject::AuditorOn,
        ),
        ("length - 1", 1, t[..t.len() - 1].to_vec(), Reject::Length),
        ("length + 1", 1, [&t[..], &[0]].concat(), Reject::Length),
        (
            "R_TX0 length + 1",
            1,
            [&t0[..], &[0]].concat(),
            Reject::Length,
        ),
        (
            "burn length - 1",
            2,
            bu[..bu.len() - 1].to_vec(),
            Reject::Length,
        ),
        (
            "register length + 1",
            3,
            [&rg[..], &[0]].concat(),
            Reject::Length,
        ),
        (
            "wrong opTag for op (transfer under op 2)",
            2,
            t.clone(),
            Reject::OpTag,
        ),
        (
            "REFRESH tag under op 1",
            1,
            with(&t, 0, &Form::Refresh.op_tag()),
            Reject::OpTag,
        ),
        (
            "AUDITOR tag under op 4",
            4,
            with(&ds, 0, &Form::DiscloseAuditor.op_tag()),
            Reject::OpTag,
        ),
        (
            "unknown proofSystemId",
            1,
            with(&t, 32, &[0; 32]),
            Reject::ProofSystemId,
        ),
        (
            "retired STARK id",
            3,
            with(
                &rg,
                32,
                &RETIRED_IDS
                    .iter()
                    .find(|r| r.0.contains("stark"))
                    .unwrap()
                    .1,
            ),
            Reject::ProofSystemId,
        ),
        ("unknown op 0", 0, t.clone(), Reject::Op),
        ("op 1 statement under op 7", 7, t.clone(), Reject::OpTag),
        ("unknown op 8", 8, t.clone(), Reject::Op),
        ("SELFTEST with a statement", 6, vec![0], Reject::Op),
        ("empty statement op 1", 1, vec![], Reject::OpTag),
    ];
    for (what, op, b, want) in cases {
        assert_eq!(parse(op, &b).err(), Some(want), "{what}");
    }
    assert_eq!(parse(6, &[]), Ok(Stmt::SelfTest));
    // the AUDITOR windows below S_AUD are accepted (R0-1), with the AUDITOR byte 2 (T-36)
    for w in 0..S_AUD {
        assert!(
            parse(5, &with(&da, 256 + 30, &[w as u8, 2])).is_ok(),
            "AUDITOR window {w}"
        );
    }
    for (f, b) in [
        (Form::DiscloseSender, &ds),
        (Form::DiscloseReceiver, &dr),
        (Form::DiscloseAuditor, &da),
    ] {
        assert_eq!(
            b[256 + 31] as u64,
            f.opening_kind().unwrap(),
            "{f:?}'s builder byte"
        );
    }
}

#[test]
fn bundle_and_opening() {
    let o = objs();
    for v_a in [Some(&o.v3[..]), None] {
        let b = LegacyBundle {
            salt: [3; 16],
            u: &o.u,
            v_t: &o.v1,
            v_a,
            to_ua: [9; 32],
        };
        let e = b.encode().unwrap();
        assert_eq!(
            e.len(),
            if v_a.is_some() {
                LEGACY_BUNDLE_BYTES
            } else {
                LEGACY_BUNDLE0_BYTES
            }
        );
        assert_eq!(legacy_parse_bundle(&e).unwrap(), b);
        assert_eq!(legacy_parse_bundle(&e[1..]).err(), Some(Reject::Length));
        assert_eq!(
            legacy_parse_bundle(&with(&e, 16, &Q.to_be_bytes())).err(),
            Some(Reject::Coefficient)
        );
        for plen in [0usize, 1, 31, 32, 33, 42_741] {
            let proof: Vec<u8> = (0..plen).map(|i| i as u8).collect();
            let op = legacy_opening(&e, &proof);
            assert_eq!(op.len() % 32, 0);
            assert_eq!(legacy_parse_opening(&op), Ok((&e[..], &proof[..])));
            assert_eq!(
                legacy_parse_opening(&[&op[..], &[0; 32]].concat()).err(),
                Some(Reject::Opening),
                "trailing"
            );
            assert_eq!(
                legacy_parse_opening(&op[..op.len() - 1]).err(),
                Some(Reject::Opening),
                "short"
            );
            assert_eq!(
                legacy_parse_opening(&with(&op, 31, &[96])).err(),
                Some(Reject::Opening),
                "head offset"
            );
            if plen % 32 != 0 {
                let last = op.len() - 1;
                assert_eq!(
                    legacy_parse_opening(&with(&op, last, &[1])).err(),
                    Some(Reject::Opening),
                    "padding"
                );
            }
        }
    }
    // length words near 2^64: rejected, no overflow (debug builds check arithmetic)
    for n in [
        u64::MAX,
        u64::MAX - 31,
        u64::MAX - 63,
        (usize::MAX - 40) as u64,
        1 << 40,
    ] {
        let mut op = legacy_opening(&[1; 33], &[2; 5]);
        op[64..96].copy_from_slice(&u64_word(n));
        assert_eq!(
            legacy_parse_opening(&op).err(),
            Some(Reject::Opening),
            "bundle length {n}"
        );
        let mut op = legacy_opening(&[1; 33], &[2; 5]);
        op[160..192].copy_from_slice(&u64_word(n));
        assert_eq!(
            legacy_parse_opening(&op).err(),
            Some(Reject::Opening),
            "proof length {n}"
        );
        let mut op = legacy_opening(&[1; 33], &[2; 5]);
        op[32..64].copy_from_slice(&u64_word(n));
        assert_eq!(
            legacy_parse_opening(&op).err(),
            Some(Reject::Opening),
            "second offset {n}"
        );
    }
    // the opening layout of pqz_kat.py's self-test: bundle 33 B, proof 5 B
    let op = legacy_opening(&[1; 33], &[2; 5]);
    assert_eq!(op.len(), 64 + 32 + 64 + 32 + 32);
    assert_eq!(&op[..64], &[u64_word(64), u64_word(160)].concat()[..]);
}

#[test]
fn precompile_input() {
    let o = objs();
    let t0 = build(Form::Transfer0, &o, &PQZL_ID);
    let proof = vec![0x5a; 42_415];
    let inp = input(OP_TRANSFER, &t0, &proof);
    let d = decode_input(&inp).unwrap();
    assert_eq!(
        (d.op, d.stmt.form(), d.proof.len(), d.stmt_bytes),
        (1, Some(Form::Transfer0), 42_415, &t0[..])
    );
    assert_eq!(
        decode_input(&input(OP_TRANSFER, &t0, &[])).err(),
        Some(Reject::ProofLength)
    );
    let big = vec![1; MAX_PROOF_PQZL + 1];
    assert_eq!(
        decode_input(&input(OP_TRANSFER, &t0, &big)).err(),
        Some(Reject::ProofLength)
    );
    let h = build(Form::Transfer, &o, &ID2);
    if HAS_PQZH {
        assert!(decode_input(&input(OP_TRANSFER, &h, &big)).is_ok()); // PQZH bound is larger
    }
    let max = vec![1; max_proof(&ID2).unwrap()];
    assert!(decode_input(&input(OP_TRANSFER, &h, &max)).is_ok()); // the largest R_TX input (n2048-kmax1024: 345,221 B)
    assert_eq!(
        decode_input(&input(OP_TRANSFER, &h, &[max.as_slice(), &[1]].concat())).err(),
        Some(Reject::ProofLength)
    );
    let mut over = input(OP_TRANSFER, &h, &max);
    over.resize(MAX_INPUT + 1, 0);
    assert_eq!(decode_input(&over).err(), Some(Reject::Input));
    let mut bad_len = inp.clone();
    bad_len[1..5].copy_from_slice(&(inp.len() as u32).to_be_bytes());
    assert_eq!(decode_input(&bad_len).err(), Some(Reject::Input));
    let mut short_len = inp.clone(); // length field one short: the statement is cut, its last byte joins the proof
    short_len[1..5].copy_from_slice(&((t0.len() - 1) as u32).to_be_bytes());
    assert_eq!(decode_input(&short_len).err(), Some(Reject::Length));
    assert_eq!(
        decode_input(&[6, 0, 0, 0, 0]).map(|d| d.stmt),
        Ok(Stmt::SelfTest)
    );
    assert_eq!(
        decode_input(&[6, 0, 0, 0, 0, 1]).err(),
        Some(Reject::ProofLength)
    );
    assert_eq!(decode_input(&[6, 0, 0, 0, 1, 0]).err(), Some(Reject::Op));
    assert_eq!(decode_input(&[1, 0, 0]).err(), Some(Reject::Input));
}

#[test]
fn coefficient_codec() {
    let c: Vec<u64> = (0..N as u64).map(|i| (i * 2_147_483_647) % Q).collect();
    let mut b = Vec::new();
    write_coeffs(&c, &mut b).unwrap();
    check_pk(&b).unwrap();
    let mut back = vec![0u64; N];
    read_coeffs(&b, &mut back).unwrap();
    assert_eq!(back, c);
    assert_eq!(write_coeffs(&[Q], &mut b).err(), Some(Reject::Coefficient));
    assert_eq!(check_ct(&b).err(), Some(Reject::Length));
    assert_eq!(
        read_coeffs(&Q.to_be_bytes(), &mut back[..1]).err(),
        Some(Reject::Coefficient)
    );
    assert_eq!(word_u64(&u64_word(u64::MAX)), Some(u64::MAX));
}

// ---- op 7 `R_TXM` (P6-ANON S2: plan §4, D6, R4)

/// A valid op 7 statement: M keys / legs, G groups, auditor on / off, the given fee.
fn build_multi(id: &Word, m: usize, aud: bool, fee: u64) -> Vec<u8> {
    let g = groups(m, aud);
    let (pks, us, vs, v_as) = (
        poly_bytes(m * K * D, 11),
        poly_bytes(g * K * D, 12),
        poly_bytes(16 * m, 13),
        poly_bytes(16 * m, 14),
    );
    let (pk_f, pk_a, t, v_f) = (
        poly_bytes(K * D, 1),
        poly_bytes(K * D, 3),
        poly_bytes(K * D + 16, 4),
        poly_bytes(16, 7),
    );
    let mut header = Multi::header(id, m, aud);
    header[H_FEE] = u64_word(fee);
    header[H_RECIPIENTS_HASH] = [0x5c; 32];
    header[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
    let s = Multi {
        header,
        m,
        pk_f: &pk_f,
        pks: &pks,
        pk_a: aud.then_some(&pk_a[..]),
        t: &t,
        us: &us,
        vs: &vs,
        v_f: &v_f,
        v_as: aud.then_some(&v_as[..]),
    };
    s.encode().unwrap()
}

#[test]
fn multi_lengths_and_sets() {
    // n2048-kmax1024 (S_AUD = 2): the audited lengths with ceil(M / 2) groups (R0-1)
    let want = [
        (1, 83_072, 66_560),
        (2, 99_712, 83_072),
        (4, 149_376, 116_096),
        (8, 248_704, 198_528),
        (16, 447_360, 363_392),
    ];
    for (m, on, off) in want {
        if SET == "n2048-kmax1024" {
            assert_eq!(
                (multi_len(m, true), multi_len(m, false)),
                (on, off),
                "M = {m}"
            );
        }
        let (pk, v) = (PK_BYTES, V_BYTES);
        assert_eq!(
            multi_len(m, true),
            640 + 3 * pk + 2 * v + (pk + 2 * v) * m + pk * m.div_ceil(S_AUD)
        );
        assert_eq!(
            multi_len(m, false),
            640 + 2 * pk + 2 * v + (pk + v) * m + pk * m.div_ceil(4)
        );
    }
    assert_eq!(
        [1, 2, 4, 5, 8, 9, 16].map(|m| groups(m, false)),
        [1, 1, 1, 2, 2, 3, 4]
    );
    assert_eq!(
        [1, 2, 3, 4, 8].map(|m| groups(m, true)),
        [1, 2, 3, 4, 8].map(|m: usize| m.div_ceil(S_AUD))
    );
    // M = 1 has op 1's lengths (F6); the lengths of the union of built sets are distinct except (M = 1, on) =
    // (M = 2, off), whose object counts are equal: the header's M and auditorOn words pick the shape (R4 as built)
    assert_eq!(
        (multi_len(1, true), multi_len(1, false)),
        (Form::Transfer.stmt_len(), Form::Transfer0.stmt_len())
    );
    let shapes: Vec<(usize, bool)> = [1, 2, 4, 8, 16]
        .iter()
        .flat_map(|&m| [(m, true), (m, false)])
        .collect();
    for (i, &a) in shapes.iter().enumerate() {
        for &b in &shapes[i + 1..] {
            let same = multi_len(a.0, a.1) == multi_len(b.0, b.1);
            assert_eq!(same, (a, b) == ((1, true), (2, false)), "{a:?} {b:?}");
        }
    }
    #[cfg(not(feature = "oversize"))]
    assert_eq!(
        (built_legs(&PQZL_ID), built_legs(&PQZH_ID)),
        (
            &[1, 2, 4, 8][..],
            if HAS_PQZH { &[1, 2, 4][..] } else { &[][..] }
        )
    );
    assert!(built_legs(&[0; 32]).is_empty());
    // D8 / D20: every built op 7 shape leaves room for MAX_PROOF(id) within MAX_INPUT (owner 2026-10-25, the R0 review
    // fix: MAX_INPUT 512 KiB and MAX_PROOF_PQZH 320 KiB at every PQZH set; the largest PQZH input 5 + 165,760 + 327,680
    // = 493,445 at n2560-kmax16384 (4, on), n2304-kmax4096 (4, on) with G = 2: 5 + 167,808 + 327,680 = 495,493;
    // n2816-kmax65536, PQZL only: (8, on), 5 + 295,808 + 98,304 = 394,117)
    #[cfg(not(feature = "oversize"))]
    for id in ids() {
        for aud in [true, false] {
            for &m in built_legs(&id) {
                assert!(
                    5 + multi_len(m, aud) + max_proof(&id).unwrap() <= MAX_INPUT,
                    "M = {m}, A = {aud}"
                );
            }
        }
    }
    assert_eq!(OP_TAG_TRANSFER_MULTI[..4], [0x6f, 0x6a, 0x77, 0x3a]);
}

#[test]
fn multi_round_trip_every_built_shape_fee_0() {
    for id in ids() {
        for aud in [true, false] {
            for &m in built_legs(&id) {
                for fee in [0, 7, u64::MAX] {
                    let b = build_multi(&id, m, aud, fee);
                    assert_eq!(b.len(), multi_len(m, aud));
                    let s = parse_multi(&b).unwrap_or_else(|e| panic!("M = {m}, A = {aud}: {e:?}"));
                    let g = groups(m, aud);
                    assert_eq!(
                        (s.m, s.pk_a.is_some(), s.fee(), s.groups()),
                        (m, aud, fee, g)
                    );
                    assert_eq!(
                        s.encode().unwrap(),
                        b,
                        "encode(parse(x)) != x, M = {m}, A = {aud}"
                    );
                    // §4 offsets
                    let a = aud as usize;
                    assert_eq!(
                        s.pk(m - 1),
                        &b[640 + PK_BYTES + PK_BYTES * (m - 1)..][..PK_BYTES]
                    );
                    let u0 = 640 + 2 * PK_BYTES + V_BYTES + PK_BYTES * (m + a);
                    assert_eq!(s.u(g - 1), &b[u0 + PK_BYTES * (g - 1)..][..PK_BYTES]);
                    let v0 = u0 + PK_BYTES * g;
                    assert_eq!(s.v(m - 1), &b[v0 + V_BYTES * (m - 1)..][..V_BYTES]);
                    assert_eq!(s.v_f, &b[v0 + V_BYTES * m..][..V_BYTES]);
                    if aud {
                        assert_eq!(s.v_a(m - 1).unwrap(), &b[b.len() - V_BYTES..]);
                    }
                    assert_eq!(&b[H_LEGS * 32..][..32], &u64_word(m as u64));
                    assert_eq!(&b[H_RECIPIENTS_HASH * 32..][..32], &[0x5c; 32]);
                }
            }
        }
    }
}

#[test]
fn multi_m1_body_is_op1_body() {
    // F6: at M = 1, G = 1 the body is op 1's (pk_f ‖ pk_t ‖ [pk_a] ‖ T ‖ u ‖ v_t ‖ v_f ‖ [v_a]); the header differs only
    // in opTag, word 192 (toUA vs recipientsHash) and word 320 (0 vs M)
    for aud in [true, false] {
        let b = build_multi(&PQZL_ID, 1, aud, 7);
        let s = parse_multi(&b).unwrap();
        let mut h = s.header;
        h[H_OPTAG] = Form::Transfer.op_tag();
        h[H_TO] = [0x5c; 32];
        h[H_RECIPIENT] = [0; 32];
        let d = Debit {
            form: if aud { Form::Transfer } else { Form::Transfer0 },
            header: h,
            pk_f: s.pk_f,
            pk_t: Some(s.pk(0)),
            pk_a: s.pk_a,
            t: s.t,
            u: s.u(0),
            v_t: Some(s.v(0)),
            v_f: s.v_f,
            v_a: s.v_a(0),
            u_f: None,
        };
        let op1 = Stmt::Debit(d).encode().unwrap();
        assert!(parse(OP_TRANSFER, &op1).is_ok());
        assert_eq!(op1[HEADER_BYTES..], b[HEADER_BYTES..], "A = {aud}");
        let diff: Vec<usize> = (0..20)
            .filter(|&i| op1[32 * i..32 * i + 32] != b[32 * i..32 * i + 32])
            .collect();
        assert_eq!(diff, [H_OPTAG, H_LEGS]); // word 192 equal here by construction
                                             // the forms never decode as each other
        assert_eq!(parse_multi(&op1).err(), Some(Reject::OpTag));
        assert_eq!(parse(OP_TRANSFER, &b).err(), Some(Reject::OpTag));
    }
}

#[test]
fn multi_every_rule_rejects() {
    let l = build_multi(&PQZL_ID, 2, true, 0);
    let l0 = build_multi(&PQZL_ID, 4, false, 5);
    let h = build_multi(&ID2, 4, false, 1);
    let word = |x: u64| u64_word(x);
    #[allow(unused_mut)]
    let mut cases: Vec<(&str, Vec<u8>, Reject)> = vec![
        ("length - 1", l[..l.len() - 1].to_vec(), Reject::Length),
        ("length + 1", [&l[..], &[0]].concat(), Reject::Length),
        (
            "M = 3 length, M word 2",
            build_multi_len(&l, multi_len(3, true)),
            Reject::Length,
        ),
        (
            "M = 0 length (50,048 B), M word 2",
            build_multi_len(&l, multi_len(0, true)),
            Reject::Length,
        ),
        ("header cut (639 B)", l[..639].to_vec(), Reject::Length),
        (
            "M word 0",
            with(&build_multi(&PQZL_ID, 1, true, 0), 320, &word(0)),
            Reject::Legs,
        ),
        ("M word 3", with(&l, 320, &word(3)), Reject::Legs),
        ("M word high byte", with(&l, 320, &[1]), Reject::Legs),
        (
            "M word 4 on the M = 2 length",
            with(&l, 320, &word(4)),
            Reject::Length,
        ),
        (
            "M word 1 on the M = 2 length",
            with(&l, 320, &word(1)),
            Reject::Length,
        ),
        (
            "auditorOn 0 on an auditor-on statement",
            with(&l, 448, &word(0)),
            Reject::Length,
        ),
        (
            "auditorOn 1 on an auditor-off statement",
            with(&l0, 448, &word(1)),
            Reject::Length,
        ),
        ("auditorOn 2", with(&h, 448, &word(2)), Reject::AuditorOn),
        (
            "auditorOn high byte",
            with(&h, 448, &[1]),
            Reject::AuditorOn,
        ),
        (
            "amount 1",
            with(&l, 288, &word(1)),
            Reject::MustBeZero("amount"),
        ),
        ("amount >= 2^64", with(&l, 288 + 23, &[1]), Reject::Amount),
        ("fee >= 2^64", with(&l, 256, &[1]), Reject::Fee),
        (
            "salt word high half",
            with(&l0, 576 + 3, &[1]),
            Reject::Salt,
        ),
        (
            "coefficient = q in pk_f",
            with(&l, 640, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = q in pk_1",
            with(&l, 640 + 2 * PK_BYTES, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = 2^LOG2Q in u_0",
            with(
                &h,
                640 + 2 * PK_BYTES + V_BYTES + 4 * PK_BYTES,
                &(1u64 << LOG2Q).to_be_bytes(),
            ),
            Reject::Coefficient,
        ),
        (
            "coefficient = q in v_{a,M-1}",
            with(&l, l.len() - 8, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "coefficient = q in v_f (auditor off)",
            with(&l0, l0.len() - 8, &Q.to_be_bytes()),
            Reject::Coefficient,
        ),
        (
            "op 1 opTag",
            with(&l, 0, &Form::Transfer.op_tag()),
            Reject::OpTag,
        ),
        ("opTag bit", with(&l, 31, &[l[31] ^ 1]), Reject::OpTag),
        (
            "unknown proofSystemId",
            with(&l, 32, &[0; 32]),
            Reject::ProofSystemId,
        ),
        ("empty", vec![], Reject::OpTag),
    ];
    #[cfg(not(feature = "oversize"))]
    cases.push((
        "PQZL M = 16 (oversize only)",
        with(&build_multi_len(&l, multi_len(16, true)), 320, &word(16)),
        Reject::Legs,
    ));
    #[cfg(not(feature = "oversize"))]
    if HAS_PQZH {
        cases.extend([
            (
                "PQZH M = 8 (not built)",
                with(&build_multi_len(&h, multi_len(8, false)), 320, &word(8)),
                Reject::Legs,
            ),
            (
                "PQZH M = 8 length, M word 4",
                build_multi_len(&h, multi_len(8, false)),
                Reject::Length,
            ),
        ]);
    }
    for (what, b, want) in cases {
        assert_eq!(parse_multi(&b).err(), Some(want), "{what}");
    }
    // 83,072 B: (M = 1, on) relabelled (M = 2, off) is another valid statement; the words decide, the objects shift
    let one = build_multi(&PQZL_ID, 1, true, 0);
    let two = with(&with(&one, 320, &word(2)), 448, &word(0));
    let (a, b) = (parse_multi(&one).unwrap(), parse_multi(&two).unwrap());
    assert_eq!(
        (a.m, a.pk_a.is_some(), b.m, b.pk_a.is_some()),
        (1, true, 2, false)
    );
    assert_eq!(
        (b.pk(1), b.v(1), b.v_f),
        (a.pk_a.unwrap(), a.v_f, a.v_a(0).unwrap())
    );
    assert_eq!(b.encode().unwrap(), two);
    // S3: op 7 goes through parse / decode_input as Stmt::Multi (no Form); the decoder's reasons are parse_multi's
    let s7 = parse(OP_TRANSFER_MULTI, &l).unwrap();
    let want = Stmt::Multi(parse_multi(&l).unwrap());
    assert_eq!(
        (&s7, s7.form(), s7.proof_system_id()),
        (&want, None, Some(&PQZL_ID))
    );
    assert_eq!(s7.encode().unwrap(), l);
    let inp = input(OP_TRANSFER_MULTI, &l, &[1; 100]);
    let d = decode_input(&inp).unwrap();
    assert_eq!(
        (d.op, d.stmt_bytes, d.proof.len()),
        (OP_TRANSFER_MULTI, &l[..], 100)
    );
    assert_eq!(
        decode_input(&input(OP_TRANSFER_MULTI, &l, &[])).err(),
        Some(Reject::ProofLength)
    );
    assert_eq!(
        decode_input(&input(OP_TRANSFER_MULTI, &l, &vec![1; MAX_PROOF_PQZL + 1])).err(),
        Some(Reject::ProofLength)
    );
    for (what, b, want) in [
        ("M word 3", with(&l, 320, &word(3)), Reject::Legs),
        ("length + 1", [&l[..], &[0]].concat(), Reject::Length),
    ] {
        assert_eq!(parse(OP_TRANSFER_MULTI, &b).err(), Some(want), "{what}");
        assert_eq!(
            decode_input(&input(OP_TRANSFER_MULTI, &b, &[1; 100])).err(),
            Some(want),
            "{what}"
        );
    }
    // op 7 bytes under op 1 and op 1 bytes under op 7: OpTag both ways
    assert_eq!(parse(OP_TRANSFER, &l).err(), Some(Reject::OpTag));
    // PQZH (4, on): MAX_PROOF_PQZH fits within MAX_INPUT 512 KiB at every set, one byte more is ProofLength
    // (n2816-kmax65536, no PQZH: the same with PQZL's MAX_PROOF_PQZL); n2048-kmax1024 had Input below 393,216 until the
    // R0 review fix
    let h4 = build_multi(&ID2, 4, true, 0);
    let mp = max_proof(&ID2).unwrap();
    let room = MAX_INPUT - 5 - multi_len(4, true);
    let (fit, over) = if room <= mp {
        (room, Reject::Input)
    } else {
        (mp, Reject::ProofLength)
    };
    assert!(room > mp);
    assert!(decode_input(&input(OP_TRANSFER_MULTI, &h4, &vec![1; fit])).is_ok());
    assert_eq!(
        decode_input(&input(OP_TRANSFER_MULTI, &h4, &vec![1; fit + 1])).err(),
        Some(over)
    );
    // an op 1 statement under op 7's decoder
    let o = objs();
    assert_eq!(
        parse_multi(&build(Form::Transfer, &o, &PQZL_ID)).err(),
        Some(Reject::OpTag)
    );
    // encode refuses objects that do not fit M / the auditor flag
    let s = parse_multi(&l).unwrap();
    assert_eq!(
        Multi { m: 3, ..s.clone() }.encode().err(),
        Some(Reject::Length)
    );
    assert_eq!(
        Multi {
            v_as: None,
            ..s.clone()
        }
        .encode()
        .err(),
        Some(Reject::Length)
    );
    assert_eq!(
        Multi {
            us: s.pks,
            ..s.clone()
        }
        .encode()
        .err(),
        Some(Reject::Length)
    );
    let mut hm = s.header;
    hm[H_LEGS] = word(4);
    assert_eq!(
        Multi {
            header: hm,
            ..s.clone()
        }
        .encode()
        .err(),
        Some(Reject::Legs)
    );
    let mut ha = s.header;
    ha[H_AUDITOR_ON] = word(0);
    assert_eq!(
        Multi { header: ha, ..s }.encode().err(),
        Some(Reject::AuditorOn)
    );
}

/// `b`'s header with a body of zeros to length `n` (a statement of another shape, every rule before Length holds)
fn build_multi_len(b: &[u8], n: usize) -> Vec<u8> {
    let mut v = b[..HEADER_BYTES].to_vec();
    v.resize(n, 0);
    v
}

#[cfg(feature = "oversize")]
#[test]
fn multi_oversize_shapes() {
    for id in ids() {
        assert_eq!(built_legs(&id), &[1, 2, 4, 8, 16]);
        for aud in [true, false] {
            for m in [4, 8, 16] {
                let b = build_multi(&id, m, aud, 0);
                assert_eq!(parse_multi(&b).unwrap().encode().unwrap(), b);
            }
        }
    }
}

/// a taxed statement's parts, every optional object in store
struct TaxObjs {
    o: Objs,
    vs: Vec<u8>,
    v_as: Vec<u8>,
}

fn tax_objs() -> TaxObjs {
    TaxObjs {
        o: objs(),
        vs: poly_bytes(48, 9),
        v_as: poly_bytes(48, 10),
    }
}

fn tax_block(fee_leg: bool) -> tax::TaxBlock {
    tax::TaxBlock {
        payee: [0x11; 32],
        tax_account: [0x22; 32],
        fee_payee: if fee_leg { [0x33; 32] } else { [0; 32] },
        tax_rate_lo: 80_000,
        tax_floor: 5,
        tax_rate_hi: 100_000,
        tax_cap: u64::MAX,
        min_amt: 500,
        fee_rate_lo: if fee_leg { 10_000 } else { 0 },
        fee_floor: if fee_leg { 7 } else { 0 },
        pay_id: [0x44; 32],
        env_hash: [0x55; 32],
    }
}

/// a statement of the form `(S, F, A)`; `tax_every_rule_rejects`' and `tax_id_serves_only_tax`'s positive control
fn build_tax(t: &TaxObjs, (s, f, a): (bool, bool, bool)) -> Vec<u8> {
    let mut header = tax::Tax::header(s, a);
    header[H_CHAIN_ID] = u64_word(22779);
    header[H_FROM] = [0x66; 32];
    header[H_FEE] = u64_word(3);
    header[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
    let legs = V_BYTES * (2 + f as usize);
    let o = &t.o;
    tax::Tax {
        header,
        block: tax_block(f),
        pk_f: &o.pk,
        pk_payee: &o.pk2,
        pk_tax: &o.pk3,
        pk_fee: f.then_some(&o.u[..]),
        pk_a: a.then_some(&o.pk[..]),
        sigma: &o.ct,
        u_pay: &o.u,
        u_fee: f.then_some(&o.pk2[..]),
        u_f: s.then_some(&o.pk3[..]),
        vs: &t.vs[..legs],
        v_f: &o.v2,
        v_as: a.then_some(&t.v_as[..legs]),
    }
    .encode()
    .unwrap()
}

fn tax_forms() -> impl Iterator<Item = (bool, bool, bool)> {
    tax::TAX_FORMS.iter().map(|f| (f.0, f.1, f.2))
}

/// one string field `"name": "value"` of the layout row of rule.json (no JSON parser in this crate)
fn rule_field<'a>(json: &'a str, name: &str) -> &'a str {
    let i = json.find(&alloc::format!("\"{name}\": \"")).unwrap() + name.len() + 5;
    &json[i..i + json[i..].find('"').unwrap()]
}

/// PTX-0001: the encoder's block of rule.json's layout row, whose twelve words are pairwise different, is the row's 384
/// bytes, at byte 640 of the statement (`clientkeys` `blockOrder` reads the same row)
#[test]
fn tax_block_order() {
    const RULE: &str = include_str!("../../../smartcontracts/vectors/tax/rule.json");
    let word = |k| hex32(rule_field(RULE, k).strip_prefix("0x").unwrap());
    let num = |k| rule_field(RULE, k).parse::<u64>().unwrap();
    let block = tax::TaxBlock {
        payee: word("payee"),
        tax_account: word("taxAccount"),
        fee_payee: word("feePayee"),
        tax_rate_lo: num("taxRateLo"),
        tax_floor: num("taxFloor"),
        tax_rate_hi: num("taxRateHi"),
        tax_cap: num("taxCap"),
        min_amt: num("minAmt"),
        fee_rate_lo: num("feeRateLo"),
        fee_floor: num("feeFloor"),
        pay_id: word("payId"),
        env_hash: word("envHash"),
    };
    let want = rule_field(RULE, "block").strip_prefix("0x").unwrap();
    let want: Vec<Word> = (0..12).map(|i| hex32(&want[64 * i..64 * i + 64])).collect();
    for i in 0..12 {
        assert!(!want[..i].contains(&want[i]), "word {i} repeats");
        assert_eq!(block.words()[i], want[i], "block word {i}");
    }
    let t = tax_objs();
    let b = build_tax(&t, (false, true, true));
    let mut x = tax::parse_tax(&b).unwrap();
    x.block = block;
    let b = x.encode().unwrap();
    assert_eq!(b[640..1024], want.concat()[..], "the block at byte 640");
    assert_eq!(tax::parse_tax(&b).unwrap().block, block);
}

/// §4.3: the formula, the encoder and the generated table agree on the eight forms (every set in CI)
#[test]
fn tax_len() {
    let t = tax_objs();
    for (s, f, a, code, n) in tax::TAX_FORMS {
        let b = build_tax(&t, (s, f, a));
        let (su, fu, au) = (s as usize, f as usize, a as usize);
        let want = 1024 + PK_BYTES * (5 + 2 * fu + au + su) + 128 * (4 + fu + au * (2 + fu));
        assert_eq!(
            (b.len(), tax::tax_len(s, f, a), n),
            (want, want, want),
            "{s} {f} {a}"
        );
        assert!(5 + b.len() + MAX_PROOF_PQZL <= MAX_INPUT);
        let x = tax::parse_tax(&b).unwrap();
        assert_eq!((x.form(), x.code(), x.legs()), ((s, f, a), code, 2 + fu));
        assert_eq!(x.encode().unwrap(), b, "round trip {s} {f} {a}");
        assert_eq!(parse(16, &b).unwrap(), Stmt::Tax(x));
        assert!(decode_input(&input(16, &b, &[1])).is_ok());
    }
    if SET == "n2304-kmax4096" {
        let want = [
            93_696, 112_384, 130_688, 149_504, 112_128, 130_816, 149_120, 167_936,
        ];
        assert_eq!(tax::TAX_FORMS.map(|f| f.4), want);
    }
    // where the objects land: the last form, every object present
    let b = build_tax(&t, (true, true, true));
    let x = tax::parse_tax(&b).unwrap();
    assert_eq!((x.pk_payee, x.pk_tax), (&t.o.pk2[..], &t.o.pk3[..]));
    assert_eq!(
        (x.pk_fee.unwrap(), x.pk_a.unwrap()),
        (&t.o.u[..], &t.o.pk[..])
    );
    assert_eq!(
        (x.u_fee.unwrap(), x.u_f.unwrap()),
        (&t.o.pk2[..], &t.o.pk3[..])
    );
    assert_eq!(
        (x.v(2), x.v_a(1).unwrap()),
        (&t.vs[256..], &t.v_as[128..256])
    );
    assert_eq!(
        b[1024 + 5 * PK_BYTES..][..CT_BYTES],
        t.o.ct[..],
        "sigma after the five keys"
    );
    // the encoder refuses objects that are not the form's
    for f in [
        |x: &mut tax::Tax| x.u_f = None,
        |x: &mut tax::Tax| x.pk_fee = None,
        |x: &mut tax::Tax| x.u_fee = None,
        |x: &mut tax::Tax| x.v_as = None,
        |x: &mut tax::Tax| x.block.fee_payee = [0; 32],
        |x: &mut tax::Tax| x.header[H_ID] = tax::PQZL_TAX_ID,
    ] {
        let mut y = x.clone();
        f(&mut y);
        assert_eq!(y.encode().err(), Some(Reject::Length));
    }
}

/// PTX-0021: a tax id serves `R_TX_TAX` only, and only the forms of its `S`; no other id serves it
#[test]
fn tax_id_serves_only_tax() {
    let (o, t) = (objs(), tax_objs());
    let psid = Some(Reject::ProofSystemId);
    for id in [tax::PQZL_TAX_ID, tax::PQZL_TAX_SPLIT_ID] {
        assert_eq!(max_proof(&id), Some(MAX_PROOF_PQZL));
        assert!(forms(&id).is_empty() && built_legs(&id).is_empty());
        for f in FORMS.iter().chain(&SPLIT_FORMS).copied() {
            let b = build(f, &o, &id);
            assert_eq!(parse(f.op(), &b).err(), psid, "{f:?} under a tax id");
        }
        for m in [1, 2, 4, 8] {
            let b = build_multi(&id, m, true, 0);
            assert_eq!(parse(7, &b).err(), psid, "op 7 M = {m} under a tax id");
        }
    }
    let mut old = ids();
    old.extend([PQZL_SPLIT_ID, [9; 32]]);
    old.extend(retired());
    old.extend(ALL_IDS.iter().filter(|x| x.0 != SET).map(|x| x.2));
    for form in tax_forms() {
        let b = build_tax(&t, form);
        assert!(parse(16, &b).is_ok(), "the control {form:?}");
        for id in &old {
            assert_eq!(parse(16, &with(&b, 32, id)).err(), psid, "{form:?}");
        }
        // the other tax id: S is the id's, so the length is another form's
        let other = if form.0 {
            tax::PQZL_TAX_ID
        } else {
            tax::PQZL_TAX_SPLIT_ID
        };
        assert_eq!(
            parse(16, &with(&b, 32, &other)).err(),
            Some(Reject::Length),
            "{form:?}"
        );
        // the op tag is op 16's alone
        for op in [1, 2, 3, 4, 5, 7] {
            assert_eq!(parse(op, &b).err(), Some(Reject::OpTag), "op {op}");
        }
    }
}

/// §4.3's decoder, one negative per rule, each one change from a valid statement of every form it applies to
#[test]
fn tax_every_rule_rejects() {
    let t = tax_objs();
    let blk = |i: usize| 640 + 32 * i;
    let q = Q.to_be_bytes();
    for form in tax_forms() {
        let (_, fee, _) = form;
        let ok = build_tax(&t, form);
        assert!(tax::parse_tax(&ok).is_ok(), "{form:?}");
        let rej = |b: &[u8], want: Reject, what: &str| {
            assert_eq!(tax::parse_tax(b).err(), Some(want), "{form:?}: {what}");
        };
        let w = |i: usize, x: u128| {
            let mut b = [0u8; 32];
            b[16..].copy_from_slice(&x.to_be_bytes());
            with(&ok, 32 * i, &b)
        };
        rej(&with(&ok, 31, &[ok[31] ^ 1]), Reject::OpTag, "op tag");
        rej(&with(&ok, 63, &[ok[63] ^ 1]), Reject::ProofSystemId, "id");
        rej(&ok[..32], Reject::ProofSystemId, "no id");
        rej(&ok[..639], Reject::Length, "a short header");
        rej(&ok[..1023], Reject::Length, "a short block");
        rej(&w(H_AUDITOR_ON, 2), Reject::AuditorOn, "auditorOn 2");
        rej(
            &w(H_AUDITOR_ON, 1 << 64),
            Reject::AuditorOn,
            "auditorOn 2^64",
        );
        rej(
            &w(H_AUDITOR_ON, 1 - form.2 as u128),
            Reject::Length,
            "auditorOn flipped",
        );
        rej(&ok[..ok.len() - 1], Reject::Length, "a byte short");
        rej(
            &with(&[&ok[..], &[0]].concat(), 0, &[]),
            Reject::Length,
            "a byte long",
        );
        let payee2 = if fee { [0u8; 32] } else { [0x33; 32] };
        rej(&with(&ok, blk(2), &payee2), Reject::Length, "feePayee is F");
        // the block's ranges: the bound itself passes, one above is refused by name
        for (i, name, max) in [
            (3, "taxRateLo", 1_000_000),
            (4, "taxFloor", u64::MAX as u128),
            (5, "taxRateHi", 1_000_000),
            (6, "taxCap", u64::MAX as u128),
            (7, "minAmt", u64::MAX as u128),
            (8, "feeRateLo", 1_000_000),
            (9, "feeFloor", u64::MAX as u128),
        ] {
            let at_bound = tax::parse_tax(&w(20 + i, max)).err();
            if i >= 8 && !fee {
                assert_eq!(at_bound, Some(Reject::MustBeZero(name)), "{form:?}");
                rej(&w(20 + i, 1), Reject::MustBeZero(name), "no fee leg");
            } else {
                assert_eq!(at_bound, None, "{form:?} {name} at its bound");
            }
            rej(&w(20 + i, max + 1), Reject::TaxWord(name), name);
            rej(
                &with(&ok, blk(i), &[1]),
                Reject::TaxWord(name),
                "a high byte",
            );
        }
        rej(&w(H_FEE, 1 << 64), Reject::Fee, "fee 2^64");
        rej(&w(H_AMOUNT, 1 << 64), Reject::Amount, "amount 2^64");
        rej(&with(&ok, 32 * H_SALT + 15, &[1]), Reject::Salt, "salt");
        for (i, name) in [
            (H_TO, "toUA"),
            (H_AMOUNT, "amount"),
            (H_RECIPIENT, "recipient"),
        ] {
            rej(&w(i, 1), Reject::MustBeZero(name), name);
        }
        for at in [1024, ok.len() - 8] {
            rej(&with(&ok, at, &q), Reject::Coefficient, "a coefficient q");
        }
        // a zero payee and a zero tax account decode: the token refuses them (spec 5.3 step 3, "a registered UA holding a PQZ
        // key"), as it does op 1's toUA
        for i in [0, 1] {
            assert!(tax::parse_tax(&with(&ok, blk(i), &[0; 32])).is_ok());
        }
    }
}

/// §4.3's order: a statement with two faults is refused for the one the decoder looks at first
#[test]
fn tax_order_of_the_rules() {
    let t = tax_objs();
    let ok = build_tax(&t, (true, true, true));
    let word = |b: &[u8], i: usize, x: u128| {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&x.to_be_bytes());
        with(b, 32 * i, &w)
    };
    let salt = |b: &[u8]| with(b, 32 * H_SALT + 15, &[1]);
    let cut = |b: &[u8]| b[..b.len() - 1].to_vec();
    let rate = word(&ok, 20 + 3, 1_000_001);
    let fee = word(&ok, H_FEE, 1 << 64);
    let last = ok.len() - 8;
    let rows = [
        (
            cut(&word(&ok, H_AUDITOR_ON, 2)),
            Reject::AuditorOn,
            "auditorOn, length",
        ),
        (cut(&rate), Reject::Length, "length, block range"),
        (
            word(&rate, H_FEE, 1 << 64),
            Reject::TaxWord("taxRateLo"),
            "block range, fee",
        ),
        (word(&fee, H_AMOUNT, 1 << 64), Reject::Fee, "fee, amount"),
        (
            salt(&word(&ok, H_AMOUNT, 1 << 64)),
            Reject::Amount,
            "amount, salt",
        ),
        (salt(&word(&ok, H_TO, 1)), Reject::Salt, "salt, zero words"),
        (
            with(&word(&ok, H_RECIPIENT, 1), last, &Q.to_be_bytes()),
            Reject::MustBeZero("recipient"),
            "zero words, coefficients",
        ),
    ];
    for (b, want, what) in rows {
        assert_eq!(tax::parse_tax(&b).err(), Some(want), "{what}");
    }
}

/// a statement of the form `f`, every object its own; `aud2_every_rule_rejects`' and `aud2_ids_serve_only_theirs`' positive
/// control
fn build_aud2(f: &'static aud2::Aud2Form) -> Vec<u8> {
    let (m, a, split) = (f.place.len(), f.aud, f.split);
    let taxed = f.op == aud2::OP_TRANSFER_TAX_AUD2;
    let mut header = aud2::Aud2::header(f);
    header[H_CHAIN_ID] = u64_word(22779);
    header[H_FROM] = [0x66; 32];
    header[H_FEE] = u64_word(3);
    header[H_SALT][16..].copy_from_slice(&[0xA5; 16]);
    if !taxed {
        header[H_TO] = [0x77; 32];
    }
    let block = taxed.then(|| tax_block(f.fee));
    let (keys, vs) = (poly_bytes(24 * N, 11), poly_bytes(16 * 32, 12));
    let mut k = keys.chunks(PK_BYTES);
    let mut v = vs.chunks(V_BYTES);
    let legs = poly_bytes(m * N, 13);
    let us = poly_bytes((f.groups - split as usize) * N, 14);
    let v_legs = poly_bytes(16 * m, 15);
    let v_as = poly_bytes(16 * m, 16);
    let v_cs = poly_bytes(16 * f.copies, 17);
    aud2::Aud2 {
        form: f,
        header,
        pay_id: block.map_or([0x44; 32], |b| b.pay_id),
        block,
        pk_f: k.next().unwrap(),
        pks: &legs,
        pk_a: a.then(|| k.next().unwrap()),
        pk_c: k.next().unwrap(),
        t: &poly_bytes(N + 16, 4),
        us: &us,
        u_f: split.then(|| k.next().unwrap()),
        vs: &v_legs,
        v_f: v.next().unwrap(),
        v_as: a.then_some(&v_as[..]),
        v_cs: &v_cs,
    }
    .encode()
    .unwrap()
}

/// SAU-0022 to SAU-0024 (SAU-0080 test 1, the codec half of 2): every generated form's length by the formula, its objects in the
/// spec's order, `encode(parse(x)) == x`, its own proof limit (owner 2026-12-29: 147,456 B at every set, inside `MAX_INPUT`)
#[test]
fn aud2_forms_round_trip() {
    assert_eq!(aud2::AUD2_FORMS.len(), 18);
    assert_eq!(aud2::MAX_PROOF_AUD2, 147_456);
    let mut codes: Vec<u8> = aud2::AUD2_FORMS.iter().map(|f| f.code).collect();
    codes.extend(tax::TAX_FORMS.iter().map(|f| f.3));
    codes.sort();
    codes.dedup();
    assert_eq!(codes.len(), 26, "a code is one form's");
    let two = SET == "n2048-kmax1024";
    for f in aud2::AUD2_FORMS {
        let (m, a, c) = (f.place.len(), f.aud as usize, f.copies);
        let taxed = f.op == aud2::OP_TRANSFER_TAX_AUD2;
        // the groups by the rules of SAU-0021 to SAU-0024, not by the table
        let groups = if !taxed && !f.split {
            m.div_ceil(if f.aud { aud2::S_AUD2 } else { S_AUD })
        } else if taxed && two && f.aud && !f.split {
            2
        } else {
            1 + f.fee as usize + f.split as usize
        };
        assert_eq!(f.groups, groups, "{}", f.name);
        assert_eq!(c, if taxed { 1 } else { m }, "{}", f.name);
        let head = HEADER_BYTES + if taxed { 384 } else { 32 };
        let want = head + PK_BYTES * (3 + m + a + groups) + 128 * (2 + m * (1 + a) + c);
        let b = build_aud2(f);
        assert_eq!((b.len(), f.stmt), (want, want), "{}", f.name);
        let x = aud2::parse_aud2(f.op, &b).unwrap_or_else(|e| panic!("{}: {e:?}", f.name));
        assert_eq!(x.form, f);
        assert_eq!(x.encode().unwrap(), b, "{}: encode(parse(x)) != x", f.name);
        assert_eq!(x.pay_id, [0x44; 32]);
        assert_eq!(b[head - if taxed { 64 } else { 32 }..][..32], [0x44; 32]);
        // the order of the spec's statement lines, spelled again
        let none = &[][..];
        let mut order = vec![x.pk_f, x.pks, x.pk_a.unwrap_or(none), x.pk_c, x.t, x.us];
        if taxed {
            order.extend([x.u_f.unwrap_or(none), x.vs, x.v_f]);
            // `[v_as] ‖ v_c`
            order.extend([x.v_as.unwrap_or(none), x.v_cs]);
        } else {
            order.extend([x.vs, x.v_f, x.v_as.unwrap_or(none), x.v_cs]);
            order.push(x.u_f.unwrap_or(none));
        }
        assert_eq!(b[head..], order.concat()[..], "{}: the objects", f.name);
        for (j, &(g, _)) in f.place.iter().enumerate() {
            assert_eq!(x.u(j), &x.us[g * PK_BYTES..][..PK_BYTES], "{}", f.name);
            assert_eq!(x.v_c(j).is_some(), j < c, "{}: C's copy of leg {j}", f.name);
        }
        assert_eq!(parse(f.op, &b).unwrap(), Stmt::Aud2(x));
        // the limit of the id, at its boundary
        assert!(
            5 + b.len() + aud2::MAX_PROOF_AUD2 <= MAX_INPUT,
            "{}",
            f.name
        );
        let at = |n: usize| decode_input(&input(f.op, &b, &vec![1; n])).err();
        assert_eq!(at(aud2::MAX_PROOF_AUD2), None, "{}", f.name);
        assert_eq!(at(aud2::MAX_PROOF_AUD2 + 1), Some(Reject::ProofLength));
        assert_eq!(at(0), Some(Reject::ProofLength));
    }
}

/// the ids of ops 18 and 19 are the only ones with the limit 147,456: every built PQZL id refuses a proof of 98,305 B, as before
/// (owner 2026-12-29)
#[test]
fn aud2_built_ids_keep_their_proof_limit() {
    let (o, t) = (objs(), tax_objs());
    let built = [
        (3, build(Form::Register, &o, &PQZL_ID)),
        (1, build(Form::TransferSplit, &o, &PQZL_SPLIT_ID)),
        (7, build_multi(&PQZL_ID, 8, true, 0)),
        (16, build_tax(&t, (false, true, true))),
        (16, build_tax(&t, (true, true, true))),
    ];
    for (op, b) in &built {
        let at = |n: usize| decode_input(&input(*op, b, &vec![1; n])).err();
        assert_eq!(at(98_304), None, "op {op}");
        assert_eq!(at(98_305), Some(Reject::ProofLength), "op {op}");
    }
    let d = build(Form::DiscloseAuditor2, &o, &aud2::PQZL_AUD2_ID);
    let at = |n: usize| decode_input(&input(5, &d, &vec![1; n])).err();
    assert_eq!(
        at(aud2::MAX_PROOF_AUD2),
        None,
        "C's disclosure at its limit"
    );
    assert_eq!(at(aud2::MAX_PROOF_AUD2 + 1), Some(Reject::ProofLength));
}

/// SAU-0025 (SAU-0080 tests 2 and 17): every pair of the set's ids differs; an id of ops 18 and 19 refuses every built form, every
/// other id refuses every form of theirs
#[test]
fn aud2_ids_serve_only_theirs() {
    let (o, t) = (objs(), tax_objs());
    let psid = Some(Reject::ProofSystemId);
    let mut every: Vec<Word> = ALL_IDS.iter().filter(|x| x.0 == SET).map(|x| x.2).collect();
    if pool::HAS_POOL {
        every.extend([pool::PQZH_POOL_ID_MDS, pool::PQZH_POOL_ID_P2]);
    }
    let n = if pool::HAS_POOL { 15 } else { 6 };
    assert_eq!(every.len(), n, "the ids the set generates");
    for i in 0..n {
        for j in 0..i {
            assert_ne!(every[i], every[j], "ids {i} and {j}");
        }
    }
    for id in [aud2::PQZL_AUD2_ID, aud2::PQZL_AUD2_SPLIT_ID] {
        assert!(built_legs(&id).is_empty());
        for f in FORMS.iter().chain(&SPLIT_FORMS).copied() {
            assert_eq!(parse(f.op(), &build(f, &o, &id)).err(), psid, "{f:?}");
        }
        for m in [1, 2, 4, 8] {
            for a in [true, false] {
                let b = build_multi(&id, m, a, 0);
                assert_eq!(parse(7, &b).err(), psid, "op 7 M = {m}");
            }
        }
        for form in tax_forms() {
            let b = with(&build_tax(&t, form), 32, &id);
            assert_eq!(parse(16, &b).err(), psid, "op 16 {form:?}");
        }
    }
    let mut old: Vec<Word> = every.clone();
    // by the constants: a codec that takes a built id for one of the two is what this looks for
    old.retain(|x| ![aud2::PQZL_AUD2_ID, aud2::PQZL_AUD2_SPLIT_ID].contains(x));
    old.push([9; 32]);
    old.extend(retired());
    old.extend(ALL_IDS.iter().filter(|x| x.0 != SET).map(|x| x.2));
    for f in aud2::AUD2_FORMS {
        let b = build_aud2(f);
        for id in &old {
            assert_eq!(parse(f.op, &with(&b, 32, id)).err(), psid, "{}", f.name);
        }
        // the other id reads the form of its own S: another length, or (where two forms share one) another form, never this
        let other = if f.split {
            aud2::PQZL_AUD2_ID
        } else {
            aud2::PQZL_AUD2_SPLIT_ID
        };
        if let Ok(x) = aud2::parse_aud2(f.op, &with(&b, 32, &other)) {
            assert!(
                x.form.split != f.split && x.form.stmt == f.stmt,
                "{}",
                f.name
            );
        }
        for op in (0..=23).filter(|&op| op != f.op) {
            assert!(
                decode_input(&input(op, &b, &[1])).is_err(),
                "{} under op {op}",
                f.name
            );
        }
    }
}

/// C's disclosure (SAU-0050, SAU-0025): op 5, its own op tag, kind 3 with a window below `S_AUD`, under `PQZL_AUD2_ID` alone; kind 3
/// is refused in the built disclosures
#[test]
fn aud2_disclosure() {
    let o = objs();
    let f = Form::DiscloseAuditor2;
    let id = aud2::PQZL_AUD2_ID;
    let b = build(f, &o, &id);
    let s = parse(5, &b).unwrap();
    assert_eq!((s.form(), s.proof_system_id()), (Some(f), Some(&id)));
    assert_eq!(s.encode().unwrap(), b);
    let kind = |b: &[u8], k: u64| with(b, 32 * DW_KIND, &u64_word(k));
    for w in 0..S_AUD as u64 {
        assert!(parse(5, &kind(&b, 3 + 256 * w)).is_ok(), "window {w}");
    }
    for k in [0, 1, 2, 4, 3 + 256 * S_AUD as u64, 3 + (1 << 16)] {
        assert_eq!(parse(5, &kind(&b, k)).err(), Some(Reject::Kind), "kind {k}");
    }
    let mut others = ids();
    others.extend([PQZL_SPLIT_ID, aud2::PQZL_AUD2_SPLIT_ID, tax::PQZL_TAX_ID]);
    for other in others {
        let r = parse(5, &with(&b, 32, &other)).err();
        assert_eq!(r, Some(Reject::ProofSystemId), "{other:x?}");
    }
    for f in [Form::DiscloseReceiver, Form::DiscloseAuditor] {
        let b = build(f, &o, &PQZL_ID);
        assert!(parse(5, &b).is_ok(), "the control");
        assert_eq!(parse(5, &kind(&b, 3)).err(), Some(Reject::Kind), "{f:?}");
        let b = with(&b, 32, &id);
        assert_eq!(parse(5, &b).err(), Some(Reject::ProofSystemId), "{f:?}");
    }
}

/// the decoder's rules, one negative per rule, each one change from a valid statement of every form it applies to
#[test]
fn aud2_every_rule_rejects() {
    let q = Q.to_be_bytes();
    for f in aud2::AUD2_FORMS {
        let taxed = f.op == aud2::OP_TRANSFER_TAX_AUD2;
        let multi = !taxed && !f.split;
        let ok = build_aud2(f);
        let rej = |b: &[u8], want: Reject, what: &str| {
            let got = aud2::parse_aud2(f.op, b).err();
            assert_eq!(got, Some(want), "{}: {what}", f.name);
        };
        let w = |i: usize, x: u128| {
            let mut b = [0u8; 32];
            b[16..].copy_from_slice(&x.to_be_bytes());
            with(&ok, 32 * i, &b)
        };
        rej(&with(&ok, 31, &[ok[31] ^ 1]), Reject::OpTag, "op tag");
        rej(&with(&ok, 63, &[ok[63] ^ 1]), Reject::ProofSystemId, "id");
        rej(&ok[..32], Reject::ProofSystemId, "no id");
        rej(&ok[..640], Reject::Length, "no word after the header");
        rej(&w(H_AUDITOR_ON, 2), Reject::AuditorOn, "auditorOn 2");
        rej(
            &w(H_AUDITOR_ON, 1 << 64),
            Reject::AuditorOn,
            "auditorOn 2^64",
        );
        let flip = w(H_AUDITOR_ON, 1 - f.aud as u128);
        rej(&flip, Reject::Length, "auditorOn flipped");
        rej(&ok[..ok.len() - 1], Reject::Length, "a byte short");
        rej(&[&ok[..], &[0]].concat(), Reject::Length, "a byte long");
        if multi {
            for m in [0, 3, 5, 16, 1 << 64] {
                rej(&w(H_LEGS, m), Reject::Legs, "an M not built");
            }
            let m = if f.place.len() == 8 { 4 } else { 8 };
            rej(&w(H_LEGS, m), Reject::Length, "another M");
        } else {
            let must = Reject::MustBeZero("recipient");
            rej(&w(H_RECIPIENT, 1), must, "recipient");
        }
        if taxed {
            rej(&w(H_TO, 1), Reject::MustBeZero("toUA"), "toUA");
            let payee2 = if f.fee { [0u8; 32] } else { [0x33; 32] };
            rej(
                &with(&ok, 640 + 64, &payee2),
                Reject::Length,
                "feePayee is F",
            );
            rej(&w(23, 1_000_001), Reject::TaxWord("taxRateLo"), "a rate");
        }
        rej(&w(H_FEE, 1 << 64), Reject::Fee, "fee");
        rej(&w(H_AMOUNT, 1 << 64), Reject::Amount, "amount 2^64");
        rej(&w(H_AMOUNT, 1), Reject::MustBeZero("amount"), "amount");
        rej(&with(&ok, 32 * H_SALT, &[1]), Reject::Salt, "salt");
        let body = if taxed { 1024 } else { 672 };
        for at in [body, ok.len() - 8] {
            rej(&with(&ok, at, &q), Reject::Coefficient, "a coefficient q");
        }
        // the encoder refuses objects that are not the form's
        for g in [
            |x: &mut aud2::Aud2| x.pk_a = if x.pk_a.is_some() { None } else { Some(x.pk_c) },
            |x: &mut aud2::Aud2| x.v_as = if x.v_as.is_some() { None } else { Some(x.v_cs) },
            |x: &mut aud2::Aud2| x.pk_c = &x.pk_c[8..],
            |x: &mut aud2::Aud2| x.v_cs = &[],
            |x: &mut aud2::Aud2| x.us = x.v_f,
            |x: &mut aud2::Aud2| x.u_f = if x.u_f.is_some() { None } else { Some(x.pk_c) },
        ] {
            let mut x = aud2::parse_aud2(f.op, &ok).unwrap();
            g(&mut x);
            assert_eq!(x.encode().err(), Some(Reject::Length), "{}", f.name);
        }
        let mut x = aud2::parse_aud2(f.op, &ok).unwrap();
        x.header[H_AUDITOR_ON] = u64_word(1 - f.aud as u64);
        assert_eq!(x.encode().err(), Some(Reject::AuditorOn), "{}", f.name);
    }
    assert_eq!(aud2::parse_aud2(16, &[]).err(), Some(Reject::Op));
}
