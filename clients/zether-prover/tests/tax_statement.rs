// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX_TAX`'s statement, decoder, range list and rule (spec 2026-12-22-zether-taxed-payment, ZTX-0010, ZTX-0011, ZTX-0013,
//! ZTX-0001) against `smartcontracts/vectors/zether/tax_{ids,ranges}.json` and the shared `tax/rule.json` (PTX-0013).

use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_json::Value;
use zether_prover::curve::{encode_scalar, keccak256, ua_of, Bls12381, Fr};
use zether_prover::tax::{
    is_wide, op_tag_tax, proof_system_id_tax, Amounts, Block, Range, Ranges, TaxStatement, PPM, W64,
};
use zether_prover::ZError;

type C = Bls12381;

fn load(name: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn num(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

fn block(w: &Value) -> Block {
    let id = |k: &str| -> [u8; 32] { hx(&w[k]).try_into().unwrap() };
    Block {
        payee: id("payee"),
        tax_account: id("taxAccount"),
        fee_payee: id("feePayee"),
        tax_rate_lo: num(&w["taxRateLo"]),
        tax_floor: num(&w["taxFloor"]),
        tax_rate_hi: num(&w["taxRateHi"]),
        tax_cap: num(&w["taxCap"]),
        min_amt: num(&w["minAmt"]),
        fee_rate_lo: num(&w["feeRateLo"]),
        fee_floor: num(&w["feeFloor"]),
        pay_id: id("payId"),
        env_hash: id("envHash"),
    }
}

fn amounts(r: &Value) -> Amounts {
    Amounts {
        n: num(&r["N"]),
        t: num(&r["T"]),
        f: num(&r["F"]),
        fee: num(&r["fee"]),
    }
}

/// ZTX-0010: the two values of the spec, the file's preimages and the functions.
#[test]
fn tax_ids() {
    let v = load("zether/tax_ids.json");
    let label = v["label"].as_str().unwrap();
    assert_eq!(label, "scaas/zether/sigma-bullets/bls12-381/n64-n64/v3");
    let id = keccak256(format!("{label}/tax").as_bytes());
    let tag = keccak256(v["opTagLabel"].as_str().unwrap().as_bytes());
    assert_eq!(proof_system_id_tax::<C>(), id);
    assert_eq!(op_tag_tax(), tag);
    assert_eq!(
        (hx(&v["proofSystemIdTax"]), hx(&v["opTag"])),
        (id.to_vec(), tag.to_vec())
    );
    assert_eq!(
        hex::encode(id),
        "d9341bc2b9eb773357c5c14a1cec92f760b6ad63fa00c5a256879b1f0abb1534"
    );
    assert_eq!(
        hex::encode(tag),
        "4601c8b1bc9eac785c087933a3b503ba6ebaae6471357a6881a68858c7e42fea"
    );
}

/// ZTX-0011: `928 + 6P + 4P·M` per form, each word and point at its place, and the decoder's inverse.
#[test]
fn tax_statement_len() {
    let v = load("zether/tax_ids.json");
    let rows = v["statements"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for r in rows {
        let m = if r["feeLeg"] == true { 3 } else { 2 };
        let b = hx(&r["statement"]);
        assert_eq!(b.len(), 928 + 6 * 128 + 4 * 128 * m);
        assert_eq!(b.len(), if m == 2 { 2_720 } else { 3_232 });
        assert_eq!(b.len(), TaxStatement::<C>::len_for(m == 3));
        assert_eq!(b[..32], op_tag_tax());
        assert_eq!(b[32..64], proof_system_id_tax::<C>());
        assert_eq!(b[512..896], block(&r["words"]).encode());
        assert_eq!(u64::from(b[927]), r["taxClass"].as_u64().unwrap());
        assert!(b[896..927].iter().all(|&x| x == 0));
        let mut at = 928;
        for k in ["yFrom", "yAuditor", "accC", "accD", "dOut", "cDeb"] {
            assert_eq!(b[at..at + 128], hx(&r[k]), "{k}");
            at += 128;
        }
        for l in r["legs"].as_array().unwrap() {
            for k in ["yTo", "cOut", "cAud", "dAud"] {
                assert_eq!(b[at..at + 128], hx(&l[k]), "{k}");
                at += 128;
            }
        }
        let st = TaxStatement::<C>::decode(&b).unwrap();
        assert_eq!(st.encode(), b);
        assert_eq!(st.legs.len(), m);
        assert_eq!(st.auditor_on(), r["auditorOn"] == true);
        st.token_rules(&st.y_a).unwrap();
        assert_eq!(st.block.payee, ua_of::<C>(&st.legs[0].y_t));
        // R = salt ‖ B_0 ‖ B_1 ‖ [B_2] (ZTX-0023)
        assert_eq!(st.record().len(), if m == 2 { 1_296 } else { 1_936 });
    }
}

fn put(b: &[u8], word: usize, v: u128) -> Vec<u8> {
    let mut b = b.to_vec();
    b[32 * word..32 * word + 16].fill(0);
    b[32 * word + 16..32 * word + 32].copy_from_slice(&v.to_be_bytes());
    b
}

fn refused(b: &[u8]) -> &'static str {
    match TaxStatement::<C>::decode(b) {
        Err(ZError::BadStatement(s)) => s,
        Err(e) => panic!("another error: {e}"),
        Ok(_) => panic!("decoded"),
    }
}

/// One negative per rule of the decoder, each one change from a statement that decodes, by the rule's own name although the
/// first point is off the curve: every word is checked before a point is read. Then every length.
#[test]
fn tax_decoder_negatives() {
    let v = load("zether/tax_ids.json");
    let with_leg = hx(&v["statements"][3]["statement"]);
    let no_leg = hx(&v["statements"][1]["statement"]);
    TaxStatement::<C>::decode(&with_leg).unwrap();
    TaxStatement::<C>::decode(&no_leg).unwrap();
    let spoil = |b: &[u8]| {
        let mut b = b.to_vec();
        b[928 + 127] ^= 1;
        b
    };
    assert!(matches!(
        TaxStatement::<C>::decode(&spoil(&with_leg)),
        Err(ZError::BadPoint(_))
    ));
    let (with_leg, no_leg) = (spoil(&with_leg), spoil(&no_leg));
    let mut tag = with_leg.clone();
    tag[..32].copy_from_slice(&keccak256(b"SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/HASH"));
    assert_eq!(refused(&tag), "opTag");
    let mut id = with_leg.clone();
    id[32..64].copy_from_slice(&zether_prover::curve::proof_system_id_multi::<C>());
    assert_eq!(refused(&id), "proofSystemId");
    // `M` is `feePayee`'s: the word cleared or set without its leg is a wrong length
    let clear = put(&put(&put(&with_leg, 18, 0), 24, 0), 25, 0);
    assert_eq!(refused(&clear), "tax statement length");
    assert_eq!(refused(&put(&no_leg, 18, 1)), "tax statement length");
    for (word, max, name) in [
        (9, W64 - 1, "tax: fee >= 2^64"),
        (19, PPM, "tax: taxRateLo"),
        (20, W64 - 1, "tax: taxFloor"),
        (21, PPM, "tax: taxRateHi"),
        (22, W64 - 1, "tax: taxCap"),
        (23, W64 - 1, "tax: minAmt"),
        (24, PPM, "tax: feeRateLo"),
        (25, W64 - 1, "tax: feeFloor"),
        (28, 16, "tax: taxClass"),
    ] {
        let at_max = TaxStatement::<C>::decode(&put(&with_leg, word, max));
        assert!(
            matches!(at_max, Err(ZError::BadPoint(_))),
            "{name} at its top"
        );
        assert_eq!(refused(&put(&with_leg, word, max + 1)), name);
        // a word far above every range, its low bits in range: refused, never cut
        assert!(refused(&put(&with_leg, word, (1 << 100) + 1)).starts_with("tax: "));
        let mut high = put(&with_leg, word, 1);
        high[32 * word] = 1;
        assert!(refused(&high).starts_with("tax: "));
    }
    assert_eq!(refused(&put(&with_leg, 28, 0)), "tax: taxClass");
    for word in [24, 25] {
        assert_eq!(
            refused(&put(&no_leg, word, 1)),
            "tax: a fee word without a fee leg"
        );
    }
    for b in [&with_leg, &no_leg] {
        for n in [
            0, 1, 31, 32, 63, 64, 319, 512, 608, 896, 927, 928, 2_719, 2_721, 3_231,
        ] {
            let mut cut = b.to_vec();
            cut.resize(n, 0);
            assert!(TaxStatement::<C>::decode(&cut).is_err(), "{n} bytes");
        }
        let mut long = b.to_vec();
        long.push(0);
        assert_eq!(refused(&long), "tax statement length");
    }
}

/// The rows a mode adds after `b′`, by ZTX-0013's table "By mode" (written here from the spec, not from the predicates).
const MODES: [(&str, &[(u8, usize)]); 24] = [
    ("T1 exact", &[(5, 64), (6, 64)]),
    ("T2 within bounds", &[(5, 128), (6, 128)]),
    ("T2 without an upper rate", &[(5, 128)]),
    ("T3 above a floor", &[]),
    ("T1 exact, fee (c)", &[(5, 64), (6, 64)]),
    ("T2 within bounds, fee (c)", &[(5, 128), (6, 128)]),
    ("T2 without an upper rate, fee (c)", &[(5, 128)]),
    ("T3 above a floor, fee (c)", &[]),
    ("T1 exact, fee (d)", &[(5, 64), (6, 64), (7, 128)]),
    ("T2 within bounds, fee (d)", &[(5, 128), (6, 128), (7, 128)]),
    ("T2 without an upper rate, fee (d)", &[(5, 128), (7, 128)]),
    ("T3 above a floor, fee (d)", &[(7, 128)]),
    ("a lower rate of 0 with a cap", &[(6, 128)]),
    ("exact with a floor", &[(5, 64), (6, 64)]),
    ("T2 with equal rates, floor and cap", &[(5, 64), (6, 64)]),
    ("an exact rate of 0", &[(6, 64)]),
    ("an exact rate of 0 with a floor", &[(6, 64)]),
    ("uncapped T2 with a lower rate of 0", &[]),
    ("a lower rate with a floor", &[(5, 128)]),
    ("the full rate, the cap one below", &[(5, 128), (6, 128)]),
    (
        "the cap at the top, the rate one below",
        &[(5, 128), (6, 128)],
    ),
    ("both fee floors 0", &[]),
    ("both fee floors", &[(7, 128)]),
    ("every word at its top", &[(5, 64), (7, 128)]),
];

/// ZTX-0013: the list of every setting: rows and widths by the spec's table, the shifts, and the file's coefficients.
#[test]
fn tax_range_list() {
    let v = load("zether/tax_ranges.json");
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), MODES.len());
    for (r, (id, bounds)) in rows.iter().zip(MODES) {
        assert_eq!(r["id"], id);
        let b = block(&r["words"]);
        let l = b.ranges().unwrap();
        let mut want: Vec<(u8, usize)> = vec![(1, 64), (2, 64)];
        if b.fee_leg() {
            want.push((3, 64));
        }
        want.push((4, 64));
        want.extend(bounds);
        let got: Vec<_> = l.iter().map(|r| (r.row, r.width)).collect();
        assert_eq!(got, want, "{id}");
        assert_eq!(is_wide(&l), want.iter().any(|w| w.1 == 128), "{id}");
        assert_eq!(r["wide"], is_wide(&l));
        // proofs 1 to 3: V_0 − [minAmt]G, V_1 and V_2 with their floor only where the rate word is 0
        let shift = |on: bool, f: u128| if on { -(f as i128) } else { 0 };
        assert_eq!((l[0].v, l[0].g), ([1, 0, 0], -(b.min_amt as i128)), "{id}");
        let g = shift(b.tax_rate_lo == 0, b.tax_floor);
        assert_eq!((l[1].v, l[1].g), ([0, 1, 0], g), "{id}: T_lo's shift");
        if b.fee_leg() {
            let g = shift(b.fee_rate_lo == 0, b.fee_floor);
            assert_eq!((l[2].v, l[2].g), ([0, 0, 1], g), "{id}: F_lo's shift");
        }
        assert_eq!(l.iter().filter(|r| r.vb).count(), 1);
        for (x, f) in l.iter().zip(r["ranges"].as_array().unwrap()) {
            assert_eq!(f["row"], x.row);
            assert_eq!(f["width"], x.width);
            let ints = [x.v[0], x.v[1], x.v[2], i128::from(x.vb), x.g];
            for (k, i) in ints.iter().enumerate() {
                assert_eq!(f["on"][k], i.to_string(), "{id} row {}", x.row);
                let m = Fr::<C>::from(i.unsigned_abs());
                let m = if *i < 0 { -m } else { m };
                assert_eq!(hx(&f["scalars"][k]), encode_scalar::<C>(&m));
            }
        }
    }
    // a hand-made member of the list answers and does not panic (Codex U2-5)
    let odd = Range {
        width: 129,
        v: [i128::MAX; 3],
        ..rows_of(&rows[0])[0].clone()
    };
    assert!(odd.holds(1) && !odd.holds(-1));
    assert_eq!(odd.value([2, 2, 2], 0), None);
    // a block out of its ranges has no list
    let bad = Block {
        tax_rate_lo: PPM + 1,
        ..block(&rows[0]["words"])
    };
    assert!(bad.ranges().is_err());
}

fn rows_of(r: &Value) -> Ranges {
    block(&r["words"]).ranges().unwrap()
}

/// The four lines of PTX-0002 in their floor forms, apart from the inequalities `Block::refusal` evaluates.
fn lines(b: &Block, a: &Amounts) -> [bool; 4] {
    [
        a.t >= b.tax_rate_lo * a.n / PPM + b.tax_floor,
        a.t <= (b.tax_rate_hi * a.n + PPM * b.tax_cap) / PPM,
        a.n >= b.min_amt,
        !b.fee_leg() || a.f >= b.fee_rate_lo * a.n / PPM + b.fee_floor,
    ]
}

/// The list proves the rule, no more and no less: over random words the decoder admits and random `N`, `T`, `F` below
/// `2^64`, near every bound, (L), (U), (M) and (F) hold ⇔ every difference lies in its width. (R) is `tax_proofs.rs`'s.
#[test]
fn tax_complete_on_rule() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x7a78);
    let mut below = |m: u128| (((rng.next_u64() as u128) << 64) | rng.next_u64() as u128) % m;
    let (mut held, mut failed) = (0, [0; 4]);
    for _ in 0..200_000 {
        let mut amount = || match below(4) {
            0 => below(1 << 12),
            1 => W64 - 1 - below(1 << 12),
            2 => below(1 << 40),
            _ => below(W64),
        };
        let (n, floor, cap, min, fee_floor) = (amount(), amount(), amount(), amount(), amount());
        let mut rate = || match below(4) {
            0 => 0,
            1 => PPM,
            2 => PPM - 1 - below(3),
            _ => below(PPM + 1),
        };
        let (lo, hi, fee_lo) = (rate(), rate(), rate());
        let mut b = Block {
            tax_rate_lo: lo,
            tax_floor: if below(2) == 0 { 0 } else { floor },
            tax_rate_hi: hi,
            tax_cap: [0, W64 - 1, cap][below(3) as usize],
            min_amt: [0, n.saturating_sub(1), n, n + 1, min][below(5) as usize].min(W64 - 1),
            fee_payee: [below(2) as u8; 32],
            ..Block::default()
        };
        if below(3) == 0 {
            (b.tax_rate_hi, b.tax_cap) = (b.tax_rate_lo, b.tax_floor);
        }
        if b.fee_leg() {
            b.fee_rate_lo = fee_lo;
            b.fee_floor = if below(2) == 0 { 0 } else { fee_floor };
        }
        // an amount within two of a bound, or anywhere
        let mut near = |x: u128, any: u128| match below(4) {
            0 => any,
            _ => (x + 2).saturating_sub(below(5)).min(W64 - 1),
        };
        let low = lo * n / PPM + b.tax_floor;
        let high = (b.tax_rate_hi * n + PPM * b.tax_cap) / PPM;
        let any = floor;
        let t = if n % 2 == 0 {
            near(low, any)
        } else {
            near(high, any)
        };
        let f = if b.fee_leg() {
            near(b.fee_rate_lo * n / PPM + b.fee_floor, any)
        } else {
            0
        };
        let a = Amounts { n, t, f, fee: 0 };
        let holds = lines(&b, &a);
        let list = b.ranges().unwrap();
        let v = [n as u64, t as u64, f as u64];
        let in_width = list.iter().all(|r| r.holds(r.value(v, 1).unwrap()));
        assert_eq!(holds.iter().all(|h| *h), in_width, "{b:?} {a:?}");
        held += u32::from(in_width);
        for (c, h) in failed.iter_mut().zip(holds) {
            *c += u32::from(!h);
        }
    }
    // the sample reaches both answers and each line
    assert!(
        held > 10_000 && failed.iter().all(|c| *c > 10_000),
        "{held} {failed:?}"
    );
}

/// PTX-0013's table through this crate: every answer, the public floor, the width rows, the layout row's 384 bytes, and the
/// mark of a row a ledger can hold.
#[test]
fn tax_rule_rows() {
    let v = load("tax/rule.json");
    assert_eq!(
        block(&v["layout"]["words"]).encode(),
        hx(&v["layout"]["block"]),
        "the block's order"
    );
    let answer = |r: &Value| {
        let b = block(&r["words"]);
        b.refusal(&amounts(r), None).unwrap().unwrap_or("accept")
    };
    let rows = v["rows"].as_array().unwrap();
    assert!(rows.len() >= 50);
    let mut reachable = 0;
    for r in rows {
        assert_eq!(answer(r), r["answer"], "{}", r["id"]);
        let floor = block(&r["words"]).public_fee_floor().unwrap();
        assert_eq!(floor, num(&r["publicFeeFloor"]), "{}", r["id"]);
        let sum = ["N", "T", "F", "fee"]
            .iter()
            .map(|k| num(&r[k]))
            .sum::<u128>();
        assert_eq!(amounts(r).ledger_reachable(), sum <= 1 << 54);
        reachable += u32::from(sum <= 1 << 54);
    }
    assert!(reachable >= 30 && (reachable as usize) < rows.len());
    let width = v["width"].as_array().unwrap();
    assert_eq!(width.len(), 7);
    for r in width {
        assert_eq!(answer(r), "AMOUNT_RANGE", "{}", r["id"]);
        assert!(!amounts(r).ledger_reachable());
    }
    for r in v["classes"]["rows"].as_array().unwrap() {
        if r["token"].is_null() {
            let (c, b) = (&r["call"], block(&r["call"]["words"]));
            let a = Amounts {
                n: num(&c["N"]),
                t: num(&c["T"]),
                ..Amounts::default()
            };
            let got = b.refusal(&a, None).unwrap().unwrap_or("accept");
            assert_eq!(got, r["builder"], "{}", r["id"]);
        }
    }
    // the balance after (R) and before the rule
    let row = &rows[0];
    let (b, a) = (block(&row["words"]), amounts(row));
    assert_eq!(b.refusal(&a, Some(a.total())), Ok(None));
    assert_eq!(
        b.refusal(&a, Some(a.total() - 1)),
        Ok(Some("BALANCE_BELOW_TOTAL"))
    );
    // an amount for a leg that is not there is an error, never an answer; a saturated sum neither
    assert!(b.refusal(&Amounts { f: 1, ..a }, None).is_err());
    let huge = Amounts {
        n: u128::MAX,
        t: u128::MAX,
        ..a
    };
    assert_eq!(b.refusal(&huge, None), Ok(Some("AMOUNT_RANGE")));
    // one changed cell turns the reader red
    let mut changed = row.clone();
    changed["T"] = (num(&row["T"]) - 1).to_string().into();
    assert_ne!(answer(&changed), changed["answer"]);
}

/// CLI-SDK-0002: a log line that prints a payment's hidden amounts holds none of them.
#[test]
fn amounts_print_no_value() {
    let [n, t, f, fee] = [987_654_321; 4];
    let leg = zether_prover::zether::MemoLeg {
        amount: 987_654_321,
        to_ua: [1; 32],
    };
    let s = format!("{:?}{leg:?}", Amounts { n, t, f, fee });
    assert!(!s.contains("987654321"), "{s}");
}
