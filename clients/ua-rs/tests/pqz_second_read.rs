// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An entry of a PQZ payment with a second auditor as stored (SAU-0038), and C's reader over it (SAU-0040): every stored form of the
//! contracts' own rows (`smartcontracts/evm/test/vectors/pqz-second-auditor-state/<set>.json`), each object at the place the contract reads it from; every
//! condition of the reader refused one at a time before the key is used; amounts out of real ciphertexts at every window.
//! UNAUDITED.
#![cfg(feature = "vectors")]
mod pqz_chain;
use pqz_chain::pack;
use pqz_ffi::opening::open_kem_pk;
use pqz_ffi::pqzl::{enc_multi_aud2, keygen, try_enc_win, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::stmt::{
    self as st,
    aud2::{PQZL_AUD2_ID, S_AUD2},
    Word, PQZL_ID, PQZL_SPLIT_ID, S_AUD,
};
use scaas_ua::facade::pqz::{
    vectors_key_uses, PqzKey, SecondAt, SecondCopy, SecondForm, SecondKey, SecondTax, TaxedBlob,
};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_path::{entry_ref, tail};
use scaas_ua::pqz3k::{
    AuditorKeys, Checked, Credit, LandingAuditor, LegKeys, PqzKeyHandle, Reads, Refused, Scope,
    SecondCredit, SecondGroup, SecondKeys, VersionedKeys, NOT_CHECKED,
};
use scaas_ua::wallet::{Error, Wallet};
use serde_json::Value;

const OPENING: usize = 1648;
const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn rows() -> Value {
    let (root, set) = (env!("CARGO_MANIFEST_DIR"), st::SET);
    let dir = "smartcontracts/evm/test/vectors/pqz-second-auditor-state";
    let p = format!("{root}/../../{dir}/{set}.json");
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}
fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).unwrap()
}
fn word(v: &Value) -> Word {
    hex(v).try_into().unwrap()
}
fn num(v: &Value) -> usize {
    v.as_u64().unwrap() as usize
}
fn flag(v: &Value) -> bool {
    v.as_bool().unwrap_or(false)
}
/// A token's raw slot 0: its proofs verified on the chain, or an `OFFCHAIN` token with the opening.
fn slot0(opening: bool) -> Word {
    let mut w = [0; 32];
    (w[9], w[7], w[6]) = (opening.into(), opening.into(), opening.into());
    w
}

/// A blob's code of `len` data bytes that end with `end`: every other byte tells its place.
fn filled(len: usize, end: &[u8]) -> Vec<u8> {
    let mut d: Vec<u8> = (0..len as u32)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B1).to_be_bytes())
        .take(len)
        .collect();
    d[len - end.len()..].copy_from_slice(end);
    [vec![0], d].concat()
}

/// A row as a reading layer gives it.
struct Stored {
    chain: (u64, Word, [u8; 20]),
    row: Value,
    main: Vec<u8>,
    other: Option<Vec<u8>>,
    record: Option<TaxedBlob>,
}
impl Stored {
    fn of(file: &Value, row: &Value) -> Self {
        let mut main = filled(num(&row["mainLen"]), &hex(&row["mainEnd"]));
        let taxed = !row["feeLeg"].is_null();
        if taxed {
            let at = 1 + num(&row["payIdAt"]);
            main[at..at + 32].copy_from_slice(&hex(&row["payId"]));
        }
        let other = &row["otherLen"];
        let record = taxed.then(|| TaxedBlob {
            part: 1,
            pool: flag(&row["pool"]),
            fee_shared: flag(&row["feeShared"]),
            opening: flag(&row["opening"]),
            auditor_on: flag(&row["stateCopy"]),
            fee_leg: flag(&row["feeLeg"]),
            envelope0: flag(&row["envelope0"]),
            envelope1: flag(&row["envelope1"]),
            sealed_ref: flag(&row["sealedRef"]),
            tax_class: 9,
            auditor_epoch: 0,
            auditor_ua: [0; 32],
            other: [0; 20],
        });
        Self {
            chain: (
                file["chainId"].as_u64().unwrap(),
                word(&file["chainUid"]),
                hex(&file["token"]).try_into().unwrap(),
            ),
            row: row.clone(),
            main,
            other: (!other.is_null()).then(|| filled(num(other), &hex(&row["otherEnd"]))),
            record,
        }
    }
    fn at(&self) -> SecondAt<'_> {
        let (r, opening) = (&self.row, flag(&self.row["opening"]));
        SecondAt {
            chain_id: self.chain.0,
            chain_uid: self.chain.1,
            token: self.chain.2,
            slot0: slot0(opening),
            slot2: if opening { PQZL_SPLIT_ID } else { PQZL_ID },
            entry_ref: word(&r["entryRef"]),
            second_auditor: word(&r["entrySecondAuditor"]),
            second_auditor_meta: word(&r["entrySecondAuditorMeta"]),
            pay_id: word(&r["entrySecondAuditorPayId"]),
            list_word: Some(word(&r["listWord"])),
            auditor_ua: None,
            code: &self.main,
            other: self.other.as_deref(),
            tax: self.record.as_ref().map(|record| SecondTax {
                record,
                split: flag(&r["split"]),
            }),
        }
    }
}
const C_VERSION: u64 = 0x1000 + 99;

/// Every form the contracts store: the words, then each object of each leg where the contract's own reader takes it.
#[test]
fn every_stored_form_is_read_where_the_contract_reads_it() {
    let file = rows();
    assert_eq!(num(&file["n"]), st::N);
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 44);
    let mut forms = [0; 6];
    for r in rows {
        let s = Stored::of(&file, r);
        let at = s.at();
        let what = format!("form {} legs {} {r}", r["form"], r["legs"]);
        let what = &what[..what.len().min(200)];
        let e = at
            .vectors_checked(&at.second_auditor, C_VERSION)
            .expect(what);
        assert_eq!(e.words.form as usize, num(&r["form"]), "{what}");
        forms[e.words.form as usize] += 1;
        assert_eq!(e.words.state_copy, flag(&r["stateCopy"]), "{what}");
        assert_eq!(e.words.landed_block, 1, "{what}");
        assert_eq!(e.pay_id, word(&r["payId"]), "{what}");
        assert_eq!(e.salt, s.main[1..17], "{what}");
        assert_eq!(
            e.own_tag,
            s.main[num(&r["kvAt"]) - 31..num(&r["kvAt"]) + 1],
            "{what}"
        );
        let legs = r["leg"].as_array().unwrap();
        assert_eq!(e.legs.len(), legs.len(), "{what}");
        for (l, w) in e.legs.iter().zip(legs) {
            let code = if flag(&w["other"]) {
                s.other.as_ref().unwrap()
            } else {
                &s.main
            };
            let part = |k: &str, len: usize| &code[1 + num(&w[k])..1 + num(&w[k]) + len];
            // 0: the leg has no such object
            let copy = |v: &str, o: &str, kv: &str| {
                (num(&w[v]) != 0).then(|| SecondCopy {
                    pv: part(v, VP),
                    opening: (num(&w[o]) != 0).then(|| part(o, OPENING)),
                    key_version: u64::from_be_bytes(part(kv, 8).try_into().unwrap()),
                })
            };
            assert_eq!(l.pu, part("u", PKP), "{what}");
            assert_eq!(l.window, num(&w["window"]), "{what}");
            assert_eq!(l.ua, part("ua", 32), "{what}");
            assert_eq!(Some(l.own), copy("v", "opening", "kv"), "{what}");
            assert_eq!(
                l.auditor,
                copy("vAuditor", "openingAuditor", "kvAuditor"),
                "{what}"
            );
            let second = copy("vSecondAuditor", "openingSecondAuditor", "kvSecondAuditor");
            assert_eq!(l.second, second, "{what}");
        }
    }
    assert!(forms[1..].iter().all(|n| *n > 0), "every form: {forms:?}");
}

/// Each word and each blob changed alone, against the same entry unchanged.
#[test]
fn each_condition_is_refused_alone() {
    let file = rows();
    for r in file["rows"].as_array().unwrap() {
        let s = Stored::of(&file, r);
        let at = s.at();
        let c = at.second_auditor;
        let refused = |what: &str, at: SecondAt, ua: &Word, version: u64| {
            assert_eq!(
                at.vectors_checked(ua, version).err(),
                Some(Error::Argument),
                "{what}"
            );
        };
        assert!(at.vectors_checked(&c, C_VERSION).is_ok(), "the control");
        refused("another reader", at, &[7; 32], C_VERSION);
        refused("another key version", at, &c, C_VERSION - 1);
        let other_ua = SecondAt {
            second_auditor: [7; 32],
            ..at
        };
        refused("another UA's record", other_ua, &c, C_VERSION);
        let none = SecondAt {
            second_auditor: [0; 32],
            second_auditor_meta: [0; 32],
            ..at
        };
        refused("no second auditor", none, &[0; 32], C_VERSION);
        refused(
            "the list",
            SecondAt {
                list_word: Some([7; 32]),
                ..at
            },
            &c,
            C_VERSION,
        );
        let moved = SecondAt {
            entry_ref: [7; 32],
            list_word: Some([7; 32]),
            ..at
        };
        refused("another reference", moved, &c, C_VERSION);
        // a payout of the pool too: its reference is over the chain's and the token's names (SAU-0077)
        refused(
            "another token",
            SecondAt {
                token: [7; 20],
                ..at
            },
            &c,
            C_VERSION,
        );
        refused(
            "another chain",
            SecondAt {
                chain_uid: [7; 32],
                ..at
            },
            &c,
            C_VERSION,
        );
        // the meta word: stateCopy, pool, a leg more, another form, a bit no landing sets
        for bit in [64, 65, 66, 74, 76, 146, 147, 255] {
            let mut m = at.second_auditor_meta;
            m[31 - bit / 8] ^= 1 << (bit % 8);
            refused(
                &format!("meta bit {bit}"),
                SecondAt {
                    second_auditor_meta: m,
                    ..at
                },
                &c,
                C_VERSION,
            );
        }
        // a reader that starts from either blob finds the entry by it; no reader of a payment without C takes one
        for code in [Some(&s.main), s.other.as_ref()].into_iter().flatten() {
            let of = |code: &[u8], token| {
                SecondAt::reference_of(code, at.chain_id, &at.chain_uid, token)
            };
            assert_eq!(of(code, &at.token), Ok(Some(at.entry_ref)));
            assert_ne!(of(code, &[7; 20]), Ok(Some(at.entry_ref)));
            assert_eq!(tail(&code[1..]).err(), Some(Error::Argument));
            let mut unmarked = code.clone();
            *unmarked.last_mut().unwrap() &= 0x7f;
            assert_eq!(of(&unmarked, &at.token), Ok(None));
            let mut no_stop = code.clone();
            no_stop[0] = 1;
            for bad in [&[][..], &no_stop, &[0, 0x81]] {
                assert_eq!(of(bad, &at.token), Err(Error::Argument));
            }
        }
        // the blobs: a byte short, a byte more, no STOP, the count without its mark, another count, another kind of origin
        let n = s.main.len();
        let mut bad = vec![
            s.main[..n - 1].to_vec(),
            [&s.main[..], &s.main[n - 1..]].concat(),
        ];
        for (i, x) in [(0, 1), (n - 1, 0x80), (n - 1, 1), (n - 2, 3)] {
            let mut b = s.main.clone();
            b[i] ^= x;
            bad.push(b);
        }
        for b in &bad {
            refused("the main blob", SecondAt { code: b, ..at }, &c, C_VERSION);
        }
        match &s.other {
            None => refused(
                "a blob too many",
                SecondAt {
                    other: Some(&s.main),
                    ..at
                },
                &c,
                C_VERSION,
            ),
            Some(o) => {
                refused(
                    "no second blob",
                    SecondAt { other: None, ..at },
                    &c,
                    C_VERSION,
                );
                let n = o.len();
                // the last byte of the payer's counter, or of the nullifier: another payment's
                for (i, x) in [(0, 1), (n - 1, 0x80), (n - 2, 3), (n - 3, 1)] {
                    let mut b = o.clone();
                    b[i] ^= x;
                    refused(
                        "the second blob",
                        SecondAt {
                            other: Some(&b),
                            ..at
                        },
                        &c,
                        C_VERSION,
                    );
                }
                refused(
                    "short",
                    SecondAt {
                        other: Some(&o[..n - 1]),
                        ..at
                    },
                    &c,
                    C_VERSION,
                );
            }
        }
        if let Some(rec) = &s.record {
            refused("no record", SecondAt { tax: None, ..at }, &c, C_VERSION);
            let split = flag(&r["split"]);
            for i in 0..8 {
                let mut x = *rec;
                match i {
                    0 => x.pool ^= true,
                    1 => x.fee_shared ^= true,
                    2 => x.opening ^= true,
                    3 => x.auditor_on ^= true,
                    4 => x.fee_leg ^= true,
                    5 => x.envelope0 ^= true,
                    6 => x.part = 2,
                    _ => x.sealed_ref ^= true,
                }
                let tax = Some(SecondTax { record: &x, split });
                refused(
                    &format!("record {i}"),
                    SecondAt { tax, ..at },
                    &c,
                    C_VERSION,
                );
            }
            let tax = Some(SecondTax {
                record: rec,
                split: !split,
            });
            refused("the groups", SecondAt { tax, ..at }, &c, C_VERSION);
            refused(
                "a second reference",
                SecondAt {
                    pay_id: [7; 32],
                    ..at
                },
                &c,
                C_VERSION,
            );
        }
        let flipped = slot0(!flag(&r["opening"]));
        refused(
            "the token's opening",
            SecondAt {
                slot0: flipped,
                ..at
            },
            &c,
            C_VERSION,
        );
    }
}

const CHAIN: (u64, Word, [u8; 20]) = (31337, [0x71; 32], [0x72; 20]);
const FROM: Word = [0xF0; 32];
const C: Word = [0xC0; 32];
const AUD: Word = [0xAD; 32];
const COUNTER: u64 = 9;

fn meta(legs: usize, aud: bool, split: bool) -> Word {
    // index 5, form 1, block 77
    let lo = 5u128 | u128::from(aud) << 64 | (legs as u128) << 66 | 1 << 74 | 77 << 82;
    let mut w = [0; 32];
    w[16..].copy_from_slice(&lo.to_be_bytes());
    w[13] = u8::from(split) << 2;
    w
}

/// A transfer to `amounts.len()` keys with C's copies, in one blob or in two.
fn transfer(c: &PqzKey, amounts: &[u64], aud: bool, split: bool) -> (Vec<u8>, Option<Vec<u8>>) {
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let key = |i: u32| -> Box<[u8; PK_BYTES]> {
        let pk = w.pqz_key(1, i).unwrap().pk();
        pk.into_boxed_slice().try_into().unwrap()
    };
    let pks: Vec<_> = (0..amounts.len() as u32).map(key).collect();
    let legs: Vec<_> = pks
        .iter()
        .zip(amounts)
        .map(|(k, a)| (&**k, digits(*a)))
        .collect();
    let (pk_f, pk_a) = (key(20), key(21));
    let pk_c: Box<[u8; PK_BYTES]> = c.pk().into_boxed_slice().try_into().unwrap();
    let e = enc_multi_aud2(
        &pk_f,
        digits(3),
        &legs,
        aud.then_some(&pk_a),
        &pk_c,
        &[9; 32],
    );
    let e = e.unwrap().unwrap();
    let each = if aud { S_AUD2 } else { S_AUD };
    let groups = amounts.len().div_ceil(each);
    let here = if split { groups.div_ceil(2) } else { groups };
    let us = |r: core::ops::Range<usize>| e.groups[r].iter().flat_map(|g| pack(&g.u[..])).collect();
    let part = |g: core::ops::Range<usize>| {
        let legs = g.start * each..(g.end * each).min(amounts.len());
        let mut b: Vec<u8> = us(g);
        for j in legs.clone() {
            b.extend(pack(&e.v[j]));
            if aud {
                b.extend(pack(&e.v_a[j]));
            }
            b.extend(pack(&e.v_c[j]));
            b.extend([j as u8; 32]);
        }
        (b, legs.len())
    };
    let end = |n: usize| {
        let n = n + usize::from(aud) + 1;
        let kv = (0..n as u64).map(|i| if i + 1 == n as u64 { 4 } else { 100 + i });
        let mut b: Vec<u8> = kv.flat_map(u64::to_be_bytes).collect();
        b.extend([&FROM[..], &COUNTER.to_be_bytes(), &[1, 0x80 | n as u8]].concat());
        b
    };
    let (b, n) = part(0..here);
    let main = [&[0; 17][..], &b, &pack(&e.v_f), &[0x55; 32], &end(n)].concat();
    let other = split.then(|| {
        let (b, n) = part(here..groups);
        [&[0][..], &b, &end(n)].concat()
    });
    (main, other)
}

/// C's amounts at every window of both group sizes, of one blob and of two; then the key held to its record before it is used.
#[test]
fn c_reads_every_leg_with_its_registry_key() {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let c = w.pqz_key(0, 7).unwrap();
    let pk = c.pk();
    let named = SecondKey {
        ua: C,
        version: 4,
        registered: &pk,
    };
    let amounts = [5, 1 << 40, 0, u64::MAX, 77, 1, 2, 3];
    let entry = entry_ref(CHAIN.0, &CHAIN.1, &CHAIN.2, &FROM, COUNTER);
    for (m, aud, split) in [
        (1, false, false),
        (4, false, false),
        (4, true, false),
        (8, true, true),
    ] {
        let (code, other) = transfer(&c, &amounts[..m], aud, split);
        let at = SecondAt {
            chain_id: CHAIN.0,
            chain_uid: CHAIN.1,
            token: CHAIN.2,
            slot0: slot0(false),
            slot2: PQZL_ID,
            entry_ref: entry,
            second_auditor: C,
            second_auditor_meta: meta(m, aud, split),
            pay_id: [0x99; 32],
            list_word: Some(entry),
            auditor_ua: aud.then_some(AUD),
            code: &code,
            other: other.as_deref(),
            tax: None,
        };
        let r = c.read_second_auditor(&at, &named).unwrap();
        let read: Vec<_> = (0..m).map(|j| ([j as u8; 32], Some(amounts[j]))).collect();
        assert_eq!(r.legs, read, "{m} {aud} {split}");
        assert_eq!((r.payer, r.pay_id), (Some((FROM, COUNTER)), [0x99; 32]));
        assert_eq!((r.landed_block, r.entry_ref), (77, entry));
        assert_eq!((r.chain_uid, r.token), (CHAIN.1, CHAIN.2));
        assert_eq!(format!("{r:?}"), "PqzSecondRead { .. }");

        // C's opening of the last leg, at its window; it proves nothing else
        if m == 4 {
            let registry = [0x73; 20];
            let d = c
                .disclose_second_auditor(&at, &named, &registry, m - 1)
                .unwrap();
            let shown = (d.amount, d.entry_ref, d.leg, d.key_version);
            assert_eq!(shown, (amounts[m - 1], entry, m - 1, 4));
            let holds = |stmt: &[u8]| pqz_ffi::verify_input(&st::input(5, stmt, &d.proof)).unwrap();
            assert!(holds(&d.statement));
            assert_eq!(d.statement[32..64], PQZL_AUD2_ID);
            let kind = u64::from_be_bytes(d.statement[280..288].try_into().unwrap());
            let window = (m - 1) % if aud { S_AUD2 } else { S_AUD };
            assert_eq!(kind, 3 + 256 * window as u64);
            let mut more = d.statement.clone();
            more[32 * 8 - 1] ^= 1;
            assert!(!holds(&more), "another amount");
            let e = c.disclose_second_auditor(&at, &named, &registry, m);
            assert_eq!(e.err(), Some(Error::Argument), "no such leg");
            let list = SecondAt {
                list_word: None,
                ..at
            };
            let e = c.disclose_second_auditor(&list, &named, &registry, 0);
            assert_eq!(
                e.err(),
                Some(Error::Argument),
                "the reader's refusals first"
            );
        }

        // the state's auditor: every leg's copy, whatever C's list says, and nothing of an entry without its copies
        let (a, pk_a) = (w.pqz_key(1, 21).unwrap(), w.pqz_key(1, 21).unwrap().pk());
        let auditor = SecondKey {
            ua: AUD,
            version: 104,
            registered: &pk_a,
        };
        let unlisted = SecondAt {
            list_word: None,
            ..at
        };
        let got = a.audit_second_auditor_entry(&unlisted, &auditor);
        if aud {
            let all: Vec<_> = amounts[..m].iter().map(|a| Some(*a)).collect();
            assert_eq!(got, Ok(all), "{m} {split}");
        }
        let used = vectors_key_uses();
        let argument = Some(Error::Argument);
        if !aud {
            assert_eq!(got.err(), argument, "no copy for the state's auditor");
        }
        for (what, k, at, of) in [
            (
                "no auditor named",
                &a,
                SecondAt {
                    auditor_ua: None,
                    ..at
                },
                auditor,
            ),
            (
                "another auditor's",
                &a,
                SecondAt {
                    auditor_ua: Some(C),
                    ..at
                },
                auditor,
            ),
            (
                "another version",
                &a,
                at,
                SecondKey {
                    version: 105,
                    ..auditor
                },
            ),
            ("another key", &c, at, auditor),
            (
                "an opening token",
                &a,
                SecondAt {
                    slot0: slot0(true),
                    ..at
                },
                auditor,
            ),
            (
                "another reference",
                &a,
                SecondAt { entry_ref: C, ..at },
                auditor,
            ),
        ] {
            assert_eq!(
                k.audit_second_auditor_entry(&at, &of).err(),
                argument,
                "{what}"
            );
        }
        let n = at.named().unwrap();
        let shown = (n.second_auditor, n.state_copy, n.pay_id, n.landed_block);
        assert_eq!(shown, (C, aud, [0x99; 32], 77));
        assert_eq!(vectors_key_uses(), used, "the key unused");

        let refused = |what: &str, k: &PqzKey, at: SecondAt, c: SecondKey, e: Error| {
            assert_eq!(k.read_second_auditor(&at, &c).err(), Some(e), "{what}");
        };
        let another = w.pqz_key(0, 8).unwrap();
        refused(
            "a key that is not the record's",
            &another,
            at,
            named,
            Error::Argument,
        );
        refused(
            "a version it does not hold",
            &c,
            at,
            SecondKey {
                version: 3,
                ..named
            },
            Error::Argument,
        );
        refused(
            "a record of another UA",
            &c,
            SecondAt {
                second_auditor: FROM,
                ..at
            },
            named,
            Error::Argument,
        );
        refused(
            "the list",
            &c,
            SecondAt {
                list_word: Some(C),
                ..at
            },
            named,
            Error::Argument,
        );
        refused(
            "a token of another set",
            &c,
            SecondAt {
                slot2: [1; 32],
                ..at
            },
            named,
            Error::PqzSetMismatch,
        );
        let mut own = [0; 32];
        (own[9], own[7]) = (1, 1);
        refused(
            "the excepted class",
            &c,
            SecondAt { slot0: own, ..at },
            named,
            Error::Argument,
        );
        own[7] = 0;
        refused(
            "a token whose verifier signs",
            &c,
            SecondAt { slot0: own, ..at },
            named,
            Error::Argument,
        );
        // C's copy of the first leg holds a coefficient past q
        let mut bad = code.clone();
        let at_v = 17
            + PKP
                * if split {
                    2
                } else {
                    m.div_ceil(if aud { S_AUD2 } else { S_AUD })
                };
        bad[at_v + VP * (1 + usize::from(aud))..][..VP].fill(0xFF);
        refused(
            "no ciphertext",
            &c,
            SecondAt { code: &bad, ..at },
            named,
            Error::Argument,
        );
        assert_eq!(vectors_key_uses(), used, "the key unused");
        assert_eq!(SecondForm::Transfer as u8, 1);
    }
}

// ------------------------------------------------------------------------------------------------- an opening token

const UID: Word = [0xC1; 32];
const TOKEN: [u8; 20] = [0x70; 20];

/// A reader of an opening row: its UA, version, key seed, PQZ key, KEM seed and KEM key.
struct Named {
    ua: Word,
    version: u64,
    seed: Word,
    pk: Vec<u8>,
    kem_seed: [u8; 96],
    kem_pk: Vec<u8>,
}
impl Named {
    fn keys(&self) -> VersionedKeys<'_> {
        VersionedKeys {
            version: self.version,
            keys: LegKeys {
                pk: &self.pk,
                kem_pk: &self.kem_pk,
            },
        }
    }
}

/// The same keys as of a reader's next version.
fn rotated(k: Option<VersionedKeys>) -> Option<VersionedKeys> {
    k.map(|k| VersionedKeys {
        version: k.version + 1,
        ..k
    })
}

/// Every row of `opening_aud2.json`'s `reads` through C's handle, the entry as the token stores it: read when C's own part and the
/// payee's whole check pass, one `None` for any other, the tax and the reference of a taxed payment with it.
#[test]
fn c_reads_an_opening_token_by_its_kem_key_alone() {
    let dir = match st::SET {
        "n2048-kmax1024" => String::new(),
        set => format!("{set}/"),
    };
    let root = env!("CARGO_MANIFEST_DIR");
    let p = format!("{root}/../../smartcontracts/vectors/pqz/{dir}opening_aud2.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let (mut read, mut unreadable) = (0, 0);
    let (mut accepted, mut skipped) = (0, 0);
    let hexes = |v: &Value| -> Vec<Vec<u8>> { v.as_array().unwrap().iter().map(hex).collect() };
    for r in file["reads"].as_array().unwrap() {
        let of = r["of"].as_str().unwrap();
        let what = format!("{of}: {}", r["case"]);
        let one = of.strip_prefix("leg A");
        let entries = if one.is_some() {
            &file["legs"]
        } else {
            &file["taxed"]
        };
        let b = entries.as_array().unwrap().iter().find(|x| match one {
            Some(a) => x["auditorOn"] == a.parse::<u64>().unwrap(),
            None => x["case"] == r["of"],
        });
        let b = b.unwrap();
        let aud = !b["pk_a"].is_null();
        // the readers of the first group in the order of its openings: the legs', the state's auditor, C
        let mut named = match one {
            Some(_) => vec![(&b["toUA"], &b["pk_t"])],
            None => (0..2).map(|j| (&b["uas"][j], &b["leg_keys"][j])).collect(),
        };
        named.extend(aud.then_some((&b["auditorUA"], &b["pk_a"])));
        named.push((&b["secondAuditorUA"], &b["pk_c"]));
        let who: Vec<Named> = (named.into_iter().enumerate())
            .map(|(i, (ua, key))| {
                let o = &b["openings"][i];
                let kem_seed: [u8; 96] = hex(&o["openKemSeed"]).try_into().unwrap();
                Named {
                    ua: word(ua),
                    version: o["keyVersion"].as_u64().unwrap(),
                    seed: word(key),
                    pk: keygen(&word(key)).unwrap().pk.to_vec(),
                    kem_seed,
                    kem_pk: open_kem_pk(&kem_seed),
                }
            })
            .collect();
        let (c, legs) = (who.len() - 1, if one.is_some() { 1 } else { 2 });
        // what each reader's opening covers, then the row's change
        let mut vs: Vec<Vec<Vec<u8>>> = match one {
            Some(_) => hexes(&b["vs"]).into_iter().map(|v| vec![v]).collect(),
            None => {
                let mut x: Vec<_> = hexes(&b["v"])[..2]
                    .iter()
                    .map(|v| vec![v.clone()])
                    .collect();
                x.extend(aud.then(|| hexes(&b["v_a"])[..2].to_vec()));
                x.push(hexes(&b["v_c"]));
                x
            }
        };
        let mut o: Vec<_> = (0..=c).map(|i| hex(&b["openings"][i]["opening"])).collect();
        if let Some(role) = r["role"].as_u64() {
            let i = match role {
                0 => r["leg"].as_u64().unwrap_or(0) as usize,
                1 => c - 1,
                _ => c,
            };
            o[i] = hex(&r["opening"]);
            if !r["vs"].is_null() {
                vs[i] = hexes(&r["vs"]);
            }
        }
        // `u` depends on the group's seed and its keys, not on the amounts
        let pks: Vec<&[u8; PK_BYTES]> = who.iter().map(|w| w.pk[..].try_into().unwrap()).collect();
        let (mut keys, mut win) = (pks.clone(), vec![0; pks.len()]);
        if one.is_none() && aud {
            keys.insert(3, pks[2]);
            win.insert(3, 1);
        }
        let seed = if one.is_some() {
            &b["seed_leg"]
        } else {
            &b["seed_grp"][0]
        };
        let zero = vec![[0; 16]; keys.len()];
        let u = try_enc_win(&keys, Some(&win), &zero, &word(seed))
            .unwrap()
            .unwrap();
        let u = pack(&u.u[..]);

        // the blobs of SAU-0038's forms 2 and 3 with the opening
        let origin = [&FROM[..], &COUNTER.to_be_bytes(), &[1]].concat();
        let copy = |i: usize, k: usize| pack(&vs[i][k]);
        let mut main = [&[0; 17][..], &u].concat();
        for (j, w) in who.iter().enumerate().take(legs) {
            main.extend(copy(j, 0));
            main.extend(if aud { copy(c - 1, j) } else { vec![] });
            main.extend(if j == 0 { copy(c, 0) } else { vec![] });
            main.extend(w.ua);
        }
        let sealed = if one.is_some() {
            vec![]
        } else {
            hex(&b["sealed_ref"])
        };
        let pay_id = if one.is_some() {
            [0; 32]
        } else {
            word(&b["payId"])
        };
        if one.is_none() {
            main.extend([&pay_id[..], &sealed].concat());
        }
        main.extend([vec![0; PKP + VP], o.concat(), vec![0x55; 32]].concat());
        main.extend(who.iter().flat_map(|w| w.version.to_be_bytes()));
        main.extend([&origin[..], &[0x80 | who.len() as u8]].concat());
        let fee = b["amounts"].as_array().is_some_and(|a| a.len() == 3);
        let other = fee.then(|| {
            let a = usize::from(aud);
            let body = PKP + VP * (1 + a) + 32 + OPENING * (1 + a) + 8;
            let kv = who[c - 1].version.to_be_bytes();
            [
                &vec![0; 1 + body][..],
                &kv[..8 * a],
                &origin,
                &[0x80 | (1 + a) as u8],
            ]
            .concat()
        });
        let record = TaxedBlob {
            part: 1,
            pool: false,
            fee_shared: false,
            opening: true,
            auditor_on: aud,
            fee_leg: fee,
            envelope0: false,
            envelope1: false,
            sealed_ref: true,
            tax_class: 1,
            auditor_epoch: 1,
            auditor_ua: if aud { who[c - 1].ua } else { [0; 32] },
            other: [0; 20],
        };
        let entry = entry_ref(CHAIN.0, &UID, &TOKEN, &FROM, COUNTER);
        let form = if one.is_some() { 2 } else { 3 };
        let count = if fee { 3 } else { legs };
        let mut m = meta(count, aud, false);
        let lo = u128::from_be_bytes(m[16..].try_into().unwrap()) ^ (1 ^ form) << 74;
        m[16..].copy_from_slice(&lo.to_be_bytes());
        let at = SecondAt {
            chain_id: CHAIN.0,
            chain_uid: UID,
            token: TOKEN,
            slot0: slot0(true),
            slot2: PQZL_SPLIT_ID,
            entry_ref: entry,
            second_auditor: who[c].ua,
            second_auditor_meta: m,
            pay_id: [0; 32],
            list_word: Some(entry),
            auditor_ua: (aud && one.is_some()).then(|| who[c - 1].ua),
            code: &main,
            other: other.as_deref(),
            tax: one.is_none().then_some(SecondTax {
                record: &record,
                split: false,
            }),
        };
        let handle_of = |i: usize, version| {
            let scope = Scope {
                account: 0,
                index: 0,
                ua: who[i].ua,
                kind: 0x0130,
                chain_uid: UID,
                token: None,
                version,
            };
            PqzKeyHandle::vectors_from_secrets(&who[i].seed, &who[i].kem_seed, &scope).unwrap()
        };
        let handle = |version| handle_of(c, version);
        let h = handle(who[c].version);
        let auditor = aud.then(|| LandingAuditor {
            version: who[c - 1].version,
            keys: AuditorKeys {
                ua: who[c - 1].ua,
                pk: &who[c - 1].pk,
                kem_pk: &who[c - 1].kem_pk,
            },
        });
        let keys = SecondKeys {
            payee: Some(who[0].keys()),
            tax_account: one.is_none().then(|| who[1].keys()),
            auditor,
            second_auditor: Some(who[c].keys()),
            ..SecondKeys::default()
        };
        let digits = |s: &str| {
            (0..16)
                .map(|i| u64::from_str_radix(&s[2 * i..][..2], 16).unwrap() << (4 * i))
                .sum::<u64>()
        };
        let want = r["second"].as_str().unwrap();
        let got = h.read_second_auditor(&at, &keys).expect(&what);
        match want.strip_prefix("read:") {
            None => {
                assert_eq!((want, got), ("unreadable", None), "{what}");
                unreadable += 1;
            }
            Some(d) => {
                let g = got.expect(&what);
                assert_eq!(g.read.legs, [(who[0].ua, Some(digits(d)))], "{what}");
                assert_eq!(g.tax, d.split_once(',').map(|(_, t)| digits(t)), "{what}");
                assert_eq!(g.read.pay_id, pay_id, "{what}");
                let reference = g.reference.map(|x| (x.salt, x.pay_no));
                let sealed = one
                    .is_none()
                    .then(|| (word(&b["payId_salt"]), word(&b["payNo"])));
                assert_eq!(reference, sealed, "{what}");
                assert_eq!(
                    format!("{:?}", h.read_second_auditor(&at, &keys)),
                    "Ok(Some(PqzSecondOpened { .. }))"
                );
                read += 1;
            }
        }
        // the holders of the row's credits, each from its own slot, and the state's auditor: decided as the core decides
        let blob = [0xB1; 20];
        let slot = |u: usize, v: usize| -> Word {
            let mut w = [0; 32];
            w[..20].copy_from_slice(&blob);
            w[20..22].copy_from_slice(&(u as u16).to_be_bytes());
            w[22..24].copy_from_slice(&(v as u16).to_be_bytes());
            w[31] = 9;
            w
        };
        let reads = Reads {
            block: 9,
            finalized: true,
            strict_majority: true,
        };
        let credit = |j: usize| SecondCredit {
            index: 4,
            slot: slot(16, [16 + PKP, 48 + PKP + (2 + usize::from(aud)) * VP][j]),
            // C's list is no input of theirs
            at: SecondAt {
                list_word: None,
                ..at
            },
            blobs: [blob, [0xB2; 20]],
            reads,
        };
        for j in 0..legs {
            let (h, mut q) = (handle_of(j, who[j].version), credit(j));
            let got = h.check_second_auditor_credit(&q, &keys).expect(&what);
            let want = r[["payee", "tax_account"][j]].as_str().unwrap();
            assert_eq!(usize::from(got.leg), j, "{what}");
            let n = got.named;
            assert_eq!(
                (n.second_auditor, n.state_copy, n.pay_id),
                (who[c].ua, aud, pay_id),
                "{what}"
            );
            match (&got.outcome, want.strip_prefix("accepted:")) {
                (Checked::Accepted(a, amount), Some(d)) => {
                    assert_eq!((*amount, a.index()), (digits(d), 4), "{what}");
                    let sealed = one
                        .is_none()
                        .then(|| (word(&b["payId_salt"]), word(&b["payNo"])));
                    let reference = got.reference.as_ref().map(|x| (x.salt, x.pay_no));
                    assert_eq!(reference, sealed, "{what}");
                    if j == 0 {
                        assert_eq!(
                            got.second_reads,
                            r["payee_second_reads"].as_bool(),
                            "{what}"
                        );
                    }
                    accepted += 1;
                }
                (Checked::Skip(s), None) => {
                    assert_eq!((want, s.index(), s.reads()), ("skip", 4, reads), "{what}");
                    let none = (got.second_reads, got.other, got.reference.is_some());
                    assert_eq!(none, (None, None, false), "{what}");
                    skipped += 1;
                }
                x => panic!("{what}: {x:?} for {want}"),
            }
            // no outcome, so no mark, for whatever is not this entry's credit
            let input = |q: &SecondCredit, keys: &SecondKeys, what: &str| {
                let e = h.check_second_auditor_credit(q, keys).err();
                assert!(matches!(e, Some(Refused::Input(_))), "{what}: {e:?}");
            };
            let mut other = q;
            other.blobs = [[0xB3; 20], [0xB2; 20]];
            input(&other, &keys, "a blob the reference's entry does not name");
            other = q;
            other.slot[23] ^= 1;
            input(&other, &keys, "another place");
            other = q;
            other.slot[..20].fill(0);
            other.blobs = [[0; 20]; 2];
            input(&other, &keys, "no blob");
            let second_auditor = None;
            input(
                &q,
                &SecondKeys {
                    second_auditor,
                    ..keys
                },
                "C without its keys",
            );
            // no outcome, and so no skip that could be marked: C's key of another version, the other leg's, one key given for two
            let wrong = [
                Some(SecondKeys {
                    second_auditor: rotated(keys.second_auditor),
                    ..keys
                }),
                (legs == 2).then(|| SecondKeys {
                    payee: rotated(keys.payee),
                    tax_account: rotated(keys.tax_account),
                    ..keys
                }),
                Some(SecondKeys {
                    second_auditor: Some(VersionedKeys {
                        version: who[c].version,
                        ..who[j].keys()
                    }),
                    ..keys
                }),
            ];
            for (i, k) in wrong.into_iter().enumerate() {
                let Some(k) = k else { continue };
                let e = h.check_second_auditor_credit(&q, &k).err();
                let want = Some(Refused::Input(NOT_CHECKED));
                assert_eq!(e, want, "{what}: a holder's wrong keys {i}");
            }
            let late = handle_of(j, who[j].version + 1);
            let e = late.check_second_auditor_credit(&q, &keys).err();
            assert_eq!(e, Some(Refused::NotThisHandle), "{what}");
            q.at.entry_ref = C;
            let e = h.check_second_auditor_credit(&q, &keys).err();
            assert_eq!(e, Some(Refused::Wallet(Error::Argument)), "{what}");
            // the readers of an entry without C take none of its bytes
            let built = h.check(&Credit {
                token: TOKEN,
                index: 4,
                slot: q.slot,
                code: &main,
                auditor: auditor.map(|a| a.keys),
                reads,
            });
            assert!(matches!(built, Err(Refused::Input(_))), "{what}: {built:?}");
        }
        let group = SecondGroup::Payment;
        if aud {
            let h = handle_of(c - 1, who[c - 1].version);
            let got = h.audit_second_auditor_entry(&credit(0).at, &keys, group);
            for (i, k) in [
                SecondKeys {
                    second_auditor: rotated(keys.second_auditor),
                    ..keys
                },
                SecondKeys {
                    payee: rotated(keys.payee),
                    ..keys
                },
                SecondKeys {
                    second_auditor: Some(VersionedKeys {
                        version: who[c].version,
                        ..who[c - 1].keys()
                    }),
                    ..keys
                },
            ]
            .iter()
            .enumerate()
            {
                let e = h.audit_second_auditor_entry(&credit(0).at, k, group).err();
                let want = Some(Refused::Input(NOT_CHECKED));
                assert_eq!(e, want, "{what}: an auditor's wrong keys {i}");
            }
            let want: Vec<&str> = r["auditor"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect();
            match got.expect(&what) {
                None => assert_eq!(want, ["unreadable"], "{what}"),
                Some(a) => {
                    for ((d, ok), w) in a.legs.iter().zip(&want) {
                        match w.strip_prefix("read:") {
                            Some(x) => assert_eq!((*d, *ok), (Some(digits(x)), true), "{what}"),
                            None => {
                                assert_eq!((*w, *ok), ("recipient-unreadable", false), "{what}")
                            }
                        }
                    }
                    assert_eq!(a.legs.len(), legs, "{what}");
                    assert_eq!(
                        a.second_reads,
                        r["auditor_second_reads"].as_bool(),
                        "{what}"
                    );
                    assert_eq!(a.reference.is_some(), one.is_none(), "{what}");
                }
            }
        }
        // C itself, and any key of an entry without the state's auditor's copies, is not that auditor
        let e = h.audit_second_auditor_entry(&credit(0).at, &keys, group);
        assert_eq!(e.err(), Some(Refused::NotThisHandle), "{what}");

        // no verdict: what the entry is not, or keys that are not the entry's
        let refused = |what: &str, h: &PqzKeyHandle, at: SecondAt, keys: SecondKeys, e: Refused| {
            assert_eq!(h.read_second_auditor(&at, &keys).err(), Some(e), "{what}");
        };
        let argument = Refused::Wallet(Error::Argument);
        refused(
            "another version's handle",
            &handle(who[c].version + 1),
            at,
            keys,
            argument,
        );
        refused(
            "another chain",
            &h,
            SecondAt {
                chain_uid: CHAIN.1,
                ..at
            },
            keys,
            Refused::NotThisHandle,
        );
        refused(
            "another UA's",
            &h,
            SecondAt {
                second_auditor: FROM,
                ..at
            },
            keys,
            Refused::NotThisHandle,
        );
        refused(
            "the list",
            &h,
            SecondAt {
                list_word: Some(C),
                ..at
            },
            keys,
            argument,
        );
        refused(
            "a token without the opening",
            &h,
            SecondAt {
                slot0: slot0(false),
                ..at
            },
            keys,
            Refused::NoOpening,
        );
        if let Some(a) = auditor {
            let none = Refused::Input("a reader of the entry without its keys");
            refused(
                "no auditor",
                &h,
                at,
                SecondKeys {
                    auditor: None,
                    ..keys
                },
                none,
            );
            let auditor = Some(LandingAuditor { version: 77, ..a });
            refused(
                "its version",
                &h,
                at,
                SecondKeys { auditor, ..keys },
                Refused::Input(NOT_CHECKED),
            );
        }
        let mut wrong = vec![("the payee's of another version", rotated(keys.payee))];
        wrong.push((
            "one key for C and the payee",
            Some(VersionedKeys {
                version: who[0].version,
                ..who[c].keys()
            }),
        ));
        for (what, payee) in wrong {
            let keys = SecondKeys { payee, ..keys };
            refused(what, &h, at, keys, Refused::Input(NOT_CHECKED));
        }
        if one.is_none() {
            let tax_account = rotated(keys.tax_account);
            let keys = SecondKeys {
                tax_account,
                ..keys
            };
            let e = Refused::Input(NOT_CHECKED);
            refused("the tax account's of another version", &h, at, keys, e);
        }
        // a wrong public key of another reader is that reader's to answer for: no amount
        let another = keygen(&[0x99; 32]).unwrap().pk.to_vec();
        let payee = Some(VersionedKeys {
            version: who[0].version,
            keys: LegKeys {
                pk: &another,
                kem_pk: &who[0].kem_pk,
            },
        });
        assert_eq!(
            h.read_second_auditor(&at, &SecondKeys { payee, ..keys }),
            Ok(None),
            "{what}"
        );
    }
    assert_eq!(read + unreadable, 29);
    assert!(accepted >= 20 && skipped >= 10, "{accepted} {skipped}");
    assert!(read >= 4 && unreadable >= 20, "{read} {unreadable}");
}
