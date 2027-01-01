// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A built payout of the pool with a second auditor as the token stores it (SAU-0038, SAU-0039): the blobs out of the entry's own
//! arguments, and the entry's words; also the SDK's scan tests'. The layouts are held to the contracts' own rows by `pqz_second_read.rs`. UNAUDITED.
#![allow(dead_code)]
use scaas_ua::facade::pqz::{SecondAt, SecondTax, TaxedBlob};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_pool::{Elem, PqzPoolRules, PqzPoolTaxBuilt, PqzPoolWithdrawBuilt};
use serde_json::Value;

type Word = [u8; 32];

pub struct Landed {
    pub nf: Elem,
    pub main: Vec<u8>,
    pub other: Option<Vec<u8>>,
    pub record: Option<TaxedBlob>,
    pub split: bool,
    pub slot0: Word,
    pub slot2: Word,
    pub second_auditor: Word,
    pub meta: Word,
    pub pay_id: Word,
    pub auditor: Option<Word>,
    pub entry_ref: Word,
    pub at: (u64, Word, [u8; 20]),
}

/// What a landing takes from the token and from step A, beside the entry's arguments.
pub struct Parts<'a> {
    pub at: (u64, Word, [u8; 20]),
    pub rules: &'a PqzPoolRules,
    pub slot2: Word,
    /// The payee, C and the reference, as step A or the merged entry names them.
    pub payee: Word,
    pub second_auditor: Word,
    pub pay_id: Word,
    /// The auditor of the landing and its key's version.
    pub auditor: (Word, u64),
    /// Step A's salt of a step B; the merged entry's and the taxed one's are their own.
    pub salt: [u8; 16],
}

fn h(v: &Value) -> Vec<u8> {
    let digits = v.as_str().unwrap().trim_start_matches("0x").as_bytes();
    let byte = |d: &[u8]| u8::from_str_radix(core::str::from_utf8(d).unwrap(), 16).unwrap();
    digits.chunks(2).map(byte).collect()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn opening(o: &Value) -> Vec<u8> {
    [h(&o["mlkemCt"]), h(&o["x25519Eph"]), h(&o["sealedSeed"])].concat()
}
/// `OFFCHAIN` of a key scope of 2 and 3, the token's own key of 3, the opening.
pub fn slot0(r: &PqzPoolRules) -> Word {
    let mut w = [0; 32];
    (w[9], w[7], w[6]) = (
        (r.key_scope > 1).into(),
        (r.key_scope == 3).into(),
        r.opening.into(),
    );
    w
}

impl Landed {
    /// The end of a blob: the versions, the nullifier with its kind (PFS-0003), the marked count.
    pub fn end(nf: &Value, kv: &[u64]) -> Vec<u8> {
        let mut b: Vec<u8> = kv.iter().flat_map(|v| v.to_be_bytes()).collect();
        b.extend([h(&nf["w0"]), h(&nf["w1"])].concat());
        b.extend([2, 0x80 | kv.len() as u8]);
        b
    }

    pub fn of(
        p: &Parts,
        nf: &Value,
        legs: usize,
        form: u128,
        blobs: (Vec<u8>, Option<Vec<u8>>),
    ) -> Self {
        let words = [h(&nf["w0"]), h(&nf["w1"])].concat();
        let nf: Elem =
            core::array::from_fn(|i| u64::from_be_bytes(words[8 * i..][..8].try_into().unwrap()));
        let aud = p.rules.auditor;
        // index 5, block 77, the pool's bit
        let lo =
            5u128 | u128::from(aud) << 64 | 1 << 65 | (legs as u128) << 66 | form << 74 | 77 << 82;
        let mut meta = [0; 32];
        meta[16..].copy_from_slice(&lo.to_be_bytes());
        let r = SecondAt::reference_of(&blobs.0, p.at.0, &p.at.1, &p.at.2);
        let entry_ref = r.unwrap().expect("a blob of a payment with C");
        Self {
            nf,
            main: blobs.0,
            other: blobs.1,
            record: None,
            split: false,
            slot0: slot0(p.rules),
            slot2: p.slot2,
            second_auditor: p.second_auditor,
            meta,
            pay_id: p.pay_id,
            auditor: aud.then_some(p.auditor.0),
            entry_ref,
            at: p.at,
        }
    }

    /// A merged payout's or a step B's.
    pub fn paid(b: &PqzPoolWithdrawBuilt, p: &Parts) -> Self {
        let (out, a) = (b.out.as_ref().unwrap(), b.second.as_ref().unwrap());
        let salt = b.op.get("salt").map_or(p.salt.to_vec(), h);
        let mut main = [&[0], &salt[..], &out.u, &out.v_recipient, &out.v_auditor].concat();
        main.extend(h(&a["vSecondAuditor"]));
        main.extend(p.payee);
        // a payout has no sender: its `u_f` and `v_f` stand as zeros
        main.extend(vec![0; if p.rules.opening { PKP } else { 0 } + VP]);
        if p.rules.opening {
            main.extend(opening(&out.opening_to));
            if p.rules.auditor {
                main.extend(opening(&out.opening_auditor));
            }
            main.extend(opening(&a["openingSecondAuditor"]));
        }
        main.extend([0; 32]);
        let mut kv = vec![num(&b.op["recipientKeyVersion"])];
        kv.extend(p.rules.auditor.then_some(p.auditor.1));
        kv.push(num(&a["secondAuditorKeyVersion"]));
        main.extend(Self::end(&b.op["nullifier"], &kv));
        Self::of(p, &b.op["nullifier"], 1, 4, (main, None))
    }

    /// A taxed step B's.
    pub fn taxed(b: &PqzPoolTaxBuilt, p: &Parts) -> Self {
        let (op, out) = (&b.op, &b.out);
        let g = |k: &str| h(&out[k]);
        let some = |k: &str| !g(k).is_empty();
        let (fee, split) = (some("vFee"), some("uTax"));
        let shared = fee && !split && !some("uFee");
        let v = |k: &str| num(&op[k]);
        let leg = |j: usize| {
            let (own, aud, ua) = [
                ("vNet", "vNetAuditor", p.payee.to_vec()),
                ("vTax", "vTaxAuditor", h(&op["taxAccount"])),
                ("vFee", "vFeeAuditor", h(&op["feePayee"])),
            ][j]
                .clone();
            let c = if j == 0 {
                g("vNetSecondAuditor")
            } else {
                vec![]
            };
            [g(own), g(aud), c, ua].concat()
        };
        let versions = ["payeeKeyVersion", "taxKeyVersion", "feeKeyVersion"];
        let end = |legs: core::ops::Range<usize>, second: bool| {
            let mut kv: Vec<u64> = legs.map(|j| v(versions[j])).collect();
            kv.extend(p.rules.auditor.then_some(p.auditor.1));
            kv.extend(second.then(|| v("secondAuditorKeyVersion")));
            Self::end(&op["nullifier"], &kv)
        };
        let m = 2 + usize::from(fee);
        let here = if split { 1 } else { 2 + usize::from(shared) };
        let aud = p.rules.auditor && p.rules.opening;
        let mut main = [vec![0], h(&op["salt"]), g("uPay")].concat();
        main.extend((0..here).flat_map(leg));
        main.extend(p.pay_id);
        for (k, wide) in [
            ("taxRateLo", false),
            ("taxFloor", true),
            ("taxRateHi", false),
            ("taxCap", true),
            ("minAmt", true),
            ("feeRateLo", false),
            ("feeFloor", true),
        ] {
            main.extend(&v(k).to_be_bytes()[if wide { 0 } else { 4 }..]);
        }
        for k in ["envPayee", "envTax"] {
            if some(k) {
                main.extend(g(k));
                main.extend(num(&out[format!("{k}KemVersion")]).to_be_bytes());
            }
        }
        main.extend(g("sealedRef"));
        if p.rules.opening {
            main.extend([opening(&out["openingPayee"]), opening(&out["openingTax"])].concat());
            if aud {
                main.extend(opening(&out["openingAuditor"]));
            }
            main.extend(opening(&out["openingSecondAuditor"]));
        }
        main.extend([0; 32]);
        main.extend(end(0..here, true));
        let other = (here < m).then(|| {
            let mut o = [vec![0], g(if split { "uTax" } else { "uFee" })].concat();
            o.extend((here..m).flat_map(leg));
            if p.rules.opening {
                o.extend(opening(&out["openingFee"]));
                if aud {
                    o.extend(opening(&out["openingFeeAuditor"]));
                }
            }
            o.extend(end(here..m, false));
            o
        });
        let record = TaxedBlob {
            part: 1,
            pool: true,
            fee_shared: shared,
            opening: p.rules.opening,
            auditor_on: p.rules.auditor,
            fee_leg: fee,
            envelope0: some("envPayee"),
            envelope1: some("envTax"),
            sealed_ref: some("sealedRef"),
            tax_class: 1,
            auditor_epoch: 4,
            auditor_ua: if p.rules.auditor {
                p.auditor.0
            } else {
                [0; 32]
            },
            other: if here < m { [0xB2; 20] } else { [0; 20] },
        };
        Self {
            record: Some(record),
            split,
            ..Self::of(p, &op["nullifier"], m, 5, (main, other))
        }
    }

    pub fn at(&self) -> SecondAt<'_> {
        SecondAt {
            chain_id: self.at.0,
            chain_uid: self.at.1,
            token: self.at.2,
            slot0: self.slot0,
            slot2: self.slot2,
            entry_ref: self.entry_ref,
            second_auditor: self.second_auditor,
            second_auditor_meta: self.meta,
            pay_id: self.pay_id,
            list_word: Some(self.entry_ref),
            auditor_ua: self.auditor,
            code: &self.main,
            other: self.other.as_deref(),
            tax: self.record.as_ref().map(|record| SecondTax {
                record,
                split: self.split,
            }),
        }
    }
}
