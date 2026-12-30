// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payment envelope and the sealed reference (spec 2026-12-22-pqz-taxed-payment PTX-0011, PTX-0016; plan Task A10):
//! smartcontracts/vectors/tax/envelope.json, written by clients/clientkeys, reproduced here byte for byte. Every negative is
//! one change of a row that opens. UNAUDITED.
use pqz_ffi::opening::{keccak, open_kem_pk, Role, SealError, Sealer};
use pqz_ffi::pqzl;
use pqz_ffi::selftest::digits;
use pqz_ffi::tax::{
    hooks, open_envelope, opening_inputs, EnvelopeAt, EnvelopeTo, Party, Payment, RefContext,
    Reference, Source, ENVELOPE, SEALED_REF,
};
use pqz_ffi::tax_enc::{grp_seed, Leg};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::BTreeMap;

/// One row: its scalar fields, and a negative's `change` under `change.<field>`. The generator writes one field a line.
type Row = BTreeMap<String, String>;

fn sections() -> BTreeMap<String, Vec<Row>> {
    let p = format!(
        "{}/../../smartcontracts/vectors/tax/envelope.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(p).expect("envelope.json");
    let (mut out, mut group, mut sec): (BTreeMap<String, Vec<Row>>, _, _) =
        (BTreeMap::new(), "", String::new());
    let (mut row, mut depth, mut change) = (Row::new(), 0, false);
    for l in text.lines() {
        let at = l.len() - l.trim_start().len();
        let l = l.trim().trim_end_matches(',');
        if let Some((k, v)) = l.split_once("\": ") {
            let k = &k[1..];
            match v {
                "{" if k == "groupRef" => group = "groupRef.",
                "{" => change = true, // a row's only object is a negative's `change`
                "[" if k != "envelopes" => (sec, depth) = (format!("{group}{k}"), at + 1),
                _ if at > depth && !sec.is_empty() => {
                    let k = if change {
                        format!("change.{k}")
                    } else {
                        k.into()
                    };
                    row.insert(k, v.trim_matches('"').into());
                }
                _ => {}
            }
        } else if l == "}" && change {
            change = false;
        } else if l == "}" && at == depth && !row.is_empty() {
            out.entry(sec.clone())
                .or_default()
                .push(std::mem::take(&mut row));
        }
    }
    out
}

fn b(h: &str) -> Vec<u8> {
    let h = h.strip_prefix("0x").expect("0x");
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}
fn a<const N: usize>(r: &Row, k: &str) -> [u8; N] {
    b(&r[k])
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("{k}: {} bytes", v.len()))
}
fn reference(r: &Row) -> Reference {
    Reference {
        salt: a(r, "salt"),
        pay_no: a(r, "payNo"),
    }
}
/// the row a negative names, with its change
fn changed(rows: &[Row], n: &Row) -> (Row, Row) {
    let r = rows.iter().find(|r| r["id"] == n["of"]).expect("its row");
    let mut c = r.clone();
    let ch: Vec<_> = n
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("change.").map(|k| (k, v)))
        .collect();
    // another salt is another payId, so another ciphertext: one change in three fields
    let salt = n["id"].ends_with(": a zero salt");
    assert_eq!(
        ch.len(),
        if salt { 3 } else { 1 },
        "{}: one change",
        n["id"]
    );
    for (k, v) in ch {
        assert_ne!(&c[k], v, "{}: a change", n["id"]);
        c.insert(k.into(), v.clone());
    }
    (r.clone(), c)
}

/// (what the row seals to, what its envelope opens to)
fn envelope(r: &Row) -> (Option<Vec<u8>>, Option<Reference>) {
    let (chain, token, ua, pay_id) = (
        a(r, "chainUid"),
        a(r, "token"),
        a(r, "recipientUA"),
        a(r, "payId"),
    );
    let at = EnvelopeAt {
        family: r["family"].parse().expect("family"),
        role: r["role"].parse().expect("role"),
        chain_uid: &chain,
        token: &token,
        recipient: &ua,
        kem_version: r["kemVersion"].parse().expect("kemVersion"),
        pay_id: &pay_id,
    };
    let seed: [u8; 96] = a(r, "kemSeed");
    let kem_pk = open_kem_pk(&seed);
    (
        hooks::envelope(&at, &reference(r), &b(&r["kemPk"]), &a(r, "seedPay")),
        open_envelope(&at, &seed, &kem_pk, &b(&r["envelope"])),
    )
}

#[test]
fn envelope_rows() {
    let s = sections();
    let rows = &s["rows"];
    let mut kinds = std::collections::BTreeSet::new();
    for r in rows {
        kinds.insert((r["family"].clone(), r["role"].clone()));
        assert_eq!(open_kem_pk(&a(r, "kemSeed")), b(&r["kemPk"]), "{}", r["id"]);
        assert_eq!(reference(r).pay_id(), a(r, "payId"), "{}: payId", r["id"]);
        let (sealed, opened) = envelope(r);
        assert_eq!(sealed, Some(b(&r["envelope"])), "{}: the bytes", r["id"]);
        assert_eq!(b(&r["envelope"]).len(), ENVELOPE);
        assert_eq!(opened, Some(reference(r)), "{}: opens", r["id"]);
    }
    assert_eq!(kinds.len(), 4, "both roles at both families");
    let ns = &s["negatives"];
    assert!(ns.len() >= 12 * rows.len(), "{} negatives", ns.len());
    for n in ns {
        let (r, c) = changed(rows, n);
        assert_eq!(envelope(&r).1, Some(reference(&r)), "{}: control", n["id"]);
        assert_eq!(envelope(&c).1, None, "{}", n["id"]);
    }
}

fn with_ref<R>(r: &Row, f: impl FnOnce(&RefContext, &[u8; 32]) -> R) -> R {
    let (chain, token, payee, tax, aud, pay_id) = (
        a(r, "chainUid"),
        a(r, "token"),
        a(r, "payee"),
        a(r, "taxAccount"),
        a(r, "auditorUA"),
        a(r, "payId"),
    );
    f(
        &RefContext {
            chain_uid: &chain,
            token: &token,
            payee: &payee,
            tax_account: &tax,
            auditor: &aud,
            pay_id: &pay_id,
            second_auditor: None,
        },
        &a(r, "seedGrp"),
    )
}

#[test]
fn sealed_ref_rows() {
    let s = sections();
    let rows = &s["groupRef.rows"];
    assert_eq!(rows.len(), 4);
    let p = rows.iter().filter(|r| r.contains_key("seedPay"));
    assert_eq!(p.clone().count(), 1, "one row of a pool payout");
    for r in p {
        let mut h = Shake256::default();
        h.update(b"SCAAS-PQZ-ENC-TAXGRP-V1");
        h.update(&a::<32>(r, "seedPay"));
        h.update(&1u32.to_be_bytes());
        for k in ["payee", "payeePkKeccak", "taxAccount", "taxPkKeccak"] {
            h.update(&a::<32>(r, k));
        }
        let mut grp = [0; 32];
        h.finalize_xof().read(&mut grp);
        assert_eq!(grp, a::<32>(r, "seedGrp"), "seed_grp(1) of seedPay");
    }
    for r in rows {
        with_ref(r, |at, seed| {
            assert_eq!(
                hooks::ref_key(at, seed),
                a(r, "key"),
                "{}: the key",
                r["id"]
            );
            let sealed = hooks::sealed_ref(at, seed, &reference(r)).expect("seals");
            assert_eq!(sealed, b(&r["sealedRef"]), "{}: the bytes", r["id"]);
            assert_eq!(sealed.len(), SEALED_REF);
            assert_eq!(keccak(&[&[1, 2], &sealed]), a(r, "envHash"), "{}", r["id"]);
        });
    }
    let open = |r: &Row| with_ref(r, |at, seed| hooks::open_ref(at, seed, &b(&r["sealedRef"])));
    let ns = &s["groupRef.negatives"];
    assert!(ns.len() >= 10, "{} negatives", ns.len());
    for n in ns {
        let (r, c) = changed(rows, n);
        assert_eq!(open(&r), Some(reference(&r)), "{}: control", n["id"]);
        assert_eq!(open(&c), None, "{}", n["id"]);
    }
}

/// A family or a role the format does not have opens nothing, though the bytes authenticate under it (Codex X2-5).
#[test]
fn an_envelope_of_no_family_or_role_does_not_open() {
    let kem = open_kem_pk(&[0x61; 96]);
    let pay_id = R.pay_id();
    for (family, role, opens) in [
        (1, 0, true),
        (2, 1, true),
        (0, 0, false),
        (3, 0, false),
        (2, 2, false),
    ] {
        let at = EnvelopeAt {
            family,
            role,
            chain_uid: &[0xC1; 32],
            token: &[0x70; 20],
            recipient: &[0x11; 32],
            kem_version: 7,
            pay_id: &pay_id,
        };
        let e = hooks::envelope(&at, &R, &kem, &SEED).expect("seals");
        let opened = open_envelope(&at, &[0x61; 96], &kem, &e);
        assert_eq!(opened, opens.then_some(R), "family {family}, role {role}");
    }
}

/// A diagnostic of a reader's result shows neither the salt nor `payNo` (Codex X1-1, X3-3).
#[test]
fn a_reference_does_not_print_itself() {
    let r = Reference {
        salt: [0xAB; 32],
        pay_no: [0xCD; 32],
    };
    let shown = format!("{:?} {:#?}", Some(r), r);
    assert_eq!(shown, "Some(Reference(..)) Reference(..)");
}

/// The two readers take exactly their format's bytes: one fewer or one more is `None`, beside the control.
#[test]
fn readers_take_the_exact_length() {
    let s = sections();
    let with = |r: &Row, k: &str, n: i32| {
        let mut c = r.clone();
        let h = &r[k];
        let h = if n < 0 {
            h[..h.len() - 2].to_string()
        } else {
            format!("{h}00")
        };
        c.insert(k.into(), h);
        c
    };
    let e = &s["rows"][0];
    assert_eq!(envelope(e).1, Some(reference(e)), "the control");
    let r = &s["groupRef.rows"][0];
    let open = |r: &Row| with_ref(r, |at, seed| hooks::open_ref(at, seed, &b(&r["sealedRef"])));
    assert_eq!(open(r), Some(reference(r)), "the control");
    for n in [-1, 1] {
        assert_eq!(envelope(&with(e, "envelope", n)).1, None, "1,680 {n:+}");
        assert_eq!(open(&with(r, "sealedRef", n)), None, "80 {n:+}");
    }
}

/// A `groupRef` row's key, and that of the row with one bit of `field` changed.
fn ref_keys(field: &str) -> ([u8; 32], [u8; 32]) {
    let r = sections()["groupRef.rows"][0].clone();
    let mut v = b(&r[field]);
    v[0] ^= 1;
    let h: String = v.iter().map(|x| format!("{x:02x}")).collect();
    let mut c = r.clone();
    c.insert(field.into(), format!("0x{h}"));
    (with_ref(&r, hooks::ref_key), with_ref(&c, hooks::ref_key))
}

#[test]
fn sealedref_key_per_pay_id() {
    let (key, other) = ref_keys("payId");
    assert_ne!(key, other, "another payId: another key");
}

#[test]
fn sealedref_key_per_context() {
    for k in ["chainUid", "token", "payee", "taxAccount", "auditorUA"] {
        let (key, other) = ref_keys(k);
        assert_ne!(key, other, "another {k}: another key");
    }
}

/// One seed and one reference: the row's key and bytes, each time.
#[test]
fn sealedref_same_seed_same_reference_same_bytes() {
    let s = sections();
    let r = &s["groupRef.rows"][0];
    for _ in 0..2 {
        assert_eq!(with_ref(r, hooks::ref_key), a(r, "key"));
        let sealed = with_ref(r, |at, s| hooks::sealed_ref(at, s, &reference(r)));
        assert_eq!(sealed, Some(b(&r["sealedRef"])));
    }
}

/// The key is no output of the seed's other two uses: `Enc`'s stream at `ctr = 0`, and the coins of every role and index.
#[test]
fn sealedref_key_apart_from_seed_streams() {
    let s = sections();
    let r = &s["groupRef.rows"][0];
    let (key, seed): ([u8; 32], [u8; 32]) = (with_ref(r, hooks::ref_key), a(r, "seedGrp"));
    let mut h = Shake256::default();
    h.update(b"SCAAS-PQZ-ENC-V1");
    h.update(&seed);
    h.update(&[0; 4]);
    let mut enc = [0; 32];
    h.finalize_xof().read(&mut enc);
    assert_ne!(key, enc, "Enc's stream");
    for role in [Role::Recipient, Role::Auditor] {
        for leg in 0..3 {
            let (c, _) = opening_inputs(&seed, role, leg, &open_kem_pk(&[0x61; 96]));
            assert!(key != c[..32] && key != c[32..], "{role:?} {leg}");
        }
    }
}

// ------------------------------------------------------------------ through the build and its guard

struct In {
    split: bool,
    pk: Vec<Box<[u8; pqzl::PK_BYTES]>>,
    ua: [[u8; 32]; 4],
    kem: Vec<Vec<u8>>,
    pay_id: [u8; 32],
    r: Option<Reference>,
    /// role, UA, version, key
    env: Vec<(u8, [u8; 32], u64, Vec<u8>)>,
    aud: bool,
}
const SEED: [u8; 32] = [0x5E; 32];
/// the payment KEM versions of the payee and the tax account: every byte of the word counts
const KV: [u64; 2] = [7, 0x0102_0304_0506_0708];
const R: Reference = Reference {
    salt: [0x31; 32],
    pay_no: [0x32; 32],
};

impl In {
    fn new(split: bool) -> In {
        let ua = [[0x11; 32], [0x22; 32], [0x33; 32], [0xA0; 32]];
        let kem: Vec<_> = (0x61..0x65).map(|b| open_kem_pk(&[b; 96])).collect();
        let env = [
            (0, ua[0], KV[0], kem[0].clone()),
            (1, ua[1], KV[1], kem[1].clone()),
        ];
        In {
            split,
            pk: (1..=5)
                .map(|b| pqzl::keygen(&[b; 32]).expect("keygen").pk.clone())
                .collect(),
            ua,
            kem,
            pay_id: R.pay_id(),
            r: Some(R),
            env: if split { vec![] } else { env.to_vec() },
            aud: true,
        }
    }
    fn with<T>(&self, f: impl FnOnce(&Payment) -> T) -> T {
        let p = |i: usize| Party {
            ua: &self.ua[i],
            key_version: 1,
            pk: &self.pk[1 + i],
            kem_pk: &self.kem[i],
        };
        let env: Vec<_> = self
            .env
            .iter()
            .map(|(role, ua, v, k)| EnvelopeTo {
                role: *role,
                ua,
                kem_version: *v,
                kem_pk: k,
            })
            .collect();
        f(&Payment {
            chain_uid: &[0xC1; 32],
            token: &[0x70; 20],
            split: self.split,
            source: Source::Balance {
                pk_f: &self.pk[0],
                d_f: digits(5),
            },
            legs: &[
                (p(0), digits(1000)),
                (p(1), digits(100)),
                (p(2), digits(13)),
            ],
            auditor: self.aud.then(|| p(3)),
            pay_id: &self.pay_id,
            reference: self.r,
            envelopes: &env,
            second: None,
        })
    }
    fn build(&self, s: &mut Sealer) -> Result<pqz_ffi::tax::Built, SealError> {
        self.with(|p| s.build_tax(&SEED, p))
    }
    fn ctx<T>(&self, f: impl FnOnce(&RefContext) -> T) -> T {
        f(&RefContext {
            chain_uid: &[0xC1; 32],
            token: &[0x70; 20],
            payee: &self.ua[0],
            tax_account: &self.ua[1],
            auditor: if self.aud { &self.ua[3] } else { &[0; 32] },
            pay_id: &self.pay_id,
            second_auditor: None,
        })
    }
    fn grp(&self, g: u32) -> [u8; 32] {
        let legs: Vec<Leg> = (0..3)
            .map(|j| Leg {
                ua: &self.ua[j],
                pk: &self.pk[1 + j],
                d: [0; 16],
            })
            .collect();
        grp_seed(&SEED, g, if g == 1 { &legs[..2] } else { &legs[2..] })
    }
}

/// A build with `S = 0`: each envelope opens with its reader's key and is the one sealed from this payment's own `seed_enc`
/// (Opus OC-1), and `envHash` is over them in role order.
fn envelopes_of(i: &In, s: &mut Sealer) {
    let x = i.build(s).expect("form (0, 1, 1)");
    assert!(x.sealed_ref.is_none() && x.openings.is_empty());
    assert_eq!(x.envelopes.len(), i.env.len());
    let mut h = vec![i.env.len() as u8];
    for ((role, ua, kv, kem), e) in i.env.iter().zip(&x.envelopes) {
        let at = EnvelopeAt {
            family: 2,
            role: *role,
            chain_uid: &[0xC1; 32],
            token: &[0x70; 20],
            recipient: ua,
            kem_version: *kv,
            pay_id: &i.pay_id,
        };
        let opened = open_envelope(&at, &[0x61 + role; 96], kem, e);
        assert_eq!(opened, Some(R), "role {role}");
        let want = hooks::envelope(&at, &R, kem, &SEED);
        assert_eq!(Some(e), want.as_ref(), "role {role}: from seed_enc");
        h.push(*role);
        h.extend_from_slice(e);
        h.extend_from_slice(&kv.to_be_bytes());
    }
    assert_eq!(x.env_hash, keccak(&[&h]), "{} envelopes", i.env.len());
}

/// Task A9's control completed: the reference of form (1, 1, 1) and both envelopes of form (0, 1, 1) seal, twice.
#[test]
fn guard_seals_whole_payment_with_its_reference() {
    let (i, mut s) = (In::new(true), Sealer::new());
    for _ in 0..2 {
        let x = i.build(&mut s).expect("form (1, 1, 1)");
        let sealed = x.sealed_ref.expect("the reference");
        assert_eq!((x.openings.len(), x.envelopes.len()), (5, 0));
        assert_eq!(x.env_hash, keccak(&[&[1, 2], &sealed]));
        assert_eq!(i.ctx(|c| hooks::open_ref(c, &i.grp(1), &sealed)), Some(R));
    }
    let (i, mut s) = (In::new(false), Sealer::new());
    for _ in 0..2 {
        envelopes_of(&i, &mut s);
    }
    // one envelope alone, the payee's and the tax account's (Opus OK-3)
    for drop in [1, 0] {
        let mut i = In::new(false);
        i.env.remove(drop);
        envelopes_of(&i, &mut Sealer::new());
    }
    // the auditor off: the context's 0 (Opus OC-2)
    let mut i = In::new(true);
    i.aud = false;
    let sealed = i.build(&mut Sealer::new()).expect("no auditor").sealed_ref;
    let sealed = sealed.expect("the reference");
    assert_eq!(
        i.ctx(|c| hooks::open_ref(c, &i.grp(1), &sealed)),
        Some(R),
        "no auditor"
    );
    assert_eq!(i.ctx(|c| hooks::sealed_ref(c, &i.grp(1), &R)), Some(sealed));
    let mut i = In::new(false);
    i.env.clear();
    let x = i.build(&mut Sealer::new()).expect("a reference off chain");
    assert_eq!(x.env_hash, [0; 32], "no envelope: envHash 0");
}

#[test]
fn fee_seed_does_not_open_sealedref() {
    let i = In::new(true);
    let sealed = i.build(&mut Sealer::new()).expect("a build").sealed_ref;
    let sealed = sealed.expect("the reference");
    assert_eq!(
        i.ctx(|c| hooks::open_ref(c, &i.grp(2), &sealed)),
        None,
        "the fee payee's seed"
    );
    assert_eq!(
        i.ctx(|c| hooks::open_ref(c, &i.grp(1), &sealed)),
        Some(R),
        "control: the payment group's"
    );
}

/// The reference's and the envelopes' fields of the fingerprint, one change each over a seed that built its payment.
#[test]
fn guard_refuses_another_reference() {
    type Edit = fn(&mut In);
    let cases: [(bool, &str, Edit); 11] = [
        (true, "samePayId_otherPlaintext", |i| {
            i.r = Some(Reference {
                pay_no: [9; 32],
                ..R
            })
        }),
        (true, "no reference", |i| i.r = None),
        (true, "otherContext: the auditor", |i| i.ua[3][0] ^= 1),
        (true, "otherContext: the payee", |i| i.ua[0][0] ^= 1),
        (true, "otherContext: payId", |i| i.pay_id[0] ^= 1),
        (false, "an envelope's role", |i| i.env[1].0 = 2),
        (false, "an envelope's recipient", |i| i.env[1].1[0] ^= 1),
        (false, "an envelope's kemVersion", |i| i.env[1].2 += 1),
        (false, "an envelope's kemPk", |i| {
            i.env[1].3 = open_kem_pk(&[0x6F; 96])
        }),
        (false, "an envelope's plaintext", |i| {
            i.r = Some(Reference { salt: [9; 32], ..R })
        }),
        (false, "one envelope fewer", |i| drop(i.env.pop())),
    ];
    for (split, name, edit) in cases {
        let mut s = Sealer::new();
        let mut i = In::new(split);
        assert!(i.build(&mut s).is_ok(), "{name}: the control");
        edit(&mut i);
        assert_eq!(i.build(&mut s).err(), Some(SealError::SeedReused), "{name}");
        assert!(
            In::new(split).build(&mut s).is_ok(),
            "{name}: the first again"
        );
    }
}

/// A retry with a mistyped `payNo` (fourth review X3-1, OW-4): `SeedReused` where the reference is sealed (the group's
/// reference, an envelope), `Refused` with `S = 0` and no envelope, whose fingerprint holds nothing of the reference.
#[test]
fn a_mistyped_pay_no_retried() {
    for (split, env, want) in [
        (true, true, SealError::SeedReused),
        (false, true, SealError::SeedReused),
        (false, false, SealError::Refused),
    ] {
        let (mut s, mut i) = (Sealer::new(), In::new(split));
        if !env {
            i.env.clear();
        }
        assert!(i.build(&mut s).is_ok(), "{split} {env}: the control");
        i.r = Some(Reference {
            pay_no: [0x33; 32],
            ..R
        });
        assert_eq!(i.build(&mut s).err(), Some(want), "{split} {env}");
    }
}

/// What a build refuses to seal at all, on a fresh table: nothing returned, the seed not recorded.
#[test]
fn a_reference_its_form_does_not_take_is_refused() {
    type Edit = fn(&mut In);
    let zero = |i: &mut In| {
        let r = Reference { salt: [0; 32], ..R };
        (i.r, i.pay_id) = (Some(r), r.pay_id());
    };
    let cases: [(bool, &str, Edit); 11] = [
        (true, "a zero salt, in the group's reference", zero),
        (false, "a zero salt, in the envelopes", zero),
        (false, "the roles out of order", |i| i.env.reverse()),
        (false, "an envelope to a KEM key of another scheme", |i| {
            i.env[1].3[0] = 2
        }),
        (true, "a payId of another reference", |i| i.pay_id[0] ^= 1),
        (true, "an envelope on an opening token", |i| {
            i.env = In::new(false).env
        }),
        (false, "an envelope without a reference", |i| i.r = None),
        (false, "an envelope to another UA", |i| i.env[0].1[0] ^= 1),
        (false, "a role 1 envelope to the fee payee", |i| {
            i.env[1].1 = i.ua[2]
        }),
        (false, "one role twice", |i| i.env[1] = i.env[0].clone()),
        (false, "a role 2", |i| i.env[1].0 = 2),
    ];
    for (split, name, edit) in cases {
        let (mut s, mut i) = (Sealer::new(), In::new(split));
        edit(&mut i);
        assert_eq!(i.build(&mut s).err(), Some(SealError::Refused), "{name}");
        assert!(
            In::new(split).build(&mut s).is_ok(),
            "{name}: the seed stays free"
        );
    }
}
