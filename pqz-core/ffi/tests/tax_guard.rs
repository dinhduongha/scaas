// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment's openings and its seal guard (spec 2026-12-22-pqz-taxed-payment PTX-0022; plan Task A9): one `seed_enc`
//! builds one payment. Every refusal stands beside the control that passes and changes one field. UNAUDITED.
use pqz_ffi::opening::{enc_split, keccak, open_kem_pk, pack, Credit, Party as Reader, Role};
use pqz_ffi::opening::{SealError, Sealer, OPENING, SEALER_CAP};
use pqz_ffi::pqzl::{self, EncMulti, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::stmt::Q;
use pqz_ffi::tax::{
    fingerprint_hook, hooks, open_opening_hook, opening_inputs, Built, Opening, Party, Payment,
    Source,
};
use pqz_ffi::tax_enc::{grp_seed, Leg};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::sync::OnceLock;

const SEED: [u8; 32] = [0x5E; 32];

/// Every input of a build, owned. Parties: 0 the payee, 1 the tax account, 2 the fee payee, 3 the auditor.
#[derive(Clone)]
struct In {
    chain: [u8; 32],
    token: [u8; 20],
    form: (bool, bool, bool),
    pk_f: Box<[u8; PK_BYTES]>,
    d_f: [u8; 16],
    ua: [[u8; 32]; 4],
    kv: [u64; 4],
    pk: [Box<[u8; PK_BYTES]>; 4],
    kem_seed: [[u8; 96]; 4],
    kem: [Vec<u8>; 4],
    d: [[u8; 16]; 3],
    pay_id: [u8; 32],
}

fn pk(b: u8) -> Box<[u8; PK_BYTES]> {
    pqzl::keygen(&[b; 32]).expect("keygen").pk.clone()
}

fn base() -> &'static In {
    static I: OnceLock<In> = OnceLock::new();
    I.get_or_init(|| {
        let kem_seed = [[0x61; 96], [0x62; 96], [0x63; 96], [0x64; 96]];
        In {
            chain: [0xC1; 32],
            token: [0x70; 20],
            form: (true, true, true),
            pk_f: pk(1),
            d_f: digits(0x0102_0304_0506_0708),
            ua: [[0x11; 32], [0x22; 32], [0x33; 32], [0xA0; 32]],
            kv: [3, 4, 5, 6],
            pk: [pk(2), pk(3), pk(4), pk(5)],
            kem: kem_seed.map(|s| open_kem_pk(&s)),
            kem_seed,
            d: [digits(1000), digits(100), digits(13)],
            pay_id: [0x99; 32],
        }
    })
}

impl In {
    fn form(form: (bool, bool, bool)) -> In {
        In {
            form,
            ..base().clone()
        }
    }

    fn with<R>(&self, f: impl FnOnce(&Payment) -> R) -> R {
        let p = |i: usize| Party {
            ua: &self.ua[i],
            key_version: self.kv[i],
            pk: &self.pk[i],
            kem_pk: &self.kem[i],
        };
        let legs: Vec<_> = (0..2 + self.form.1 as usize)
            .map(|j| (p(j), self.d[j]))
            .collect();
        f(&Payment {
            chain_uid: &self.chain,
            token: &self.token,
            split: self.form.0,
            source: Source::Balance {
                pk_f: &self.pk_f,
                d_f: self.d_f,
            },
            legs: &legs,
            auditor: self.form.2.then(|| p(3)),
            pay_id: &self.pay_id,
            reference: None, // tests/tax_envelope.rs
            envelopes: &[],
            second: None,
        })
    }

    fn build(&self, s: &mut Sealer) -> Result<Built, SealError> {
        self.with(|p| s.build_tax(&SEED, p))
    }

    /// The guard over the ciphertexts `c`, made from other inputs.
    fn seal(&self, s: &mut Sealer, c: EncMulti) -> Result<Built, SealError> {
        self.with(|p| s.seal_tax_hook(&SEED, p, c))
    }

    /// The ciphertexts of these inputs, from a table of their own.
    fn enc(&self) -> EncMulti {
        self.build(&mut Sealer::new()).expect("a build").enc
    }
}

fn bytes(b: &Built) -> Vec<u8> {
    let c = &b.enc;
    let mut v: Vec<u8> = c.groups.iter().flat_map(|g| g.u.iter().copied()).collect();
    v.extend(c.v.iter().chain([&c.v_f]).chain(&c.v_a).flatten());
    v.extend(b.openings.iter().flat_map(|o| o.bytes.iter().copied()));
    v
}

fn forms() -> impl Iterator<Item = (bool, bool, bool)> {
    (0..8u8).map(|c| (c & 4 != 0, c & 2 != 0, c & 1 != 0))
}

fn err(r: Result<Built, SealError>) -> Option<SealError> {
    r.err()
}

/// one unit more in the first coefficient of a be8 part
fn bump(b: &mut [u8]) {
    let x = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
    b[..8].copy_from_slice(&((x + 1) % Q).to_be_bytes());
}

/// The positive control of the guard: every form builds twice from one seed with the same bytes, and in form (1, 1, 1) all
/// five openings are sealed and each reader's KEM key finds its group's seed.
#[test]
fn guard_seals_whole_payment() {
    for form in forms() {
        let i = In::form(form);
        let mut s = Sealer::new();
        let a = i
            .build(&mut s)
            .unwrap_or_else(|e| panic!("{form:?}: {e:?}"));
        let b = i
            .build(&mut s)
            .unwrap_or_else(|e| panic!("{form:?}, again: {e:?}"));
        assert_eq!(bytes(&a), bytes(&b), "{form:?}");
        let (sp, f, au) = form;
        let mut want = vec![];
        if sp {
            want.extend([(Role::Recipient, 0), (Role::Recipient, 1)]);
            want.extend(au.then_some((Role::Auditor, 1)));
            want.extend(f.then_some((Role::Recipient, 2)));
            want.extend((au && f).then_some((Role::Auditor, 2)));
        }
        let got: Vec<_> = a.openings.iter().map(|o| (o.role, o.leg)).collect();
        assert_eq!(got, want, "{form:?}: the readers");
        for o in &a.openings {
            assert_eq!(o.bytes.len(), OPENING);
            let who = if o.role == Role::Auditor {
                3
            } else {
                o.leg as usize
            };
            let g = if o.role == Role::Auditor {
                o.leg
            } else {
                1 + o.leg / 2
            };
            let legs: Vec<Leg> = (0..3)
                .map(|j| Leg {
                    ua: &i.ua[j],
                    pk: &i.pk[j],
                    d: [0; 16],
                })
                .collect();
            let seed = grp_seed(
                &SEED,
                g as u32,
                if g == 1 { &legs[..2] } else { &legs[2..] },
            );
            let open = |k: usize| i.with(|p| open_opening_hook(&i.kem_seed[k], p, &a.enc, o));
            assert_eq!(open(who), Some(seed), "{form:?} {:?} {}", o.role, o.leg);
            assert_eq!(open((who + 1) % 4), None, "another reader's KEM key");
            // the same bytes from the specification's formulas: the coins of this payment's own group seed, every field of
            // the aad (Fable X-1, Opus OC-1)
            let (r, c) = ([o.role as u8, o.leg], &a.enc);
            let vs = match (o.role, o.leg) {
                (Role::Recipient, j) => &c.v[j as usize..j as usize + 1],
                (Role::Auditor, 1) => &c.v_a[..2],
                (Role::Auditor, _) => &c.v_a[2..],
                (Role::SecondAuditor, _) => unreachable!("a build without the second auditor"),
            };
            let mut cts = pack(&c.groups[g as usize - 1].u[..]);
            cts.extend(vs.iter().flat_map(|v| pack(v)));
            let mut aad = i.chain.to_vec();
            aad.extend(i.token);
            aad.extend(i.ua[who]);
            aad.extend(i.kv[who].to_be_bytes());
            aad.extend(keccak(&[&cts]));
            let mut h = Shake256::default();
            h.update(b"SCAAS-PQZ-OPEN-TAX-COINS-V1");
            h.update(&seed);
            h.update(&r);
            h.update(&keccak(&[&i.kem[who]]));
            let mut coins = [0; 64];
            h.finalize_xof().read(&mut coins);
            let info = [&b"SCAAS-PQZ-OPEN-TAX-KEK-V1"[..], &r].concat();
            let want = hooks::seal_raw(&i.kem[who], &coins, &info, &seed, &aad);
            assert_eq!(Some(&o.bytes), want.as_ref(), "{form:?} {r:?}: the bytes");
        }
    }
}

/// Nothing is sealed (form (0, 0, 0)), and the guard still runs.
#[test]
fn guard_runs_with_zero_seals() {
    let i = In {
        pay_id: [0; 32],
        ..In::form((false, false, false))
    };
    let mut s = Sealer::new();
    let a = i.build(&mut s).expect("the control");
    assert!(a.openings.is_empty());
    assert_eq!(bytes(&a), bytes(&i.build(&mut s).expect("the same again")));
    let mut other = i.clone();
    other.d[0] = digits(1001);
    assert_eq!(
        err(other.build(&mut s)),
        Some(SealError::SeedReused),
        "N + 1"
    );
    let mut other = i.clone();
    other.pay_id[31] = 1;
    assert_eq!(
        err(other.build(&mut s)),
        Some(SealError::SeedReused),
        "a payId"
    );
    assert!(other.build(&mut Sealer::new()).is_ok(), "alone it builds");
    assert!(i.build(&mut s).is_ok(), "the first payment still builds");
}

/// One case per field of the fingerprint: that field changed over the same ciphertexts (or that ciphertext part over the
/// same fields), all else equal.
#[test]
fn guard_refuses_reused_seed() {
    type Edit = Box<dyn Fn(&mut In, &mut EncMulti)>;
    let mut cases: Vec<(String, Edit)> = vec![
        ("the chain".into(), Box::new(|i, _| i.chain[0] ^= 1)),
        ("the token".into(), Box::new(|i, _| i.token[0] ^= 1)),
        ("payId".into(), Box::new(|i, _| i.pay_id[0] ^= 1)),
        (
            "P(u_pay)".into(),
            Box::new(|_, c| bump(&mut c.groups[0].u[..])),
        ),
        (
            "P(u_fee)".into(),
            Box::new(|_, c| bump(&mut c.groups[1].u[..])),
        ),
        (
            "P(u_f)".into(),
            Box::new(|_, c| bump(&mut c.groups[2].u[..])),
        ),
        ("P(v_f)".into(), Box::new(|_, c| bump(&mut c.v_f))),
    ];
    for j in 0..3 {
        cases.push((format!("P(v_{j})"), Box::new(move |_, c| bump(&mut c.v[j]))));
        cases.push((
            format!("P(v_a{j})"),
            Box::new(move |_, c| bump(&mut c.v_a[j])),
        ));
    }
    let spare = pk(0x77);
    for (k, who) in [
        "the payee",
        "the tax account",
        "the fee payee",
        "the auditor",
    ]
    .into_iter()
    .enumerate()
    {
        let spare = spare.clone();
        cases.push((format!("{who}'s UA"), Box::new(move |i, _| i.ua[k][0] ^= 1)));
        cases.push((
            format!("{who}'s key"),
            Box::new(move |i, _| i.pk[k] = spare.clone()),
        ));
        cases.push((
            format!("{who}'s key version"),
            Box::new(move |i, _| i.kv[k] += 1),
        ));
        cases.push((
            format!("{who}'s opening KEM key"),
            Box::new(move |i, _| i.kem[k] = open_kem_pk(&[0x65; 96])),
        ));
    }
    let i = base();
    let mut s = Sealer::new();
    let first = bytes(&i.build(&mut s).expect("the control"));
    for (name, edit) in &cases {
        assert!(i.seal(&mut s, i.enc()).is_ok(), "{name}: the control");
        let (mut j, mut c) = (i.clone(), i.enc());
        edit(&mut j, &mut c);
        assert_eq!(
            err(j.seal(&mut s, c)),
            Some(SealError::SeedReused),
            "{name}"
        );
    }
    for form in forms().filter(|f| *f != i.form) {
        let j = In::form(form);
        assert_eq!(
            err(j.build(&mut s)),
            Some(SealError::SeedReused),
            "form {form:?}"
        );
        assert!(j.build(&mut Sealer::new()).is_ok(), "form {form:?} alone");
    }
    assert_eq!(
        first,
        bytes(&i.build(&mut s).expect("the first payment still builds"))
    );
}

/// The fingerprint's bytes, written again from its definition, up to and with `payId`.
fn fp_bytes(i: &In, c: &EncMulti, pay_id: &[u8; 32]) -> Vec<u8> {
    let (s, f, a) = i.form;
    let mut b = b"SCAAS-PQZ-SEAL-GUARD-TAX-V1".to_vec();
    b.extend(i.chain);
    b.extend(i.token);
    b.extend([s as u8, f as u8, a as u8]);
    if s {
        b.extend(pack(&c.groups.last().expect("the sender's group").u[..]));
    }
    b.extend(pack(&c.v_f));
    b.extend(pack(&c.groups[0].u[..]));
    if f {
        b.extend(pack(&c.groups[1].u[..]));
    }
    let party = |k: usize| {
        let mut p = i.ua[k].to_vec();
        p.extend(keccak(&[&i.pk[k][..]]));
        p.extend(i.kv[k].to_be_bytes());
        p.extend(s.then(|| keccak(&[&i.kem[k]])).into_iter().flatten());
        p
    };
    for j in 0..2 + f as usize {
        b.extend(party(j));
        b.extend(pack(&c.v[j]));
        b.extend(a.then(|| pack(&c.v_a[j])).into_iter().flatten());
    }
    b.extend(a.then(|| party(3)).into_iter().flatten());
    b.extend(pay_id);
    b
}

/// The fingerprint, written again from its definition, in every form.
#[test]
fn guard_fingerprint_bytes() {
    for form in forms() {
        let i = In::form(form);
        let c = i.enc();
        assert_eq!(
            i.with(|p| fingerprint_hook(p, &c)),
            keccak(&[&fp_bytes(&i, &c, &i.pay_id)]),
            "{form:?}"
        );
    }
}

/// The same with a reference (fourth review X1-3): with `S = 1` its plaintext's hash once, the sealed reference's; with `S = 0`
/// after each envelope in role order its role, UA, version and KEM key's hash, then the plaintext's hash.
#[test]
fn guard_fingerprint_bytes_with_a_reference() {
    use pqz_ffi::tax::{EnvelopeTo, Reference};
    let r = Reference {
        salt: [0x31; 32],
        pay_no: [0x32; 32],
    };
    let pay_id = r.pay_id();
    let plain = keccak(&[&[&r.salt[..], &r.pay_no].concat()]);
    for form in [
        (true, true, true),
        (false, true, true),
        (false, false, false),
    ] {
        let i = In::form(form);
        let c = i.enc();
        let envs = [(0u8, 7u64), (1, 8)].map(|(role, kem_version)| EnvelopeTo {
            role,
            ua: &i.ua[role as usize],
            kem_version,
            kem_pk: &i.kem[role as usize],
        });
        let envs: &[EnvelopeTo] = if form.0 { &[] } else { &envs };
        let mut b = fp_bytes(&i, &c, &pay_id);
        if form.0 {
            b.extend(plain);
        }
        for e in envs {
            b.push(e.role);
            b.extend(e.ua);
            b.extend(e.kem_version.to_be_bytes());
            b.extend(keccak(&[e.kem_pk]));
            b.extend(plain);
        }
        let got = i.with(|p| {
            let q = Payment {
                pay_id: &pay_id,
                reference: Some(r),
                envelopes: envs,
                ..*p
            };
            fingerprint_hook(&q, &c)
        });
        assert_eq!(got, keccak(&[&b]), "{form:?}");
    }
}

/// Ciphertexts another seed made: `Refused`, nothing sealed, and the seed stays free for its own payment.
#[test]
fn guard_fingerprint_is_the_sealers() {
    for form in [(true, true, true), (false, true, true)] {
        let i = In::form(form);
        let mut s = Sealer::new();
        for g in 0..i.enc().groups.len() {
            let mut c = i.enc();
            bump(&mut c.groups[g].u[..]);
            assert_eq!(
                err(i.seal(&mut s, c)),
                Some(SealError::Refused),
                "{form:?}: u of group {g}"
            );
        }
        let mut other = i.clone();
        other.d[0] = digits(7);
        assert!(
            other.build(&mut s).is_ok(),
            "{form:?}: the seed was not recorded"
        );
        assert_eq!(
            err(i.build(&mut s)),
            Some(SealError::SeedReused),
            "{form:?}: now it is"
        );
    }
    // an opening KEM key that is not scheme 1, and two equal keys: refused, not recorded
    let i = base();
    let mut s = Sealer::new();
    let mut bad = i.clone();
    bad.kem[1][0] = 2;
    assert_eq!(
        err(bad.build(&mut s)),
        Some(SealError::Refused),
        "a KEM key of another scheme"
    );
    let mut bad = i.clone();
    bad.pk[2] = bad.pk[0].clone();
    assert_eq!(
        err(bad.build(&mut s)),
        Some(SealError::Refused),
        "two equal keys"
    );
    assert!(i.build(&mut s).is_ok(), "the seed was not recorded");
}

/// A third leg whose UA is 0: the block's `feePayee = 0` says there is no fee leg, so no statement could carry the build.
#[test]
fn a_fee_leg_without_a_ua_is_refused() {
    for form in [(false, true, false), (true, true, true)] {
        let i = In::form(form);
        let (mut s, mut bad) = (Sealer::new(), i.clone());
        bad.ua[2] = [0; 32];
        assert_eq!(err(bad.build(&mut s)), Some(SealError::Refused), "{form:?}");
        assert!(i.build(&mut s).is_ok(), "the control: the seed stayed free");
    }
}

#[test]
fn guard_full_refuses() {
    assert_eq!(SEALER_CAP, 4096, "PTX-0022");
    let i = In::form((false, false, false));
    let mut s = Sealer::new();
    let build = |s: &mut Sealer, n: usize| {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(n as u64).to_be_bytes());
        i.with(|p| s.build_tax(&seed, p))
    };
    for n in 0..SEALER_CAP {
        assert!(build(&mut s, n).is_ok(), "seed {n}");
    }
    assert_eq!(
        err(build(&mut s, SEALER_CAP)),
        Some(SealError::Full),
        "one seed more"
    );
    for n in 0..SEALER_CAP {
        assert!(build(&mut s, n).is_ok(), "a recorded payment, {n}");
    }
}

/// One table with the single transfer: a seed that sealed a credit builds no payment, and the reverse.
#[test]
fn guard_shared_with_single_transfer() {
    let i = base();
    let x = enc_split(&i.pk_f, i.d_f, &i.ua[0], &i.pk[0], i.d[0], None, &SEED)
        .expect("no fault")
        .expect("op 1");
    let credit = Credit {
        chain_uid: &i.chain,
        token: &i.token,
        u: &x.leg.u,
        to: Reader {
            ua: &i.ua[0],
            key_version: 3,
            pk: &i.pk[0],
            kem_pk: &i.kem[0],
            v: &x.leg.vs[0],
            opening: &[],
        },
        auditor: None,
    };
    let single =
        |s: &mut Sealer| s.seal_leg(&SEED, Role::Recipient, &credit, &x.own.u, &x.own.vs[0]);
    let mut s = Sealer::new();
    assert!(single(&mut s).is_ok(), "the control: the credit");
    assert_eq!(
        err(i.build(&mut s)),
        Some(SealError::SeedReused),
        "then a payment"
    );
    let mut s = Sealer::new();
    assert!(i.build(&mut s).is_ok(), "the control: the payment");
    assert_eq!(single(&mut s), Err(SealError::SeedReused), "then a credit");
}

/// Every reader with one and the same opening KEM key: the five openings still have five different coins and five different
/// `kek`, by the role and the index in both (controller 2026-12-22: the auditor's index is the group's number, 1 or 2).
#[test]
fn equal_kem_keys_separate_coins_and_kek() {
    let mut i = base().clone();
    i.kem = [(); 4].map(|_| base().kem[0].clone());
    i.kem_seed = [base().kem_seed[0]; 4];
    let b = i.build(&mut Sealer::new()).expect("equal KEM keys build");
    let readers: Vec<_> = b.openings.iter().map(|o| (o.role as u8, o.leg)).collect();
    assert_eq!(
        readers,
        [(0, 0), (0, 1), (1, 1), (0, 2), (1, 2)],
        "role, index"
    );
    let seed = [0x51; 32]; // one seed for all: only the role and the index are left to separate them
    let mut all = std::collections::BTreeSet::new();
    for o in &b.openings {
        let (coins, info) = opening_inputs(&seed, o.role, o.leg, &i.kem[0]);
        let mut h = Shake256::default();
        h.update(b"SCAAS-PQZ-OPEN-TAX-COINS-V1");
        h.update(&seed);
        h.update(&[o.role as u8, o.leg]);
        h.update(&keccak(&[&i.kem[0]]));
        let mut want = [0; 64];
        h.finalize_xof().read(&mut want);
        assert_eq!(coins, want, "the coins of {:?} {}", o.role, o.leg);
        let mut want = b"SCAAS-PQZ-OPEN-TAX-KEK-V1".to_vec();
        want.extend([o.role as u8, o.leg]);
        assert_eq!(info, want, "the kek info of {:?} {}", o.role, o.leg);
        assert!(
            all.insert(coins.to_vec()) && all.insert(info),
            "{:?} {}: repeated",
            o.role,
            o.leg
        );
        assert!(i
            .with(|p| open_opening_hook(&i.kem_seed[0], p, &b.enc, o))
            .is_some());
    }
    assert_eq!(all.len(), 10);
    // the payee's opening read as the tax account's: the same KEM key, another role index
    let moved = Opening {
        leg: 1,
        ..b.openings[0].clone()
    };
    assert_eq!(
        i.with(|p| open_opening_hook(&i.kem_seed[0], p, &b.enc, &moved)),
        None
    );
}
