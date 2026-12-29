// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Reading a taxed payment back with a release build's own entries (PTX-0011, PTX-0016 "Reading", PTX-0022, CLI-SGN-0051; plan
//! Task A11b): the recipient's and the auditor's check of an opening token's group, the reference behind them, and the
//! sender's read of its reference and envelopes from `seed_enc`. Every refusal changes one thing of a payment that reads, and
//! all of them are the one answer. UNAUDITED.
use pqz_ffi::opening::{open_kem_pk, Role, Sealer};
use pqz_ffi::pqzl::{self, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::stmt::Q;
use pqz_ffi::tax::{
    check_auditor, check_recipient, open_own_envelope, Built, EnvelopeAt, EnvelopeTo, Group,
    GroupAuditor, GroupLeg, Party, Payment, RefContext, Reference, Source,
};

const SEED: [u8; 32] = [0x5E; 32];
const CHAIN: [u8; 32] = [0xC1; 32];
const TOKEN: [u8; 20] = [0x70; 20];
const AMOUNTS: [u64; 3] = [1000, 100, 13];
const R: Reference = Reference {
    salt: [0x31; 32],
    pay_no: [0x32; 32],
};
/// the auditor's place among the parties: 0 the payee, 1 the tax account, 2 the fee payee
const AUD: usize = 3;

/// The parties and a payment among them, then what state keeps of it: every field a reader takes, free to change.
#[derive(Clone)]
struct Stored {
    chain: [u8; 32],
    token: [u8; 20],
    ua: [[u8; 32]; 4],
    kv: [u64; 4],
    pk: Vec<Box<[u8; PK_BYTES]>>,
    kem: Vec<Vec<u8>>,
    /// per group: `u`, the legs' `v`, the auditor's copies, the legs' openings, the auditor's
    groups: Vec<Kept>,
    pay_id: [u8; 32],
    sealed_ref: Vec<u8>,
    aud: bool,
}
#[derive(Clone)]
struct Kept {
    u: Box<[u8; PK_BYTES]>,
    v: Vec<[u8; 128]>,
    v_a: Vec<[u8; 128]>,
    openings: Vec<Vec<u8>>,
    opening_a: Vec<u8>,
}

fn kem_seed(i: usize) -> [u8; 96] {
    [0x61 + i as u8; 96]
}

fn build(split: bool, fee: bool, aud: bool) -> (Stored, Built) {
    let mut s = Stored {
        chain: CHAIN,
        token: TOKEN,
        ua: [[0x11; 32], [0x22; 32], [0x33; 32], [0xA0; 32]],
        kv: [3, 4, 5, 6],
        pk: (2..6)
            .map(|b| pqzl::keygen(&[b; 32]).expect("keygen").pk.clone())
            .collect(),
        kem: (0..4).map(|i| open_kem_pk(&kem_seed(i))).collect(),
        groups: vec![],
        pay_id: R.pay_id(),
        sealed_ref: vec![],
        aud,
    };
    let pk_f = pqzl::keygen(&[1; 32]).expect("keygen").pk.clone();
    let n = 2 + fee as usize;
    let legs: Vec<_> = (0..n).map(|i| (s.party(i), digits(AMOUNTS[i]))).collect();
    let env = |i: usize| EnvelopeTo {
        role: i as u8,
        ua: &s.ua[i],
        kem_version: 7,
        kem_pk: &s.kem[i],
    };
    let both = [env(0), env(1)];
    let b = Sealer::new()
        .build_tax(
            &SEED,
            &Payment {
                chain_uid: &CHAIN,
                token: &TOKEN,
                split,
                source: Source::Balance {
                    pk_f: &pk_f,
                    d_f: digits(5),
                },
                legs: &legs,
                auditor: aud.then(|| s.party(AUD)),
                pay_id: &s.pay_id,
                reference: Some(R),
                envelopes: if split { &[] } else { &both },
                second: None,
            },
        )
        .expect("a build");
    if split {
        let opening = |role, leg| {
            let o = b.openings.iter().find(|o| (o.role, o.leg) == (role, leg));
            o.map(|o| o.bytes.clone()).unwrap_or_default()
        };
        let groups = [(1, 0..2), (2, 2..n)];
        let kept = groups
            .into_iter()
            .take(1 + fee as usize)
            .map(|(g, js)| Kept {
                u: b.enc.groups[g as usize - 1].u.clone(),
                v: b.enc.v[js.clone()].to_vec(),
                v_a: b.enc.v_a.get(js.clone()).unwrap_or_default().to_vec(),
                openings: js.map(|j| opening(Role::Recipient, j as u8)).collect(),
                opening_a: opening(Role::Auditor, g),
            });
        s.groups = kept.collect();
        s.sealed_ref = b.sealed_ref.clone().expect("the reference");
    }
    (s, b)
}

type Amounts = Option<Vec<(Option<u64>, bool)>>;

impl Stored {
    fn party(&self, i: usize) -> Party<'_> {
        Party {
            ua: &self.ua[i],
            key_version: self.kv[i],
            pk: &self.pk[i],
            kem_pk: &self.kem[i],
        }
    }
    fn group<T>(&self, g: usize, f: impl FnOnce(&Group) -> T) -> T {
        let k = &self.groups[g];
        let legs: Vec<_> = (0..k.v.len())
            .map(|i| GroupLeg {
                who: self.party(2 * g + i),
                v: &k.v[i],
                opening: &k.openings[i],
            })
            .collect();
        f(&Group {
            chain_uid: &self.chain,
            token: &self.token,
            u: &k.u,
            legs: &legs,
            auditor: self.aud.then(|| GroupAuditor {
                who: self.party(AUD),
                vs: &k.v_a,
                opening: &k.opening_a,
            }),
            second: None,
        })
    }
    fn ctx<T>(&self, f: impl FnOnce(&RefContext) -> T) -> T {
        f(&RefContext {
            chain_uid: &self.chain,
            token: &self.token,
            payee: &self.ua[0],
            tax_account: &self.ua[1],
            auditor: if self.aud { &self.ua[AUD] } else { &[0; 32] },
            pay_id: &self.pay_id,
            second_auditor: None,
        })
    }
    /// recipient `i`'s amount and the reference its seed opens
    fn read(&self, i: usize) -> (Option<u64>, Option<Reference>) {
        let r = self.group(i / 2, |c| check_recipient(&kem_seed(i), c, i as u8));
        let Some(r) = r.expect("no fault") else {
            return (None, None);
        };
        (
            Some(amount(&r.d)),
            self.ctx(|c| c.open(&r.seed, &self.sealed_ref)),
        )
    }
    /// what the auditor reads of group `g`, each leg's amount and whether its recipient reads it, and the reference
    fn audit(&self, g: usize) -> (Amounts, Option<Reference>) {
        let r = self.group(g, |c| check_auditor(&kem_seed(AUD), c));
        let Some((legs, seed)) = r.expect("no fault") else {
            return (None, None);
        };
        (
            Some(
                legs.iter()
                    .map(|l| (l.d.as_ref().map(amount), l.recipient_reads))
                    .collect(),
            ),
            self.ctx(|c| c.open(&seed, &self.sealed_ref)),
        )
    }
}

/// A group of no leg (fourth review X1-1, X2-1, OS-2: `Group::number` names no group for it, and does not underflow)
fn no_leg(s: &mut Stored) {
    let k = &mut s.groups[0];
    (k.v.clear(), k.openings.clear(), k.v_a.clear());
}

/// `n` more legs and auditor copies, copies of the first: three or four legs, no group
fn more_legs(s: &mut Stored, n: usize) {
    let k = &mut s.groups[0];
    for _ in 0..n {
        (k.v.push(k.v[0]), k.openings.push(k.openings[0].clone()));
        k.v_a.push(k.v_a[0]);
    }
}

fn amount(d: &[u8; 16]) -> u64 {
    d.iter().rev().fold(0, |a, &x| a << 4 | x as u64)
}

fn bump(b: &mut [u8]) {
    let x = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
    b[..8].copy_from_slice(&((x + 1) % Q).to_be_bytes());
}

/// Every reader of every form of an opening token reads its amount; the payment group's readers the reference too, the fee
/// group's seed opens none.
#[test]
fn each_reader_reads_its_own() {
    for (fee, aud) in [(false, false), (false, true), (true, false), (true, true)] {
        let (s, _) = build(true, fee, aud);
        for i in 0..2 {
            assert_eq!(s.read(i), (Some(AMOUNTS[i]), Some(R)), "{fee} {aud}: {i}");
        }
        if fee {
            assert_eq!(s.read(2), (Some(AMOUNTS[2]), None), "the fee payee");
        }
        let want = |a: &[u64]| Some(a.iter().map(|&x| (Some(x), true)).collect::<Vec<_>>());
        if aud {
            assert_eq!(s.audit(0), (want(&AMOUNTS[..2]), Some(R)));
        } else {
            assert_eq!(s.audit(0), (None, None), "no auditor, nothing to read");
        }
        if fee && aud {
            assert_eq!(s.audit(1), (want(&AMOUNTS[2..]), None));
        }
        // the group's other leg, read beside an accepted credit (PTX-0015's `opened`; fourth review OW-2); the fee group has none
        let other = |i: usize| {
            let r = s.group(i / 2, |c| check_recipient(&kem_seed(i), c, i as u8));
            r.expect("no fault")
                .expect("reads")
                .other
                .as_ref()
                .map(amount)
        };
        assert_eq!((other(0), other(1)), (Some(AMOUNTS[1]), Some(AMOUNTS[0])));
        if fee {
            assert_eq!(other(2), None, "the fee group");
        }
    }
}

/// One change each of what the payee's check reads: `None`, whatever it was. What is not its own (the tax account's key,
/// ciphertext and opening) does not stop it.
#[test]
fn recipient_check_refuses() {
    type Edit = fn(&mut Stored);
    let (s, _) = build(true, true, true);
    let cases: [(&str, Edit, bool); 26] = [
        ("no leg", |s| no_leg(s), false),
        ("three legs", |s| more_legs(s, 1), false),
        ("four legs", |s| more_legs(s, 2), false),
        // a KEM key of another length decides only its own reader's opening (fourth review X2-2)
        (
            "the tax account's KEM key one byte short",
            |s| drop(s.kem[1].pop()),
            true,
        ),
        (
            "the auditor's KEM key one byte short",
            |s| drop(s.kem[AUD].pop()),
            false,
        ),
        ("the chain", |s| s.chain[0] ^= 1, false),
        ("the token", |s| s.token[0] ^= 1, false),
        ("its UA", |s| s.ua[0][0] ^= 1, false),
        ("its key version", |s| s.kv[0] += 1, false),
        ("its key", |s| s.pk[0] = s.pk[2].clone(), false),
        ("its KEM key", |s| s.kem[0] = s.kem[1].clone(), false),
        ("u", |s| bump(&mut s.groups[0].u[..]), false),
        ("its v", |s| bump(&mut s.groups[0].v[0]), false),
        ("its opening", |s| s.groups[0].openings[0][1647] ^= 1, false),
        (
            "a longer opening",
            |s| s.groups[0].openings[0].push(0),
            false,
        ),
        ("the tax account's key", |s| s.pk[1] = s.pk[2].clone(), true),
        ("the auditor's key", |s| s.pk[AUD] = s.pk[2].clone(), false),
        ("the auditor's UA", |s| s.ua[AUD][0] ^= 1, false),
        ("the auditor's key version", |s| s.kv[AUD] += 1, false),
        (
            "the auditor's KEM key",
            |s| s.kem[AUD] = s.kem[1].clone(),
            false,
        ),
        ("its auditor copy", |s| bump(&mut s.groups[0].v_a[0]), false),
        (
            "the auditor's opening",
            |s| s.groups[0].opening_a[9] ^= 1,
            false,
        ),
        ("a copy left out", |s| s.groups[0].v_a.truncate(1), false),
        ("the tax account's v", |s| bump(&mut s.groups[0].v[1]), true),
        (
            "the tax account's opening",
            |s| s.groups[0].openings[1][9] ^= 1,
            true,
        ),
        ("the tax account's version", |s| s.kv[1] += 1, true),
    ];
    for (name, edit, reads) in cases {
        let mut x = s.clone();
        edit(&mut x);
        assert_eq!(s.read(0).0, Some(AMOUNTS[0]), "{name}: the control");
        assert_eq!(x.read(0).0, reads.then_some(AMOUNTS[0]), "{name}");
    }
    // another index than its own, one the group does not have, another reader's KEM seed
    let ask = |k: usize, leg| {
        let r = s.group(0, |c| check_recipient(&kem_seed(k), c, leg));
        r.expect("no fault").map(|x| amount(&x.d))
    };
    assert_eq!(ask(0, 0), Some(AMOUNTS[0]), "the control");
    for (k, leg) in [(0, 1), (0, 2), (0, 255), (1, 0)] {
        assert_eq!(ask(k, leg), None, "KEM seed {k}, leg {leg}");
    }
}

/// A sender that knows the seed and stores other bytes than the build's: digits out of range or a copy of another amount are
/// refused though every opening opens (the opening is over the stored `v`, so it is sealed again here).
#[test]
fn a_ciphertext_the_seed_does_not_give_is_refused() {
    use pqz_ffi::tax::{hooks, opening_inputs};
    use pqz_ffi::tax_enc::{grp_seed, Leg};
    let (s, _) = build(true, false, true);
    let leg = |i: usize| Leg {
        ua: &s.ua[i],
        pk: &s.pk[i],
        d: [0; 16],
    };
    let seed = grp_seed(&SEED, 1, &[leg(0), leg(1)]);
    let reseal = |s: &mut Stored, role: Role, i: usize| {
        let leg = if role == Role::Auditor { 1 } else { i as u8 };
        let k = &s.groups[0];
        let mut cts = pqz_ffi::opening::pack(&k.u[..]);
        let vs = if role == Role::Auditor {
            &k.v_a[..]
        } else {
            &k.v[i..i + 1]
        };
        cts.extend(vs.iter().flat_map(|v| pqz_ffi::opening::pack(v)));
        let h = pqz_ffi::opening::keccak(&[&cts]);
        let aad = [&s.chain[..], &s.token, &s.ua[i], &s.kv[i].to_be_bytes(), &h].concat();
        let (cn, info) = opening_inputs(&seed, role, leg, &s.kem[i]);
        let o = hooks::seal_raw(&s.kem[i], &cn, &info, &seed, &aad).expect("seals");
        match role {
            Role::Auditor => s.groups[0].opening_a = o,
            Role::Recipient => s.groups[0].openings[i] = o,
            Role::SecondAuditor => unreachable!("a build without the second auditor"),
        }
    };
    let mut same = s.clone();
    reseal(&mut same, Role::Recipient, 0);
    reseal(&mut same, Role::Auditor, AUD);
    assert!(same.groups[0].openings == s.groups[0].openings, "control");
    assert!(same.groups[0].opening_a == s.groups[0].opening_a, "control");
    let both = |a, b| Some(vec![(Some(AMOUNTS[0]), a), (Some(AMOUNTS[1]), b)]);
    // a u the seed does not give, under openings that name it
    let mut x = s.clone();
    bump(&mut x.groups[0].u[..]);
    reseal(&mut x, Role::Recipient, 0);
    reseal(&mut x, Role::Auditor, AUD);
    assert_eq!(x.read(0).0, None, "a u the seed does not give");
    assert_eq!(x.audit(0).0, None, "a u, the auditor's");
    // an opening of the right seed under other coins: it opens, and is not the one the seed gives
    let k = &s.groups[0];
    let other = |i: usize, vs: &[[u8; 128]], role: Role, leg: u8| {
        let mut cts = pqz_ffi::opening::pack(&k.u[..]);
        cts.extend(vs.iter().flat_map(|v| pqz_ffi::opening::pack(v)));
        let h = pqz_ffi::opening::keccak(&[&cts]);
        let kv = s.kv[i].to_be_bytes();
        let aad = [&s.chain[..], &s.token, &s.ua[i], &kv, &h].concat();
        let (_, info) = opening_inputs(&seed, role, leg, &s.kem[i]);
        hooks::seal_raw(&s.kem[i], &[0x77; 64], &info, &seed, &aad).expect("seals")
    };
    let mut x = s.clone();
    x.groups[0].openings[0] = other(0, &k.v[..1], Role::Recipient, 0);
    assert_eq!(x.read(0).0, None, "other coins");
    assert_eq!(x.audit(0).0, both(false, true), "other coins, reported");
    let mut x = s.clone();
    x.groups[0].opening_a = other(AUD, &k.v_a, Role::Auditor, 1);
    assert_eq!(x.audit(0).0, None, "other coins, the auditor's");
    assert_eq!(x.read(0).0, None, "other coins beside a good credit");
    // the payee's v one unit off: no digits
    let mut x = s.clone();
    bump(&mut x.groups[0].v[0]);
    reseal(&mut x, Role::Recipient, 0);
    assert_eq!(x.read(0).0, None, "a v of no digits");
    assert_eq!(x.audit(0).0, both(false, true), "the auditor says who");
    // the payee's v of another amount (one more Delta in digit 0): it reads, but not with the auditor's copy beside it
    let mut x = s.clone();
    let v = &mut x.groups[0].v[0];
    let c = u64::from_be_bytes(v[..8].try_into().unwrap()) as u128;
    let c = (c + pqz_ffi::stmt::DELTA as u128) % Q as u128;
    v[..8].copy_from_slice(&(c as u64).to_be_bytes());
    reseal(&mut x, Role::Recipient, 0);
    assert_eq!(x.read(0).0, None, "another amount than the auditor's copy");
    assert_eq!(
        x.audit(0).0,
        both(false, true),
        "the auditor reads its copy"
    );
    let mut y = x.clone();
    y.aud = false;
    let r = y
        .group(0, |c| {
            // without the auditor `u` is the same: its copies take no part in `r` and `e1`
            check_recipient(&kem_seed(0), c, 0)
        })
        .expect("no fault")
        .expect("control: the amount alone is well formed");
    assert_eq!(amount(&r.d), AMOUNTS[0] + 1);
    // one auditor copy one unit off: nobody reads that leg; the other leg's recipient and the auditor read the other leg
    // (fourth review OW-1: one result per leg)
    for k in 0..2 {
        let mut x = s.clone();
        bump(&mut x.groups[0].v_a[k]);
        reseal(&mut x, Role::Auditor, AUD);
        let mut want = vec![(Some(AMOUNTS[0]), true), (Some(AMOUNTS[1]), true)];
        want[k] = (None, false);
        assert_eq!(x.audit(0), (Some(want), Some(R)), "copy {k} of no digits");
        assert_eq!(x.read(k).0, None, "copy {k}: a blinded auditor");
        assert_eq!(
            x.read(1 - k).0,
            Some(AMOUNTS[1 - k]),
            "copy {k}: the other leg"
        );
    }
}

/// One change each of what the auditor's check reads.
#[test]
fn auditor_check_refuses() {
    type Edit = fn(&mut Stored);
    let (s, _) = build(true, true, true);
    let all = Some(vec![(Some(AMOUNTS[0]), true), (Some(AMOUNTS[1]), true)]);
    let cases: [(&str, Edit); 12] = [
        ("no leg", |s| no_leg(s)),
        ("three legs", |s| more_legs(s, 1)),
        ("four legs", |s| more_legs(s, 2)),
        ("its KEM key one byte short", |s| drop(s.kem[AUD].pop())),
        ("the chain", |s| s.chain[0] ^= 1),
        ("the token", |s| s.token[0] ^= 1),
        ("its UA", |s| s.ua[AUD][0] ^= 1),
        ("its key version", |s| s.kv[AUD] += 1),
        ("u", |s| bump(&mut s.groups[0].u[..])),
        ("its first copy", |s| bump(&mut s.groups[0].v_a[0])),
        ("its second copy", |s| bump(&mut s.groups[0].v_a[1])),
        ("its opening", |s| s.groups[0].opening_a[1647] ^= 1),
    ];
    for (name, edit) in cases {
        let mut x = s.clone();
        edit(&mut x);
        assert_eq!(s.audit(0).0, all, "{name}: the control");
        assert_eq!(x.audit(0), (None, None), "{name}");
    }
    // another PQZ key of the auditor: its opening opens and its seed gives u, so it reads the seed, and no copy (one result per
    // leg, fourth review OW-1)
    let mut x = s.clone();
    x.pk[AUD] = s.pk[2].clone();
    assert_eq!(
        x.audit(0),
        (Some(vec![(None, false), (None, false)]), Some(R)),
        "its key"
    );
    // a recipient's own part is the auditor's report, not its refusal
    for (name, edit) in [
        ("v", (|s| bump(&mut s.groups[0].v[1])) as Edit),
        ("opening", |s| s.groups[0].openings[1][9] ^= 1),
    ] {
        let mut x = s.clone();
        edit(&mut x);
        let want = Some(vec![(Some(AMOUNTS[0]), true), (Some(AMOUNTS[1]), false)]);
        assert_eq!(x.audit(0), (want, Some(R)), "the tax account's {name}");
    }
}

/// The sender reads its reference and its envelopes back from `seed_enc` and what state holds, and with nothing else changed.
#[test]
fn the_sender_reads_its_own() {
    let (s, _) = build(true, true, true);
    let open = |s: &Stored, seed: &[u8; 32], pk: [usize; 2]| {
        s.ctx(|c| c.open_own(seed, &s.pk[pk[0]], &s.pk[pk[1]], &s.sealed_ref))
    };
    assert_eq!(open(&s, &SEED, [0, 1]), Some(R), "the control");
    assert_eq!(open(&s, &[1; 32], [0, 1]), None, "another seed");
    assert_eq!(open(&s, &SEED, [2, 1]), None, "another payee's key");
    assert_eq!(open(&s, &SEED, [0, 2]), None, "another tax account's key");
    let mut x = s.clone();
    x.ua[1][0] ^= 1;
    assert_eq!(open(&x, &SEED, [0, 1]), None, "another tax account");
    let mut x = s.clone();
    x.sealed_ref[79] ^= 1;
    assert_eq!(open(&x, &SEED, [0, 1]), None, "other bytes");

    let (s, b) = build(false, false, false);
    for role in 0..2u8 {
        let i = role as usize;
        let at = EnvelopeAt {
            family: 2,
            role,
            chain_uid: &CHAIN,
            token: &TOKEN,
            recipient: &s.ua[i],
            kem_version: 7,
            pay_id: &s.pay_id,
        };
        let e = &b.envelopes[i];
        let own = |at: &EnvelopeAt, seed: &[u8; 32], kem: usize, e: &[u8]| {
            open_own_envelope(at, seed, &s.kem[kem], e)
        };
        assert_eq!(own(&at, &SEED, i, e), Some(R), "role {role}: the control");
        assert_eq!(own(&at, &[1; 32], i, e), None, "another seed");
        assert_eq!(own(&at, &SEED, 2, e), None, "another KEM key");
        let short = &s.kem[i][..1600];
        assert_eq!(
            open_own_envelope(&at, &SEED, short, e),
            None,
            "a KEM key one byte short"
        );
        let other = EnvelopeAt {
            kem_version: 8,
            ..at
        };
        assert_eq!(own(&other, &SEED, i, e), None, "another version");
        let other = EnvelopeAt { role: 2, ..at };
        assert_eq!(own(&other, &SEED, i, e), None, "no role");
        for at_byte in [0, 1568, 1679] {
            let mut x = e.clone();
            x[at_byte] ^= 1;
            assert_eq!(own(&at, &SEED, i, &x), None, "byte {at_byte}");
        }
        assert_eq!(own(&at, &SEED, i, &e[..1679]), None, "a byte short");
    }
}

/// What a check gives says nothing in a log line.
#[test]
fn a_checked_credit_does_not_print_itself() {
    let (s, _) = build(true, false, false);
    let r = s.group(0, |c| check_recipient(&kem_seed(0), c, 0));
    let r = r.expect("no fault");
    assert_eq!(format!("{r:?}"), "Some(Recipient(..))");
}
