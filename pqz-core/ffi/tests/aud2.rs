// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payments with the second auditor C (spec 2026-12-27-second-auditor SAU-0020 to SAU-0028, SAU-0050; UNAUDITED): the
//! encryptions, the openings, C's own check, the seal guards, the payout seeds, and what the two verify paths serve. Every refusal
//! stands beside the control that passes and changes one thing.
use hkdf::Hkdf;
use pqz_ffi::opening::{
    self, aud2_hooks, check_auditor_aud2, check_recipient, check_recipient_aud2,
    check_second_auditor, enc_split, enc_split_aud2, keccak, open_kem_pk, pack, AuditorOutcome,
    Credit, Party as Reader, Role, SealError, Sealer, OPENING,
};
use pqz_ffi::payout_seed::{seed_out, seed_pay, Spent};
use pqz_ffi::pqzl::{self, enc_multi, enc_multi_aud2, EncMulti, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::stmt::aud2::{aud2_form, AUD2_FORMS, OP_TRANSFER_TAX_AUD2, S_AUD2};
use pqz_ffi::stmt::pool::{aud2_tax_shape, HAS_POOL};
use pqz_ffi::stmt::{self, DELTA, Q, S_AUD};
use pqz_ffi::tax::{
    self, fingerprint_hook, hooks, open_opening_hook, Built, Group, GroupAuditor, GroupLeg,
    GroupSecond, Party, Payment, RefContext, Reference, Source,
};
use pqz_ffi::tax_enc::{balance_groups, grp_seed, pool_groups_aud2, Auditors, Leg};
use sha2::Sha256;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::sync::OnceLock;

type Pk = Box<[u8; PK_BYTES]>;
const CHAIN: [u8; 32] = [0xC1; 32];
const TOKEN: [u8; 20] = [0x70; 20];
const SEED: [u8; 32] = [0x5E; 32];

/// thirteen registered keys: 0 the sender, 1 to 8 payees, 9 the state's auditor, 10 C, 11 another C
fn pks() -> &'static [Pk] {
    static K: OnceLock<Vec<Pk>> = OnceLock::new();
    K.get_or_init(|| {
        (1..13u8)
            .map(|b| pqzl::keygen(&[b; 32]).expect("keygen").pk.clone())
            .collect()
    })
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    parts.iter().for_each(|p| h.update(p));
    h.finalize_xof().read(out);
}

fn hkdf(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut out)
        .unwrap();
    out
}

fn be8(v: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(v[8 * i..8 * i + 8].try_into().unwrap())
}

/// `x` more in coefficient `i`
fn add(v: &mut [u8], i: usize, x: u64) {
    let y = (be8(v, i) + x) % Q;
    v[8 * i..8 * i + 8].copy_from_slice(&y.to_be_bytes());
}

// ------------------------------------------------------------------------------------------- op 18, no opening (SAU-0022)

/// SAU-0022: C's copy of every leg is one `Enc` with the group's legs, drawn last, at the leg's window: each group of the
/// result is written here again from the group rule; the built form's ciphertexts where membership and counter agree.
#[test]
fn multi_groups_windows_and_draws() {
    let k = pks();
    for f in AUD2_FORMS.iter().filter(|f| f.op == 18 && !f.split) {
        let (m, aud) = (f.place.len(), f.aud);
        let d: Vec<[u8; 16]> = (0..m).map(|j| digits(1000 + 17 * j as u64)).collect();
        let legs: Vec<_> = (0..m).map(|j| (&*k[1 + j], d[j])).collect();
        let pk_a = aud.then_some(&*k[9]);
        let c = enc_multi_aud2(&k[0], [3; 16], &legs, pk_a, &k[10], &SEED);
        let c = c.expect("no fault").expect(f.name);
        assert_eq!((c.groups.len(), c.v_c.len()), (f.groups, m), "{}", f.name);
        let per = if aud { S_AUD2 } else { S_AUD };
        assert_eq!(f.groups, m.div_ceil(per), "{}", f.name);
        for g in 0..f.groups {
            let js: Vec<usize> = (0..m).filter(|&j| f.place[j].0 == g).collect();
            // (key, window, digits): the legs, v_f in group 0, the auditor's copies, C's
            let mut v: Vec<(&[u8; PK_BYTES], u8, [u8; 16])> =
                js.iter().map(|&j| (&*k[1 + j], 0, d[j])).collect();
            v.extend((g == 0).then_some((&*k[0], 0, [3; 16])));
            let copies = |v: &mut Vec<_>, pk| {
                v.extend(js.iter().map(|&j| (pk, f.place[j].1 as u8, d[j])));
            };
            if aud {
                copies(&mut v, &*k[9]);
            }
            copies(&mut v, &*k[10]);
            let (keys, win, msg): (Vec<_>, Vec<_>, Vec<_>) = {
                let mut t = (vec![], vec![], vec![]);
                v.iter().for_each(|x| {
                    t.0.push(x.0);
                    t.1.push(x.1);
                    t.2.push(x.2);
                });
                t
            };
            let e = pqzl::try_enc_win(&keys, Some(&win), &msg, &pqzl::enc_group_seed(&SEED, g));
            let e = e.expect("no fault").expect("a group");
            assert_eq!(e.u, c.groups[g].u, "{} group {g}", f.name);
            let mut got: Vec<[u8; 128]> = js.iter().map(|&j| c.v[j]).collect();
            got.extend((g == 0).then_some(c.v_f));
            if aud {
                got.extend(js.iter().map(|&j| c.v_a[j]));
            }
            got.extend(js.iter().map(|&j| c.v_c[j]));
            assert_eq!(e.vs, got, "{} group {g}", f.name);
        }
        // the built form: the same bytes for the payees and the auditor where the groups and the counters are the same
        let b = enc_multi(&k[0], [3; 16], &legs, pk_a, &SEED)
            .unwrap()
            .unwrap();
        let same = b.groups.len() == c.groups.len()
            && m.div_ceil(per) == m.div_ceil(stmt::legs_per_group(aud))
            && (per == stmt::legs_per_group(aud) || m <= per)
            && b.groups.iter().zip(&c.groups).all(|(x, y)| x.ctr == y.ctr);
        if same {
            assert_eq!((&b.v, &b.v_a, b.v_f), (&c.v, &c.v_a, c.v_f), "{}", f.name);
        }
        eprintln!("{}: the built form's ciphertexts {}", f.name, same);
        assert_ne!(b.v[0], c.v_c[0]);
    }
}

/// The equal-key guard names C too: C equal to the sender, to a payee of another group and to the auditor, each refused
#[test]
fn multi_equal_keys() {
    let k = pks();
    let legs: Vec<_> = (0..4).map(|j| (&*k[1 + j], digits(5))).collect();
    let enc = |pk_a, pk_c| {
        enc_multi_aud2(&k[0], [1; 16], &legs, pk_a, pk_c, &SEED)
            .expect("no fault")
            .is_some()
    };
    assert!(
        enc(Some(&*k[9]), &*k[10]) && enc(None, &*k[10]),
        "the controls"
    );
    for (who, c) in [
        ("the sender", 0),
        ("the first payee", 1),
        ("the last payee", 4),
    ] {
        assert!(
            !enc(Some(&*k[9]), &*k[c]) && !enc(None, &*k[c]),
            "C is {who}"
        );
    }
    assert!(!enc(Some(&*k[9]), &*k[9]), "C is the auditor");
}

// ----------------------------------------------------------------------------------------- op 18, an opening token (SAU-0023)

/// An honest leg with C, as the sender builds it. Readers: 0 the payee, 1 the state's auditor, 2 C.
#[derive(Clone)]
struct One {
    aud: bool,
    ua: [[u8; 32]; 3],
    kv: [u64; 3],
    pk: [Pk; 3],
    kem_seed: [[u8; 96]; 3],
    kem: [Vec<u8>; 3],
    u: Pk,
    v: [[u8; 128]; 3],
    o: [Vec<u8>; 3],
    own: (Pk, [u8; 128]),
    seed_leg: [u8; 32],
    d: [u8; 16],
}

const ROLES: [Role; 3] = [Role::Recipient, Role::Auditor, Role::SecondAuditor];

impl One {
    fn new(aud: bool) -> One {
        let k = pks();
        let d: [u8; 16] = core::array::from_fn(|i| (i as u8 * 7 + 3) % 16);
        let ua = [[0x11; 32], [0xA0; 32], [0xC0; 32]];
        let pk_a = aud.then_some(&*k[9]);
        let s = enc_split_aud2(&k[0], [1; 16], &ua[0], &k[1], d, pk_a, &k[10], &SEED);
        let s = s.expect("no fault").expect("enc_split_aud2");
        assert_eq!(s.leg.vs.len(), 2 + aud as usize);
        let kem_seed = [[0x61; 96], [0x62; 96], [0x63; 96]];
        let mut f = One {
            aud,
            ua,
            kv: [3, 4, 5],
            pk: [k[1].clone(), k[9].clone(), k[10].clone()],
            kem: kem_seed.map(|s| open_kem_pk(&s)),
            kem_seed,
            u: s.leg.u.clone(),
            v: [
                s.leg.vs[0],
                if aud { s.leg.vs[1] } else { [0; 128] },
                *s.leg.vs.last().unwrap(),
            ],
            o: Default::default(),
            own: (s.own.u.clone(), s.own.vs[0]),
            seed_leg: s.seed_leg,
            d,
        };
        f.reseal();
        f
    }

    fn who(&self, i: usize) -> Reader<'_> {
        Reader {
            ua: &self.ua[i],
            key_version: self.kv[i],
            pk: &self.pk[i],
            kem_pk: &self.kem[i],
            v: &self.v[i],
            opening: &self.o[i],
        }
    }

    fn credit(&self) -> Credit<'_> {
        Credit {
            chain_uid: &CHAIN,
            token: &TOKEN,
            u: &self.u,
            to: self.who(0),
            auditor: self.aud.then(|| self.who(1)),
        }
    }

    /// the honest openings of `seed_leg` over the current bytes
    fn reseal(&mut self) {
        for i in 0..3 {
            self.o[i] =
                aud2_hooks::seal(ROLES[i], &self.credit(), &self.who(i), &self.seed_leg).unwrap();
        }
    }

    /// (the payee's read with "C reads", the auditor's, C's)
    #[allow(clippy::type_complexity)]
    fn reads(
        &self,
    ) -> (
        Option<([u8; 16], bool)>,
        (AuditorOutcome, bool),
        Option<[u8; 16]>,
    ) {
        let (c, s) = (self.credit(), self.who(2));
        (
            check_recipient_aud2(&self.kem_seed[0], &c, &s).unwrap(),
            check_auditor_aud2(&self.kem_seed[1], &c, &s).unwrap(),
            check_second_auditor(&self.kem_seed[2], &c, &s).unwrap(),
        )
    }

    fn seal(&self, s: &mut Sealer, role: Role) -> Result<Vec<u8>, SealError> {
        let (u, v) = &self.own;
        s.seal_leg_aud2(&SEED, role, &self.credit(), &self.who(2), u, v)
    }
}

/// The three openings, byte for byte from the spec's preimages written here, and that no built opening is one of them
#[test]
fn split_openings_known_answers() {
    for aud in [false, true] {
        let f = One::new(aud);
        let c = f.credit();
        let mut s = Sealer::new();
        for (i, role) in ROLES.into_iter().enumerate() {
            if i == 1 && !aud {
                assert_eq!(f.seal(&mut s, role), Err(SealError::Refused));
                continue;
            }
            let mut coins = [0; 64];
            shake(
                &[
                    b"SCAAS-PQZ-OPEN-AUD2-COINS-V1",
                    &f.seed_leg,
                    &[i as u8],
                    &keccak(&[&f.kem[i]]),
                ],
                &mut coins,
            );
            let info = [&b"SCAAS-PQZ-OPEN-AUD2-KEK-V1"[..], &[i as u8]].concat();
            assert_eq!(
                aud2_hooks::inputs(&f.seed_leg, role, &f.kem[i]),
                (coins, info.clone()),
                "role {i}"
            );
            let mut aad = [&CHAIN[..], &TOKEN, &f.ua[i], &f.kv[i].to_be_bytes()].concat();
            aad.extend(keccak(&[&pack(&f.u[..]), &pack(&f.v[i])]));
            let want = hooks::seal_raw(&f.kem[i], &coins, &info, &f.seed_leg, &aad).unwrap();
            assert_eq!(want.len(), OPENING);
            assert_eq!(f.seal(&mut s, role).as_ref(), Ok(&want), "role {i}");
            let built = opening::seal(role, &c, &f.who(i), &f.seed_leg);
            assert_ne!(built.as_ref(), Some(&want), "the built labels");
            assert_eq!(built.is_some(), i < 2, "C reads no built payment");
        }
        // read as a credit without C, the payee skips it (another expansion, another label)
        assert_eq!(check_recipient(&f.kem_seed[0], &c), Ok(None));
    }
}

/// SAU-0023: the legs' `e2` in the order payee, auditor, C, all from `seed_leg`, whose inputs are the built ones
#[test]
fn split_draws() {
    let k = pks();
    for aud in [false, true] {
        let f = One::new(aud);
        assert_eq!(f.seed_leg, opening::leg_seed(&SEED, &f.ua[0], &k[1]));
        let mut keys = vec![&*k[1]];
        keys.extend(aud.then_some(&*k[9]));
        keys.push(&*k[10]);
        let e = pqzl::try_enc_win(&keys, None, &vec![f.d; keys.len()], &f.seed_leg);
        let e = e.unwrap().unwrap();
        assert_eq!((&e.u, e.vs[0], e.vs.last()), (&f.u, f.v[0], Some(&f.v[2])));
        let pk_a = aud.then_some(&*k[9]);
        for c in [&k[0], &k[1]].into_iter().chain(aud.then_some(&k[9])) {
            let r = enc_split_aud2(&k[0], [1; 16], &f.ua[0], &k[1], f.d, pk_a, c, &SEED);
            assert!(r.unwrap().is_none(), "C's key is another party's");
        }
    }
}

/// Who reads what (SAU-0023): junk to C is unpaid for C alone, and the payee and the auditor see it; junk to the auditor makes
/// the payee skip and so C too, whose own part is good
#[test]
fn split_checks() {
    use AuditorOutcome::{Read, RecipientUnreadable, Unreadable};
    for aud in [false, true] {
        let f = One::new(aud);
        let a = |o: AuditorOutcome, c: bool| if aud { (o, c) } else { (Unreadable, false) };
        let (paid, d) = (Some((f.d, true)), Some(f.d));
        assert_eq!(f.reads(), (paid, a(Read(f.d), true), d), "the control");
        let c_alone = (Some((f.d, false)), a(Read(f.d), false), None);
        let mut g = f.clone();
        g.o[2][200] ^= 1;
        assert_eq!(g.reads(), c_alone, "O_c junk");
        for (what, x) in [("one e2 more", 1), ("another digit", DELTA as u64)] {
            let mut g = f.clone();
            add(&mut g.v[2], 0, x); // the first digit is 3
            g.reseal();
            assert_eq!(g.reads(), c_alone, "v_c {what}, its opening honest");
        }
        let mut g = f.clone();
        g.o[2] = aud2_hooks::seal(Role::Recipient, &g.credit(), &g.who(2), &g.seed_leg).unwrap();
        assert_eq!(g.reads(), c_alone, "O_c under the payee's role");
        // it opens to the seed, and is not the seed's own opening byte for byte
        let mut g = f.clone();
        let (info, aad) = {
            let info = aud2_hooks::inputs(&f.seed_leg, Role::SecondAuditor, &f.kem[2]).1;
            (info, opening::aad(&f.credit(), &f.who(2)))
        };
        g.o[2] = hooks::seal_raw(&f.kem[2], &[7; 64], &info, &f.seed_leg, &aad).unwrap();
        assert_eq!(g.reads(), c_alone, "O_c under other coins");
        // the payee's part: C does not read what the payee's wallet skips
        for (what, x) in [("one e2 more", 1), ("another digit", DELTA as u64)] {
            let mut g = f.clone();
            add(&mut g.v[0], 0, x);
            g.reseal();
            // without the state's copy a whole digit more is the payee's own amount, and C's copy says another
            let mut paid = None;
            if !aud && x > 1 {
                let mut d = f.d;
                d[0] += 1;
                paid = Some((d, false));
            }
            assert_eq!(
                g.reads(),
                (paid, a(RecipientUnreadable, true), None),
                "v_t {what}"
            );
        }
        let mut g = f.clone();
        g.o[0][200] ^= 1;
        assert_eq!(
            g.reads(),
            (None, a(RecipientUnreadable, true), None),
            "O_t junk"
        );
        let mut g = f.clone();
        add(&mut g.u[..], 5, 1);
        g.reseal();
        assert_eq!(g.reads(), (None, (Unreadable, false), None), "u");
        if aud {
            let mut g = f.clone();
            g.o[1][200] ^= 1;
            assert_eq!(g.reads(), (None, (Unreadable, false), None), "O_a junk");
            let mut g = f.clone();
            add(&mut g.v[1], 0, DELTA as u64);
            g.reseal();
            assert_eq!(
                g.reads(),
                (None, (RecipientUnreadable, false), None),
                "v_a another digit"
            );
        }
        // C's opening is C's: another reader's KEM key opens nothing
        let (c, s) = (f.credit(), f.who(2));
        assert_eq!(check_second_auditor(&f.kem_seed[0], &c, &s), Ok(None));
    }
}

/// The guard: another C, version, key, KEM key or `v_c` under one `seed_enc`, and a built credit under it, each `SeedReused`
#[test]
fn split_guard() {
    type Edit = fn(&mut One);
    let edits: [(&str, Edit); 5] = [
        ("C's UA", |f| f.ua[2][0] ^= 1),
        ("C's key version", |f| f.kv[2] += 1),
        ("C's key", |f| f.pk[2] = pks()[11].clone()),
        ("C's opening KEM key", |f| {
            f.kem[2] = open_kem_pk(&[0x64; 96])
        }),
        ("v_c", |f| add(&mut f.v[2], 0, 1)),
    ];
    for aud in [false, true] {
        let f = One::new(aud);
        let mut s = Sealer::new();
        assert!(f.seal(&mut s, Role::SecondAuditor).is_ok(), "the control");
        assert!(f.seal(&mut s, Role::Recipient).is_ok(), "the same credit");
        for (what, edit) in edits {
            let mut g = f.clone();
            edit(&mut g);
            let r = g.seal(&mut s, Role::Recipient);
            assert_eq!(r, Err(SealError::SeedReused), "{what}");
        }
        // the built credit of the same seed, and the reverse
        let k = pks();
        let pk_a = aud.then_some(&*k[9]);
        let b = enc_split(&k[0], [1; 16], &f.ua[0], &k[1], f.d, pk_a, &SEED);
        let b = b.unwrap().unwrap();
        let mut g = f.clone();
        (g.u, g.v[0]) = (b.leg.u.clone(), b.leg.vs[0]);
        if aud {
            g.v[1] = b.leg.vs[1];
        }
        let built = |s: &mut Sealer| {
            s.seal_leg(&SEED, Role::Recipient, &g.credit(), &b.own.u, &b.own.vs[0])
        };
        assert_eq!(built(&mut s), Err(SealError::SeedReused));
        let mut t = Sealer::new();
        assert!(built(&mut t).is_ok(), "alone it seals");
        let r = f.seal(&mut t, Role::Recipient);
        assert_eq!(r, Err(SealError::SeedReused), "C after a built credit");
    }
}

/// `party(payee) ‖ party(auditor)` and `party(payee) ‖ party(C)` are one encoding: the labels part them
#[test]
fn split_guard_label() {
    let f = One::new(false); // a payee and C alone
    let mut g = f.clone(); // the same bytes named a payee and an auditor
    g.aud = true;
    (g.ua[1], g.kv[1], g.pk[1], g.kem[1], g.v[1]) =
        (f.ua[2], f.kv[2], f.pk[2].clone(), f.kem[2].clone(), f.v[2]);
    let mut s = Sealer::new();
    let (u, v) = &f.own;
    s.seal_leg(&SEED, Role::Recipient, &g.credit(), u, v)
        .expect("the built credit");
    let r = f.seal(&mut s, Role::Recipient);
    assert_eq!(r, Err(SealError::SeedReused), "after a built credit");
}

// --------------------------------------------------------------------------------------------- op 19 and op 22 (SAU-0024, 0028)

/// Every input of a taxed build. Parties: 0 the payee, 1 the tax account, 2 the fee payee, 3 the state's auditor, 4 C.
#[derive(Clone)]
struct In {
    pool: bool,
    form: (bool, bool, bool),
    second: bool,
    ua: [[u8; 32]; 5],
    kv: [u64; 5],
    pk: [Pk; 5],
    kem_seed: [[u8; 96]; 5],
    kem: [Vec<u8>; 5],
    d: [[u8; 16]; 3],
    reference: Option<Reference>,
}

impl In {
    fn new(pool: bool, form: (bool, bool, bool)) -> In {
        let k = pks();
        let kem_seed = [0x61, 0x62, 0x63, 0x64, 0x65].map(|b| [b; 96]);
        In {
            pool,
            form,
            second: true,
            ua: [[0x11; 32], [0x22; 32], [0x33; 32], [0xA0; 32], [0xC0; 32]],
            kv: [3, 4, 5, 6, 7],
            pk: [1, 2, 3, 9, 10].map(|i: usize| k[i].clone()),
            kem: kem_seed.map(|s| open_kem_pk(&s)),
            kem_seed,
            d: [digits(1000), digits(100), digits(13)],
            reference: form.0.then_some(Reference {
                salt: [0x5A; 32],
                pay_no: [0x9A; 32],
            }),
        }
    }

    fn party(&self, i: usize) -> Party<'_> {
        Party {
            ua: &self.ua[i],
            key_version: self.kv[i],
            pk: &self.pk[i],
            kem_pk: &self.kem[i],
        }
    }

    fn pay_id(&self) -> [u8; 32] {
        self.reference.map_or([0; 32], |r| r.pay_id())
    }

    fn with<R>(&self, f: impl FnOnce(&Payment) -> R) -> R {
        let (split, fee, aud) = self.form;
        let legs: Vec<_> = (0..2 + fee as usize)
            .map(|j| (self.party(j), self.d[j]))
            .collect();
        let source = match self.pool {
            false => Source::Balance {
                pk_f: &pks()[0],
                d_f: [4; 16],
            },
            true => Source::Pool {
                nf: &[1; 64],
                salt: &[2; 16],
            },
        };
        f(&Payment {
            chain_uid: &CHAIN,
            token: &TOKEN,
            split,
            source,
            legs: &legs,
            auditor: aud.then(|| self.party(3)),
            second: self.second.then(|| self.party(4)),
            pay_id: &self.pay_id(),
            reference: self.reference,
            envelopes: &[],
        })
    }

    fn build(&self, s: &mut Sealer) -> Result<Built, SealError> {
        self.with(|p| s.build_tax(&SEED, p))
    }

    fn legs(&self) -> Vec<Leg<'_>> {
        (0..2 + self.form.1 as usize)
            .map(|j| Leg {
                ua: &self.ua[j],
                pk: &self.pk[j],
                d: self.d[j],
            })
            .collect()
    }
}

fn inputs() -> impl Iterator<Item = In> {
    let forms = (0..8u8).map(|c| (c & 4 != 0, c & 2 != 0, c & 1 != 0));
    let pools = [false, true].into_iter().filter(|p| !p || HAS_POOL);
    pools.flat_map(move |p| forms.clone().map(move |f| In::new(p, f)))
}

/// The groups of the spec's tables, per set: from a balance two at n2048-kmax1024 with S = 0 and both auditors, the payee alone in
/// the first; from the pool the shape SAU-0028's table names
#[test]
fn tax_groups_are_the_tables() {
    let small = stmt::SET == "n2048-kmax1024";
    for i in inputs() {
        let (s, f, a) = i.form;
        let auds = Auditors {
            state: a.then_some(&*i.pk[3]),
            second: Some(&i.pk[4]),
        };
        let n = 2 + f as usize;
        let want = if i.pool {
            // without the opening one group where the set's count holds it
            let hints = 16 * (n * (1 + a as usize) + 1);
            let one = hints <= if a { 32 * S_AUD } else { 64 };
            match (s, small && a) {
                (true, _) => 2,
                _ if one => n,
                (false, true) => 1,
                _ => 2,
            }
        } else if small && a && !s {
            1
        } else {
            2
        };
        let got = if i.pool {
            pool_groups_aud2(s, n, &auds)
        } else {
            balance_groups(s, n, &auds)
        };
        assert_eq!(got, [0..want, want..n], "pool {} {:?}", i.pool, i.form);
    }
    assert_eq!(aud2_tax_shape(true, true, true).is_some(), HAS_POOL);
}

/// Every form: the groups written again (draw order, windows, C's copy of the payee's leg at window 0 and last), the openings with
/// their bytes from the spec's formulas, every reader's check, the sealed reference
#[test]
fn tax_every_form() {
    for i in inputs() {
        let (sp, fee, aud) = i.form;
        let name = format!("pool {} {:?}", i.pool, i.form);
        let b = i.build(&mut Sealer::new()).expect(&name);
        let c: &EncMulti = &b.enc;
        let auds = Auditors {
            state: aud.then_some(&*i.pk[3]),
            second: Some(&i.pk[4]),
        };
        let legs = i.legs();
        let groups = if i.pool {
            pool_groups_aud2(sp, legs.len(), &auds)
        } else {
            balance_groups(sp, legs.len(), &auds)
        };
        let copies = (c.v.len(), c.v_c.len());
        assert_eq!(copies, (legs.len(), 1), "{name}: C's one copy");
        for (g, js) in groups
            .into_iter()
            .enumerate()
            .filter(|(_, r)| !r.is_empty())
        {
            let seed = if sp || i.pool {
                grp_seed(&SEED, 1 + g as u32, &legs[js.clone()])
            } else {
                pqzl::enc_group_seed(&SEED, g)
            };
            let mut v: Vec<(&[u8; PK_BYTES], u8, [u8; 16], [u8; 128])> = js
                .clone()
                .map(|j| (legs[j].pk, 0, legs[j].d, c.v[j]))
                .collect();
            if g == 0 && !sp && !i.pool {
                v.push((&pks()[0], 0, [4; 16], c.v_f));
            }
            if aud {
                let at = |j: usize| (j - js.start) as u8;
                v.extend(js.clone().map(|j| (&*i.pk[3], at(j), legs[j].d, c.v_a[j])));
            }
            if g == 0 {
                v.push((&i.pk[4], 0, legs[0].d, c.v_c[0]));
            }
            let keys: Vec<_> = v.iter().map(|x| x.0).collect();
            let win: Vec<_> = v.iter().map(|x| x.1).collect();
            let msg: Vec<_> = v.iter().map(|x| x.2).collect();
            let e = pqzl::try_enc_win(&keys, Some(&win), &msg, &seed);
            let e = e.unwrap().unwrap();
            assert_eq!(e.u, c.groups[g].u, "{name} group {g}");
            let vs: Vec<_> = v.iter().map(|x| x.3).collect();
            assert_eq!(e.vs, vs, "{name} group {g}");
        }
        if !sp {
            assert!(b.openings.is_empty() && b.sealed_ref.is_none());
            continue;
        }
        let seed1 = grp_seed(&SEED, 1, &legs[..2]);
        let o = b.openings.iter().find(|o| o.role == Role::SecondAuditor);
        let o = o.expect("C's opening");
        assert_eq!(o.leg, 1);
        let n = b.openings.iter().filter(|o| o.role == Role::SecondAuditor);
        assert_eq!(n.count(), 1, "C reads the payment group alone");
        // in the blob's order: the payment group's recipients, the auditor, C, then the fee group
        let at = b
            .openings
            .iter()
            .position(|o| o.role == Role::SecondAuditor);
        assert_eq!(at, Some(2 + aud as usize));
        let mut coins = [0; 64];
        shake(
            &[
                b"SCAAS-PQZ-OPEN-TAX-AUD2-COINS-V1",
                &seed1,
                &[2, 1],
                &keccak(&[&i.kem[4]]),
            ],
            &mut coins,
        );
        let info = [&b"SCAAS-PQZ-OPEN-TAX-AUD2-KEK-V1"[..], &[2, 1]].concat();
        let mut aad = [&CHAIN[..], &TOKEN, &i.ua[4], &i.kv[4].to_be_bytes()].concat();
        aad.extend(keccak(&[&pack(&c.groups[0].u[..]), &pack(&c.v_c[0])]));
        let want = hooks::seal_raw(&i.kem[4], &coins, &info, &seed1, &aad);
        assert_eq!(Some(&o.bytes), want.as_ref(), "{name}: C's opening");
        let seed = i.with(|p| open_opening_hook(&i.kem_seed[4], p, c, o));
        assert_eq!(seed, Some(seed1));
        // the payee's, under the payment's labels
        let (x, info0) = tax::opening_inputs_aud2(&seed1, Role::Recipient, 0, &i.kem[0]);
        assert_ne!(
            tax::opening_inputs(&seed1, Role::Recipient, 0, &i.kem[0]).0,
            x
        );
        assert_eq!(
            info0,
            [&b"SCAAS-PQZ-OPEN-TAX-AUD2-KEK-V1"[..], &[0, 0]].concat()
        );

        // the readers
        let s = Stored::of(&i, &b);
        let d = |k: usize| i.d[k];
        s.with(1, |g| {
            let r = tax::check_recipient(&i.kem_seed[0], g, 0).unwrap().unwrap();
            assert_eq!(
                (r.d, r.other, r.second_reads),
                (d(0), Some(d(1)), Some(true))
            );
            let r = tax::check_recipient(&i.kem_seed[1], g, 1).unwrap().unwrap();
            assert_eq!((r.d, r.other), (d(1), Some(d(0))));
            let r = tax::check_second_auditor(&i.kem_seed[4], g)
                .unwrap()
                .unwrap();
            assert_eq!((r.d, r.other), (d(0), Some(d(1))), "C reads N and T");
            // the sealed reference, its key and ctx from the spec
            let mut ctx = [&CHAIN[..], &TOKEN, &i.ua[0], &i.ua[1]].concat();
            ctx.extend(if aud { i.ua[3] } else { [0; 32] });
            ctx.extend(i.ua[4]);
            ctx.extend(i.pay_id());
            let zero = [0; 32];
            let rc = |second| RefContext {
                chain_uid: &CHAIN,
                token: &TOKEN,
                payee: &i.ua[0],
                tax_account: &i.ua[1],
                auditor: if aud { &i.ua[3] } else { &zero },
                second_auditor: second,
                pay_id: &PAY_ID,
            };
            assert_eq!(*PAY_ID, i.pay_id());
            let info = [&b"SCAAS-PQZ-TAX-AUD2-PAYREF-V1"[..], &ctx].concat();
            let own = rc(Some(&i.ua[4]));
            let key = hooks::ref_key(&own, &seed1);
            assert_eq!(key, hkdf(&seed1, &info), "{name}: the reference's key");
            let sealed = b.sealed_ref.as_ref().expect("a reference");
            let got = own.open(&r.seed, sealed).expect("C reads payNo");
            assert_eq!(got.pay_no, [0x9A; 32]);
            assert!(rc(None).open(&r.seed, sealed).is_none(), "a built context");
            if aud {
                let (l, _) = tax::check_auditor(&i.kem_seed[3], g).unwrap().unwrap();
                assert_eq!(l[0].second_reads, Some(true));
                assert_eq!(
                    (l[0].d, l[1].d, l[1].second_reads),
                    (Some(d(0)), Some(d(1)), None)
                );
            }
        });
        if fee {
            s.with(2, |g| {
                let r = tax::check_recipient(&i.kem_seed[2], g, 2).unwrap().unwrap();
                assert_eq!((r.d, r.second_reads), (d(2), None));
                let built = Group { second: None, ..*g };
                let r = tax::check_recipient(&i.kem_seed[2], &built, 2).unwrap();
                assert!(r.is_none(), "the fee leg read as a payment without C");
                if aud {
                    let (l, _) = tax::check_auditor(&i.kem_seed[3], g).unwrap().unwrap();
                    assert_eq!((l[0].d, l[0].second_reads), (Some(d(2)), None));
                }
                assert!(tax::check_second_auditor(&i.kem_seed[4], g)
                    .unwrap()
                    .is_none());
                // C as a reader of the fee group, and named only in the payment group: no such group
                let reads = Some(GroupSecond::Reads(s.reader_c()));
                let r = tax::check_recipient(
                    &i.kem_seed[2],
                    &Group {
                        second: reads,
                        ..*g
                    },
                    2,
                );
                assert!(r.unwrap().is_none(), "the fee leg with a copy for C");
            });
            s.with(1, |g| {
                let named = Some(GroupSecond::Named);
                let r = tax::check_recipient(
                    &i.kem_seed[0],
                    &Group {
                        second: named,
                        ..*g
                    },
                    0,
                );
                assert!(r.unwrap().is_none(), "the payee's leg without C's copy");
            });
        }
    }
}

/// the payId of the test's reference, a `'static` for its context
static PAY_ID: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
    Reference {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
    }
    .pay_id()
});

/// A built opening-token payment as state holds it.
#[derive(Clone)]
struct Stored<'a> {
    i: &'a In,
    u: Vec<Pk>,
    v: Vec<[u8; 128]>,
    v_a: Vec<[u8; 128]>,
    v_c: Vec<[u8; 128]>,
    /// (role, leg) → the opening
    o: Vec<(Role, u8, Vec<u8>)>,
}

impl<'a> Stored<'a> {
    fn of(i: &'a In, b: &Built) -> Stored<'a> {
        Stored {
            i,
            u: b.enc.groups.iter().map(|g| g.u.clone()).collect(),
            v: b.enc.v.clone(),
            v_a: b.enc.v_a.clone(),
            v_c: b.enc.v_c.clone(),
            o: b.openings
                .iter()
                .map(|o| (o.role, o.leg, o.bytes.clone()))
                .collect(),
        }
    }

    fn opening(&self, r: Role, leg: u8) -> &[u8] {
        let o = self.o.iter().find(|o| (o.0, o.1) == (r, leg));
        &o.expect("an opening").2
    }

    fn reader_c(&self) -> GroupAuditor<'_> {
        GroupAuditor {
            who: self.i.party(4),
            vs: &self.v_c,
            opening: self.opening(Role::SecondAuditor, 1),
        }
    }

    fn with<R>(&self, g: u8, f: impl FnOnce(&Group) -> R) -> R {
        let i = self.i;
        let js = if g == 1 { 0..2 } else { 2..3 };
        let legs: Vec<_> = js
            .clone()
            .map(|j| GroupLeg {
                who: i.party(j),
                v: &self.v[j],
                opening: self.opening(Role::Recipient, j as u8),
            })
            .collect();
        f(&Group {
            chain_uid: &CHAIN,
            token: &TOKEN,
            u: &self.u[g as usize - 1],
            legs: &legs,
            auditor: i.form.2.then(|| GroupAuditor {
                who: i.party(3),
                vs: &self.v_a[js],
                opening: self.opening(Role::Auditor, g),
            }),
            second: Some(match g {
                1 => GroupSecond::Reads(self.reader_c()),
                _ => GroupSecond::Named,
            }),
        })
    }

    /// (the payee pays: its digits, "C reads"; C reads)
    fn reads(&self) -> (Option<Option<bool>>, bool) {
        self.with(1, |g| {
            let p = tax::check_recipient(&self.i.kem_seed[0], g, 0).unwrap();
            let c = tax::check_second_auditor(&self.i.kem_seed[4], g).unwrap();
            (p.map(|r| r.second_reads), c.is_some())
        })
    }

    /// the opening of `(role, leg)` made again for the current bytes
    fn reseal(&mut self, role: Role, leg: u8, k: usize, vs: &[[u8; 128]]) {
        let i = self.i;
        let seed = grp_seed(&SEED, 1, &i.legs()[..2]);
        let (coins, info) = tax::opening_inputs_aud2(&seed, role, leg, &i.kem[k]);
        let mut cts = pack(&self.u[0][..]);
        vs.iter().for_each(|v| cts.extend(pack(v)));
        let mut aad = [&CHAIN[..], &TOKEN, &i.ua[k], &i.kv[k].to_be_bytes()].concat();
        aad.extend(keccak(&[&cts]));
        let o = hooks::seal_raw(&i.kem[k], &coins, &info, &seed, &aad).unwrap();
        let at = self.o.iter().position(|x| (x.0, x.1) == (role, leg));
        self.o[at.unwrap()].2 = o;
    }
}

/// C's check on an opening token is its own part, then the payee's and the tax account's whole checks (SAU-0024): one thing bad at a
/// time, `(the payee is paid, with "C reads"; C reads)`
#[test]
fn tax_second_auditor_check() {
    for aud in [false, true] {
        let i = In::new(false, (true, false, aud));
        let b = i.build(&mut Sealer::new()).unwrap();
        let s = Stored::of(&i, &b);
        assert_eq!(s.reads(), (Some(Some(true)), true), "the control");
        let flip = |r: Role, leg: u8| {
            let mut t = s.clone();
            let at = t.o.iter().position(|x| (x.0, x.1) == (r, leg)).unwrap();
            t.o[at].2[300] ^= 1;
            t.reads()
        };
        let unpaid = (Some(Some(false)), false);
        assert_eq!(flip(Role::SecondAuditor, 1), unpaid, "O_c junk");
        let mut t = s.clone();
        let info = tax::opening_inputs_aud2(&[0; 32], Role::SecondAuditor, 1, &i.kem[4]).1;
        let at = t.o.iter().position(|x| x.0 == Role::SecondAuditor).unwrap();
        let mut aad = [&CHAIN[..], &TOKEN, &i.ua[4], &i.kv[4].to_be_bytes()].concat();
        aad.extend(keccak(&[&pack(&t.u[0][..]), &pack(&t.v_c[0])]));
        let seed = grp_seed(&SEED, 1, &i.legs()[..2]);
        t.o[at].2 = hooks::seal_raw(&i.kem[4], &[7; 64], &info, &seed, &aad).unwrap();
        assert_eq!(t.reads(), unpaid, "O_c under other coins");
        for x in [1, DELTA as u64] {
            let mut t = s.clone();
            add(&mut t.v_c[0], 1, x);
            let vs = t.v_c.clone();
            t.reseal(Role::SecondAuditor, 1, 4, &vs);
            assert_eq!(t.reads(), unpaid, "v_c + {x}, its opening honest");
        }
        assert_eq!(
            flip(Role::Recipient, 0),
            (None, false),
            "the payee's opening"
        );
        let tax = (Some(Some(true)), false);
        assert_eq!(flip(Role::Recipient, 1), tax, "the tax account's opening");
        let mut t = s.clone();
        add(&mut t.v[1], 0, 1);
        let vs = [t.v[1]];
        t.reseal(Role::Recipient, 1, 1, &vs);
        assert_eq!(t.reads(), tax, "the tax account's v, its opening honest");
        if aud {
            assert_eq!(flip(Role::Auditor, 1), (None, false), "O_a junk");
            let mut t = s.clone();
            add(&mut t.v_a[1], 0, DELTA as u64);
            let vs = t.v_a.clone();
            t.reseal(Role::Auditor, 1, 3, &vs);
            assert_eq!(t.reads(), tax, "the copy of the tax leg");
        }
        // a group with C's part missing: other labels, nothing opens
        let r = s.with(1, |g| {
            let g = Group { second: None, ..*g };
            tax::check_recipient(&i.kem_seed[0], &g, 0)
                .unwrap()
                .is_some()
        });
        assert!(!r, "read as a payment without C");
    }
}

/// The payment guard: its fingerprint's bytes, another C, version, key or KEM key under one seed, a built payment under it and the
/// reverse, the two-group form of n2048-kmax1024 among them; C's opening KEM key equal to the fee payee's
#[test]
fn tax_guard() {
    type Edit = fn(&mut In);
    let edits: [(&str, Edit); 5] = [
        ("C's UA", |i| i.ua[4][0] ^= 1),
        ("C's key version", |i| i.kv[4] += 1),
        ("C's key", |i| i.pk[4] = pks()[11].clone()),
        ("C's opening KEM key", |i| {
            i.kem[4] = open_kem_pk(&[0x66; 96])
        }),
        ("no C", |i| i.second = false),
    ];
    for i in inputs() {
        let (sp, fee, aud) = i.form;
        let name = format!("pool {} {:?}", i.pool, i.form);
        let mut s = Sealer::new();
        let b = i.build(&mut s).expect(&name);
        assert!(i.build(&mut s).is_ok(), "{name}: the same again");
        for (what, edit) in edits {
            let mut j = i.clone();
            edit(&mut j);
            // without the opening the KEM keys are read by nothing
            if what == "C's opening KEM key" && !sp {
                assert!(j.build(&mut s).is_ok());
                continue;
            }
            let r = j.build(&mut s).err();
            assert_eq!(r, Some(SealError::SeedReused), "{name}: {what}");
            assert!(j.build(&mut Sealer::new()).is_ok(), "{name}: {what}, alone");
        }
        // C after a built payment with a fee leg under the same seed (SAU-0024)
        let mut j = In::new(i.pool, (sp, true, aud));
        j.second = false;
        let mut t = Sealer::new();
        assert!(j.build(&mut t).is_ok());
        assert_eq!(i.build(&mut t).err(), Some(SealError::SeedReused), "{name}");

        // the fingerprint, written again
        let c = &b.enc;
        let mut w = b"SCAAS-PQZ-SEAL-GUARD-TAX-AUD2-V1".to_vec();
        w.extend(CHAIN);
        w.extend(TOKEN);
        let n = c.groups.len() - (sp && !i.pool) as usize;
        if i.pool {
            w.extend([sp as u8, fee as u8, n as u8, aud as u8]);
            w.extend([1; 64]);
            w.extend([2; 16]);
        } else {
            w.extend([sp as u8, fee as u8, aud as u8]);
            if sp {
                w.extend(pack(&c.groups[n].u[..]));
            }
            w.extend(pack(&c.v_f));
        }
        c.groups[..n].iter().for_each(|g| w.extend(pack(&g.u[..])));
        let party = |k: usize| {
            let mut p = i.ua[k].to_vec();
            p.extend(keccak(&[&i.pk[k][..]]));
            p.extend(i.kv[k].to_be_bytes());
            if sp {
                p.extend(keccak(&[&i.kem[k]]));
            }
            p
        };
        for j in 0..2 + fee as usize {
            w.extend(party(j));
            w.extend(pack(&c.v[j]));
            if aud {
                w.extend(pack(&c.v_a[j]));
            }
        }
        if aud {
            w.extend(party(3));
        }
        w.extend(party(4));
        w.extend(pack(&c.v_c[0]));
        w.extend(i.pay_id());
        if let Some(r) = &i.reference {
            w.extend(keccak(&[&r.salt, &r.pay_no]));
        }
        assert_eq!(i.with(|p| fingerprint_hook(p, c)), keccak(&[&w]), "{name}");

        // EQUAL_OPENING_KEYS: C's and the fee payee's; without the opening no such key is read
        let mut j = i.clone();
        j.kem[4] = j.kem[2].clone();
        let r = j.build(&mut Sealer::new()).err();
        let want = (sp && fee).then_some(SealError::Refused);
        assert_eq!(r, want, "{name}: C's opening KEM key is the fee payee's");
        // two equal PQZ keys, C's among them
        for k in 0..2 + fee as usize {
            let mut j = i.clone();
            j.pk[4] = j.pk[k].clone();
            let r = j.build(&mut Sealer::new()).err();
            assert_eq!(
                r,
                Some(SealError::Refused),
                "{name}: C's key is party {k}'s"
            );
        }
    }
    let two = aud2_form(OP_TRANSFER_TAX_AUD2, false, 2, false, true).unwrap();
    assert_eq!(two.groups == 2, stmt::SET == "n2048-kmax1024");
}

// ------------------------------------------------------------------------------------ opening_aud2.json's `reads`, replayed

/// A row: every value under its key in the file's order, those of its nested objects too.
type Row = std::collections::BTreeMap<String, Vec<String>>;

/// The rows of `section` of this set's opening_aud2.json; the generator writes one field a line, an array of values in one.
fn rows(section: &str) -> Vec<Row> {
    let set = match stmt::SET {
        "n2048-kmax1024" => String::new(),
        s => format!("{s}/"),
    };
    let p = format!(
        "{}/../../smartcontracts/vectors/pqz/{set}opening_aud2.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(p).expect("opening_aud2.json");
    let (mut out, mut row) = (vec![], Row::new());
    let lines = text
        .lines()
        .skip_while(|l| *l != format!(" \"{section}\": ["));
    for l in lines.skip(1).take_while(|l| !l.starts_with(" ]")) {
        if l.starts_with("  }") {
            out.push(std::mem::take(&mut row));
        } else if let Some((k, v)) = l.trim().split_once("\": ") {
            let v = v.trim_end_matches(',').trim_matches(['[', ']']);
            let v = v.split(", ").filter(|x| !x.is_empty() && *x != "{");
            let to = row.entry(k[1..].into()).or_default();
            to.extend(v.map(|x| x.trim_matches('"').to_string()));
        }
    }
    out
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().expect("its length")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An entry's readers as a row names them: UA, key version, key, KEM seed, KEM key.
struct Named([u8; 32], u64, Pk, [u8; 96], Vec<u8>);

impl Named {
    fn party(&self) -> Party<'_> {
        Party {
            ua: &self.0,
            key_version: self.1,
            pk: &self.2,
            kem_pk: &self.4,
        }
    }
}

/// Every row of `reads`, from the file alone: the entry `of` rebuilt from its seeds (`u`, from its hash), the change put in, every
/// reader's outcome that of the row. SAU-0023, SAU-0024: C reads when its own part and the payee's whole check pass.
#[test]
fn reads_replayed() {
    let (legs, taxed, reads) = (rows("legs"), rows("taxed"), rows("reads"));
    // op 18: a control, a changed opening and a changed `v` per reader; op 19: the tax account's too, the auditor's second copy
    assert_eq!(
        reads.len(),
        (1 + 2 * 2) + (1 + 2 * 3) + (1 + 4 + 5) + (1 + 2 * 3)
    );
    for r in &reads {
        let (of, at) = (&r["of"][0], format!("{}: {}", r["of"][0], r["case"][0]));
        let one = of.strip_prefix("leg A");
        let b = match one {
            Some(a) => legs.iter().find(|x| x["auditorOn"][0] == a),
            None => taxed.iter().find(|x| x["case"][0] == *of),
        };
        let b = b.expect("its entry");
        let aud = b.contains_key("pk_a");
        let fee = b.get("amounts").is_some_and(|a| a.len() == 3);
        // the readers of the payment's first group, in the order of its openings
        let mut who = vec![];
        let first = 1 + one.is_none() as usize;
        let keys = b.get("leg_keys").unwrap_or_else(|| &b["pk_t"]);
        let uas = b.get("uas").unwrap_or_else(|| &b["toUA"]);
        let mut named: Vec<_> = (0..first).map(|j| (&uas[j], &keys[j])).collect();
        named.extend(aud.then(|| (&b["auditorUA"][0], &b["pk_a"][0])));
        named.push((&b["secondAuditorUA"][0], &b["pk_c"][0]));
        for (i, (ua, key)) in named.into_iter().enumerate() {
            let seed: [u8; 96] = arr(&b["openKemSeed"][i]);
            let pk = pqzl::keygen(&arr(key)).expect("keygen").pk.clone();
            let kv = b["keyVersion"][i].parse().expect("a version");
            who.push(Named(arr(ua), kv, pk, seed, open_kem_pk(&seed)));
        }
        let second = who.len() - 1;
        let v = |k: &str| -> Vec<[u8; 128]> { b[k].iter().map(|x| arr(x)).collect() };
        // what each opening covers
        let mut vs: Vec<Vec<[u8; 128]>> = match one {
            Some(_) => v("vs").into_iter().map(|v| vec![v]).collect(),
            None => {
                let mut x: Vec<_> = v("v")[..2].iter().map(|v| vec![*v]).collect();
                x.extend(aud.then(|| v("v_a")[..2].to_vec()));
                x.push(v("v_c"));
                x
            }
        };
        let mut o: Vec<Vec<u8>> = b["opening"][..=second].iter().map(|x| unhex(x)).collect();
        // `u` depends on the group's seed and its keys, not on the amounts
        let mut keys: Vec<&[u8; PK_BYTES]> = who.iter().map(|w| &*w.2).collect();
        let mut win = vec![0; keys.len()];
        if one.is_none() && aud {
            keys.insert(3, keys[2]);
            win.insert(3, 1);
        }
        let seed = &b.get("seed_leg").unwrap_or_else(|| &b["seed_grp"])[0];
        let d = vec![[0; 16]; keys.len()];
        let u = pqzl::try_enc_win(&keys, Some(&win), &d, &arr(seed)).unwrap();
        let u = u.expect("the group").u.clone();
        assert_eq!(hex(&keccak(&[&u[..]])), b["u_keccak"][0], "{at}: u");

        if let Some(role) = r.get("role") {
            let i = match (role[0].as_str(), r.get("leg")) {
                ("2", _) => second,
                ("1", _) => second - 1,
                (_, None) => 0,
                (_, Some(leg)) => leg[0].parse().unwrap(),
            };
            let new = unhex(&r["opening"][0]);
            assert_ne!(new, o[i], "{at}: no change");
            o[i] = new;
            if let Some(x) = r.get("vs") {
                let x: Vec<[u8; 128]> = x.iter().map(|x| arr(x)).collect();
                assert_ne!(x, vs[i], "{at}: no change");
                vs[i] = x;
                // that reader's honest opening of the changed ciphertext, under the row's aad
                let (role, kem) = (
                    [Role::Recipient, Role::Auditor, Role::SecondAuditor],
                    &who[i].4,
                );
                let role = role[r["role"][0].parse::<usize>().unwrap()];
                let (coins, info) = match r.get("leg") {
                    None => aud2_hooks::inputs(&arr(seed), role, kem),
                    Some(leg) => {
                        let leg = leg[0].parse().unwrap();
                        tax::opening_inputs_aud2(&arr(seed), role, leg, kem)
                    }
                };
                let own = hooks::seal_raw(kem, &coins, &info, &unhex(seed), &unhex(&r["aad"][0]));
                assert_eq!(own.as_ref(), Some(&o[i]), "{at}: its opening");
            }
        }
        let mut want = Row::new();
        let mut put = |k: &str, v: Vec<String>| want.insert(k.into(), v);
        let read = |d: &[u8; 16]| format!("read:{}", hex(d));
        let accepted = |d: Option<[u8; 16]>| match d {
            Some(d) => vec![format!("accepted:{}", hex(&d))],
            None => vec!["skip".into()],
        };
        if one.is_some() {
            let party = |i: usize| Reader {
                ua: &who[i].0,
                key_version: who[i].1,
                pk: &who[i].2,
                kem_pk: &who[i].4,
                v: &vs[i][0],
                opening: &o[i],
            };
            let c = Credit {
                chain_uid: &CHAIN,
                token: &TOKEN,
                u: &u,
                to: party(0),
                auditor: aud.then(|| party(1)),
            };
            let s = party(second);
            let x = check_second_auditor(&who[second].3, &c, &s).unwrap();
            put("second", vec![x.as_ref().map_or("unreadable".into(), read)]);
            let x = check_recipient_aud2(&who[0].3, &c, &s).unwrap();
            put("payee", accepted(x.map(|x| x.0)));
            if let Some(x) = x {
                put("payee_second_reads", vec![x.1.to_string()]);
            }
            if aud {
                let (x, y) = check_auditor_aud2(&who[1].3, &c, &s).unwrap();
                let x = match x {
                    AuditorOutcome::Read(d) => read(&d),
                    AuditorOutcome::RecipientUnreadable => "recipient-unreadable".into(),
                    AuditorOutcome::Unreadable => "unreadable".into(),
                };
                put("auditor", vec![x]);
                put("auditor_second_reads", vec![y.to_string()]);
            }
        } else {
            let legs: [GroupLeg; 2] = std::array::from_fn(|j| GroupLeg {
                who: who[j].party(),
                v: &vs[j][0],
                opening: &o[j],
            });
            let reader = |i: usize| GroupAuditor {
                who: who[i].party(),
                vs: &vs[i],
                opening: &o[i],
            };
            let g = Group {
                chain_uid: &CHAIN,
                token: &TOKEN,
                u: &u,
                legs: &legs,
                auditor: aud.then(|| reader(2)),
                second: Some(GroupSecond::Reads(reader(second))),
            };
            let x = tax::check_second_auditor(&who[second].3, &g).unwrap();
            let both = |x: tax::Recipient| format!("{},{}", read(&x.d), hex(&x.other.unwrap()));
            put("second", vec![x.map_or("unreadable".into(), both)]);
            let x = tax::check_recipient(&who[0].3, &g, 0).unwrap();
            put("payee", accepted(x.as_ref().map(|x| x.d)));
            if let Some(x) = x {
                put(
                    "payee_second_reads",
                    vec![x.second_reads.unwrap().to_string()],
                );
            }
            let x = tax::check_recipient(&who[1].3, &g, 1).unwrap();
            put("tax_account", accepted(x.map(|x| x.d)));
            if aud {
                let x = tax::check_auditor(&who[2].3, &g).unwrap();
                let y = x.as_ref().is_some_and(|x| x.0[0].second_reads.unwrap());
                put("auditor_second_reads", vec![y.to_string()]);
                let leg = |x: &tax::AuditedLeg| match x.recipient_reads {
                    true => read(&x.d.unwrap()),
                    false => "recipient-unreadable".into(),
                };
                let legs = x.map(|x| x.0.iter().map(leg).collect());
                put("auditor", legs.unwrap_or_else(|| vec!["unreadable".into()]));
            }
        }
        assert_eq!(fee, of == "S1F1A1", "{at}");
        let mut got = r.clone();
        got.retain(|k, _| {
            k == "second"
                || ["payee", "tax_account", "auditor"]
                    .iter()
                    .any(|p| k.starts_with(p))
        });
        assert_eq!(got, want, "{at}");
    }
}

// ------------------------------------------------------------------------------------------------------- the payouts' seeds

/// SAU-0026, SAU-0028: the parent seeds from their preimages written here; every input moves them
#[test]
fn payout_seeds() {
    let i = In::new(false, (true, true, true));
    let (nf, salt, fvk) = ([7; 64], [8; 16], [9; 32]);
    let spent = Spent {
        chain_uid: &CHAIN,
        token: &TOKEN,
        nf: &nf,
        salt: &salt,
    };
    let head = [&CHAIN[..], &TOKEN, &nf, &salt].concat();
    let p = |k: usize| i.party(k);
    let key = |k: usize| [&keccak(&[&i.pk[k][..]])[..], &i.kv[k].to_be_bytes()].concat();
    let none = [&keccak(&[&[]])[..], &[0; 8]].concat();
    for (opening, aud) in [(false, false), (false, true), (true, false), (true, true)] {
        let a = aud.then(|| p(3));
        let ka = if aud { key(3) } else { none.clone() };
        let ua_a = if aud { i.ua[3] } else { [0; 32] };
        let kem = |k: usize| keccak(&[&i.kem[k]]);
        let mut w = [b"SCAAS-PQZ-POOL-OUT-AUD2-V1", &head[..], &i.ua[0]].concat();
        w.extend([&key(0)[..], &ka, &ua_a, &i.ua[4], &key(4)].concat());
        if opening {
            w.extend(kem(0));
            w.extend(aud.then(|| kem(3)).into_iter().flatten());
            w.extend(kem(4));
        }
        let got = seed_out(&fvk, &spent, opening, &p(0), a.as_ref(), &p(4));
        assert_eq!(got, hkdf(&fvk, &w), "seed_out {opening} {aud}");
        for fee in [false, true] {
            let legs: Vec<Party> = (0..2 + fee as usize).map(p).collect();
            let mut w = [&b"SCAAS-PQZ-POOL-TAX-OUT-AUD2-V1"[..], &head].concat();
            for j in 0..legs.len() {
                w.extend(i.ua[j]);
                w.extend(key(j));
            }
            w.extend([&ka[..], &i.ua[4], &key(4)].concat());
            w.extend(opening.then(|| kem(4)).into_iter().flatten());
            let got = seed_pay(&fvk, &spent, opening, &legs, a.as_ref(), &p(4));
            assert_eq!(got, hkdf(&fvk, &w), "seed_pay {opening} {aud} {fee}");
        }
    }
}

// -------------------------------------------------------------------------------------------------------- what is served

/// The proof limits by id (owner 2026-12-29: 147,456 B under the two new ids, 98,304 B under every id before them): the limit
/// decodes, one byte more is refused; the longest input of every form is one the precompile takes
#[test]
fn proof_limits_by_id() {
    let at = |op: u8, s: &[u8], n: usize| {
        let i = stmt::input(op, s, &vec![1; n]);
        assert!(i.len() <= stmt::MAX_INPUT);
        pqz_ffi::decode(&i).map(|_| ())
    };
    let limit = |name: &str, op: u8, s: &[u8], n: usize| {
        assert_eq!(at(op, s, n), Ok(()), "{name}: {n} B");
        let over = at(op, s, n + 1);
        assert_eq!(over, Err(stmt::Reject::ProofLength), "{name}: {n} B + 1");
    };
    for (i, f) in AUD2_FORMS.iter().enumerate() {
        let c = pqz_ffi::fixture::aud2_case(i).expect(f.name);
        limit(f.name, f.op, &c.stmt, 147_456);
    }
    for (.., c) in pqz_ffi::fixture::aud2_disclose_cases().unwrap() {
        limit("C's disclosure", 5, &c.stmt, 147_456);
    }
    for c in pqz_ffi::fixture::cases(&stmt::PQZL_ID).unwrap() {
        limit("a built form", c.op(), &c.stmt, 98_304);
    }
    let m = pqz_ffi::fixture::multi_cases(&stmt::PQZL_ID, usize::MAX).unwrap();
    for c in &m {
        limit(&c.name(), c.op(), &c.stmt, 98_304);
    }
    for split in [false, true] {
        for c in pqz_ffi::fixture::tax_cases(split).unwrap() {
            limit("a taxed form", 16, &c.stmt, 98_304);
        }
    }
}

/// Every form proved: served by the precompile under `PQZL_AUD2_ID` alone, taken by the verifier under both; under the other id
/// refused, whether that id has a form of this length (n2048-kmax1024, `S` never read from the length) or none
#[test]
fn served_by_id() {
    use pqz_ffi::stmt::aud2::{PQZL_AUD2_ID, PQZL_AUD2_SPLIT_ID};
    let served = |op: u8, s: &[u8], p: &[u8]| {
        pqz_ffi::precompile(&stmt::input(op, s, p)).unwrap() == pqz_ffi::VALID
    };
    let mut same = vec![];
    for (i, f) in AUD2_FORMS.iter().enumerate() {
        let c = pqz_ffi::fixture::aud2_case(i).expect(f.name);
        let p = match pqz_ffi::prove(f.op, &c.stmt, &c.wit, &[7; 32]) {
            // `pqzl-c` alone (tests/arena_refusal.rs, which also holds the default backend to this form)
            Err(pqz_ffi::ProveError::PqzlArena(why)) if cfg!(not(feature = "pqzl-rust")) => {
                eprintln!("{}: {why}", f.name);
                continue;
            }
            p => p.expect(f.name),
        };
        eprintln!("{} proof {} B", f.name, p.len());
        assert_eq!(pqzl::verify_fast(f.op, &c.stmt, &p), Ok(true), "{}", f.name);
        assert_eq!(served(f.op, &c.stmt, &p), !f.split, "{}", f.name);
        assert!(!f.opening_only || f.split, "{}", f.name);
        let mut s = c.stmt.clone();
        let other = if f.split {
            PQZL_AUD2_ID
        } else {
            PQZL_AUD2_SPLIT_ID
        };
        s[32..64].copy_from_slice(&other);
        assert!(!served(f.op, &s, &p), "{} under the other id", f.name);
        if let Ok(x) = stmt::aud2::parse_aud2(f.op, &s) {
            assert_eq!(x.form.split, !f.split);
            assert_eq!(pqzl::verify_fast(f.op, &s, &p), Ok(false), "{}", f.name);
            same.push(f.name);
        }
    }
    let want: &[&str] = match stmt::SET {
        "n2048-kmax1024" => &["aud2t001", "aud2t101"],
        _ => &[],
    };
    assert_eq!(same, want, "two forms of one length");
    for (of, leg, c) in pqz_ffi::fixture::aud2_disclose_cases().unwrap() {
        let p = pqz_ffi::prove(5, &c.stmt, &c.wit, &[7; 32]).unwrap();
        assert!(
            served(5, &c.stmt, &p),
            "C's disclosure of {} leg {leg}",
            of.name
        );
        let mut s = c.stmt.clone();
        s[32 * 8 + 30] ^= 1;
        assert!(!served(5, &s, &p), "another window");
    }
}
