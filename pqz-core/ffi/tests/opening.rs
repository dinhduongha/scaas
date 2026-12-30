// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Opening tokens (spec three-key model §14 items 2, 13, 14, 19, 21): split randomness, the sealed opening, the holder
//! check and the auditor tool. Every negative changes one thing against the honest fixture, whose acceptance is the
//! positive control beside it; a ciphertext change is resealed honestly so that only the step under test fails.
//! Not constructible here (and why): a leg whose randomness is over the norm bound (the check re-expands `seed_leg`
//! with the resampling sampler, so no seed expands over the bound), `u_f == u` (a SHAKE256 collision), the counting
//! key handle (no function here takes the PQZ secret `s`: the check's inputs are public bytes and the opening KEM seed).
use pqz_ffi::opening::{
    self, check_auditor, check_auditor_sink, check_recipient, coins, enc_split, leg_seed,
    open_kem_pk, open_kem_seed, seal, taken, AuditorOutcome as Ao, Credit, Party, Role, SealError,
    Sealer, OPENING, SEALER_CAP,
};
use pqz_ffi::pqzl::{self, PK_BYTES};
use pqz_ffi::stmt::{DELTA, Q};

const MNEMONIC_SEED: [u8; 64] = [0x42; 64];
const CHAIN: [u8; 32] = [0xC1; 32];
const TOKEN: [u8; 20] = [0x70; 20];
const TO: [u8; 32] = [0x11; 32];
const AUD: [u8; 32] = [0xA0; 32];

fn pk(seed: u8) -> Box<[u8; PK_BYTES]> {
    pqzl::keygen(&[seed; 32]).expect("keygen").pk.clone()
}

/// An honest op 1 leg with its openings, as the sender builds it.
#[derive(Clone)]
struct Fx {
    pk_t: Box<[u8; PK_BYTES]>,
    pk_a: Box<[u8; PK_BYTES]>,
    seed_t: [u8; 96],
    seed_a: [u8; 96],
    kem_t: Vec<u8>,
    kem_a: Vec<u8>,
    u: Box<[u8; PK_BYTES]>,
    v_t: [u8; 128],
    v_a: [u8; 128],
    o_t: Vec<u8>,
    o_a: Vec<u8>,
    aud: bool,
    token: [u8; 20],
    to: [u8; 32],
    d: [u8; 16],
    seed_leg: [u8; 32],
    /// the sender's own u_f, v_f of the same build; the readers' key versions and the auditor's UA (3zh Fable F-2)
    own_u: Box<[u8; PK_BYTES]>,
    own_v: [u8; 128],
    kv_t: u64,
    kv_a: u64,
    aud_ua: [u8; 32],
}

/// (pk_f, pk_t, pk_a, kem_t, kem_a), built once (the Sealer's `Full` case builds 4,097 credits)
fn keys() -> &'static (
    Box<[u8; PK_BYTES]>,
    Box<[u8; PK_BYTES]>,
    Box<[u8; PK_BYTES]>,
    Vec<u8>,
    Vec<u8>,
) {
    static K: std::sync::OnceLock<(
        Box<[u8; PK_BYTES]>,
        Box<[u8; PK_BYTES]>,
        Box<[u8; PK_BYTES]>,
        Vec<u8>,
        Vec<u8>,
    )> = std::sync::OnceLock::new();
    K.get_or_init(|| {
        let kt = open_kem_pk(&open_kem_seed(&MNEMONIC_SEED, &TO, &CHAIN, None, 0));
        let ka = open_kem_pk(&open_kem_seed(&[0x43; 64], &AUD, &CHAIN, None, 0));
        (pk(1), pk(2), pk(3), kt, ka)
    })
}

impl Fx {
    fn new(aud: bool) -> Fx {
        Fx::build(aud, &[9; 32], [1; 16])
    }

    /// the leg and the sender's own part from `seed_enc`, the new balance's digits `d_f`
    fn build(aud: bool, seed_enc: &[u8; 32], d_f: [u8; 16]) -> Fx {
        let (pk_f, pk_t, pk_a, kem_t, kem_a) = keys();
        let (pk_t, pk_a) = (pk_t.clone(), pk_a.clone());
        let seed_t = open_kem_seed(&MNEMONIC_SEED, &TO, &CHAIN, None, 0);
        let seed_a = open_kem_seed(&[0x43; 64], &AUD, &CHAIN, None, 0);
        let d: [u8; 16] = core::array::from_fn(|i| (i as u8 * 7 + 3) % 16);
        let s = enc_split(pk_f, d_f, &TO, &pk_t, d, aud.then_some(&*pk_a), seed_enc)
            .expect("no fault")
            .expect("enc_split");
        let mut f = Fx {
            kem_t: kem_t.clone(),
            kem_a: kem_a.clone(),
            own_u: s.own.u.clone(),
            own_v: s.own.vs[0],
            kv_t: 0,
            kv_a: 0,
            aud_ua: AUD,
            pk_t,
            pk_a,
            seed_t,
            seed_a,
            u: s.leg.u.clone(),
            v_t: s.leg.vs[0],
            v_a: if aud { s.leg.vs[1] } else { [0; 128] },
            o_t: vec![],
            o_a: vec![],
            aud,
            token: TOKEN,
            to: TO,
            d,
            seed_leg: s.seed_leg,
        };
        f.reseal();
        f
    }

    fn party<'a>(
        &'a self,
        ua: &'a [u8; 32],
        kv: u64,
        pk: &'a [u8; PK_BYTES],
        kem: &'a [u8],
        v: &'a [u8; 128],
        o: &'a [u8],
    ) -> Party<'a> {
        Party {
            ua,
            key_version: kv,
            pk,
            kem_pk: kem,
            v,
            opening: o,
        }
    }

    fn credit(&self) -> Credit<'_> {
        Credit {
            chain_uid: &CHAIN,
            token: &self.token,
            u: &self.u,
            to: self.party(
                &self.to,
                self.kv_t,
                &self.pk_t,
                &self.kem_t,
                &self.v_t,
                &self.o_t,
            ),
            auditor: self.aud.then(|| {
                self.party(
                    &self.aud_ua,
                    self.kv_a,
                    &self.pk_a,
                    &self.kem_a,
                    &self.v_a,
                    &self.o_a,
                )
            }),
        }
    }

    /// The honest openings of `seed_leg` over the current bytes (K3-0006).
    fn reseal(&mut self) {
        let c = self.credit();
        let o_t = seal(Role::Recipient, &c, &c.to, &self.seed_leg).expect("seal O_t");
        let o_a = c
            .auditor
            .map(|a| seal(Role::Auditor, &c, &a, &self.seed_leg).expect("seal O_a"));
        self.o_t = o_t;
        self.o_a = o_a.unwrap_or_default();
    }

    fn recipient(&self) -> Option<[u8; 16]> {
        check_recipient(&self.seed_t, &self.credit()).expect("the check ran")
    }

    fn auditor(&self) -> Ao {
        check_auditor(&self.seed_a, &self.credit()).expect("the check ran")
    }
}

fn be8(v: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(v[8 * i..8 * i + 8].try_into().unwrap())
}

fn set_be8(v: &mut [u8], i: usize, x: u64) {
    v[8 * i..8 * i + 8].copy_from_slice(&x.to_be_bytes());
}

#[test]
fn honest_accepted_both_roles() {
    let f = Fx::new(true);
    assert_eq!(f.o_t.len(), OPENING);
    assert_eq!(f.recipient(), Some(f.d));
    assert_eq!(f.auditor(), Ao::Read(f.d));
    let f = Fx::new(false);
    assert_eq!(f.recipient(), Some(f.d));
    assert_eq!(f.auditor(), Ao::Unreadable); // no auditor copy
}

/// §14 item 2: one change per K3-0007 step, each the identical outcome `None`; with and without the auditor (with it, step 9's
/// digit comparison would also catch a step-7 fault, so each step-7 case must fail alone).
#[test]
fn holder_check_one_mutant_per_step() {
    for aud in [true, false] {
        holder_check_cases(Fx::new(aud));
    }
}

fn holder_check_cases(f: Fx) {
    assert_eq!(f.recipient(), Some(f.d)); // control
    let mut cases: Vec<(&str, Fx, Option<[u8; 96]>)> = vec![];
    // step 3: the opening KEM key of another version or chain
    cases.push((
        "other version's opening key",
        f.clone(),
        Some(open_kem_seed(&MNEMONIC_SEED, &TO, &CHAIN, None, 1)),
    ));
    cases.push((
        "other chain's opening key",
        f.clone(),
        Some(open_kem_seed(&MNEMONIC_SEED, &TO, &[0xC2; 32], None, 0)),
    ));
    cases.push((
        "offchain-token label's key",
        f.clone(),
        Some(open_kem_seed(&MNEMONIC_SEED, &TO, &CHAIN, Some(&TOKEN), 0)),
    ));
    // step 4: decapsulation and the tag
    for (name, at) in [
        ("mlkemCt bit", 100usize),
        ("x25519Eph bit", 1568 + 5),
        ("tag bit", OPENING - 1),
    ] {
        let mut g = f.clone();
        g.o_t[at] ^= 1;
        cases.push((name, g, None));
    }
    let mut g = f.clone();
    g.token = [0x71; 20]; // aad of another token
    cases.push(("aad token", g, None));
    let mut g = f.clone();
    g.to = [0x12; 32]; // aad of another UA
    cases.push(("aad ua", g, None));
    // aad of another ciphertext: an opening sealed over another v_t, then the honest v_t stored
    let mut g = f.clone();
    g.v_t[127] ^= 1;
    g.reseal();
    g.v_t = f.v_t;
    cases.push(("aad ciphertext", g, None));
    // step 5/6: the seed of another leg (a valid KEM ciphertext sealing a wrong seed)
    let mut g = f.clone();
    g.seed_leg = leg_seed(&[8; 32], &TO, &f.pk_t);
    g.reseal();
    cases.push(("seed of another leg", g, None));
    // step 6: u off by one coefficient (resealed)
    let mut g = f.clone();
    set_be8(&mut g.u[..], 0, (be8(&f.u[..], 0) + 1) % Q);
    g.reseal();
    cases.push(("u off by one", g, None));
    // step 6: u with a coefficient as c + q (same value mod q, not P(u))
    let mut g = f.clone();
    set_be8(&mut g.u[..], 3, be8(&f.u[..], 3) + Q);
    g.reseal();
    cases.push(("u not canonical", g, None));
    // step 7: v_t off by one e2, digit 16, v_t not canonical
    let mut g = f.clone();
    set_be8(&mut g.v_t, 2, (be8(&f.v_t, 2) + 1) % Q);
    g.reseal();
    cases.push(("v_t off by one e2", g, None));
    let mut g = f.clone();
    let i = f.d.iter().position(|&x| x == 15).expect("a digit 15");
    set_be8(&mut g.v_t, i, (be8(&f.v_t, i) + DELTA as u64) % Q); // d_i = 16
    g.reseal();
    cases.push(("digit 16", g, None));
    let mut g = f.clone();
    set_be8(&mut g.v_t, 4, be8(&f.v_t, 4) + Q);
    g.reseal();
    cases.push(("v_t not canonical", g, None));
    // step 8: O_t a valid opening of the right seed with other coins (role 1's)
    let mut g = f.clone();
    let c = g.credit();
    g.o_t = seal(Role::Auditor, &c, &c.to, &g.seed_leg).unwrap();
    cases.push(("O_t other coins", g, None));
    // step 9: junk O_a; v_a off by one e2; v_a of another digit
    if !f.aud {
        return run_cases(cases);
    }
    let mut g = f.clone();
    g.o_a[200] ^= 1;
    cases.push(("O_a junk", g, None));
    let mut g = f.clone();
    set_be8(&mut g.v_a, 0, (be8(&f.v_a, 0) + 1) % Q);
    g.reseal();
    cases.push(("v_a off by one e2", g, None));
    let mut g = f.clone();
    let j = f.d.iter().position(|&x| x < 15).unwrap();
    set_be8(&mut g.v_a, j, (be8(&f.v_a, j) + DELTA as u64) % Q);
    g.reseal();
    cases.push(("v_a another digit", g, None));
    run_cases(cases)
}

fn run_cases(cases: Vec<(&str, Fx, Option<[u8; 96]>)>) {
    for (name, g, key) in cases {
        let got = check_recipient(&key.unwrap_or(g.seed_t), &g.credit()).expect("the check ran");
        assert_eq!(got, None, "{name} (auditor {})", g.aud);
    }
}

/// §14 item 13 and 19: the auditor's outcomes and the recipient's with them.
#[test]
fn auditor_outcomes() {
    let f = Fx::new(true);
    assert_eq!((f.recipient(), f.auditor()), (Some(f.d), Ao::Read(f.d))); // control
    let mut g = f.clone();
    g.o_a[1600] ^= 1; // junk O_a, valid O_t
    assert_eq!((g.recipient(), g.auditor()), (None, Ao::Unreadable));
    let mut g = f.clone();
    g.o_t[10] ^= 1; // junk O_t, valid O_a
    assert_eq!(
        (g.recipient(), g.auditor()),
        (None, Ao::RecipientUnreadable)
    );
    let mut g = f.clone();
    set_be8(&mut g.v_t, 0, (be8(&f.v_t, 0) + 1) % Q); // bad v_t, honest openings over it
    g.reseal();
    assert_eq!(
        (g.recipient(), g.auditor()),
        (None, Ao::RecipientUnreadable)
    );
    // O_a sealed with other coins than K3-0006's (role 0's): a valid opening, not byte-equal
    let mut g = f.clone();
    let c = g.credit();
    g.o_a = seal(Role::Recipient, &c, &c.auditor.unwrap(), &g.seed_leg).unwrap();
    assert_eq!(g.recipient(), None);
    // the auditor's opening given to the recipient; an opening to another UA's KEM key
    let mut g = f.clone();
    g.o_t = f.o_a.clone();
    assert_eq!(g.recipient(), None);
    let mut g = f.clone();
    let other = open_kem_pk(&open_kem_seed(&[0x44; 64], &[0x13; 32], &CHAIN, None, 0));
    let c = g.credit();
    g.o_t = seal(
        Role::Recipient,
        &c,
        &Party {
            kem_pk: &other,
            ..c.to
        },
        &g.seed_leg,
    )
    .unwrap();
    assert_eq!(g.recipient(), None);
}

/// Review 3w-delta U2-2: the auditor's last outcome, `Unreadable` after its own opening authenticated and the leg failed
/// (each fixture's `O_a` opens; the leg check decides): `O_a` with other coins than K3-0006's, `u` off by one, `v_a` off by
/// one e2, each resealed honestly; with the recipient's outcome beside it. Control: the honest fixture is `Read`.
#[test]
fn auditor_unreadable_after_opening() {
    let f = Fx::new(true);
    assert_eq!((f.recipient(), f.auditor()), (Some(f.d), Ao::Read(f.d))); // control
                                                                          // O_a: a valid opening of the right seed under role 0's coins, not byte-equal to K3-0006's
    let mut g = f.clone();
    let c = g.credit();
    g.o_a = seal(Role::Recipient, &c, &c.auditor.unwrap(), &g.seed_leg).unwrap();
    assert_eq!(
        (g.recipient(), g.auditor()),
        (None, Ao::Unreadable),
        "O_a other coins"
    );
    // u off by one coefficient (both openings resealed over it): the expansion's u differs (step 6)
    let mut g = f.clone();
    set_be8(&mut g.u[..], 0, (be8(&f.u[..], 0) + 1) % Q);
    g.reseal();
    assert_eq!(
        (g.recipient(), g.auditor()),
        (None, Ao::Unreadable),
        "u off by one"
    );
    // v_a off by one e2 (resealed): the auditor's digits fail (step 7 on v_a)
    let mut g = f.clone();
    set_be8(&mut g.v_a, 0, (be8(&f.v_a, 0) + 1) % Q);
    g.reseal();
    assert_eq!(
        (g.recipient(), g.auditor()),
        (None, Ao::Unreadable),
        "v_a off by one e2"
    );
}

/// Review 3w-delta U2-2: openings and opening KEM keys of the wrong shape, each against the honest fixture (control
/// first): `None` for the recipient, `Unreadable` for the auditor, never a panic; `seal` refuses a malformed `kemPk`.
#[test]
fn malformed_opening_and_kem_key() {
    let f = Fx::new(true);
    assert_eq!((f.recipient(), f.auditor()), (Some(f.d), Ao::Read(f.d))); // control
    for (name, len) in [
        ("empty", 0usize),
        ("ct only", 1568),
        ("one byte short", OPENING - 1),
        ("one byte long", OPENING + 1),
    ] {
        let mut g = f.clone();
        g.o_t.resize(len, 0);
        assert_eq!(g.recipient(), None, "O_t {name}");
        let mut g = f.clone();
        g.o_a.resize(len, 0);
        assert_eq!(g.auditor(), Ao::Unreadable, "O_a {name}");
    }
    let mut short = f.kem_t.clone();
    short.truncate(100);
    let mut scheme = f.kem_t.clone();
    scheme[0] = 2;
    let mut ek_q = f.kem_t.clone();
    ek_q[1..3].fill(0xff); // the first 12-bit ek coefficient 0xfff >= q
    let mut long = f.kem_t.clone();
    long.push(0);
    for (name, kem) in [
        ("100 bytes", &short),
        ("scheme 2", &scheme),
        ("ek coefficient >= q", &ek_q),
        ("one byte long", &long),
    ] {
        let mut g = f.clone();
        g.kem_t = kem.clone();
        assert_eq!(g.recipient(), None, "recipient kemPk {name}");
        let c = f.credit();
        assert!(
            seal(
                Role::Recipient,
                &c,
                &Party {
                    kem_pk: kem,
                    ..c.to
                },
                &f.seed_leg
            )
            .is_none(),
            "seal to kemPk {name}"
        );
    }
    let c = f.credit();
    assert!(seal(Role::Recipient, &c, &c.to, &f.seed_leg).is_some()); // control
}

/// The seal-side `seed_enc` repeat guard (owner 2026-11-15; 3zh Fable F-2, F-8): the fixture's `seed_enc` ([9; 32],
/// `Fx::new`) seals its credit's two openings (control: byte-equal to `seal`'s), again (same bytes), and nothing else:
/// another amount, recipient UA, token, new balance (the sender's own v_f), recipient or auditor key version, or
/// auditor UA under it is `SeedReused`; a missing auditor copy, a malformed key or a `seed_enc` that does not give the
/// credit's `u` is `Refused`; the 4,097th distinct seed is `Full`. Each refusal leaves the table as it was.
#[test]
fn sealer_refuses_a_repeated_seed_enc() {
    const SEED_ENC: [u8; 32] = [9; 32];
    let f = Fx::new(true);
    let mut s = Sealer::new();
    let seal_leg =
        |s: &mut Sealer, g: &Fx, role| s.seal_leg(&SEED_ENC, role, &g.credit(), &g.own_u, &g.own_v);
    assert_eq!(
        seal_leg(&mut s, &f, Role::Recipient),
        Ok(f.o_t.clone()),
        "control: O_t"
    );
    assert_eq!(
        seal_leg(&mut s, &f, Role::Auditor),
        Ok(f.o_a.clone()),
        "control: O_a"
    );
    assert_eq!(
        seal_leg(&mut s, &f, Role::Recipient),
        Ok(f.o_t.clone()),
        "the same opening again"
    );
    let i = f.d.iter().position(|&x| x < 15).unwrap();
    let cases: Vec<(&str, Fx)> = vec![
        ("another amount", {
            let mut g = f.clone();
            set_be8(&mut g.v_t, i, (be8(&f.v_t, i) + DELTA as u64) % Q);
            g
        }),
        ("another recipient UA", {
            let mut g = f.clone();
            g.to = [0x12; 32];
            g
        }),
        ("another token", {
            let mut g = f.clone();
            g.token = [0x71; 20];
            g
        }),
        (
            "another new balance (v_f)",
            Fx::build(true, &SEED_ENC, [2; 16]),
        ),
        ("another recipient key version", {
            let mut g = f.clone();
            g.kv_t = 1;
            g
        }),
        ("another auditor key version", {
            let mut g = f.clone();
            g.kv_a = 1;
            g
        }),
        ("another auditor UA", {
            let mut g = f.clone();
            g.aud_ua = [0xA1; 32];
            g
        }),
    ];
    for (name, g) in &cases {
        for role in [Role::Recipient, Role::Auditor] {
            assert_eq!(
                seal_leg(&mut s, g, role),
                Err(SealError::SeedReused),
                "{name} ({role:?})"
            );
        }
    }
    assert_ne!(cases[3].1.own_v, f.own_v, "the new balance changes v_f");
    assert_eq!(cases[3].1.u, f.u, "... and not the leg");
    assert_eq!(
        seal_leg(&mut s, &f, Role::Recipient),
        Ok(f.o_t.clone()),
        "the first credit still seals"
    );
    // Refused: no auditor copy; a malformed key; another seed_enc than the credit's (a fresh table each, so the guard is
    // not what refuses)
    let g = Fx::new(false);
    assert_eq!(
        seal_leg(&mut Sealer::new(), &g, Role::Auditor),
        Err(SealError::Refused),
        "no auditor copy"
    );
    let mut g = f.clone();
    g.kem_t[0] = 2;
    assert_eq!(
        seal_leg(&mut Sealer::new(), &g, Role::Recipient),
        Err(SealError::Refused),
        "scheme 2"
    );
    let mut s2 = Sealer::new();
    assert_eq!(
        s2.seal_leg(&[8; 32], Role::Recipient, &f.credit(), &f.own_u, &f.own_v),
        Err(SealError::Refused),
        "seed_enc not the credit's"
    );
    assert_eq!(
        seal_leg(&mut s2, &f, Role::Recipient),
        Ok(f.o_t.clone()),
        "... and the refusal took no slot"
    );
    // Full: SEALER_CAP distinct seeds (each with its own credit) fit, the next one is refused, a known one still seals
    let mut s = Sealer::new();
    let seed = |k: u32| {
        let mut e = [0u8; 32];
        e[..4].copy_from_slice(&k.to_be_bytes());
        e[4] = 1;
        e
    };
    for k in 0..=SEALER_CAP as u32 {
        let e = seed(k);
        let g = Fx::build(false, &e, [1; 16]);
        let r = s.seal_leg(&e, Role::Recipient, &g.credit(), &g.own_u, &g.own_v);
        if k < SEALER_CAP as u32 {
            assert_eq!(r, Ok(g.o_t.clone()), "seed {k}");
        } else {
            assert_eq!(r, Err(SealError::Full), "the 4,097th seed");
        }
    }
    let g = Fx::build(false, &seed(0), [1; 16]);
    assert_eq!(
        s.seal_leg(&seed(0), Role::Recipient, &g.credit(), &g.own_u, &g.own_v),
        Ok(g.o_t.clone()),
        "a known seed when full"
    );
}

/// A small-order X25519 point as E: skipped (the same outcome), and refused as a recipient key by seal.
#[test]
fn low_order_x25519() {
    let f = Fx::new(false);
    for e in [[0u8; 32], {
        let mut x = [0u8; 32];
        x[0] = 1;
        x
    }] {
        let mut g = f.clone();
        g.o_t[1568..1600].copy_from_slice(&e);
        assert_eq!(g.recipient(), None);
    }
    let mut kem = f.kem_t.clone();
    kem[1569..].fill(0);
    let c = f.credit();
    assert!(seal(
        Role::Recipient,
        &c,
        &Party {
            kem_pk: &kem,
            ..c.to
        },
        &f.seed_leg
    )
    .is_none());
    assert!(seal(Role::Recipient, &c, &c.to, &f.seed_leg).is_some()); // control
}

/// §14 item 21 (the ffi part): the leg seed moves with seed_enc, the recipient UA and its key; u_f != u; equal keys refused.
#[test]
fn split_seeds() {
    let (pk_f, pk_t, pk_a) = (pk(1), pk(2), pk(3));
    let s0 = leg_seed(&[9; 32], &TO, &pk_t);
    assert_ne!(s0, leg_seed(&[10; 32], &TO, &pk_t));
    assert_ne!(s0, leg_seed(&[9; 32], &[0x12; 32], &pk_t));
    assert_ne!(s0, leg_seed(&[9; 32], &TO, &pk_a));
    let a = enc_split(&pk_f, [1; 16], &TO, &pk_t, [2; 16], Some(&pk_a), &[9; 32])
        .unwrap()
        .unwrap();
    let b = enc_split(&pk_f, [1; 16], &TO, &pk_t, [2; 16], Some(&pk_a), &[10; 32])
        .unwrap()
        .unwrap();
    assert_eq!(a.seed_leg, s0);
    assert_ne!(a.own.u, a.leg.u);
    assert!(a.own.u != b.own.u && a.leg.u != b.leg.u);
    // the sender's own part is today's Enc of pk_f alone under seed_enc; the leg's is Enc under seed_leg
    assert_eq!(
        a.own.u,
        pqzl::enc(&[&*pk_f], &[[1; 16]], &[9; 32]).unwrap().u
    );
    assert_eq!(
        a.leg.vs,
        pqzl::enc(&[&*pk_t, &*pk_a], &[[2; 16]; 2], &s0).unwrap().vs
    );
    assert!(
        enc_split(&pk_f, [1; 16], &TO, &pk_f, [2; 16], None, &[9; 32])
            .unwrap()
            .is_none()
    );
    assert!(
        enc_split(&pk_f, [1; 16], &TO, &pk_t, [2; 16], Some(&pk_t), &[9; 32])
            .unwrap()
            .is_none()
    );
    assert!(
        enc_split(&pk_f, [1; 16], &TO, &pk_t, [2; 16], Some(&pk_f), &[9; 32])
            .unwrap()
            .is_none()
    );
}

/// K3-0006b and §14 items 7, 14: openKemSeed rows pairwise distinct over class, chain, token and version; mnemonic only
/// restores the keys of versions 0 and 1, and each opens only its own version's openings.
#[test]
fn open_kem_seeds_and_restore() {
    let mut seen = std::collections::HashSet::new();
    for chain in [[0xC1u8; 32], [0xC2; 32]] {
        for token in [None, Some([0x70u8; 20]), Some([0x71; 20])] {
            for v in [0u64, 1] {
                let s = open_kem_seed(&MNEMONIC_SEED, &TO, &chain, token.as_ref(), v);
                assert!(seen.insert(s.to_vec()), "duplicate seed");
                assert_eq!(open_kem_pk(&s).len(), opening::KEM_PK);
            }
        }
    }
    let f = Fx::new(false);
    let k1 = open_kem_seed(&MNEMONIC_SEED, &TO, &CHAIN, None, 1);
    let mut g = f.clone();
    g.kem_t = open_kem_pk(&k1);
    g.reseal();
    assert_eq!(
        check_recipient(
            &open_kem_seed(&MNEMONIC_SEED, &TO, &CHAIN, None, 0),
            &f.credit()
        ),
        Ok(Some(f.d))
    );
    assert_eq!(check_recipient(&k1, &g.credit()), Ok(Some(g.d)));
    assert_eq!(check_recipient(&k1, &f.credit()), Ok(None));
    assert_eq!(check_recipient(&f.seed_t, &g.credit()), Ok(None));
}

/// MOK-0002 (spec 2026-12-23-pqz-msig-opening-keys): a held key's opening KEM seeds are opening.json's `heldKemSeeds`, at
/// every set's file: both labels, two chains, two tokens, versions 0 and 1, pairwise distinct and distinct from the
/// single-key derivation of the same inputs.
#[test]
fn held_kem_seed_rows() {
    use pqz_ffi::opening::held_kem_seed;
    let dir = env!("CARGO_MANIFEST_DIR");
    let mut seen = std::collections::HashSet::new();
    for set in [
        "",
        "n2304-kmax4096/",
        "n2560-kmax16384/",
        "n2816-kmax65536/",
    ] {
        let f = std::fs::read_to_string(format!(
            "{dir}/../../smartcontracts/vectors/pqz/{set}opening.json"
        ))
        .unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut n = 0;
        for chain in [[0xC1u8; 32], [0xC2; 32]] {
            for token in [None, Some([0x70u8; 20]), Some([0x71; 20])] {
                for v in [0u64, 1] {
                    let s = held_kem_seed(&[0x5D; 32], &[0x6A; 32], &chain, token.as_ref(), v);
                    assert!(f.contains(&hex(&s)), "{set}: {chain:x?} {token:?} {v}");
                    let single = open_kem_seed(&[0x5D; 64], &[0x6A; 32], &chain, token.as_ref(), v);
                    assert_ne!(s, single, "the single-key label");
                    seen.insert(s);
                    n += 1;
                }
            }
        }
        assert_eq!(n, 12);
    }
    assert_eq!(seen.len(), 12, "pairwise distinct");
}

/// MOK-0002: each held label is used by one derivation, and nowhere else in the crate's sources.
#[test]
fn held_labels_used_once() {
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut all = String::new();
    for e in std::fs::read_dir(src)
        .unwrap()
        .chain(std::fs::read_dir(format!("{src}/bin")).unwrap())
    {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "rs") {
            all += &std::fs::read_to_string(p).unwrap();
        }
    }
    for label in [
        "scaas.kem.pqz-opening-held.1",
        "scaas.kem.pqz-opening-held-token.1",
    ] {
        let quoted = format!("b\"{label}\"");
        assert_eq!(all.matches(&quoted).count(), 1, "{label}");
    }
}

/// The auditor's read of a pool sink credit (pqz-pool L3, P-6): a recipient slot of zero bytes, read from `O_a` alone;
/// each refusal one change of the credit that reads.
#[test]
fn auditor_reads_a_sink_credit() {
    let mut f = Fx::new(true);
    f.o_t = vec![0; OPENING];
    let read = |f: &Fx| check_auditor_sink(&f.seed_a, &f.credit());
    assert_eq!(read(&f), Ok(Some(f.d)), "a sink credit");
    // the recipient's slot holds bytes: no sink credit
    let mut g = f.clone();
    g.o_t[OPENING - 1] = 1;
    assert_eq!(read(&g), Ok(None), "a non-zero slot");
    let mut g = f.clone();
    g.o_t.pop();
    assert_eq!(read(&g), Ok(None), "a slot one byte short");
    // v_a of another amount (one more Delta in a digit below 15), O_a resealed over it: v_t and v_a disagree
    let i = f.d.iter().position(|&x| x < 15).expect("a digit below 15");
    let mut g = f.clone();
    set_be8(&mut g.v_a, i, (be8(&f.v_a, i) + DELTA as u64) % Q);
    g.reseal();
    g.o_t = vec![0; OPENING];
    assert_eq!(read(&g), Ok(None), "another d_a");
    // another reader's KEM seed, no auditor
    assert_eq!(
        check_auditor_sink(&f.seed_t, &f.credit()),
        Ok(None),
        "the recipient's seed"
    );
    let mut g = f.clone();
    g.aud = false;
    assert_eq!(read(&g), Ok(None), "no auditor");
    // a fault: tests/fault.rs (a process of its own)
}

/// Coins: one-way in seed_leg, distinct per role and key.
#[test]
fn coins_distinct() {
    let f = Fx::new(true);
    let c = coins(&f.seed_leg, Role::Recipient, &f.kem_t);
    assert_ne!(c, coins(&f.seed_leg, Role::Auditor, &f.kem_t));
    assert_ne!(c, coins(&f.seed_leg, Role::Recipient, &f.kem_a));
    assert_ne!(c, coins(&[0; 32], Role::Recipient, &f.kem_t));
    assert_eq!(coins(&f.seed_leg, Role::SecondAuditor, &f.kem_t), None);
}

#[test]
fn unreadable_taken() {
    assert!(taken(3, 5, 0, false));
    assert!(taken(3, 0, 4, false));
    assert!(!taken(3, 5, 4, true)); // marked
    assert!(!taken(5, 5, 5, false)); // still pending
}

/// The sealed seed's `aad` binds the stored form (CTR-PQZ-0040): `keccak256(P(u) ‖ P(v))` with `P` the contract's packing.
/// `pack` is checked against the contract itself: the first entry of the set's state.json (written by forge
/// PqzStateVectors from the contract's state; an audited op 1 leg) holds `P(u)` and `P(v_t)` in its op blob
/// `R = header(16) ‖ P(u) ‖ P(v_t) ‖ …` and the unpacked lanes in its `ct`. Then `aad` = the head ‖ keccak256 of the packed
/// parts, not of the unpacked lanes.
#[test]
fn aad_binds_the_stored_form() {
    let set = pqz_ffi::stmt::SET;
    let dir = if set == "n2048-kmax1024" {
        String::new()
    } else {
        format!("{set}/")
    };
    let t = std::fs::read_to_string(format!(
        "{}/../../smartcontracts/vectors/pqz/{dir}state.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("state.json");
    let hexat = |from: usize, key: &str| -> (usize, Vec<u8>) {
        let pat = format!("\"{key}\": \"0x");
        let j = from + t[from..].find(&pat).expect(key) + pat.len();
        let h = &t[j..j + t[j..].find('"').unwrap()];
        (
            j,
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect(),
        )
    };
    let (j, code) = hexat(t.find("\"entries\"").expect("entries"), "code");
    let (_, ct) = hexat(j, "ct");
    let r = &code[1..]; // the SSTORE2 STOP byte
    let (pu, pv) = (
        opening::pack(&ct[..PK_BYTES]),
        opening::pack(&ct[PK_BYTES..]),
    );
    assert_eq!(
        (ct.len(), pu.len() * 64, pv.len() * 64),
        (
            PK_BYTES + 128,
            PK_BYTES * (64 - (Q - 1).leading_zeros() as usize),
            128 * (64 - (Q - 1).leading_zeros() as usize)
        )
    );
    assert_eq!(
        &r[16..16 + pu.len()],
        &pu[..],
        "{set}: P(u) = the op blob's"
    );
    assert_eq!(
        &r[16 + pu.len()..16 + pu.len() + pv.len()],
        &pv[..],
        "{set}: P(v_t) = the op blob's"
    );
    assert_ne!(
        &r[16..16 + 64],
        &ct[..64],
        "the blob does not hold the unpacked lanes"
    );
    // aad over the packed parts, for both readers
    let f = Fx::new(true);
    let c = f.credit();
    for p in [c.to, c.auditor.unwrap()] {
        let a = opening::aad(&c, &p);
        let head = [&CHAIN[..], &f.token, p.ua, &0u64.to_be_bytes()].concat();
        assert_eq!(
            a,
            [
                &head[..],
                &opening::keccak(&[&opening::pack(&f.u[..]), &opening::pack(p.v)])
            ]
            .concat()
        );
        assert_ne!(
            a[a.len() - 32..],
            opening::keccak(&[&f.u[..], p.v])[..],
            "not keccak256 over the unpacked lanes"
        );
    }
    eprintln!(
        "aad_binds_the_stored_form ({set}): P(u) {} B, P(v) {} B equal to state.json's op blob",
        pu.len(),
        pv.len()
    );
}
