// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's taxed payout: its openings, its reference and its seal guard (spec 2026-12-22-pqz-pool-taxed-payment PPX-0013;
//! plan Task PA5): one `seed_pay` builds one payment, on every key class, also when nothing is sealed. Every refusal stands
//! beside the control that passes and changes one field. UNAUDITED.
use pqz_ffi::opening::{enc_split, keccak, open_kem_pk, pack, Credit, Party as Reader, Role};
use pqz_ffi::opening::{SealError, Sealer};
use pqz_ffi::pqzl::{self, EncMulti, PK_BYTES};
use pqz_ffi::selftest::digits;
use pqz_ffi::stmt::{Q, S_AUD};
use pqz_ffi::tax::{check_auditor, check_recipient, fingerprint_hook, open_envelope};
use pqz_ffi::tax::{Built, EnvelopeAt, EnvelopeTo, Group, GroupAuditor, GroupLeg, Party, Payment};
use pqz_ffi::tax::{RefContext, Reference, Source, FAMILY_PQZ};
use std::sync::OnceLock;

const SEED: [u8; 32] = [0x5E; 32];
const R: Reference = Reference {
    salt: [7; 32],
    pay_no: [9; 32],
};

/// Every input of a build, owned. Parties: 0 the payee, 1 the tax account, 2 the fee payee, 3 the auditor.
#[derive(Clone)]
struct In {
    chain: [u8; 32],
    token: [u8; 20],
    form: (bool, bool, bool),
    nf: [u8; 64],
    salt: [u8; 16],
    ua: [[u8; 32]; 4],
    kv: [u64; 4],
    pk: [Box<[u8; PK_BYTES]>; 4],
    kem: [Vec<u8>; 4],
    d: [[u8; 16]; 3],
    pay_id: [u8; 32],
    reference: Option<Reference>,
    /// the roles that get an envelope, their KEM version and key
    envelopes: Vec<(u8, u64, Vec<u8>)>,
}

const KEM_SEED: [[u8; 96]; 4] = [[0x61; 96], [0x62; 96], [0x63; 96], [0x64; 96]];

fn pk(b: u8) -> Box<[u8; PK_BYTES]> {
    pqzl::keygen(&[b; 32]).expect("keygen").pk.clone()
}

/// A form `(S, F, A)`, its reference carried as the form carries one
fn form(form: (bool, bool, bool)) -> In {
    static I: OnceLock<In> = OnceLock::new();
    let base = I.get_or_init(|| In {
        chain: [0xC1; 32],
        token: [0x70; 20],
        form: (false, false, false),
        nf: [0x4E; 64],
        salt: [0x5A; 16],
        ua: [[0x11; 32], [0x22; 32], [0x33; 32], [0xA0; 32]],
        kv: [3, 4, 5, 6],
        pk: [pk(2), pk(3), pk(4), pk(5)],
        kem: KEM_SEED.map(|s| open_kem_pk(&s)),
        d: [digits(1000), digits(100), digits(13)],
        pay_id: R.pay_id(),
        reference: Some(R),
        envelopes: vec![],
    });
    let kem = |r: usize| (r as u8, 8 + r as u64, base.kem[r].clone());
    In {
        form,
        envelopes: if form.0 { vec![] } else { vec![kem(0), kem(1)] },
        ..base.clone()
    }
}

/// A form that seals nothing: no opening, no envelope, `payId = 0`
fn bare(f: bool, a: bool) -> In {
    In {
        pay_id: [0; 32],
        reference: None,
        envelopes: vec![],
        ..form((false, f, a))
    }
}

impl In {
    fn with<X>(&self, f: impl FnOnce(&Payment) -> X) -> X {
        let p = |i: usize| self.party(i);
        let legs: Vec<_> = (0..2 + self.form.1 as usize)
            .map(|j| (p(j), self.d[j]))
            .collect();
        let envelopes: Vec<_> = self
            .envelopes
            .iter()
            .map(|(role, v, k)| EnvelopeTo {
                role: *role,
                ua: &self.ua[*role as usize],
                kem_version: *v,
                kem_pk: k,
            })
            .collect();
        f(&Payment {
            chain_uid: &self.chain,
            token: &self.token,
            split: self.form.0,
            source: Source::Pool {
                nf: &self.nf,
                salt: &self.salt,
            },
            legs: &legs,
            auditor: self.form.2.then(|| p(3)),
            pay_id: &self.pay_id,
            reference: self.reference,
            envelopes: &envelopes,
            second: None,
        })
    }

    fn party(&self, i: usize) -> Party<'_> {
        Party {
            ua: &self.ua[i],
            key_version: self.kv[i],
            pk: &self.pk[i],
            kem_pk: &self.kem[i],
        }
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
    v.extend(c.v.iter().chain(&c.v_a).flatten());
    v.extend(b.openings.iter().flat_map(|o| o.bytes.iter().copied()));
    v.extend(b.sealed_ref.iter().chain(&b.envelopes).flatten());
    v.extend(b.env_hash);
    v
}

fn forms() -> impl Iterator<Item = (bool, bool, bool)> {
    (0..8u8).map(|c| (c & 4 != 0, c & 2 != 0, c & 1 != 0))
}

fn reused(r: Result<Built, SealError>) -> bool {
    r.err() == Some(SealError::SeedReused)
}

/// one unit more in the first coefficient of a be8 part
fn bump(b: &mut [u8]) {
    let x = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
    b[..8].copy_from_slice(&((x + 1) % Q).to_be_bytes());
}

/// Nothing is sealed, and the encryption is still the guarded call: the same build twice; another amount, or the same payment
/// with an envelope added, is `SeedReused` with nothing returned
#[test]
#[allow(non_snake_case)]
fn guard_registryKey_noEnvelope_stillGuarded() {
    for (f, a) in [(false, false), (true, true)] {
        let i = bare(f, a);
        let mut s = Sealer::new();
        let x = i.build(&mut s).expect("the control");
        assert!(x.openings.is_empty() && x.envelopes.is_empty() && x.sealed_ref.is_none());
        assert_eq!(x.env_hash, [0; 32]);
        assert_eq!(bytes(&x), bytes(&i.build(&mut s).expect("the same again")));
        let mut other = i.clone();
        other.d[0] = digits(1001);
        assert!(reused(other.build(&mut s)), "N + 1");
        let with = form((false, f, a));
        assert!(reused(with.build(&mut s)), "envelopes added");
        assert!(with.build(&mut Sealer::new()).is_ok(), "alone they build");
        assert!(i.build(&mut s).is_ok(), "the first payment still builds");
    }
}

/// The positive control of every form: it builds twice with the same bytes, and each reader opens what is its own: a recipient
/// its leg through the holder check, the auditor its groups, the reference by `sealedRef` or an envelope of family 2
#[test]
fn every_form_builds_and_reads() {
    for f @ (sp, fee, au) in forms() {
        let i = form(f);
        let mut s = Sealer::new();
        let x = i.build(&mut s).unwrap_or_else(|e| panic!("{f:?}: {e:?}"));
        assert_eq!(bytes(&x), bytes(&i.build(&mut s).expect("again")), "{f:?}");
        let at = |role: usize| EnvelopeAt {
            family: FAMILY_PQZ,
            role: role as u8,
            chain_uid: &i.chain,
            token: &i.token,
            recipient: &i.ua[role],
            kem_version: 8 + role as u64,
            pay_id: &i.pay_id,
        };
        if !sp {
            assert!(x.openings.is_empty() && x.sealed_ref.is_none(), "{f:?}");
            assert_eq!(x.envelopes.len(), 2, "{f:?}");
            for r in 0..2 {
                let got = open_envelope(&at(r), &KEM_SEED[r], &i.kem[r], &x.envelopes[r]);
                assert_eq!(got, Some(R), "{f:?}: role {r}");
            }
            continue;
        }
        let opening = |role: Role, leg: u8| {
            let o = x.openings.iter().find(|o| (o.role, o.leg) == (role, leg));
            &o.expect("an opening").bytes[..]
        };
        assert_eq!(
            x.openings.len(),
            (2 + fee as usize) + au as usize * (1 + fee as usize)
        );
        for (g, js) in [(1u8, 0..2usize), (2, 2..3)]
            .into_iter()
            .take(1 + fee as usize)
        {
            let legs: Vec<_> = js
                .clone()
                .map(|j| GroupLeg {
                    who: i.party(j),
                    v: &x.enc.v[j],
                    opening: opening(Role::Recipient, j as u8),
                })
                .collect();
            let group = Group {
                chain_uid: &i.chain,
                token: &i.token,
                u: &x.enc.groups[g as usize - 1].u,
                legs: &legs,
                auditor: au.then(|| GroupAuditor {
                    who: i.party(3),
                    vs: &x.enc.v_a[js.clone()],
                    opening: opening(Role::Auditor, g),
                }),
                second: None,
            };
            let context = RefContext {
                chain_uid: &i.chain,
                token: &i.token,
                payee: &i.ua[0],
                tax_account: &i.ua[1],
                auditor: if au { &i.ua[3] } else { &[0; 32] },
                pay_id: &i.pay_id,
                second_auditor: None,
            };
            let sealed = x.sealed_ref.as_deref().expect("sealedRef");
            let reads = (g == 1).then_some(R);
            for j in js.clone() {
                let r = check_recipient(&KEM_SEED[j], &group, j as u8).expect("no fault");
                let r = r.unwrap_or_else(|| panic!("{f:?}: leg {j} skipped"));
                assert_eq!(r.d, i.d[j], "{f:?}: leg {j}");
                assert_eq!(
                    context.open(&r.seed, sealed),
                    reads,
                    "{f:?}: leg {j}'s reference"
                );
            }
            if au {
                let r = check_auditor(&KEM_SEED[3], &group).expect("no fault");
                let (read, seed) = r.unwrap_or_else(|| panic!("{f:?}: group {g} unreadable"));
                let got: Vec<_> = read.iter().map(|l| (l.d, l.recipient_reads)).collect();
                let want: Vec<_> = js.map(|j| (Some(i.d[j]), true)).collect();
                assert_eq!(got, want, "{f:?}: group {g}");
                assert_eq!(
                    context.open(&seed, sealed),
                    reads,
                    "{f:?}: the auditor's reference"
                );
            }
        }
    }
}

/// One case per field of the fingerprint under a fixed parent seed: that field changed over the same ciphertexts (or that
/// ciphertext part over the same fields), all else equal
#[test]
fn guard_refuses_reused_seed() {
    type Edit = Box<dyn Fn(&mut In, &mut EncMulti)>;
    let mut cases: Vec<(String, Edit)> = vec![
        ("the chain".into(), Box::new(|i, _| i.chain[0] ^= 1)),
        ("the token".into(), Box::new(|i, _| i.token[0] ^= 1)),
        ("nf".into(), Box::new(|i, _| i.nf[63] ^= 1)),
        ("salt".into(), Box::new(|i, _| i.salt[15] ^= 1)),
        (
            "P(u_pay)".into(),
            Box::new(|_, c| bump(&mut c.groups[0].u[..])),
        ),
        ("payId".into(), Box::new(|i, _| i.pay_id[0] ^= 1)),
        (
            "the reference".into(),
            Box::new(|i, _| {
                i.reference = Some(Reference {
                    pay_no: [8; 32],
                    ..R
                })
            }),
        ),
    ];
    for j in 0..3 {
        cases.push((format!("P(v_{j})"), Box::new(move |_, c| bump(&mut c.v[j]))));
        cases.push((
            format!("P(v_a{j})"),
            Box::new(move |_, c| bump(&mut c.v_a[j])),
        ));
    }
    let spare = pk(0x77);
    for k in 0..4 {
        let spare = spare.clone();
        cases.push((format!("UA {k}"), Box::new(move |i, _| i.ua[k][0] ^= 1)));
        cases.push((
            format!("key {k}"),
            Box::new(move |i, _| i.pk[k] = spare.clone()),
        ));
        cases.push((
            format!("key version {k}"),
            Box::new(move |i, _| i.kv[k] += 1),
        ));
    }
    // what only one key class has
    let mut opening: Vec<(String, Edit)> = vec![(
        "P(u_fee)".into(),
        Box::new(|_, c| bump(&mut c.groups[1].u[..])),
    )];
    for k in 0..4 {
        opening.push((
            format!("opening KEM key {k}"),
            Box::new(move |i, _| i.kem[k] = open_kem_pk(&[0x65; 96])),
        ));
    }
    let registry: Vec<(String, Edit)> = vec![
        (
            "an envelope less".into(),
            Box::new(|i, _| drop(i.envelopes.pop())),
        ),
        (
            "a KEM version".into(),
            Box::new(|i, _| i.envelopes[1].1 += 1),
        ),
        (
            "a payment KEM key".into(),
            Box::new(|i, _| i.envelopes[0].2 = open_kem_pk(&[0x65; 96])),
        ),
    ];
    for (split, own) in [(true, &opening), (false, &registry)] {
        let i = form((split, true, true));
        let mut s = Sealer::new();
        let first = bytes(&i.build(&mut s).expect("the control"));
        for (name, edit) in cases.iter().chain(own) {
            assert!(
                i.seal(&mut s, i.enc()).is_ok(),
                "S = {split}, {name}: the control"
            );
            let (mut j, mut c) = (i.clone(), i.enc());
            edit(&mut j, &mut c);
            assert!(reused(j.seal(&mut s, c)), "S = {split}, {name}");
        }
        for f in forms().filter(|f| *f != i.form) {
            assert!(reused(form(f).build(&mut s)), "form {f:?}");
            assert!(
                form(f).build(&mut Sealer::new()).is_ok(),
                "form {f:?} alone"
            );
        }
        assert_eq!(
            first,
            bytes(&i.build(&mut s).expect("the first still builds"))
        );
    }
}

/// The fingerprint, written again from its definition, in every form: the pool's form with its number of groups, `nf` and `salt`
/// after it, no object of a sender
#[test]
fn guard_fingerprint_bytes() {
    for f @ (s, fee, a) in forms() {
        let i = form(f);
        let c = i.enc();
        let groups = if fee && (s || (a && S_AUD < 3)) { 2 } else { 1 };
        let mut b = b"SCAAS-PQZ-SEAL-GUARD-TAX-V1".to_vec();
        b.extend(i.chain);
        b.extend(i.token);
        b.extend([s as u8, fee as u8, groups, a as u8]);
        b.extend(i.nf);
        b.extend(i.salt);
        b.extend(c.groups.iter().flat_map(|g| pack(&g.u[..])));
        let party = |k: usize| {
            let mut p = i.ua[k].to_vec();
            p.extend(keccak(&[&i.pk[k][..]]));
            p.extend(i.kv[k].to_be_bytes());
            p.extend(s.then(|| keccak(&[&i.kem[k]])).into_iter().flatten());
            p
        };
        for j in 0..2 + fee as usize {
            b.extend(party(j));
            b.extend(pack(&c.v[j]));
            b.extend(a.then(|| pack(&c.v_a[j])).into_iter().flatten());
        }
        b.extend(a.then(|| party(3)).into_iter().flatten());
        b.extend(i.pay_id);
        let plain = keccak(&[&R.salt, &R.pay_no]);
        if s {
            b.extend(plain);
        }
        for (role, v, k) in &i.envelopes {
            b.push(*role);
            b.extend(i.ua[*role as usize]);
            b.extend(v.to_be_bytes());
            b.extend(keccak(&[k]));
            b.extend(plain);
        }
        assert_eq!(i.with(|p| fingerprint_hook(p, &c)), keccak(&[&b]), "{f:?}");
    }
}

/// Ciphertexts another seed made, and two equal keys: `Refused`, the seed free for its own payment after it
#[test]
fn a_refusal_records_nothing() {
    for f in [(true, true, true), (false, true, true)] {
        let i = form(f);
        let mut s = Sealer::new();
        for g in 0..i.enc().groups.len() {
            let mut c = i.enc();
            bump(&mut c.groups[g].u[..]);
            assert_eq!(
                i.seal(&mut s, c).err(),
                Some(SealError::Refused),
                "{f:?}: u of group {g}"
            );
        }
        for (a, b) in [(0, 1), (0, 2), (1, 2), (0, 3), (1, 3), (2, 3)] {
            let mut bad = i.clone();
            bad.pk[b] = bad.pk[a].clone();
            assert_eq!(
                bad.build(&mut s).err(),
                Some(SealError::Refused),
                "{f:?}: keys {a}, {b}"
            );
        }
        let mut other = i.clone();
        other.d[0] = digits(7);
        assert!(
            other.build(&mut s).is_ok(),
            "{f:?}: the seed was not recorded"
        );
        assert!(reused(i.build(&mut s)), "{f:?}: now it is");
    }
}

/// One table for every route: a seed of a single transfer or of a balance's taxed payment is refused here, and the reverse
#[test]
fn guard_shared_with_the_other_routes() {
    let i = form((true, true, true));
    let own = pk(1);
    let op16 = |s: &mut Sealer| {
        i.with(|p| {
            let source = Source::Balance {
                pk_f: &own,
                d_f: digits(5),
            };
            s.build_tax(&SEED, &Payment { source, ..*p }).map(drop)
        })
    };
    let x = enc_split(&own, digits(5), &i.ua[0], &i.pk[0], i.d[0], None, &SEED);
    let x = x.expect("no fault").expect("a transfer");
    let to = Reader {
        ua: &i.ua[0],
        key_version: 3,
        pk: &i.pk[0],
        kem_pk: &i.kem[0],
        v: &x.leg.vs[0],
        opening: &[],
    };
    let op1 = |s: &mut Sealer| {
        let credit = Credit {
            chain_uid: &i.chain,
            token: &i.token,
            u: &x.leg.u,
            to,
            auditor: None,
        };
        s.seal_leg(&SEED, Role::Recipient, &credit, &x.own.u, &x.own.vs[0])
            .map(drop)
    };
    type Route<'a> = &'a dyn Fn(&mut Sealer) -> Result<(), SealError>;
    for (name, other) in [("op 16", &op16 as Route), ("op 1", &op1)] {
        let mut s = Sealer::new();
        assert_eq!(other(&mut s), Ok(()), "{name}: the control");
        assert!(reused(i.build(&mut s)), "{name} first");
        let mut s = Sealer::new();
        assert!(i.build(&mut s).is_ok(), "the control");
        assert_eq!(other(&mut s), Err(SealError::SeedReused), "{name} second");
    }
}
