// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 12 (ua-rs spec PQP-0112 "the salt", PQP-0064; controller call 13): a build's salt is drawn, a step B's
//! is its record's, a caller's is refused outside feature `vectors`; a hidden payout's `seed_out` binds both keys, both
//! versions and its label; its openings go through the guarded `seal_leg`; the recovery rebuilds the leg seed; a
//! randomness source that fails or leaves zeros gives an error and no output. Every build is made through the internal
//! call the proving commands use (feature `vectors`); the field reader is public and runs in both cells. UNAUDITED.
use pqz_ffi::pool::hash::PoolSet;
use pqz_ffi::pqzl::{keygen, PK_BYTES};
use scaas_ua::facade::pqz_pool::PqzPoolPayoutKeys;
use scaas_ua::wallet::Result;
use serde_json::{json, Value};

const RECIPIENT: [u8; 32] = [0x11; 32];
const AUDITOR: [u8; 32] = [0xA0; 32];

fn hx(b: &[u8]) -> Value {
    format!("0x{}", hex::encode(b)).into()
}
fn pk(seed: u8) -> [u8; PK_BYTES] {
    *keygen(&[seed; 32]).unwrap().pk
}
fn code<T>(r: Result<T>) -> String {
    r.map(|_| "accept".into())
        .unwrap_or_else(|e| e.code().into())
}
/// The build has a pool (every set but `n2816-kmax65536`, where every read is `PqzSetMismatch`).
fn pool() -> bool {
    PoolSet::from_name(pqz_ffi::stmt::SET).is_some()
}
fn with(mut f: Value, more: Value) -> Value {
    f.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    f
}
/// A payout's fields without openings: the recipient at version 3, the auditor (key `a`, version `kv`) when given.
fn fields(auditor: Option<(u8, u64)>) -> Value {
    let f = json!({"recipient": hx(&RECIPIENT), "keyVersion": hx(&3u64.to_be_bytes()), "pqzKey": hx(&pk(2))});
    match auditor {
        None => f,
        Some((a, kv)) => with(
            f,
            json!({"auditor": hx(&AUDITOR), "auditorKeyVersion": hx(&kv.to_be_bytes()), "auditorKey": hx(&pk(a))}),
        ),
    }
}

/// A `salt` field: refused in a release build (`Argument`: off the list), taken under feature `vectors`; the same fields
/// without it are read in both.
#[test]
fn caller_salt_refused_outside_vectors() {
    let f = fields(Some((3, 5)));
    if !pool() {
        assert_eq!(code(PqzPoolPayoutKeys::read(&f)), "PqzSetMismatch");
        return;
    }
    assert_eq!(code(PqzPoolPayoutKeys::read(&f)), "accept", "control");
    let salted = with(f, json!({"salt": hx(&[7; 16])}));
    let want = if cfg!(feature = "vectors") {
        "accept"
    } else {
        "Argument"
    };
    assert_eq!(
        code(PqzPoolPayoutKeys::read(&salted)),
        want,
        "a caller's salt"
    );
}

/// An auditor with one of its three fields missing is refused, never read as "no auditor copy"; openings come for every
/// reader or for none. Each beside its complete form.
#[test]
fn half_given_readers_refused() {
    if !pool() {
        return;
    }
    let without = |mut f: Value, k: &str| {
        f.as_object_mut().unwrap().remove(k).unwrap();
        code(PqzPoolPayoutKeys::read(&f))
    };
    let kem = hx(&[1; 1601]);
    let plain = fields(Some((3, 5)));
    let open = with(
        plain.clone(),
        json!({"openKem": kem, "auditorOpenKem": kem}),
    );
    let alone = with(fields(None), json!({"openKem": kem}));
    for f in [&plain, &open, &alone, &fields(None)] {
        assert_eq!(code(PqzPoolPayoutKeys::read(f)), "accept", "control");
    }
    for k in ["auditor", "auditorKeyVersion", "auditorKey"] {
        assert_eq!(without(plain.clone(), k), "Argument", "no {k}");
    }
    for k in ["openKem", "auditorOpenKem"] {
        assert_eq!(without(open.clone(), k), "Argument", "openings without {k}");
    }
    let stray = with(fields(None), json!({"openKem": kem, "auditorOpenKem": kem}));
    assert_eq!(
        code(PqzPoolPayoutKeys::read(&stray)),
        "Argument",
        "an auditor's opening key and no auditor"
    );
}

// a build without a pool makes no payout and no proof: `caller_salt_refused_outside_vectors` holds its refusal
#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
mod v {
    use super::*;
    use pqz_ffi::opening::{
        self as op, check_auditor, check_recipient, open_kem_pk, open_kem_seed, AuditorOutcome,
        Credit, Party, Role,
    };
    use pqz_ffi::pool::hash::PoolMatrix;
    use pqz_ffi::pool::{self, d8, Keys, LinkWit, Owner, RagequitWit, Wit};
    use pqz_ffi::selftest::digits;
    use pqz_ffi::ProveError;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_prove, vectors_pqz_pool_proved, vectors_pqz_pool_rng, Elem, Line, Out,
        PqzPoolPayoutBuilt as Built, PqzPoolPayoutOp as Op, PqzPoolRng as Rng, PqzPoolSpend,
        PqzPoolToken, Spent, StepBKeys,
    };
    use scaas_ua::wallet::Wallet;
    use sha3::{Digest, Keccak256};

    const W: u64 = 0x1234_5678_9ABC_DEF0;

    fn load(f: &str) -> Value {
        let p = format!(
            "{}/../../smartcontracts/vectors/{f}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }
    fn bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }
    fn arr<const N: usize>(v: &Value) -> [u8; N] {
        bytes(v).try_into().unwrap()
    }
    fn num(v: &Value) -> u64 {
        match v {
            Value::String(s) => s.parse().unwrap(),
            v => v.as_u64().unwrap(),
        }
    }
    fn keccak(b: &[u8]) -> [u8; 32] {
        Keccak256::digest(b).into()
    }
    fn wallet() -> Wallet {
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let k = load("ua/keys.json");
        let m = k["mnemonics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "pq_kat")
            .unwrap();
        Wallet::from_mnemonic(
            m["words"].as_str().unwrap(),
            m["passphrase"].as_str().unwrap(),
        )
        .unwrap()
    }
    fn spend(w: &Wallet) -> PqzPoolSpend {
        w.pqz_pool_spend([0x55; 32]).unwrap()
    }
    fn token() -> PqzPoolToken {
        PqzPoolToken {
            chain_uid: [0xC1; 32],
            token: [0x70; 20],
            set: PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(),
            matrix: PoolMatrix::Mds,
            pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
        }
    }
    /// The opening KEM seeds of the recipient and the auditor.
    fn kem_to() -> [u8; 96] {
        open_kem_seed(&[0x42; 64], &RECIPIENT, &[0xC1; 32], None, 3)
    }
    fn kem_aud() -> [u8; 96] {
        open_kem_seed(&[0x43; 64], &AUDITOR, &[0xC1; 32], None, 5)
    }
    /// [`fields`] with every reader's opening key.
    fn opening(auditor: Option<(u8, u64)>) -> Value {
        let f = with(
            fields(auditor),
            json!({"openKem": hx(&open_kem_pk(&kem_to()))}),
        );
        match auditor {
            None => f,
            Some(_) => with(f, json!({"auditorOpenKem": hx(&open_kem_pk(&kem_aud()))})),
        }
    }
    fn keys(f: &Value) -> PqzPoolPayoutKeys {
        PqzPoolPayoutKeys::read(f).unwrap()
    }
    fn salted(f: Value, salt: [u8; 16]) -> PqzPoolPayoutKeys {
        keys(&with(f, json!({"salt": hx(&salt)})))
    }
    /// One note per test: the process's sealer is shared.
    fn nf(n: u64) -> Elem {
        core::array::from_fn(|i| 1_000 * n + i as u64)
    }
    /// The encryption's randomness.
    fn rand(b: &Built) -> (Vec<i8>, Vec<i16>, Vec<[i16; 16]>) {
        (b.enc.r.to_vec(), b.enc.e1.to_vec(), b.enc.e2.clone())
    }
    /// PQP-0064's `seed_out` from the table line, its hashes computed here.
    fn seed_out(
        h: &PqzPoolSpend,
        ragequit: bool,
        nf: Elem,
        salt: [u8; 16],
        aud: Option<(u8, u64)>,
    ) -> [u8; 32] {
        let t = token();
        let line = Line::SeedOut {
            ragequit,
            spent: Spent {
                chain_uid: t.chain_uid,
                token: t.token,
                nf,
                salt,
            },
            recipient: RECIPIENT,
            pk_r_hash: keccak(&pk(2)),
            kv_r: 3,
            pk_a_hash: aud.map_or(keccak(&[]), |(a, _)| keccak(&pk(a))),
            kv_a: aud.map_or(0, |(_, v)| v),
            step_b: None,
        };
        match h.vectors_derive(t.set, &line).unwrap() {
            Out::Bytes(b) => b.try_into().unwrap(),
            Out::W(_) => panic!("seed_out is bytes"),
        }
    }
    /// The built payout as a credit read from state, the auditor (key `a`, version `kv`) when it has a copy.
    fn on_credit<R>(b: &Built, aud: Option<(u8, u64)>, f: impl FnOnce(&Credit) -> R) -> R {
        let (t, pk_r, pk_a) = (token(), pk(2), pk(aud.map_or(3, |a| a.0)));
        let (kr, ka) = (open_kem_pk(&kem_to()), open_kem_pk(&kem_aud()));
        f(&Credit {
            chain_uid: &t.chain_uid,
            token: &t.token,
            u: &b.enc.u,
            to: Party {
                ua: &RECIPIENT,
                key_version: 3,
                pk: &pk_r,
                kem_pk: &kr,
                v: &b.enc.vs[0],
                opening: b.opening_to.as_deref().unwrap(),
            },
            auditor: aud.map(|(_, kv)| Party {
                ua: &AUDITOR,
                key_version: kv,
                pk: &pk_a,
                kem_pk: &ka,
                v: &b.enc.vs[1],
                opening: b.opening_auditor.as_deref().unwrap(),
            }),
        })
    }

    /// Two builds of one note draw two salts, so two seeds and two `(r, e1, e2)`; a step B draws none: its salt is its
    /// record's.
    #[test]
    fn two_builds_two_salts() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let k = keys(&fields(Some((3, 5))));
        for op in [Op::Withdraw, Op::Ragequit] {
            let (a, b) = (
                h.vectors_payout(&t, op, &nf(1), &k, W).unwrap(),
                h.vectors_payout(&t, op, &nf(1), &k, W).unwrap(),
            );
            assert_ne!(a.salt, b.salt, "{op:?}: a rebuild draws a fresh salt");
            assert_ne!(rand(&a), rand(&b), "{op:?}: the randomness");
            assert_ne!(a.enc.u, b.enc.u, "{op:?}: u");
        }
        let op = Op::StepB {
            record_salt: [0x21; 16],
        };
        let b = h.vectors_payout(&t, op, &nf(1), &k, W).unwrap();
        assert_eq!(b.salt, [0x21; 16], "a step B's salt is its record's");
    }

    /// `seeds.json`'s two `seed_out` rows from the handle's branch, on the spend and the full tier.
    #[test]
    fn seed_out_rows() {
        let (w, mut labels) = (wallet(), vec![]);
        for set in PoolSet::ALL {
            let rows = load(&format!("pqz-pool/{}/seeds.json", set.name()));
            for u in rows["ua"].as_array().unwrap() {
                let h = w.pqz_pool_spend(arr(&u["ua"])).unwrap();
                for r in u["lines"].as_array().unwrap() {
                    if r["line"] != "seedOut" {
                        continue;
                    }
                    let x = &r["inputs"];
                    let nf: Vec<u64> = x["nf"].as_array().unwrap().iter().map(num).collect();
                    let label = x["label"].as_str().unwrap();
                    let line = Line::SeedOut {
                        ragequit: label == "SCAAS-PQZ-POOL-RQ-OUT-V1",
                        spent: Spent {
                            chain_uid: arr(&x["chainUid"]),
                            token: arr(&x["token"]),
                            nf: nf.try_into().unwrap(),
                            salt: arr(&x["salt"]),
                        },
                        recipient: arr(&x["recipient"]),
                        pk_r_hash: arr(&x["pkRHash"]),
                        kv_r: num(&x["kvR"]),
                        pk_a_hash: arr(&x["pkAHash"]),
                        kv_a: num(&x["kvA"]),
                        step_b: x.get("auditorUa").map(|_| StepBKeys {
                            auditor: arr(&x["auditorUa"]),
                            open_r_hash: arr(&x["openRHash"]),
                            open_a_hash: arr(&x["openAHash"]),
                        }),
                    };
                    let want = Out::Bytes(bytes(&r["out"]));
                    assert_eq!(h.vectors_derive(set, &line).unwrap(), want, "{label}");
                    let full = h.full_view().unwrap();
                    assert_eq!(full.vectors_derive(set, &line).unwrap(), want, "{label}");
                    labels.push(label.to_string());
                }
            }
        }
        labels.sort();
        labels.dedup();
        assert_eq!(
            labels,
            ["SCAAS-PQZ-POOL-OUT-V1", "SCAAS-PQZ-POOL-RQ-OUT-V1"]
        );
    }

    /// A first build: the encryption is `Enc` under `leg_seed(seed_out, recipient, pk_R)`, the openings are that seed's,
    /// both readers accept them, and the build left its entry in the guard: another amount under its seed is refused.
    #[test]
    fn first_build_sealed_through_seal_leg() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        for (n, aud) in [(0x31, None), (0x32, Some((3, 5)))] {
            let k = salted(opening(aud), [n; 16]);
            let b = h.vectors_payout(&t, Op::Withdraw, &nf(2), &k, W).unwrap();
            let seed = seed_out(&h, false, nf(2), [n; 16], aud);
            let leg = op::leg_seed(&seed, &RECIPIENT, &pk(2));
            let (pk_r, pk_a) = (pk(2), pk(3));
            let pks: Vec<_> = [&pk_r, &pk_a][..b.enc.vs.len()].to_vec();
            let e = pqz_ffi::pqzl::enc(&pks, &vec![digits(W); pks.len()], &leg).unwrap();
            assert_eq!((&e.u, &e.vs), (&b.enc.u, &b.enc.vs), "the leg seed's Enc");
            assert_eq!(b.enc.vs.len(), 1 + usize::from(aud.is_some()));
            on_credit(&b, aud, |c| {
                assert_eq!(op::seal(Role::Recipient, c, &c.to, &leg), b.opening_to);
                assert_eq!(
                    c.auditor.and_then(|a| op::seal(Role::Auditor, c, &a, &leg)),
                    b.opening_auditor
                );
                assert_eq!(check_recipient(&kem_to(), c), Ok(Some(digits(W))));
                if aud.is_some() {
                    let read = AuditorOutcome::Read(digits(W));
                    assert_eq!(check_auditor(&kem_aud(), c), Ok(read));
                }
            });
            assert_eq!(
                code(h.vectors_payout(&t, Op::Withdraw, &nf(2), &k, W + 1)),
                "PqzSeedReused",
                "another amount under a sealed seed"
            );
        }
    }

    /// An identical retry gives the same ciphertext and the same openings, no refusal: a step B sent again.
    #[test]
    fn identical_retry_same_openings_no_seed_reused() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let k = keys(&opening(Some((3, 5))));
        let op = Op::StepB {
            record_salt: [0x41; 16],
        };
        let a = h.vectors_payout(&t, op, &nf(3), &k, W).unwrap();
        for _ in 0..2 {
            let b = h
                .vectors_payout(&t, op, &nf(3), &k, W)
                .expect("an identical retry is not a reuse");
            assert_eq!((&a.enc.u, &a.enc.vs), (&b.enc.u, &b.enc.vs));
            assert!(a.opening_to.is_some() && a.opening_auditor.is_some());
            assert_eq!(
                (&a.opening_to, &a.opening_auditor),
                (&b.opening_to, &b.opening_auditor)
            );
        }
    }

    /// Between step A and step B only the auditor moves (its key and version, the key alone, the version alone): another
    /// `seed_out`, another `(r, e1, e2)`, an entry of its own in the guard, the first one kept.
    #[test]
    fn auditor_only_rotation_new_seed_new_randomness() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let op = Op::StepB {
            record_salt: [0x51; 16],
        };
        let build =
            |aud, amount| h.vectors_payout(&t, op, &nf(4), &keys(&opening(Some(aud))), amount);
        let sets = [(3, 5), (4, 6), (4, 5), (3, 6)];
        let mut seen: Vec<Built> = vec![];
        for aud in sets {
            let b = build(aud, W)
                .unwrap_or_else(|e| panic!("the rotation to {aud:?} takes a new seed: {e:?}"));
            for x in &seen {
                assert_ne!(x.enc.r, b.enc.r, "{aud:?}: r");
                assert_ne!(x.enc.e1, b.enc.e1, "{aud:?}: e1");
                assert_ne!(x.enc.e2, b.enc.e2, "{aud:?}: e2");
            }
            on_credit(&b, Some(aud), |c| {
                assert_eq!(check_recipient(&kem_to(), c), Ok(Some(digits(W))));
            });
            seen.push(b);
        }
        for aud in sets {
            assert_eq!(
                code(build(aud, W + 1)),
                "PqzSeedReused",
                "{aud:?}: its own entry"
            );
        }
        // the same without openings: the seed alone keeps the two builds apart
        let plain = |aud| {
            let k = keys(&fields(Some(aud)));
            h.vectors_payout(&t, op, &nf(4), &k, W).unwrap()
        };
        let built: Vec<_> = sets.iter().map(|aud| rand(&plain(*aud))).collect();
        for (i, a) in built.iter().enumerate() {
            for (j, b) in built.iter().enumerate().skip(i + 1) {
                assert_ne!(a, b, "no openings: {:?}, {:?}", sets[i], sets[j]);
            }
        }
    }

    /// Key-refresh Task 2 (PQP-0064's Change of 2026-12-23, PKR-0004): a step B's seed names the auditor's UA and the
    /// opening keys it seals to. In one process, each beside an unchanged retry (the same openings, no `SeedReused`) as
    /// control: the recipient's opening key replaced under the same UA and version, the auditor's likewise, another
    /// auditor UA with equal keys and version: each a new seed and a new guard entry, no `SeedReused`. A merged withdraw's
    /// seed does not depend on the three.
    #[test]
    fn step_b_seed_names_the_auditor_and_the_opening_keys() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let op = Op::StepB {
            record_salt: [0x61; 16],
        };
        let other_kem = |seed: u8, ua| {
            hx(&open_kem_pk(&open_kem_seed(
                &[seed; 64],
                ua,
                &[0xC1; 32],
                None,
                3,
            )))
        };
        let base = opening(Some((3, 5)));
        let rows = [
            (
                "the recipient's opening key",
                with(
                    base.clone(),
                    json!({"openKem": other_kem(0x44, &RECIPIENT)}),
                ),
            ),
            (
                "the auditor's opening key",
                with(
                    base.clone(),
                    json!({"auditorOpenKem": other_kem(0x45, &AUDITOR)}),
                ),
            ),
            (
                "another auditor UA, equal keys",
                with(base.clone(), json!({"auditor": hx(&[0xA1; 32])})),
            ),
        ];
        let first = h.vectors_payout(&t, op, &nf(12), &keys(&base), W).unwrap();
        let mut seen = vec![rand(&first)];
        for (what, f) in &rows {
            let again = h.vectors_payout(&t, op, &nf(12), &keys(&base), W);
            let again = again.unwrap_or_else(|e| panic!("{what}: the unchanged retry: {e:?}"));
            assert_eq!(
                (&again.opening_to, &again.enc.u),
                (&first.opening_to, &first.enc.u),
                "{what}: retry"
            );
            let b = h.vectors_payout(&t, op, &nf(12), &keys(f), W);
            let b = b.unwrap_or_else(|e| panic!("{what}: a new seed, not a reuse: {e:?}"));
            assert!(!seen.contains(&rand(&b)), "{what}: new randomness");
            seen.push(rand(&b));
            assert_eq!(
                code(h.vectors_payout(&t, op, &nf(12), &keys(f), W + 1)),
                "PqzSeedReused",
                "{what}: its own entry"
            );
        }
        // a merged withdraw's seed: the same whatever the three
        let leg = |f: &Value| {
            h.vectors_payout_leg_seed(&t, false, &nf(13), [0x62; 16], &keys(f))
                .unwrap()
        };
        for (what, f) in &rows {
            assert_eq!(leg(f), leg(&base), "the merged form: {what}");
        }
    }

    /// A withdraw and a ragequit of one note under one salt share no seed; a step B's label is the withdraw's, its seed
    /// another (it names the auditor's UA and the opening keys).
    #[test]
    fn withdraw_and_ragequit_labels_differ() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let salt = [0x61; 16];
        let k = salted(fields(None), salt);
        let build = |op| rand(&h.vectors_payout(&t, op, &nf(5), &k, W).unwrap());
        let (a, r) = (build(Op::Withdraw), build(Op::Ragequit));
        assert_ne!(a, r, "one label for both");
        // key-refresh Task 2: a step B's label is the withdraw's, its seed names three inputs more
        assert_ne!(a, build(Op::StepB { record_salt: salt }), "a step B's seed");
        for (ragequit, got) in [(false, a), (true, r)] {
            let seed = seed_out(&h, ragequit, nf(5), salt, None);
            let leg = op::leg_seed(&seed, &RECIPIENT, &pk(2));
            let e = pqz_ffi::pqzl::enc(&[&pk(2)], &[digits(W)], &leg).unwrap();
            assert_eq!((e.r.to_vec(), e.e1.to_vec(), e.e2.clone()), got);
        }
    }

    /// Without the auditor copy `pk_a` is empty (`keccak256` of no bytes, never the zero word) and `kv_a` is 0.
    #[test]
    fn no_auditor_copy_uses_empty_key_and_version_0() {
        const EMPTY: &str = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
        assert_eq!(hex::encode(keccak(&[])), EMPTY);
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let k = keys(&fields(None));
        let got = h
            .vectors_payout_leg_seed(&t, false, &nf(6), [0x71; 16], &k)
            .unwrap();
        let seed = seed_out(&h, false, nf(6), [0x71; 16], None);
        assert_eq!(got, op::leg_seed(&seed, &RECIPIENT, &pk(2)), "empty key, 0");
        let b = h.vectors_payout(&t, Op::Withdraw, &nf(6), &k, W).unwrap();
        assert_eq!(b.enc.vs.len(), 1, "no auditor copy");
        assert!(b.opening_to.is_none() && b.opening_auditor.is_none());
    }

    /// From the record's salt and the keys at the blob's versions, both the spend and the full view handle rebuild the leg
    /// seed that re-encrypts to the payout; a neighbouring version does not.
    #[test]
    fn recovery_rebuilds_the_same_leg_seed() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let full = h.full_view().unwrap();
        for (op, aud) in [
            (Op::Withdraw, None),
            (Op::Withdraw, Some((3, 5))),
            (Op::Ragequit, Some((3, 5))),
        ] {
            let k = keys(&fields(aud));
            let b = h.vectors_payout(&t, op, &nf(7), &k, W).unwrap();
            let rq = op == Op::Ragequit;
            let leg = h
                .vectors_payout_leg_seed(&t, rq, &nf(7), b.salt, &k)
                .unwrap();
            assert_eq!(
                full.vectors_payout_leg_seed(&t, rq, &nf(7), b.salt, &k)
                    .unwrap(),
                leg,
                "the full view"
            );
            let (pk_r, pk_a) = (pk(2), pk(3));
            let pks: Vec<_> = [&pk_r, &pk_a][..b.enc.vs.len()].to_vec();
            let again = |leg| pqz_ffi::pqzl::enc(&pks, &vec![digits(W); pks.len()], leg).unwrap();
            let e = again(&leg);
            assert_eq!((&e.u, &e.vs), (&b.enc.u, &b.enc.vs), "{op:?} {aud:?}");
            let other = with(fields(aud), json!({"keyVersion": hx(&4u64.to_be_bytes())}));
            let leg = h
                .vectors_payout_leg_seed(&t, rq, &nf(7), b.salt, &keys(&other))
                .unwrap();
            assert_ne!(again(&leg).u, b.enc.u, "another recipient version");
        }
    }

    /// A source that fails (after writing) or leaves the buffer zero: `Rng`, no payout. A step B draws nothing and is
    /// built all the same.
    #[test]
    fn salt_refused_when_randomness_fails_or_is_zero() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let k = keys(&fields(None));
        let step_b = Op::StepB {
            record_salt: [0x81; 16],
        };
        for mode in [Rng::Fails, Rng::LeavesZero] {
            for op in [Op::Withdraw, Op::Ragequit] {
                vectors_pqz_pool_rng(Rng::Os);
                assert!(h.vectors_payout(&t, op, &nf(8), &k, W).is_ok(), "control");
                vectors_pqz_pool_rng(mode);
                let r = h.vectors_payout(&t, op, &nf(8), &k, W);
                assert_eq!(code(r), "Rng", "{mode:?} {op:?}: no salt");
            }
            assert!(h.vectors_payout(&t, step_b, &nf(8), &k, W).is_ok());
        }
        vectors_pqz_pool_rng(Rng::Os);
    }

    /// A step-A record whose salt is the zero word is no record: `Argument`.
    #[test]
    fn step_b_without_a_record_salt_refused() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let k = keys(&fields(None));
        let build = |s| h.vectors_payout(&t, Op::StepB { record_salt: s }, &nf(9), &k, W);
        let mut one = [0; 16];
        one[15] = 1;
        assert_eq!(code(build(one)), "accept", "control");
        assert_eq!(code(build([0; 16])), "Argument", "a zero record salt");
    }

    /// A step B refused for a reader's malformed opening key leaves no entry in the guard: the same step B with the right key
    /// is built. Either reader's key, each under a record of its own.
    #[test]
    fn a_refused_opening_key_blocks_no_retry() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        for (n, k) in [(0xA1, "openKem"), (0xA2, "auditorOpenKem")] {
            let op = Op::StepB {
                record_salt: [n; 16],
            };
            let build = |f: &Value| code(h.vectors_payout(&t, op, &nf(11), &keys(f), W));
            let good = opening(Some((3, 5)));
            let mut scheme = bytes(&good[k]);
            scheme[0] = 2;
            let mut small_order = bytes(&good[k]);
            small_order[1569..].fill(0);
            for bad in [&scheme, &small_order] {
                let f = with(good.clone(), json!({k: hx(bad)}));
                let before = scaas_ua::facade::pqz_pool::vectors_pqz_pool_payouts();
                assert_eq!(build(&f), "KemCheck", "{k}");
                let after = scaas_ua::facade::pqz_pool::vectors_pqz_pool_payouts();
                assert_eq!(
                    after, before,
                    "{k}: no encryption spent on a malformed opening key"
                );
            }
            assert_eq!(build(&good), "accept", "{k}: the right key after a refusal");
        }
    }

    /// L0's native refusal of its own draw has text and no constant, and no hook to make it: the text the facade matches is
    /// the one in L0's source.
    #[test]
    fn l0_os_randomness_text_is_the_source_s() {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../pqz-core/ffi/src/pool.rs"
        );
        let src = std::fs::read_to_string(p).unwrap();
        assert_eq!(
            src.matches("ProveError::Pqzh(\"OS randomness\")").count(),
            1
        );
    }

    /// Keys the encryption refuses (the auditor's equal to the recipient's, which would publish digit differences under one
    /// randomness; a coefficient `≥ q`) and an opening key that is no scheme-1 key: an error, nothing returned.
    #[test]
    fn payout_refuses_equal_and_malformed_keys() {
        let (w, t) = (wallet(), token());
        let h = spend(&w);
        let run = |f: &Value| code(h.vectors_payout(&t, Op::Withdraw, &nf(10), &keys(f), W));
        let good = opening(Some((3, 5)));
        assert_eq!(run(&good), "accept", "control");
        let equal = with(good.clone(), json!({"auditorKey": hx(&pk(2))}));
        assert_eq!(run(&equal), "Argument", "one key for both");
        let mut big = pk(2);
        big[..8].copy_from_slice(&[0xFF; 8]);
        let big = with(good.clone(), json!({"pqzKey": hx(&big)}));
        assert_eq!(run(&big), "Argument", "a coefficient above q");
        for k in ["openKem", "auditorOpenKem"] {
            let mut scheme = open_kem_pk(&kem_to());
            scheme[0] = 2;
            let f = with(good.clone(), json!({k: hx(&scheme)}));
            assert_eq!(run(&f), "KemCheck", "{k} of scheme 2");
        }
    }

    /// With a stand-in prover, for what the real one cannot show ([`real_prove_refused_when_randomness_fails_or_is_zero`]
    /// has the proof): on a source that fails or leaves zeros the prover is not called; L0's own randomness refusals are the same error, any other is `Argument`.
    #[test]
    fn prove_refused_when_randomness_fails_or_is_zero() {
        let run = |mode| {
            let mut got = vec![];
            vectors_pqz_pool_rng(mode);
            let r = vectors_pqz_pool_proved(|rnd| {
                got.push(*rnd);
                Ok(vec![1])
            });
            vectors_pqz_pool_rng(Rng::Os);
            (r.map_err(|e| e.code()), got)
        };
        let (a, b) = (run(Rng::Os), run(Rng::Os));
        assert_eq!((&a.0, a.1.len()), (&Ok(vec![1]), 1), "control");
        assert_ne!(a.1, b.1, "fresh bytes per proof");
        for mode in [Rng::Fails, Rng::LeavesZero] {
            assert_eq!(run(mode), (Err("Rng"), vec![]), "{mode:?}: no proof");
        }
        for (e, want) in [("OS randomness", "Rng"), ("witness", "Argument")] {
            let r = vectors_pqz_pool_proved(|_| Err(ProveError::Pqzh(e)));
            assert_eq!(code(r), want, "L0's {e}");
        }
    }

    /// The secret words of L0's `RAGEQUIT-PUB` row, from `notes.json` (synthetic: no mnemonic derives them).
    struct Words {
        ask: Elem,
        nk: Elem,
        d_k: Elem,
        rho: Elem,
        v: u64,
    }
    /// L0's statement of `stmts.json` for a relation, its flags and matrix.
    fn stmt(relation: &str, flags: &str, m: &str) -> Vec<u8> {
        let rows = load(&format!("pqz-pool/{}/stmts.json", pqz_ffi::stmt::SET));
        let r = rows["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["relation"] == relation && r["flags"] == flags && r["matrix"] == m);
        bytes(&r.unwrap()["stmt"])
    }
    /// The witness of `RAGEQUIT-PUB` `A0C0L0U0` over `mds`, `edit` applied to its words first.
    fn ragequit(edit: impl FnOnce(&mut Words)) -> Wit {
        use pqz_ffi::stmt::pool::{decode_pool, Body, Payout};
        let n = load(&format!("pqz-pool/{}/notes.json", pqz_ffi::stmt::SET));
        let words = |v: &Value| -> Elem {
            let w: Vec<u64> = v.as_array().unwrap().iter().map(num).collect();
            w.try_into().unwrap()
        };
        let Body::Ragequit(s) = decode_pool(12, &stmt("RAGEQUIT-PUB", "A0C0L0U0", "mds"))
            .unwrap()
            .body
        else {
            panic!("a ragequit");
        };
        let Payout::Public(v) = s.payout else {
            panic!("a public payout");
        };
        let k = &n["keys"][0];
        let mut w = Words {
            ask: words(&k["ask"]),
            nk: words(&k["nk"]),
            d_k: words(&k["d_k"][0]),
            rho: words(&n["notes"][0]["rho"]),
            v,
        };
        edit(&mut w);
        Wit::Ragequit(RagequitWit {
            v: w.v,
            beta: 0,
            rho: d8(&w.rho),
            owner: Owner::Keys(Keys {
                ask: d8(&w.ask),
                nk: d8(&w.nk),
                d_k: d8(&w.d_k),
            }),
            out: None,
        })
    }

    /// `prove()` with L0's prover on a public ragequit (op 12, the smallest statement): a proof `pqz-ffi` verifies, two
    /// calls two proofs; with the source failing, and with it leaving zeros, the same call gives `Rng` and no proof.
    #[test]
    fn real_prove_refused_when_randomness_fails_or_is_zero() {
        pool::init().unwrap();
        let (st, w) = (stmt("RAGEQUIT-PUB", "A0C0L0U0", "mds"), ragequit(|_| ()));
        let run = || vectors_pqz_pool_prove(12, &st, &w);
        let a = run().unwrap();
        assert_eq!(pool::verify(12, &st, &a), Ok(true), "control: it verifies");
        let mut bad = a.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(pool::verify(12, &st, &bad), Ok(false), "a changed proof");
        let b = run().unwrap();
        assert_ne!(a, b, "fresh randomness per proof");
        assert_eq!(pool::verify(12, &st, &b), Ok(true), "the second verifies");
        for mode in [Rng::Fails, Rng::LeavesZero] {
            vectors_pqz_pool_rng(mode);
            let r = run();
            vectors_pqz_pool_rng(Rng::Os);
            assert_eq!(code(r), "Rng", "{mode:?}: a proof all the same");
        }
    }

    /// A wrong witness gives `Argument` and no bytes: another secret, a word at `q` and above, the amount off by one and by
    /// `q` (no word check: a `u64`, bound by limbs), another shape, another relation; and the right witness on another
    /// statement, and on bytes that are no statement.
    #[test]
    fn real_prove_refuses_a_wrong_witness() {
        let q = pqz_ffi::pool::hash::constants(token().set, PoolMatrix::Mds).q;
        let st = stmt("RAGEQUIT-PUB", "A0C0L0U0", "mds");
        let run = |w: Wit| code(vectors_pqz_pool_prove(12, &st, &w));
        assert_eq!(run(ragequit(|_| ())), "accept", "control");
        type Edit<'a> = (&'a str, Box<dyn Fn(&mut Words)>);
        let edits: [Edit; 8] = [
            ("another ask", Box::new(|w| w.ask[0] ^= 1)),
            ("another nk", Box::new(|w| w.nk[0] ^= 1)),
            ("another rho", Box::new(|w| w.rho[0] ^= 1)),
            ("rho + q", Box::new(move |w| w.rho[0] += q)),
            ("a word of q", Box::new(move |w| w.d_k[7] = q)),
            ("the largest word", Box::new(|w| w.nk[3] = u64::MAX)),
            ("v + 1", Box::new(|w| w.v += 1)),
            ("v + q", Box::new(move |w| w.v += q)),
        ];
        for (what, edit) in edits {
            assert_eq!(run(ragequit(edit)), "Argument", "{what}");
        }
        let addr = Wit::Ragequit(RagequitWit {
            v: 1,
            beta: 0,
            rho: d8(&[1; 8]),
            owner: Owner::Addr(d8(&[1; 8])),
            out: None,
        });
        assert_eq!(run(addr), "Argument", "an address owner under C0");
        assert_eq!(run(Wit::Link(LinkWit::zero())), "Argument", "op 14's");
        // the right witness on another statement: another mode's row, and this one with another public amount, label or leaf
        // (the `p2` row has the same secrets behind it, so there this witness is a right one)
        use pqz_ffi::stmt::pool::{decode_pool, Body, Payout, Ragequit};
        type Change = fn(&mut Ragequit);
        let changed = |edit: Change| {
            let mut s = decode_pool(12, &st).unwrap();
            let Body::Ragequit(b) = &mut s.body else {
                panic!("a ragequit");
            };
            edit(b);
            s.encode().unwrap()
        };
        let amount: Change = |b| {
            if let Payout::Public(v) = &mut b.payout {
                *v += 1;
            }
        };
        for (what, other) in [
            ("C1's row", stmt("RAGEQUIT-PUB", "A0C1L0U0", "mds")),
            ("amount", changed(amount)),
            ("label", changed(|b| b.label[0] ^= 1)),
            ("leaf", changed(|b| b.cm[0] ^= 1)),
            ("nullifier", changed(|b| b.nf[0] ^= 1)),
        ] {
            let r = vectors_pqz_pool_prove(12, &other, &ragequit(|_| ()));
            assert_eq!(code(r), "Argument", "another statement: {what}");
        }
        for bad in [&st[..st.len() - 1], &[]] {
            let r = vectors_pqz_pool_prove(12, bad, &ragequit(|_| ()));
            assert_eq!(code(r), "Argument", "a malformed statement");
        }
    }

    /// Step B (op 11): an amount that is not the one `cw` commits to gives no proof, also when the ciphertext encrypts that
    /// other amount, so that `cw` alone refuses it.
    #[test]
    fn real_prove_refuses_a_step_b_amount_off_its_cw() {
        use pqz_ffi::pool::{NoteOutWit, OutWit};
        use pqz_ffi::pqzl::N;
        use pqz_ffi::stmt::pool::{decode_pool, Body};
        let n = load(&format!("pqz-pool/{}/notes.json", pqz_ffi::stmt::SET));
        let rho_w: Vec<u64> = n["cwLink"][0]["rhoW"]
            .as_array()
            .unwrap()
            .iter()
            .map(num)
            .collect();
        let rho_w: Elem = rho_w.try_into().unwrap();
        // the row's amount is the ragequit row's; its short vectors are L0's fixture's
        let Wit::Ragequit(rq) = &ragequit(|_| ()) else {
            panic!("a ragequit");
        };
        let small = |step: usize, x: i64| -> Vec<i64> {
            (0..N)
                .map(|i| match (i % step, i % (2 * step)) {
                    (0, 0) => x,
                    (0, _) => -x,
                    _ => 0,
                })
                .collect()
        };
        let mut e2_r = vec![0i64; 16];
        e2_r[2] = 9;
        let wit = |amount: u64| {
            Wit::NoteOut(NoteOutWit {
                rho_w: d8(&rho_w),
                out: OutWit {
                    digits: digits(amount).map(u64::from),
                    r: small(4, 1),
                    e1: small(3, 2),
                    e2_r: e2_r.clone(),
                    e2_a: None,
                    e2_c: None,
                },
            })
        };
        let st = stmt("NOTE-OUT", "A0C0L0U0", "mds");
        // the lowest digit one up, in the plaintext and in the recipient's ciphertext
        let mut moved = decode_pool(11, &st).unwrap();
        let Body::NoteOut(b) = &mut moved.body else {
            panic!("a step B");
        };
        b.v_r[0] = (b.v_r[0] + pqz_ffi::stmt::DELTA as u64) % pqz_ffi::stmt::Q;
        // the same statement with cw = H_4(w_lo, w_hi, ρ_w; π) of the other amount
        let w = rq.v + 1;
        let msg = [&[w & 0xFFFF_FFFF, w >> 32][..], &rho_w].concat();
        let (set, mut cw) = (PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(), [0; 8]);
        pool::hash::sponge(set, PoolMatrix::Mds, 4, &b.pi, &msg, &mut cw).unwrap();
        assert_ne!(b.cw, cw);
        let mut other = moved.clone();
        let Body::NoteOut(b) = &mut other.body else {
            panic!("a step B");
        };
        b.cw = cw;
        let (moved, recommitted) = (moved.encode().unwrap(), other.encode().unwrap());
        let run = |st: &[u8], w| vectors_pqz_pool_prove(11, st, &wit(w));
        pool::init().unwrap();
        let pf = run(&st, rq.v).expect("control: the committed amount");
        assert_eq!(pool::verify(11, &st, &pf), Ok(true), "control");
        assert_eq!(code(run(&st, rq.v + 1)), "Argument", "the witness alone");
        assert_eq!(code(run(&moved, rq.v + 1)), "Argument", "only cw refuses");
        assert_eq!(code(run(&moved, rq.v)), "Argument", "the ciphertext alone");
        let pf = run(&recommitted, w).expect("control: cw of the other amount proves it");
        assert_eq!(pool::verify(11, &recommitted, &pf), Ok(true), "control");
    }
}
