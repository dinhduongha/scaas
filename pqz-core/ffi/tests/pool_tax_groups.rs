// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's taxed payout: its randomness groups (spec 2026-12-22-pqz-pool-taxed-payment PPX-0012, PPX-0013; plan Task PA5):
//! which legs share one, each group's seed, the fresh salt, and why each key needs a proof of possession. Every negative has
//! its control beside it. UNAUDITED.
mod pool_common;
mod tax_common;

use hkdf::Hkdf;
use pqz_ffi::fixture::wit_key;
use pqz_ffi::opening::keccak;
use pqz_ffi::pqzl::{self, EncMulti, Key};
use pqz_ffi::selftest::{digits, reg_statement};
use pqz_ffi::stmt::{legs_per_group, PQZL_ID, S_AUD};
use pqz_ffi::tax_enc::{enc_tax_pool, grp_seed, pool_groups, Leg};
use sha2::Sha256;
use std::sync::OnceLock;
use tax_common::{differences, near, opens, reachable, turned, want, Pk};

const SEED: [u8; 32] = [0x5E; 32];
const UAS: [[u8; 32]; 3] = [[0x11; 32], [0x22; 32], [0x33; 32]];
/// the net, the tax, the hidden fee
const AMOUNTS: [u64; 3] = [0x1234_5678_9ABC_DEF0, 0x0FED_CBA9_8765_4321, 0x2D];

/// the payee, the tax account, the fee payee, the auditor
fn keys() -> &'static [Key] {
    static K: OnceLock<Vec<Key>> = OnceLock::new();
    K.get_or_init(|| {
        (1..=4)
            .map(|b| pqzl::keygen(&[b; 32]).expect("keygen"))
            .collect()
    })
}

fn pks() -> Vec<Pk> {
    keys().iter().map(|k| k.pk.clone()).collect()
}

fn legs<'a>(pk: &'a [Pk], amounts: &[u64]) -> Vec<Leg<'a>> {
    amounts
        .iter()
        .enumerate()
        .map(|(j, &a)| Leg {
            ua: &UAS[j],
            pk: &pk[j],
            d: digits(a),
        })
        .collect()
}

/// The encryption of a form `(S, F, A)` from `seed`.
fn build(
    form: (bool, bool, bool),
    pk: &[Pk],
    amounts: [u64; 3],
    seed: &[u8; 32],
) -> Option<EncMulti> {
    let (s, f, a) = form;
    let l = legs(pk, &amounts[..2 + f as usize]);
    enc_tax_pool(s, &l, a.then_some(&*pk[3]), seed).expect("no fault of this process")
}

fn forms() -> impl Iterator<Item = (bool, bool, bool)> {
    (0..8u8).map(|c| (c & 4 != 0, c & 2 != 0, c & 1 != 0))
}

/// PQP-0064's and PPX-0013's parent seeds of one step-A record, written from the spec: `HKDF(fvkSeed, label ‖ chainUid ‖ token ‖
/// nf ‖ salt ‖ (UA ‖ keccak256(pk) ‖ be64(kv)) per leg ‖ keccak256(pk_a) ‖ be64(kv_a))`
fn parent(label: &str, salt: [u8; 16], pk: &[Pk]) -> [u8; 32] {
    let mut info = label.as_bytes().to_vec();
    info.extend([0xC1; 32]);
    info.extend([0x70; 20]);
    info.extend([0x4E; 64]);
    info.extend(salt);
    for (ua, k) in UAS.iter().zip(pk) {
        info.extend(ua);
        info.extend(keccak(&[&k[..]]));
        info.extend(3u64.to_be_bytes());
    }
    info.extend(keccak(&[&[]]));
    info.extend(0u64.to_be_bytes());
    let mut out = [0; 32];
    Hkdf::<Sha256>::new(None, &[0xF0; 32])
        .expand(&info, &mut out)
        .expect("32 bytes");
    out
}

/// derive.json's rows (clientkeys): each payment seed by the spec's HKDF, each group seed by [`grp_seed`], every key expanded
/// from its row's seed
#[cfg(feature = "pqzh")]
#[test]
fn derive_rows() {
    use pool_common::{field, num, rows, unhex};
    use pqz_ffi::stmt::pool::HAS_POOL;
    use std::collections::BTreeMap;
    if !HAS_POOL {
        return;
    }
    let b32 = |h: &str| -> [u8; 32] { unhex(h).try_into().expect("32 bytes") };
    let mut keys: BTreeMap<[u8; 32], Pk> = BTreeMap::new();
    let mut seeds = Vec::new();
    for r in rows(pqz_ffi::stmt::SET, "derive.json", "\"fvkSeed\":") {
        let mut info = b"SCAAS-PQZ-POOL-TAX-OUT-V1".to_vec();
        for k in ["chainUid", "token", "nullifier", "salt"] {
            info.extend(unhex(field(&r, k)));
        }
        let (head, aud) = r.split_once("\"auditor\":").expect("the auditor");
        let parts: Vec<&str> = head.split("\"leg\":").skip(1).collect();
        assert_eq!(parts.len(), if r.contains("\"fee\":true") { 3 } else { 2 });
        let mut key = |x: &str, info: &mut Vec<u8>| {
            let pk = pqzh_ligero::pool::hash::expand(&b32(field(x, "pkSeed")), pqz_ffi::stmt::N);
            let pk: Vec<u8> = pk.iter().flat_map(|c| c.0.to_be_bytes()).collect();
            let hash = keccak(&[&pk]);
            assert_eq!(hash, b32(field(x, "pkKeccak")));
            keys.insert(hash, pk.try_into().expect("a key"));
            info.extend(hash);
            info.extend((num(x, "keyVersion") as u64).to_be_bytes());
        };
        for x in parts {
            info.extend(b32(field(x, "ua")));
            key(x, &mut info);
        }
        if aud.starts_with("null") {
            info.extend(keccak(&[&[]]));
            info.extend(0u64.to_be_bytes());
        } else {
            key(aud, &mut info);
        }
        let mut out = [0; 32];
        let h = Hkdf::<Sha256>::new(None, &b32(field(&r, "fvkSeed")));
        h.expand(&info, &mut out).expect("32 bytes");
        assert_eq!(out, b32(field(&r, "seedPay")), "{r}");
        seeds.push(out);
    }
    assert_eq!(seeds.len(), 4);
    let groups = rows(pqz_ffi::stmt::SET, "derive.json", "\"seedGrp\":\"");
    assert_eq!(groups.len(), 8);
    for r in groups {
        let of: Vec<&str> = r.split("\"leg\":").skip(1).collect();
        let uas: Vec<[u8; 32]> = of.iter().map(|x| b32(field(x, "ua"))).collect();
        let l: Vec<Leg> = of
            .iter()
            .zip(&uas)
            .map(|(x, ua)| Leg {
                ua,
                pk: &keys[&b32(field(x, "pkKeccak"))],
                d: [0; 16],
            })
            .collect();
        let seed = b32(field(&r, "seedPay"));
        assert!(seeds.contains(&seed));
        assert_eq!(
            grp_seed(&seed, num(&r, "g") as u32, &l),
            b32(field(&r, "seedGrp")),
            "{r}"
        );
    }
}

/// PPX-0012's table at this set: the fee leg in the payment group on a registry-key token where the group rule admits three
/// legs, in its own on an opening token and at a set of two audited legs a group; never above the hint bound
#[test]
fn groups_per_key_class() {
    let pk = pks();
    for form @ (s, f, a) in forms() {
        let m = 2 + f as usize;
        let shared = f && !s && (!a || S_AUD >= 3);
        let want = if f && !shared { 2 } else { 1 };
        let c = build(form, &pk, AMOUNTS, &SEED).expect("a form");
        assert_eq!(c.groups.len(), want, "{form:?}");
        assert_eq!((c.v.len(), c.v_a.len()), (m, a as usize * m), "{form:?}");
        assert_eq!(
            (c.v_f, c.e2_f),
            ([0; 128], [0; 16]),
            "{form:?}: no sender leg"
        );
        for r in pool_groups(s, m, a) {
            assert!(r.len() <= legs_per_group(a), "{form:?}: {r:?}");
        }
    }
}

/// Every form: each group from its own seed alone, and every ciphertext decrypted at its window by the key it names
#[test]
fn every_form() {
    let (pk, k) = (pks(), keys());
    for form @ (s, f, a) in forms() {
        let m = 2 + f as usize;
        let c = build(form, &pk, AMOUNTS, &SEED).expect("a form");
        let dec = |key: &Key, g: usize, v: &[u8; 128], w: usize, j: usize| {
            let ct: Vec<u8> = c.groups[g].u.iter().chain(v).copied().collect();
            let ct = ct[..].try_into().expect("a ciphertext");
            let (d, _) = pqzl::dec_win(&key.s, ct, w).expect("dec");
            assert_eq!(
                d,
                digits(AMOUNTS[j]).map(i64::from),
                "{form:?}: leg {j}, window {w}"
            );
        };
        let own = c.groups.len() == 2;
        for j in 0..m {
            let (g, w) = if j == 2 && own { (1, 0) } else { (0, j) };
            dec(&k[j], g, &c.v[j], 0, j);
            if a {
                dec(&k[3], g, &c.v_a[j], w, j);
            }
        }
        let l = legs(&pk, &AMOUNTS[..m]);
        for (g, js) in pool_groups(s, m, a)
            .into_iter()
            .enumerate()
            .filter(|x| !x.1.is_empty())
        {
            let seed = grp_seed(&SEED, 1 + g as u32, &l[js.clone()]);
            let ks: Vec<_> = l[js.clone()].iter().map(|l| l.pk).collect();
            for (at, j) in js.enumerate() {
                let got = opens(&seed, &ks, at, &c.groups[g].u, &c.v[j]);
                assert_eq!(
                    got,
                    Some(digits(AMOUNTS[j])),
                    "{form:?}: leg {j} from its group's seed"
                );
            }
        }
    }
}

#[test]
fn payment_seed_does_not_open_fee() {
    let pk = pks();
    let l = legs(&pk, &AMOUNTS);
    let c = build((true, true, false), &pk, AMOUNTS, &SEED).expect("form (1, 1, 0)");
    let (s1, s2) = (grp_seed(&SEED, 1, &l[..2]), grp_seed(&SEED, 2, &l[2..]));
    let fee = |s: &[u8; 32]| opens(s, &[&pk[2]], 0, &c.groups[1].u, &c.v[2]);
    let pay = |s: &[u8; 32], j| opens(s, &[&pk[0], &pk[1]], j, &c.groups[0].u, &c.v[j]);
    assert_eq!(
        fee(&s2),
        Some(digits(AMOUNTS[2])),
        "control: the fee payee's own seed"
    );
    assert_eq!(
        pay(&s1, 0),
        Some(digits(AMOUNTS[0])),
        "control: the payee's"
    );
    assert_eq!(
        pay(&s1, 1),
        Some(digits(AMOUNTS[1])),
        "control: the tax account's"
    );
    for s in reachable(&s1, &l[2..]) {
        assert_eq!(fee(&s), None, "the payment group's seed opens the fee leg");
    }
    for s in reachable(&s2, &l[..2]) {
        assert_eq!(pay(&s, 0), None, "the fee group's seed opens the payment");
    }
}

/// Two builds of one step-A record with two splits of its `w`: under two salts nothing shows; the control, step A's salt taken
/// twice, publishes every digit difference
#[test]
fn rebuild_other_split_fresh_randomness() {
    let pk = pks();
    let (a, b) = (
        AMOUNTS,
        [AMOUNTS[0] - 0x1111, AMOUNTS[1] + 0x1111, AMOUNTS[2]],
    );
    let seed = |salt| parent("SCAAS-PQZ-POOL-TAX-OUT-V1", salt, &pk[..3]);
    for form in [(false, true, false), (true, true, false)] {
        let one = |amounts, salt| build(form, &pk, amounts, &seed(salt)).expect("a build");
        let (x, y) = (one(a, [1; 16]), one(b, [2; 16]));
        assert!(x.groups[0].u != y.groups[0].u, "{form:?}: u_pay");
        assert_eq!(differences(&x.v[0], &y.v[0]), [None; 16], "{form:?}: N");
        assert_eq!(differences(&x.v[1], &y.v[1]), [None; 16], "{form:?}: T");
        let z = one(b, [1; 16]);
        assert!(x.groups[0].u == z.groups[0].u, "{form:?}: the control");
        assert_eq!(
            differences(&x.v[0], &z.v[0]),
            want(a[0], b[0]),
            "{form:?}: the control"
        );
    }
}

/// The untaxed and the taxed attempt on one record, every shared input equal, have two seeds and two masks
#[test]
fn taxed_and_untaxed_seeds_apart() {
    let pk = pks();
    let seed = |label| parent(label, [1; 16], &pk[..3]);
    let (tax, out) = (
        seed("SCAAS-PQZ-POOL-TAX-OUT-V1"),
        seed("SCAAS-PQZ-POOL-OUT-V1"),
    );
    assert_ne!(tax, out);
    let form = (false, false, false);
    let c = build(form, &pk, AMOUNTS, &tax).expect("the taxed one");
    let leg = pqz_ffi::opening::leg_seed(&out, &UAS[0], &pk[0]);
    let e = pqzl::enc(&[&pk[0]], &[digits(AMOUNTS[0])], &leg).expect("the untaxed one");
    assert!(e.u != c.groups[0].u);
    assert_eq!(differences(&e.vs[0], &c.v[0]), [None; 16]);
}

/// Two equal keys of the statement, in one group or two: nothing comes back, in every form that names both
#[test]
fn equal_keys_refused() {
    let mut pairs = std::collections::BTreeSet::new();
    for form @ (_, f, a) in forms() {
        let named: Vec<usize> = (0..4).filter(|&i| (i != 2 || f) && (i != 3 || a)).collect();
        assert!(
            build(form, &pks(), AMOUNTS, &SEED).is_some(),
            "{form:?}: distinct keys"
        );
        for (n, &j) in named.iter().enumerate() {
            for &i in &named[..n] {
                let mut pk = pks();
                pk[j] = pk[i].clone();
                assert!(
                    build(form, &pk, AMOUNTS, &SEED).is_none(),
                    "{form:?}: keys {i} and {j}"
                );
                pairs.insert((i, j));
            }
        }
    }
    assert_eq!(pairs.len(), 6, "every pair of the four keys");
}

/// The copies of a shared group stand at three windows: no two show a difference
#[test]
fn auditor_windows() {
    let c = build((false, true, true), &pks(), AMOUNTS, &SEED).expect("the shared group");
    for (i, j) in [(0, 1), (1, 2), (0, 2)] {
        assert_eq!(
            differences(&c.v_a[i], &c.v_a[j]),
            [None; 16],
            "copies {i} and {j}"
        );
    }
}

/// Why each of the four keys carries a verified `R_REG` proof (PPX-0012): in the shared group a fee payee key made from the
/// auditor's or the payee's public key, no secret known, passes the comparison of bytes and publishes every digit of
/// `F - T`, or of `F - N`; the original key's proof does not verify for it
#[test]
fn pool_tax_related_key_leaks() {
    let (pk, k) = (pks(), keys());
    // the auditor's window needs its copies; at a set of two audited legs a group the fee leg is alone there
    let mut cases = vec![(
        "the payee's key plus delta",
        near(&pk[0]),
        0,
        (false, true, false),
    )];
    if S_AUD >= 3 {
        cases.push((
            "the auditor's key turned by a window",
            turned(&pk[3]),
            3,
            (false, true, true),
        ));
    }
    for (name, bad, owner, form) in cases {
        // v_N beside v_F, or the auditor's copy of the tax beside it
        let other = |c: &EncMulti| if owner == 0 { c.v[0] } else { c.v_a[1] };
        let c = build(form, &pk, AMOUNTS, &SEED).expect("the control");
        assert_eq!(
            differences(&c.v[2], &other(&c)),
            [None; 16],
            "{name}: an independent key"
        );
        let mut ks = pks();
        ks[2] = bad;
        let c =
            build(form, &ks, AMOUNTS, &SEED).unwrap_or_else(|| panic!("{name}: the bytes differ"));
        let known = AMOUNTS[if owner == 0 { 0 } else { 1 }];
        assert_eq!(
            differences(&c.v[2], &other(&c)),
            want(AMOUNTS[2], known),
            "{name}"
        );
        let st = |p: &Pk| reg_statement(&PQZL_ID, &p[..]);
        let proof = pqz_ffi::prove(3, &st(&pk[owner]), &wit_key(&k[owner]), &[9; 32])
            .expect("the owner's R_REG");
        assert_eq!(
            pqzl::verify_fast(3, &st(&pk[owner]), &proof),
            Ok(true),
            "{name}: control"
        );
        assert_eq!(
            pqzl::verify_fast(3, &st(&ks[2]), &proof),
            Ok(false),
            "{name}"
        );
    }
}
