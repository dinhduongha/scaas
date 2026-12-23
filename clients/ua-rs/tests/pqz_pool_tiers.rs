// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 2 (ua-rs spec PQP-0126's tier table, the handle side; PQP-0090's three branches and its `msig` rule;
//! PQP-0112 "inside the key worker"): the spend, full and incoming handles of one UA in the wallet's arena, against
//! `smartcontracts/vectors/pqz-pool/<set>/seeds.json` at the three pool sets. The addresses are public (every build);
//! every other read of a handle's line or slot is test-only (feature `vectors`). The calls a view handle lacks are the
//! `compile_fail` doc tests on `PqzPoolSpend` (`cargo test --doc`). UNAUDITED.
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use scaas_ua::wallet::{Error, Unlock, Wallet};
use serde_json::Value;

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn elem(v: &Value) -> [u64; 8] {
    let w: Vec<u64> = v.as_array().unwrap().iter().map(num).collect();
    w.try_into().unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
/// An address call of one handle.
type AddressOf<'a> = &'a dyn Fn() -> scaas_ua::wallet::Result<[u64; 8]>;

fn wallet(id: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}
fn rows(set: PoolSet) -> Value {
    let v = load(&format!("pqz-pool/{}/seeds.json", set.name()));
    assert_eq!(v["mnemonic"], "pq_kat");
    v
}
fn matrix(name: &Value) -> PoolMatrix {
    if name == "mds" {
        PoolMatrix::Mds
    } else {
        PoolMatrix::P2
    }
}

/// Each address row of one UA (`a_0` and every `a_k` per version, per hash instance) through `address`; the count.
fn addresses(
    set: PoolSet,
    u: &Value,
    mut address: impl FnMut(PoolSet, PoolMatrix, u64, u32) -> scaas_ua::wallet::Result<[u64; 8]>,
    only: Option<u64>,
) -> usize {
    let ad = &u["addresses"];
    let mut n = 0;
    for inst in ad["instances"].as_array().unwrap() {
        let m = matrix(&inst["matrix"]);
        if only.is_none() {
            assert_eq!(
                address(set, m, 0, 0).unwrap(),
                elem(&inst["a0"]),
                "{} a0",
                set.name()
            );
            n += 1;
        }
        for (ver, va) in ad["versions"]
            .as_array()
            .unwrap()
            .iter()
            .zip(inst["a"].as_array().unwrap())
        {
            let v = num(&ver["version"]);
            if only.is_some_and(|o| o != v) {
                continue;
            }
            for (i, a) in va["a"].as_array().unwrap().iter().enumerate() {
                let got = address(set, m, v, i as u32 + 1).unwrap();
                assert_eq!(got, elem(a), "{} v{v} a_{}", set.name(), i + 1);
                n += 1;
            }
        }
    }
    n
}

/// Every tier gives the UA's public addresses at every hash instance of the three pool sets, in every build: the spend
/// handle from `poolSeed`, the full handle from `fvkSeed` and its `ak`, the incoming handles from their branch and `o`
/// (a per-version handle: its own version's `a_k` only, `a_0` and another version's refused).
#[test]
fn every_tier_gives_the_addresses() {
    let w = wallet("pq_kat");
    let mut n = 0;
    for set in PoolSet::ALL {
        for u in rows(set)["ua"].as_array().unwrap() {
            let ua = arr(&u["ua"]);
            let s = w.pqz_pool_spend(ua).unwrap();
            let f = s.full_view().unwrap();
            let i = s.incoming_view(None).unwrap();
            n += addresses(set, u, |a, b, c, d| s.address(a, b, c, d), None);
            n += addresses(set, u, |a, b, c, d| f.address(a, b, c, d), None);
            n += addresses(set, u, |a, b, c, d| i.address(a, b, c, d), None);
            let vs = u["addresses"]["versions"].as_array().unwrap();
            let (v0, v1) = (num(&vs[0]["version"]), num(&vs[1]["version"]));
            let iv = s.incoming_view(Some(v0)).unwrap();
            assert_eq!(iv.version(), Some(v0));
            n += addresses(set, u, |a, b, c, d| iv.address(a, b, c, d), Some(v0));
            assert_eq!(
                iv.address(set, PoolMatrix::Mds, v0, 0).err(),
                Some(Error::Argument)
            );
            assert_eq!(
                iv.address(set, PoolMatrix::Mds, v1, 1).err(),
                Some(Error::Argument)
            );
        }
    }
    // per set: 2 UAs x 2 instances x (3 tiers x (a_0 + 2 versions x 2 a_k) + one version's 2 a_k)
    assert_eq!(n, 3 * 2 * 2 * (3 * 5 + 2));
}

/// `lock()` revokes every pool handle (`KeyRevoked`), and an unlock does not revive one; a new spend handle after it gives
/// the same address (the positive control first).
#[test]
fn locked_wallet_revokes_pool_handles() {
    let set = PoolSet::N2304Kmax4096;
    let v = rows(set);
    let u = &v["ua"][0];
    let a0 = elem(&u["addresses"]["instances"][0]["a0"]);
    let w = wallet("pq_kat");
    let vault = w.seal_vault("pqz-pool tiers", None).unwrap();
    let s = w.pqz_pool_spend(arr(&u["ua"])).unwrap();
    let f = s.full_view().unwrap();
    let i = s.incoming_view(None).unwrap();
    let all: [(&str, AddressOf); 3] = [
        ("spend", &|| s.address(set, PoolMatrix::Mds, 0, 0)),
        ("full", &|| f.address(set, PoolMatrix::Mds, 0, 0)),
        ("incoming", &|| i.address(set, PoolMatrix::Mds, 0, 0)),
    ];
    for (name, h) in all {
        assert_eq!(h().unwrap(), a0, "positive control: {name}");
    }
    w.lock();
    for (name, h) in all {
        assert_eq!(
            h().err(),
            Some(Error::KeyRevoked),
            "locked_wallet_revokes_pool_handles: {name} after lock"
        );
    }
    assert_eq!(
        w.pqz_pool_spend(arr(&u["ua"])).err(),
        Some(Error::WalletLocked)
    );
    w.unlock(&vault, Unlock::VaultPassphrase("pqz-pool tiers"), "")
        .unwrap();
    for (name, h) in all {
        assert_eq!(
            h().err(),
            Some(Error::KeyRevoked),
            "locked_wallet_revokes_pool_handles: {name} after unlock"
        );
    }
    assert_eq!(s.full_view().err(), Some(Error::KeyRevoked));
    let s2 = w.pqz_pool_spend(arr(&u["ua"])).unwrap();
    assert_eq!(s2.address(set, PoolMatrix::Mds, 0, 0).unwrap(), a0);
    assert_eq!(s2.ua(), arr(&u["ua"]));
}

#[cfg(feature = "vectors")]
mod v {
    use super::*;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_seed, Branch, Line, MemoId, Out, PqzPoolFull, PqzPoolIncoming,
        PqzPoolSpend, Spent, StepBKeys,
    };

    fn bip39(w: &Wallet) -> [u8; 64] {
        *w.vectors_seed().unwrap()
    }
    fn spent(x: &Value) -> Spent {
        Spent {
            chain_uid: arr(&x["chainUid"]),
            token: arr(&x["token"]),
            nf: elem(&x["nf"]),
            salt: arr(&x["salt"]),
        }
    }
    /// The table line a row names (Task 1's reader, `tests/pqz_pool_seeds.rs`).
    fn line_of(r: &Value, ua: &[u8; 32]) -> Line {
        let x = &r["inputs"];
        let version = || num(&x["version"]);
        match r["line"].as_str().unwrap() {
            "ask" => Line::Ask,
            "fvkSeed" => Line::FvkSeed,
            "ivkSeed" => Line::IvkSeed,
            "nk" => Line::Nk,
            "ivkSeedV" => Line::IvkSeedV { version: version() },
            "d0" => Line::D0,
            "dk" => Line::Dk {
                version: version(),
                k: num(&x["k"]) as u32,
            },
            "rho" => Line::Rho {
                chain_uid: arr(&x["chainUid"]),
                token: arr(&x["token"]),
                salt: arr(&x["salt"]),
            },
            "rhoChange" => Line::RhoChange(spent(x)),
            "rhoW" => Line::RhoW(spent(x)),
            "rhoL" => Line::RhoL(spent(x)),
            "seedOut" => Line::SeedOut {
                ragequit: x["label"] == "SCAAS-PQZ-POOL-RQ-OUT-V1",
                spent: spent(x),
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
            },
            "linkSeed" => Line::LinkSeed {
                spent: spent(x),
                pk_a_hash: arr(&x["pkAHash"]),
            },
            "wMemoPad" => Line::WMemoPad(spent(x)),
            "boxKey" => Line::BoxKey {
                branch: match x["branch"].as_str().unwrap() {
                    "poolSeed" => Branch::Pool,
                    "fvkSeed" => Branch::Fvk,
                    "ivkSeed" => Branch::Ivk,
                    _ => Branch::IvkV(num(&x["version"])),
                },
                ua: *ua,
            },
            "creatorMemoKey" => Line::CreatorMemoKey {
                chain_uid: arr(&x["chainUid"]),
                token: arr(&x["token"]),
                id: if x.get("nf").is_some() {
                    MemoId::Passed {
                        nf: elem(&x["nf"]),
                        salt: arr(&x["salt"]),
                    }
                } else {
                    MemoId::Deposit(arr(&x["salt"]))
                },
            },
            l => panic!("no line {l}"),
        }
    }
    fn out_of(r: &Value) -> Out {
        match &r["out"] {
            Value::Array(_) => Out::W(elem(&r["out"])),
            v => Out::Bytes(bytes(v)),
        }
    }
    /// A row's bytes as a slot would hold them: an element as 8 × `u64be`.
    fn enc(o: &Out) -> Vec<u8> {
        match o {
            Out::W(w) => w.iter().flat_map(|x| x.to_be_bytes()).collect(),
            Out::Bytes(b) => b.clone(),
        }
    }
    /// Whether a row is of the tier `held` or below: its branch at or under `held` (the tier's own root, a line of the
    /// branch above, counts as its own).
    fn at_or_below(held: Branch, line: &Line) -> bool {
        let own_root = matches!(
            (held, line),
            (Branch::Fvk, Line::FvkSeed) | (Branch::Ivk, Line::IvkSeed)
        ) || matches!((held, line), (Branch::IvkV(h), Line::IvkSeedV { version }) if h == *version);
        own_root
            || match (held, line.branch()) {
                (Branch::Pool, _) => true,
                (Branch::Fvk, b) => b != Branch::Pool,
                (Branch::Ivk, b) => matches!(b, Branch::Ivk | Branch::IvkV(_)),
                (Branch::IvkV(h), b) => b == Branch::IvkV(h),
            }
    }

    /// One tier's check over every row of the three pool sets: each row at or below the tier derived through the handle
    /// and equal to the row (the positive control), each row above it refused (`Argument`) and absent from the slot.
    fn tier_rows(
        name: &str,
        held: Branch,
        derive: impl Fn(PoolSet, &Line) -> scaas_ua::wallet::Result<Out>,
        slot: &[u8],
        rows_of: &Value,
    ) -> (usize, usize) {
        let (mut own, mut above) = (0, 0);
        for set in PoolSet::ALL {
            let v = rows(set);
            let u = v["ua"]
                .as_array()
                .unwrap()
                .iter()
                .find(|u| u["ua"] == rows_of["ua"])
                .unwrap();
            let ua = arr(&u["ua"]);
            let pool_seed = bytes(&u["poolSeed"]);
            assert!(
                !slot.windows(32).any(|w| w == &pool_seed[..]),
                "{name}: the slot holds poolSeed"
            );
            for r in u["lines"].as_array().unwrap() {
                let line = line_of(r, &ua);
                let want = out_of(r);
                if at_or_below(held, &line) {
                    assert_eq!(derive(set, &line).unwrap(), want, "{name}: {}", r["line"]);
                    own += 1;
                } else {
                    assert_eq!(
                        derive(set, &line).err(),
                        Some(Error::Argument),
                        "{name}: derives {}",
                        r["line"]
                    );
                    let e = enc(&want);
                    assert!(
                        !slot.windows(e.len()).any(|w| w == &e[..]),
                        "{name}: the slot holds {}",
                        r["line"]
                    );
                    above += 1;
                }
            }
        }
        (own, above)
    }

    /// The spend handle derives every one of Task 1's rows at the three pool sets from `poolSeed` in its arena slot
    /// (`vectors` read), and its slot starts with `poolSeed`.
    #[test]
    fn spend_handle_derives_every_row() {
        let w = wallet("pq_kat");
        let mut n = 0;
        for u in rows(PoolSet::N2304Kmax4096)["ua"].as_array().unwrap() {
            let s = w.pqz_pool_spend(arr(&u["ua"])).unwrap();
            // the slot starts with poolSeed; its family-2 KEM root follows (Task 4, tests/pqz_pool_payment_kem.rs)
            assert_eq!(s.vectors_slot().unwrap()[..32], bytes(&u["poolSeed"])[..]);
            let (own, above) = tier_rows(
                "spend_handle_derives_every_row",
                Branch::Pool,
                |set, l| s.vectors_derive(set, l),
                &[],
                u,
            );
            assert_eq!(above, 0);
            n += own;
        }
        // 3 sets x 2 UAs x 24 lines (key-refresh Task 2: three step-B seed_out rows)
        assert_eq!(n, 3 * 2 * 24);
    }

    /// The full handle's slot (`fvkSeed` and `ak` per hash instance) holds no row of the spend branch, and the handle
    /// derives none (`Argument`); every row of its own tier and below it derives (the positive control).
    #[test]
    fn full_handle_has_no_spend_branch() {
        let w = wallet("pq_kat");
        for u in rows(PoolSet::N2304Kmax4096)["ua"].as_array().unwrap() {
            let s = w.pqz_pool_spend(arr(&u["ua"])).unwrap();
            let f = s.full_view().unwrap();
            let slot = f.vectors_slot().unwrap();
            let (own, above) = tier_rows(
                "full_handle_has_no_spend_branch",
                Branch::Fvk,
                |set, l| f.vectors_derive(set, l),
                &slot,
                u,
            );
            assert_eq!(slot.len(), 32 + 6 * 64 + 32);
            let fvk = s
                .vectors_derive(PoolSet::N2304Kmax4096, &Line::FvkSeed)
                .unwrap();
            assert_eq!(enc(&fvk), slot[..32], "the slot starts with fvkSeed");
            // per set: ask, rhoW, rhoL, linkSeed, the poolSeed box key above; the 19 others its own or below
            assert_eq!((own, above), (3 * 19, 3 * 5));
        }
    }

    /// The incoming handles' slots (shared: `ivkSeed`; one version: `ivkSeed_v`; each with `o` per hash instance) hold no
    /// row of the full or spend branch, and the handles derive none (`Argument`); every row of their own tier derives.
    #[test]
    fn incoming_handle_has_no_full_branch() {
        let w = wallet("pq_kat");
        for u in rows(PoolSet::N2304Kmax4096)["ua"].as_array().unwrap() {
            let s = w.pqz_pool_spend(arr(&u["ua"])).unwrap();
            let v0 = num(&u["addresses"]["versions"][0]["version"]);
            let shared = s.incoming_view(None).unwrap();
            let one = s.incoming_view(Some(v0)).unwrap();
            for (name, h, held, own_rows, kem) in [
                // shared: ivkSeed, ivkSeedV, d0, d_k, the ivkSeed and ivkSeed_v box keys; one version (v0, the rows'
                // version): ivkSeed_v, d_k, its box key; then the KEM root (32) or the version's KEM seed (96), Task 4
                ("shared", &shared, Branch::Ivk, 6, 32),
                ("one version", &one, Branch::IvkV(v0), 3, 96),
            ] {
                let slot = h.vectors_slot().unwrap();
                let (own, above) = tier_rows(
                    &format!("incoming_handle_has_no_full_branch: {name}"),
                    held,
                    |set, l| h.vectors_derive(set, l),
                    &slot,
                    u,
                );
                assert_eq!(slot.len(), 32 + 6 * 64 + kem, "{name}");
                assert_eq!(own + above, 3 * 24, "{name}");
                assert_eq!(own, 3 * own_rows, "{name}");
            }
        }
    }

    /// `poolSeed` is its own branch: not the secret of any UA key, nor the PQZ, payment KEM or Zether key of the same
    /// account and UA. The PQZ and Zether handles have no secret read under `vectors`: their public key from `poolSeed`
    /// taken as their secret (for Zether `poolSeed mod r`, always a key) differs from theirs.
    #[test]
    fn poolseed_differs_from_every_other_key_of_the_seed() {
        use scaas_ua::facade::pqz::PqzKey;
        use scaas_ua::facade::zether::ZetherKey;
        let w = wallet("pq_kat");
        let ua = w.ua_key(0x0130, 0, 0).unwrap().ua().unwrap();
        let ps = w.pqz_pool_spend(ua).unwrap().vectors_slot().unwrap()[..32].to_vec();
        assert_eq!(
            ps,
            vectors_pqz_pool_seed(&bip39(&w), &ua).unwrap(),
            "positive control"
        );
        let differs = |what: &str, secret: &[u8]| {
            assert!(
                !secret.windows(32).any(|x| x == &ps[..]),
                "poolseed_differs_from_every_other_key_of_the_seed: {what}"
            )
        };
        for kind in [0x0101, 0x0102, 0x0103, 0x0108, 0x0130, 0x0132] {
            let k = w.ua_key(kind, 0, 0).unwrap();
            k.vectors_with_secret(|s| differs(&format!("UA kind {kind:#06x}"), s))
                .unwrap();
        }
        for family in [1, 2] {
            differs(
                "payment KEM root",
                &w.vectors_payment_kem_root(ua, family).unwrap(),
            );
            let k = w.payment_kem_key(ua, family, 0).unwrap();
            differs("payment KEM seed", &k.vectors_seed().unwrap());
        }
        let p32: [u8; 32] = ps[..].try_into().unwrap();
        let pqz = w.pqz_key(0, 0).unwrap();
        assert_ne!(
            PqzKey::vectors_from_seed32(&p32).unwrap().pk(),
            pqz.pk(),
            "poolseed_differs_from_every_other_key_of_the_seed: PQZ"
        );
        // positive control of the reduction: r + 1 reduces to 1
        let mut r1 = BLS_R;
        r1[31] += 1;
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(mod_r(r1), one, "positive control: mod r");
        // the Zether secret x is a canonical scalar: poolSeed = x would give poolSeed mod r = x, so one Y
        let pz = ZetherKey::vectors_from_secret(&mod_r(p32)).expect("poolSeed mod r builds a key");
        for key_use in [7, 8] {
            let z = w.zether_key(60, 0, key_use).unwrap();
            assert_ne!(
                pz.y(),
                z.y(),
                "poolseed_differs_from_every_other_key_of_the_seed: Zether"
            );
        }
    }

    /// The order r of BLS12-381's scalar field, big-endian (`zether-prover`'s scalar encoding).
    const BLS_R: [u8; 32] = [
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
        0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x01,
    ];

    /// `b mod r` (big-endian), so every 32-byte value builds a Zether key.
    fn mod_r(mut b: [u8; 32]) -> [u8; 32] {
        while b >= BLS_R {
            let mut borrow = 0i16;
            for i in (0..32).rev() {
                let d = b[i] as i16 - BLS_R[i] as i16 - borrow;
                borrow = (d < 0) as i16;
                b[i] = d.rem_euclid(256) as u8;
            }
        }
        b
    }

    /// An `msig` UA's `poolSeed` is the building member's wallet seed keyed by the `msig`'s `ua`: two member seeds, one
    /// `ua`, two different `poolSeed`s, each its member's PQP-0090 derivation.
    #[test]
    fn msig_ua_keyed_by_member_seed() {
        let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
        let ua_a = a.ua_key(0x0130, 0, 0).unwrap().ua().unwrap();
        let ua_b = b.ua_key(0x0130, 0, 0).unwrap().ua().unwrap();
        // the msig's UA: one value both members key by (PQP-0090 takes it as bytes; its derivation is not this rule's)
        let msig: [u8; 32] = scaas_ua::keccak256(&[&ua_a[..], &ua_b[..]].concat());
        let pa = a.pqz_pool_spend(msig).unwrap().vectors_slot().unwrap()[..32].to_vec();
        let pb = b.pqz_pool_spend(msig).unwrap().vectors_slot().unwrap()[..32].to_vec();
        assert_eq!(pa, vectors_pqz_pool_seed(&bip39(&a), &msig).unwrap());
        assert_eq!(pb, vectors_pqz_pool_seed(&bip39(&b), &msig).unwrap());
        assert_ne!(
            pa, pb,
            "msig_ua_keyed_by_member_seed: one poolSeed for two members"
        );
        assert_ne!(
            pa,
            a.pqz_pool_spend(ua_a).unwrap().vectors_slot().unwrap()[..32].to_vec(),
            "msig_ua_keyed_by_member_seed: the msig's ua not in the info"
        );
    }

    /// The spend type alone has the calls a view handle lacks (the `compile_fail` doc tests); proving and
    /// `poolRecover` are stubs until their tasks (12, 17) and refuse (`KindUnavailable`); the signing call is `pqz_pool_typed`'s.
    #[test]
    fn spend_only_calls_refuse_until_built() {
        let w = wallet("pq_kat");
        let s: PqzPoolSpend = w.pqz_pool_spend([7; 32]).unwrap();
        let f: PqzPoolFull = s.full_view().unwrap();
        let _: PqzPoolIncoming = s.incoming_view(None).unwrap();
        assert_eq!(s.prove().err(), Some(Error::KindUnavailable));
        assert_eq!(s.pool_recover().err(), Some(Error::KindUnavailable));
        assert_eq!(f.pool_recover().err(), Some(Error::KindUnavailable));
    }
}
