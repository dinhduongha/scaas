// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 8 (ZAP-0053): the seed derivations in the key worker and the spend handle, against
//! `smartcontracts/vectors/zether-pool/derivations.json` (clientkeys `scripts/zether-pool-derive-vectors.mjs`). The
//! addresses are public and read in every cell; the secrets only through feature `vectors`. That a release build has no
//! accessor of a secret is the `compile_fail` doc tests on `ZetherPoolSpend` (`cargo test --doc`). UNAUDITED.
use scaas_ua::wallet::{Error, Unlock, Wallet};
use serde_json::Value;

fn vec_dir(f: &str) -> String {
    format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    )
}
#[cfg(not(target_arch = "wasm32"))]
fn load(f: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(vec_dir(f)).unwrap()).unwrap()
}
/// In wasm32 (Task 24's Node run, tests/fndsa/wasm): the file compiled into the harness.
#[cfg(target_arch = "wasm32")]
fn load(f: &str) -> Value {
    serde_json::from_str(crate::vector(f)).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().unwrap()
}
fn b20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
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
fn rows() -> Value {
    load("zether-pool/derivations.json")
}
fn spend(w: &Wallet, r: &Value) -> scaas_ua::wallet::ZetherPoolSpend {
    w.zether_pool_spend(b32(&r["ua"]), b32(&r["chainUid"]), b20(&r["token"]))
        .unwrap()
}

/// `seeds`: `a_0` and every `a_k` of both versions, from the product call.
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn address_rows() {
    let v = rows();
    let mut n = 0;
    for r in v["seeds"].as_array().unwrap() {
        let w = wallet(r["id"].as_str().unwrap());
        let h = spend(&w, r);
        assert_eq!(h.address(0, 0).unwrap(), b32(&r["a0"]), "{} a0", r["id"]);
        for ver in r["versions"].as_array().unwrap() {
            for a in ver["addresses"].as_array().unwrap() {
                let (vv, k) = (num(&ver["version"]), num(&a["k"]) as u32);
                assert_eq!(
                    h.address(vv, k).unwrap(),
                    b32(&a["a"]),
                    "{} v{vv} k{k}",
                    r["id"]
                );
                n += 1;
            }
        }
    }
    assert_eq!(n, 8);
}

/// Every derivation row: `fs` (the re-draw by an injected first zero), `seeds`' branches and chain, `rho`, `change`,
/// `creatorMemoKey`.
#[cfg(feature = "vectors")]
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn derivation_rows() {
    use scaas_ua::wallet::vectors_pool_fs;
    let v = rows();
    let fs = v["fs"].as_array().unwrap();
    assert_eq!(fs.len(), 2);
    for r in fs {
        let first_zero = r["injectedFirstZero"].as_bool().unwrap_or(false);
        let out = vectors_pool_fs(&bytes(&r["s"]), &bytes(&r["info"]), first_zero).unwrap();
        assert_eq!(out, b32(&r["out"]), "{}", r["name"]);
    }
    assert_ne!(
        b32(&fs[0]["out"]),
        b32(&fs[1]["out"]),
        "the re-draw moves the output"
    );

    let seeds = v["seeds"].as_array().unwrap();
    assert_eq!(seeds.len(), 2);
    for r in seeds {
        let w = wallet(r["id"].as_str().unwrap());
        assert_eq!(&w.vectors_seed().unwrap()[..], &bytes(&r["bip39Seed"])[..]);
        let h = spend(&w, r);
        let c = h.vectors_chain().unwrap();
        for (got, k) in [
            (c.pool_seed, "poolSeed"),
            (c.fvk_seed, "fvkSeed"),
            (c.ivk_seed, "ivkSeed"),
            (c.ask, "ask"),
            (c.nk, "nk"),
            (c.ak, "ak"),
            (c.o, "o"),
            (c.d0, "d0"),
        ] {
            assert_eq!(got, b32(&r[k]), "{} {k}", r["id"]);
        }
        for ver in r["versions"].as_array().unwrap() {
            let vv = num(&ver["version"]);
            assert_eq!(h.vectors_ivk_seed_v(vv).unwrap(), b32(&ver["ivkSeedV"]));
            for a in ver["addresses"].as_array().unwrap() {
                let k = num(&a["k"]) as u32;
                assert_eq!(h.vectors_diversifier(vv, k).unwrap(), b32(&a["d"]));
            }
        }
    }

    // `rho`, `change` and `creatorMemoKey` are the first seed's
    let w = wallet("pq_kat");
    let h = spend(&w, &seeds[0]);
    let rho = v["rho"].as_array().unwrap();
    assert_eq!(rho.len(), 3);
    for r in rho {
        let salt: [u8; 16] = bytes(&r["salt"]).try_into().unwrap();
        let got = h
            .vectors_rho(
                num(&r["source"]) as u8,
                num(&r["nonce"]),
                &salt,
                &b32(&r["owner"]),
            )
            .unwrap();
        assert_eq!(got, b32(&r["rho"]), "rho {}", r["name"]);
    }
    let ch = &v["change"];
    let nf = b32(&ch["nf"]);
    assert_eq!(
        h.vectors_rho_change(&nf, None).unwrap(),
        b32(&ch["lineage"])
    );
    for f in ch["free"].as_array().unwrap() {
        let o2 = b32(&f["owner2"]);
        assert_eq!(
            h.vectors_rho_change(&nf, Some(&o2)).unwrap(),
            b32(&f["rho"])
        );
    }
    let m = &v["creatorMemoKey"];
    assert_eq!(
        h.vectors_creator_memo_key(&b32(&m["leaf"])).unwrap(),
        b32(&m["key"])
    );
}

/// A word `>= r` named as an owner, a nullifier or a leaf is `Argument`; `r − 1` is the accept twin.
#[cfg(feature = "vectors")]
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn derivation_words_are_canonical() {
    let v = rows();
    let w = wallet("pq_kat");
    let h = spend(&w, &v["seeds"][0]);
    let mut r: [u8; 32] =
        hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(
        h.vectors_rho(1, 0, &[0; 16], &r).err(),
        Some(Error::Argument)
    );
    assert_eq!(h.vectors_rho_change(&r, None).err(), Some(Error::Argument));
    assert_eq!(h.vectors_creator_memo_key(&r).err(), Some(Error::Argument));
    r[31] = 0; // r − 1
    assert!(h.vectors_rho(1, 0, &[0; 16], &r).is_ok());
    assert!(h.vectors_rho_change(&r, Some(&r)).is_ok());
    assert!(h.vectors_creator_memo_key(&r).is_ok());
}

/// Two builds of one deposit draw two salts, so two `ρ`s; each `ρ` is the derivation's for its salt.
#[cfg(feature = "vectors")]
#[test]
fn rho_salt_fresh_per_build() {
    let v = rows();
    let w = wallet("pq_kat");
    let s = &v["seeds"][0];
    let h = spend(&w, s);
    let a0 = b32(&s["a0"]);
    let (s1, r1) = h.vectors_fresh_rho(1, 5, &a0).unwrap();
    let (s2, r2) = h.vectors_fresh_rho(1, 5, &a0).unwrap();
    assert_ne!(s1, s2, "a rebuild draws a fresh salt");
    assert_ne!(r1, r2);
    assert_eq!(h.vectors_rho(1, 5, &s1, &a0).unwrap(), r1);
    assert_eq!(h.vectors_rho(1, 5, &s2, &a0).unwrap(), r2);
}

/// `lock()` revokes the spend handle, and unlocking again does not revive it; a new handle after the unlock gives the
/// same address.
#[test]
fn handle_revoked_on_lock() {
    let v = rows();
    let s = &v["seeds"][0];
    let w = wallet("pq_kat");
    let vault = w.seal_vault("zether-pool derive", None).unwrap();
    let h = spend(&w, s);
    let a0 = h.address(0, 0).unwrap();
    assert_eq!(a0, b32(&s["a0"]), "positive control");
    w.lock();
    assert_eq!(h.address(0, 0).err(), Some(Error::KeyRevoked));
    assert_eq!(
        w.zether_pool_spend(b32(&s["ua"]), b32(&s["chainUid"]), b20(&s["token"]))
            .err(),
        Some(Error::WalletLocked)
    );
    w.unlock(&vault, Unlock::VaultPassphrase("zether-pool derive"), "")
        .unwrap();
    assert_eq!(
        h.address(0, 0).err(),
        Some(Error::KeyRevoked),
        "unlock does not revive the handle"
    );
    assert_eq!(spend(&w, s).address(0, 0).unwrap(), a0);
    // the public part stays readable
    assert_eq!(h.ua(), b32(&s["ua"]));
}

/// The handle is keyed by `(ua, chainUid, token)`: another of any one gives another `a_0`; `ua` keys `poolSeed`.
#[test]
fn handle_keyed_by_ua_chain_token() {
    let v = rows();
    let s = &v["seeds"][0];
    let f = &v["fixture"];
    let w = wallet("pq_kat");
    let a0 = spend(&w, s).address(0, 0).unwrap();
    let (ua, cu, t) = (b32(&s["ua"]), b32(&s["chainUid"]), b20(&s["token"]));
    let other_ua = b32(&v["seeds"][1]["ua"]);
    for (u, c, k) in [
        (other_ua, cu, t),
        (ua, b32(&f["chainUid2"]), t),
        (ua, cu, b20(&f["token2"])),
    ] {
        assert_ne!(
            w.zether_pool_spend(u, c, k).unwrap().address(0, 0).unwrap(),
            a0
        );
    }
}

/// A `vectors` build makes no spend handle before `vectors_unlock` (`Argument`), as `zether_key`: the handle's
/// constructors are a release build's or an unlocked test's only. Its own process: the unlock is process-wide.
#[cfg(feature = "vectors")]
#[test]
fn spend_refused_before_unlock() {
    if std::env::var("ZPL3_LOCKED_CHILD").is_err() {
        let me = std::env::current_exe().unwrap();
        let st = std::process::Command::new(me)
            .args(["--exact", "spend_refused_before_unlock", "--test-threads=1"])
            .env("ZPL3_LOCKED_CHILD", "1")
            .status()
            .unwrap();
        assert!(st.success());
        return;
    }
    let k = load("ua/keys.json");
    let m = &k["mnemonics"][0];
    let w = Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        w.zether_pool_spend([1; 32], [2; 32], [3; 20]).err(),
        Some(scaas_ua::wallet::Error::Argument)
    );
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    assert!(
        w.zether_pool_spend([1; 32], [2; 32], [3; 20]).is_ok(),
        "control"
    );
}
