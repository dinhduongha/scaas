// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ua-rs-sign T15: the PQZ facade (spec §10.2, §8.2, §8.4; feature `pqz`). The PQZ key is the UA PQ rule with
//! `utf8("scaas.ua.pqz-mlwe.v1")` (CTR-PQZ-0013); `seed32` lives in the wallet's arena, so `lock()` revokes the handle; command
//! JSON is read through the bounded reader (4 MiB, depth 8) and an allow-list of fields per command, so no key field reaches
//! pqz-core; every proof made here verifies through pqz-ffi's precompile, and two proofs of one statement differ (`rnd32` from
//! the OS RNG); a `proofSystemId` or deployed set of another build is `PqzSetMismatch`. Under feature `vectors` the vector
//! files of this build's set (`smartcontracts/vectors/pqz/<set>/`) are rebuilt through the facade at the generator's keys and
//! randomness: the same statements, memos and proofs, PQZL and PQZH, so pqz-core's transcripts are the facade's. UNAUDITED.
#![allow(non_snake_case)]
use pqz_ffi::stmt::{self as st, Disclose, Form, Stmt, Word, PQZH_ID, PQZL_ID};
use scaas_ua::facade::pqz::{
    check_set, pqz_set, AllowSecretExport, PqzCmd, PqzKey, PqzSet, COMMANDS,
};
use scaas_ua::facade::pqz_pack;
use scaas_ua::wallet::{aead_open, hkdf_sha256, Alg, Error, Wallet};
use serde_json::{json, Value};
mod pqz_chain;

/// Feature `vectors` (Codex C1, T15c2): key handles only after the test-only marker; every test here unlocks first.
fn unlock() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
}

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn wallet() -> Wallet {
    Wallet::from_mnemonic(WORDS, "").unwrap()
}
fn call(k: &PqzKey, cmd: &str, v: &Value) -> Result<Value, Error> {
    k.call(cmd, v.to_string().as_bytes()).map(|s| {
        assert!(
            s.len() <= scaas_ua::facade::pqz::OUT_MAX,
            "{cmd}: {} B past OUT_MAX",
            s.len()
        );
        serde_json::from_str(&s).unwrap()
    })
}
fn verify(op: u8, stmt: &[u8], proof: &[u8]) -> bool {
    pqz_ffi::precompile(&st::input(op, stmt, proof)) == Ok(pqz_ffi::VALID)
}
fn merge(mut a: Value, b: Value) -> Value {
    for (k, v) in b.as_object().unwrap() {
        a[k] = v.clone();
    }
    a
}
/// `f` is refused with `Argument` before pqz-core's prover runs (feature `vectors`: the prover-call counter; without it the
/// refusal alone).
#[cfg(feature = "vectors")]
fn refused_before_the_prover<T: std::fmt::Debug>(what: &str, f: impl FnOnce() -> Result<T, Error>) {
    #[cfg(feature = "vectors")]
    let before = scaas_ua::facade::pqz::vectors_prover_calls();
    assert_eq!(f().err(), Some(Error::Argument), "{what}");
    #[cfg(feature = "vectors")]
    assert_eq!(
        scaas_ua::facade::pqz::vectors_prover_calls(),
        before,
        "{what}: refused before the prover"
    );
}
/// A debit header as a caller gives it (counter `ctr`, fee 7).
fn header(ctr: u64) -> Value {
    json!({"chainId": 22779, "token": hx(&[0x11; 20]), "registry": hx(&[0x22; 20]), "fromUA": hx(&[0xA1; 32]),
        "beneficiaryUA": hx(&[0xA3; 32]), "fee": 7, "sendCounter": ctr, "p": 5, "validUntilBlock": 1_000_000, "shieldIn": 0,
        "chainUid": hx(&[0xC1; 32]), "envelopeBinding": hx(&[0xE1; 32])})
}
/// `T` = Enc(`k`'s pk, `value`) through the facade's `enc`.
fn balance(k: &PqzKey, value: u64) -> Vec<u8> {
    let e = call(k, "enc", &json!({"pks": [hx(&k.pk())], "values": [value]})).unwrap();
    [h(&e["u"]), h(&e["vs"][0])].concat()
}
#[cfg(feature = "vectors")]
fn dec(k: &PqzKey, ct: &[u8], window: u64) -> Result<u64, Error> {
    call(k, "dec", &json!({"ct": hx(ct), "window": window})).map(|v| v["value"].as_u64().unwrap())
}
/// The §7.9 disclosure statement a token's `disclosureStatement` view gives.
fn disclosure(
    form: Form,
    id: &Word,
    kind: u64,
    amount: u64,
    pk: &[u8],
    u: &[u8],
    v: &[u8],
) -> Vec<u8> {
    let mut w = Disclose::words(form, id);
    w[2] = st::u64_word(22779);
    w[3] = [0xC1; 32];
    w[4] = {
        let mut a = [0u8; 32];
        a[12..].copy_from_slice(&[0x11; 20]);
        a
    };
    w[5] = {
        let mut a = [0u8; 32];
        a[12..].copy_from_slice(&[0x22; 20]);
        a
    };
    w[6] = [0xEE; 32];
    w[7] = st::u64_word(amount);
    w[8] = st::u64_word(kind);
    Stmt::Disclose(Disclose {
        form,
        words: w,
        pk,
        u,
        v,
    })
    .encode()
    .unwrap()
}
/// Another set's PQZL id (a live one, not this build's).
fn foreign_id() -> Word {
    let other = if st::SET == "n2048-kmax1024" {
        "9c2af7b34ebe5caa56fdfc4b1e520a53aa2d23bcea20e94119c8ab15b0f1e0e2"
    } else {
        "ef784a3afe1facd2ade10fd9ca7ee529eda93185cc8f42f6cc642711f5d7a68e"
    };
    hex::decode(other).unwrap().try_into().unwrap()
}

/// CTR-PQZ-0013 / spec §10.2: `seed32 = HKDF-SHA256(seed, "scaas.ua.pq.v1", utf8("scaas.ua.pqz-mlwe.v1") ‖ be32(account) ‖
/// be32(index))`, recomputed here with the tag spelled out; `pk = pqzl::keygen(seed32).pk`.
#[test]
fn pqz_key_is_the_ua_pq_rule() {
    unlock();
    let w = wallet();
    let seed = bip39::Mnemonic::parse(WORDS).unwrap().to_seed("");
    for (a, i) in [(0u32, 0u32), (0, 1), (1, 0), (7, 3)] {
        let mut want = [0u8; 32];
        let info = [
            &b"scaas.ua.pqz-mlwe.v1"[..],
            &a.to_be_bytes(),
            &i.to_be_bytes(),
        ]
        .concat();
        hkdf::Hkdf::<sha2::Sha256>::new(Some(b"scaas.ua.pq.v1"), &seed)
            .expand(&info, &mut want)
            .unwrap();
        let leaf = w.export_pqz_leaf_raw(a, i, AllowSecretExport).unwrap();
        assert_eq!(*leaf, want, "leaf {a}/{i}");
        let k = w.pqz_key(a, i).unwrap();
        assert_eq!(
            k.pk(),
            pqz_ffi::pqzl::keygen(&want).unwrap().pk.to_vec(),
            "pk {a}/{i}"
        );
        assert_eq!(
            (k.account(), k.index(), k.pk().len()),
            (a, i, pqz_set().pk_len)
        );
    }
    for (a, i) in [(1u32 << 31, 0u32), (0, 1 << 31)] {
        assert_eq!(w.pqz_key(a, i).err(), Some(Error::Argument), "{a}/{i}");
        assert_eq!(
            w.export_pqz_leaf_raw(a, i, AllowSecretExport).err(),
            Some(Error::Argument)
        );
    }
}

/// Group 3g C8 (T15o): `pqz_key_version(account, index, v)` is `pq_kat.json`'s `pqzSeeds` row (clientkeys `pqzKeySeed`): version
/// 0 is `pqz_key`'s (the `info` without a suffix), v ≥ 1 appends `be64(v)`; each version its own key and its own store slot.
#[test]
fn pqz_key_versions_are_the_pq_kat_rows() {
    unlock();
    let kat: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../smartcontracts/vectors/ua/pq_kat.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let w = Wallet::from_mnemonic(kat["mnemonic"].as_str().unwrap(), "").unwrap();
    let rows = kat["pqzSeeds"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| r["version"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );
    let mut pks = Vec::new();
    for r in rows {
        let (a, i, v) = (
            r["account"].as_u64().unwrap() as u32,
            r["index"].as_u64().unwrap() as u32,
            r["version"].as_u64().unwrap(),
        );
        let leaf = w
            .export_pqz_leaf_raw_version(a, i, v, AllowSecretExport)
            .unwrap();
        assert_eq!(hx(&*leaf), r["seed32"], "v{v}");
        let k = w.pqz_key_version(a, i, v).unwrap();
        assert_eq!(
            k.pk(),
            pqz_ffi::pqzl::keygen(&leaf).unwrap().pk.to_vec(),
            "v{v}"
        );
        pks.push(k.pk());
    }
    assert_eq!(
        pks[0],
        w.pqz_key(0, 0).unwrap().pk(),
        "version 0 is pqz_key's"
    );
    assert_eq!(
        *w.export_pqz_leaf_raw(0, 0, AllowSecretExport).unwrap(),
        *w.export_pqz_leaf_raw_version(0, 0, 0, AllowSecretExport)
            .unwrap()
    );
    assert!(
        pks[0] != pks[1] && pks[1] != pks[2] && pks[0] != pks[2],
        "one key per version"
    );
    assert_eq!(
        w.pqz_key_version(1 << 31, 0, 1).err(),
        Some(Error::Argument)
    );
}

/// `rnd32` comes from the OS RNG: the same statement and witness proved twice give two different proofs, each valid.
#[test]
fn two_proofs_differ() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let ua =
        scaas_ua::derive_ua(0x0131, &w.ua_key(0x0131, 0, 0).unwrap().key_data(), false).unwrap();
    let req = json!({"proofSystemId": hx(&PQZL_ID), "kind": 0x0131, "ua": hx(&ua)});
    let a = call(&k, "proveRegister", &req).unwrap();
    let b = call(&k, "proveRegister", &req).unwrap();
    assert_eq!(a["stmt"], b["stmt"]);
    assert_eq!(
        a["message"],
        hx(&scaas_ua::pqz_reg_message(0x0131, &ua, &k.pk(), None).unwrap())
    );
    assert_ne!(a["proof"], b["proof"], "rnd32 is not fixed");
    for p in [&a, &b] {
        assert!(verify(3, &h(&p["stmt"]), &h(&p["proof"])));
    }
}

/// One set per build: another set's `proofSystemId` on any proving command, another deployed set, or a statement of
/// another id is `PqzSetMismatch`; this build's ids and set pass (positive controls).
#[test]
fn set_mismatch_refused() {
    unlock();
    let s = pqz_set();
    assert_eq!(
        (s.name.as_str(), s.pk_len, s.pqzl_id),
        (st::SET, st::PK_BYTES, PQZL_ID)
    );
    assert_eq!(s.pqzh_id, pqz_ffi::PQZH.then_some(PQZH_ID));
    // P-T16-2: the exported `K_MAX` is the set's, the `kmax<N>` its name pins
    assert_eq!(
        format!("kmax{}", scaas_ua::facade::pqz::K_MAX),
        s.name.rsplit('-').next().unwrap()
    );
    assert_eq!(check_set(&s), Ok(()));
    assert_eq!(PqzSet::from_json(s.to_json().as_bytes()).unwrap(), s);
    for other in [
        PqzSet {
            name: "n2560-kmax16384".into(),
            ..s.clone()
        },
        PqzSet {
            pk_len: s.pk_len + 2048,
            ..s.clone()
        },
        PqzSet {
            pqzl_id: foreign_id(),
            ..s.clone()
        },
        PqzSet {
            pqzh_id: Some(foreign_id()),
            ..s.clone()
        },
    ] {
        assert_eq!(check_set(&other), Err(Error::PqzSetMismatch), "{other:?}");
        assert_eq!(
            check_set(&PqzSet::from_json(other.to_json().as_bytes()).unwrap()),
            Err(Error::PqzSetMismatch)
        );
    }
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    #[cfg_attr(not(feature = "vectors"), allow(unused_mut))]
    let mut cmds = vec![
        ("proveRegister", json!({"kind": 0x0131, "ua": hx(&[1; 32])})),
        ("proveKeyRecord", json!({"ua": hx(&[1; 32]), "version": 0})),
    ];
    #[cfg(feature = "vectors")]
    let t = balance(&k, 1000);
    #[cfg(feature = "vectors")]
    cmds.extend([
        ("rawProveBurn", merge(header(1), json!({"amount": 1, "recipient": hx(&[3; 32]), "T": hx(&t), "memoHash": hx(&[0; 32])}))),
        ("rawProveRefresh", merge(header(1), json!({"T": hx(&t), "memoHash": hx(&[0; 32])}))),
        ("rawProveTransfer", merge(header(1), json!({"toUA": hx(&[2; 32]), "pkT": hx(&k.pk()), "T": hx(&t), "amount": 1, "memoHash": hx(&[0; 32])}))),
        ("rawProveTransferMulti", merge(header(1), json!({"legs": [{"pk": hx(&k.pk()), "ua": hx(&[2; 32]), "amount": 1}], "T": hx(&t), "mode": "HASH", "memoHash": hx(&[0; 32])}))),
    ]);
    for (cmd, base) in &cmds {
        let ok = merge(base.clone(), json!({"proofSystemId": hx(&PQZL_ID)}));
        assert!(
            PqzCmd::from_json(cmd, ok.to_string().as_bytes()).is_ok(),
            "{cmd}: positive control"
        );
        let bad = merge(base.clone(), json!({"proofSystemId": hx(&foreign_id())}));
        assert_eq!(
            PqzCmd::from_json(cmd, bad.to_string().as_bytes()).err(),
            Some(Error::PqzSetMismatch),
            "{cmd}"
        );
        assert_eq!(
            call(&k, cmd, &bad).err(),
            Some(Error::PqzSetMismatch),
            "{cmd}: call"
        );
    }
    // CTR-UA-0043 (core-l0 CPZ-5): an `R_REG` proof (the registry key's record, a key version's record) is made under the
    // build's PQZL id only; the PQZH id, this build's too, is refused (the positive control above is PQZL)
    if pqz_ffi::PQZH {
        for (cmd, base) in &cmds[..2] {
            let pqzh = merge(base.clone(), json!({"proofSystemId": hx(&PQZH_ID)}));
            assert_eq!(
                PqzCmd::from_json(cmd, pqzh.to_string().as_bytes()).err(),
                Some(Error::PqzSetMismatch),
                "{cmd}: the PQZH id"
            );
        }
    }
    // a disclosure statement of another id (the raw forms; the words forms' `psid`: facade_pqz_state.rs)
    #[cfg(feature = "vectors")]
    {
        let (u, v) = (vec![0u8; st::PK_BYTES], vec![0u8; 128]);
        for (form, cmd, extra) in [
            (Form::DiscloseReceiver, "rawProveDisclose", json!({})),
            (
                Form::DiscloseSender,
                "rawProveDiscloseSender",
                json!({"fromUA": hx(&[0xA1; 32]), "sendCounter": 1, "salt": hx(&[5; 16]), "auditorOn": false}),
            ),
        ] {
            let mut stmt = disclosure(form, &PQZL_ID, 0, 1, &k.pk(), &u, &v);
            stmt[32..64].copy_from_slice(&foreign_id());
            assert_eq!(
                call(&k, cmd, &merge(json!({"stmt": hx(&stmt)}), extra)).err(),
                Some(Error::PqzSetMismatch),
                "{cmd}"
            );
        }
    }
}

/// Spec §8.2: `seed32` is in the wallet's arena; after `lock()` (and after the wallet is dropped) every secret operation of
/// the handle is `KeyRevoked`, the public key stays readable, a new key or export is `WalletLocked`.
#[test]
fn pqz_handle_KeyRevoked_after_lock() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let reg = json!({"proofSystemId": hx(&PQZL_ID), "kind": 0x0131, "ua": hx(&[1; 32])});
    assert!(call(&k, "proveRegister", &reg).is_ok(), "positive control");
    #[cfg(feature = "vectors")]
    let t = balance(&k, 1000);
    #[cfg(feature = "vectors")]
    assert_eq!(dec(&k, &t, 0), Ok(1000), "positive control");
    let bal = words_request(&k, "balance");
    assert_eq!(
        call(&k, "balance", &bal).unwrap()["value"],
        5,
        "positive control: words"
    );
    let cache = k.seal_balance_cache(b"{}").unwrap();
    w.lock();
    assert_eq!(
        call(&k, "proveRegister", &reg).err(),
        Some(Error::KeyRevoked)
    );
    // T15e: a words command's only status about the handle (the words checked first: these are well formed)
    assert_eq!(call(&k, "balance", &bal).err(), Some(Error::KeyRevoked));
    assert_eq!(
        call(&k, "auditRead", &words_request(&k, "auditRead")).err(),
        Some(Error::KeyRevoked)
    );
    #[cfg(feature = "vectors")]
    {
        assert_eq!(dec(&k, &t, 0).err(), Some(Error::KeyRevoked));
        let memo = json!({"chainUid": hx(&[1; 32]), "token": hx(&[2; 20]), "fromUA": hx(&[3; 32]), "sendCounter": 1, "memo": hx(&[0; 58])});
        assert_eq!(
            call(&k, "rawOpenMemo", &memo).err(),
            Some(Error::KeyRevoked)
        );
    }
    assert_eq!(k.seal_balance_cache(b"{}").err(), Some(Error::KeyRevoked));
    assert_eq!(
        k.open_balance_cache(cache.as_bytes()).err(),
        Some(Error::KeyRevoked)
    );
    assert_eq!(w.pqz_key(0, 0).err(), Some(Error::WalletLocked));
    assert_eq!(
        w.export_pqz_leaf_raw(0, 0, AllowSecretExport).err(),
        Some(Error::WalletLocked)
    );
    assert_eq!(k.pk().len(), st::PK_BYTES, "the public key stays readable");
    // `enc` is public: no key needed
    assert!(call(&k, "enc", &json!({"pks": [hx(&k.pk())], "values": [1]})).is_ok());
    let w2 = wallet();
    let k2 = w2.pqz_key(0, 1).unwrap();
    drop(w2);
    assert_eq!(
        call(&k2, "proveRegister", &reg).err(),
        Some(Error::KeyRevoked)
    );
}

#[cfg(feature = "vectors")]
#[test]
fn unlock_does_not_revive_a_pqz_handle() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let t = balance(&k, 5);
    w.lock();
    w.vectors_unlock(WORDS, "").unwrap();
    assert_eq!(dec(&k, &t, 0).err(), Some(Error::KeyRevoked));
    assert_eq!(
        dec(&w.pqz_key(0, 0).unwrap(), &t, 0),
        Ok(5),
        "a new handle works"
    );
}

/// Every command of the vectors build (the release one's and the raw ones): a minimal well-formed request for `k`.
fn base_request(k: &PqzKey, cmd: &str) -> Value {
    let (pk, t) = (hx(&k.pk()), hx(&balance(k, 1000)));
    let id = hx(&PQZL_ID);
    let stmt = hx(&disclosure(
        Form::DiscloseReceiver,
        &PQZL_ID,
        1,
        1,
        &k.pk(),
        &vec![0u8; st::PK_BYTES],
        &[0u8; 128],
    ));
    let sstmt = hx(&disclosure(
        Form::DiscloseSender,
        &PQZL_ID,
        0,
        1,
        &k.pk(),
        &vec![0u8; st::PK_BYTES],
        &[0u8; 128],
    ));
    let leg = json!({"pk": pk, "ua": hx(&[2; 32]), "amount": 1});
    match cmd {
        "enc" => json!({"pks": [pk], "values": [1]}),
        "dec" => json!({"ct": t}),
        "proveRegister" => json!({"proofSystemId": id, "kind": 0x0131, "ua": hx(&[1; 32])}),
        "proveKeyRecord" => json!({"proofSystemId": id, "ua": hx(&[1; 32]), "version": 0}),
        "rawProveTransfer" => merge(
            header(1),
            json!({"proofSystemId": id, "toUA": hx(&[2; 32]), "pkT": pk, "T": t, "amount": 1, "memoHash": hx(&[0; 32])}),
        ),
        "rawProveBurn" => merge(
            header(1),
            json!({"proofSystemId": id, "amount": 1, "recipient": hx(&[3; 32]), "T": t, "memoHash": hx(&[0; 32])}),
        ),
        "rawProveRefresh" => merge(
            header(1),
            json!({"proofSystemId": id, "T": t, "memoHash": hx(&[0; 32])}),
        ),
        "rawProveTransferMulti" => merge(
            header(1),
            json!({"proofSystemId": id, "legs": [leg], "T": t, "mode": "BUNDLE", "memoHash": hx(&[0; 32])}),
        ),
        "rawProveDiscloseSender" => {
            json!({"stmt": sstmt, "fromUA": hx(&[1; 32]), "sendCounter": 1, "salt": hx(&[5; 16]), "auditorOn": true})
        }
        "rawProveDisclose" => json!({"stmt": stmt}),
        "rawOpenMemo" => {
            json!({"chainUid": hx(&[1; 32]), "token": hx(&[2; 20]), "fromUA": hx(&[3; 32]), "sendCounter": 1, "memo": hx(&[0; 58])})
        }
        "pickDecoys" => {
            json!({"candidates": [hx(&[1; 32]), hx(&[2; 32])], "exclude": [hx(&[1; 32])], "count": 1})
        }
        "provenAdd" => json!({"session": hx(&[0; 16]), "blobs": [], "credits": []}),
        "provenCancel" | "balanceProven" => json!({"session": hx(&[0; 16])}),
        "proveTransferProven"
        | "proveTransferMultiProven"
        | "proveBurnProven"
        | "proveRefreshProven" => {
            let c = pqz_chain::Chain::new();
            let form = match cmd {
                "proveTransferProven" => {
                    json!({"toUA": hx(&[2; 32]), "pkT": pk, "amount": 1, "mode": "HASH"})
                }
                "proveTransferMultiProven" => json!({"legs": [leg], "mode": "BUNDLE"}),
                "proveBurnProven" => json!({"amount": 1, "recipient": hx(&[3; 32])}),
                _ => json!({}),
            };
            merge(
                merge(c.debit_fields(), form),
                json!({"session": hx(&[0; 16])}),
            )
        }
        _ => words_request(k, cmd),
    }
}

/// A words command's minimal well-formed request for `k` (T15e): `k` is the holder `0xA1…` of a chain with one TRIVIAL entry
/// and one op 1 entry (zero ciphertexts, the auditor copy on, a commit-reveal memo) of which `k` is sender, receiver and auditor;
/// the blob ends with 3h's tail `ownTag ‖ kv ‖ origin ‖ u8(n)` (zero tag, both keys at version 0, `n` = 2).
fn words_request(k: &PqzKey, cmd: &str) -> Value {
    use pqz_chain::*;
    let ua = [0xA1; 32];
    let mut c = Chain::new();
    c.register(ua, &k.pk());
    c.auditor = Some(ua);
    c.shield(&ua, 5);
    let blob = [
        vec![0x5a; 16],
        vec![0u8; pqz_pack::PKP + 2 * pqz_pack::VP],
        ua.to_vec(),
        vec![0u8; pqz_pack::VP],
        vec![0u8; 32 + 16],
        of_balance(&ua, 0),
        vec![2],
    ]
    .concat();
    let ptr = c.put(blob);
    let er = entry_ref(&ua, 0);
    c.entries.insert(
        er,
        Ent {
            ptr,
            from: ua,
            ctr: 0,
            memo: vec![],
        },
    );
    let debit = merge(c.own(&ua, 16), c.debit_fields());
    // another key than the sender's (group 3g: the keys of a statement are distinct)
    let pk = hx(&pqz_ffi::pqzl::keygen(&[7; 32]).unwrap().pk[..]);
    match cmd {
        "balance" => merge(c.own(&ua, 16), json!({"forOp7": false})),
        "proveTransfer" => merge(
            debit,
            json!({"toUA": hx(&[2; 32]), "pkT": pk, "amount": 1, "mode": "HASH"}),
        ),
        "proveBurn" => merge(debit, json!({"amount": 1, "recipient": hx(&[3; 32])})),
        "proveRefresh" => debit,
        "proveTransferMulti" => merge(
            debit,
            json!({"legs": [{"pk": pk, "ua": hx(&[2; 32]), "amount": 1}], "mode": "BUNDLE"}),
        ),
        "auditRead" => merge(
            merge(c.entry(&er, &ua), c.auditor_words(2)),
            json!({"ua": hx(&ua), "leg": 0}),
        ),
        "proveDisclose" => merge(
            c.entry(&er, &ua),
            json!({"ua": hx(&ua), "leg": 0, "kind": "RECEIVER_X", "registry": hx(&REG)}),
        ),
        "openMemo" => merge(
            c.entry(&er, &ua),
            json!({"memo": hx(&[[0x5a; 16].as_slice(), &[0; 42]].concat())}),
        ),
        "proveDiscloseSender" => merge(
            c.entry(&er, &ua),
            json!({"leg": 0, "registry": hx(&REG), "legKeyRecords": [hx(&c.key_record(&ua))]}),
        ),
        "provenOpen" => c.proven_open(&ua, 0),
        _ => panic!("{cmd}: no base request"),
    }
}

/// The raw commands ARCH-POS-0013 keeps out of a release build (T15c): each decrypts or opens a ciphertext, statement or `T`
/// its caller chose.
const RAW: [&str; 8] = [
    "dec",
    "rawProveTransfer",
    "rawProveBurn",
    "rawProveRefresh",
    "rawProveTransferMulti",
    "rawProveDisclose",
    "rawOpenMemo",
    "rawProveDiscloseSender",
];

/// ARCH-POS-0013 (T15c, F1 / F2 / F3 / F8): a release build lists none of the raw commands and refuses each, with a well-formed
/// request, as `Argument` (an unknown command, before the key); under `vectors` they are there (the vector files' hooks).
#[test]
fn release_has_no_raw_decrypt() {
    unlock();
    let release = [
        "enc",
        "proveRegister",
        "proveKeyRecord",
        "proveDiscloseSender",
        "balance",
        "proveTransfer",
        "proveBurn",
        "proveRefresh",
        "proveTransferMulti",
        "auditRead",
        "proveDisclose",
        "openMemo",
        "pickDecoys",
        "provenOpen",
        "provenAdd",
        "provenCancel",
        "balanceProven",
        "proveTransferProven",
        "proveTransferMultiProven",
        "proveBurnProven",
        "proveRefreshProven",
    ];
    let want: Vec<&str> = if cfg!(feature = "vectors") {
        [
            "enc",
            "dec",
            "proveRegister",
            "proveKeyRecord",
            "rawProveTransfer",
            "rawProveBurn",
            "rawProveRefresh",
            "rawProveTransferMulti",
            "proveDiscloseSender",
            "rawProveDisclose",
            "rawOpenMemo",
            "balance",
            "proveTransfer",
            "proveBurn",
            "proveRefresh",
            "proveTransferMulti",
            "auditRead",
            "proveDisclose",
            "openMemo",
            "rawProveDiscloseSender",
            "pickDecoys",
            "provenOpen",
            "provenAdd",
            "provenCancel",
            "balanceProven",
            "proveTransferProven",
            "proveTransferMultiProven",
            "proveBurnProven",
            "proveRefreshProven",
        ]
        .to_vec()
    } else {
        release.to_vec()
    };
    assert_eq!(COMMANDS, &want[..]);
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    for cmd in RAW {
        let req = base_request(&k, cmd);
        let got = (
            PqzCmd::from_json(cmd, req.to_string().as_bytes()).err(),
            call(&k, cmd, &req).err(),
        );
        if cfg!(feature = "vectors") {
            assert_eq!(got.0, None, "{cmd}: a vectors build has it");
        } else {
            assert_eq!(
                got,
                (Some(Error::Argument), Some(Error::Argument)),
                "{cmd}: refused in a release build"
            );
        }
    }
    for cmd in release {
        assert!(
            PqzCmd::from_json(cmd, base_request(&k, cmd).to_string().as_bytes()).is_ok(),
            "{cmd}: positive control"
        );
    }
}

/// `src/facade/pqz.rs` as one token string for the source assertions below: `//` comments dropped, then every whitespace
/// character, so a reflow by rustfmt leaves the assertions unchanged (the file has no `//` inside a string literal).
fn pqz_src_tokens() -> String {
    let src = std::fs::read_to_string(format!("{}/src/facade/pqz.rs", env!("CARGO_MANIFEST_DIR")))
        .unwrap();
    src.lines()
        .map(|l| l.find("//").map_or(l, |i| &l[..i]))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The starts of `pat` in the token string `t` that begin a token (no identifier character right before) and whose
/// previous character is one of `prev`.
fn starts(t: &str, pat: &str, prev: &[char]) -> Vec<usize> {
    t.match_indices(pat)
        .map(|(i, _)| i)
        .filter(|&i| {
            let c = t[..i].chars().next_back();
            c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_') && prev.contains(&c))
        })
        .collect()
}

/// Fable P3-3 (T15c2): the raw commands' typed requests and match arms compile only under `vectors`: in `src/facade/pqz.rs`
/// each `Req` variant, `req()` arm and `run()` arm of `dec`, the debits, `proveDisclose` and `openMemo` sits right under
/// `#[cfg(feature = "vectors")]` (a source assertion: the enum is private, so no `compile_fail` test can name it from outside;
/// its helpers are gated too, so an ungated arm also fails to build). The kept commands' variants are not gated. Read as one
/// token string (`pqz_src_tokens`): no line layout is assumed.
#[test]
fn raw_requests_compile_only_under_vectors() {
    let t = pqz_src_tokens();
    let gated = |i: usize| t[..i].ends_with("#[cfg(feature=\"vectors\")]");
    // where an item, an arm or a list element starts: after `{`, `,`, `}` or an attribute's `]`
    const START: &[char] = &['{', ',', '}', ']'];
    // a `{ .. }` at `i` (its `{`) closed and followed by `=>`, `|` or `if`: a match arm's pattern, not a constructor
    let arm = |i: usize| {
        let mut d = 0usize;
        for (j, c) in t[i..].char_indices() {
            match c {
                '{' => d += 1,
                '}' => {
                    d -= 1;
                    if d == 0 {
                        let r = &t[i + j + 1..];
                        return r.starts_with("=>") || r.starts_with('|') || r.starts_with("if");
                    }
                }
                _ => {}
            }
        }
        false
    };
    // the variant (`Dec {`), the `run()` arm (`Req::Dec { .. } =>`), the `req()` and allow-list arms (`"dec" =>`)
    let at = |v: &str, cmd: &str| -> Vec<usize> {
        let mut found = starts(&t, &format!("{v}{{"), START);
        found.extend(
            starts(&t, &format!("Req::{v}{{"), START)
                .into_iter()
                .filter(|&i| arm(i + format!("Req::{v}").len())),
        );
        found.extend(starts(&t, &format!("\"{cmd}\"=>"), START));
        found.sort();
        found
    };
    let shown = |i: usize| t[i..].chars().take(60).collect::<String>();
    // `dec` and the raw disclosure: their own variants; the raw debits and memo (T15e): the words commands' variants, built
    // from a caller's `T` or memo only by these gated arms and the gated `Fields::ct` / `Fields::header`
    for (v, cmd) in [
        ("Dec", "dec"),
        ("Disclose", "rawProveDisclose"),
        ("DiscloseSender", "rawProveDiscloseSender"),
    ] {
        let found = at(v, cmd);
        assert_eq!(found.len(), 4, "{v}: variant, two arms, allow-list");
        found
            .iter()
            .for_each(|&i| assert!(gated(i), "{v}: not under cfg(vectors): {}", shown(i)));
    }
    for cmd in [
        "rawProveTransfer",
        "rawProveBurn",
        "rawProveRefresh",
        "rawProveTransferMulti",
        "rawOpenMemo",
    ] {
        let mut found = starts(&t, &format!("\"{cmd}\"=>"), START);
        found.extend(starts(&t, &format!("\"{cmd}\","), &['[', ',', ']']));
        assert_eq!(found.len(), 3, "{cmd}: COMMANDS, req() and allow-list");
        found
            .iter()
            .for_each(|&i| assert!(gated(i), "{cmd}: not under cfg(vectors): {}", shown(i)));
    }
    for f in ["fnct(&self,k:&str)", "fnheader(&self)"] {
        let found = starts(&t, f, START);
        assert_eq!(found.len(), 1, "{f}");
        assert!(
            gated(found[0]),
            "{f}: the caller's T and header parse only under vectors"
        );
    }
    // (`SenderLeg` also has its arm in the test-only `vectors_rebuilt`)
    for (v, cmd, n) in [
        ("Enc", "enc", 4),
        ("Register", "proveRegister", 4),
        ("KeyRecord", "proveKeyRecord", 4),
        ("SenderLeg", "proveDiscloseSender", 5),
    ] {
        let found = at(v, cmd);
        assert_eq!(found.len(), n, "{v}: positive control");
        found
            .iter()
            .for_each(|&i| assert!(!gated(i), "{v}: a kept command is gated"));
    }
    assert_eq!(
        scaas_ua::VECTORS,
        cfg!(feature = "vectors"),
        "scaas_ua::VECTORS is the build's"
    );
}

/// Fable P3-1 (T15c2): `disclose_sender` compares the re-derived `u` and `v` with the statement's in constant time
/// (`subtle::ConstantTimeEq`), not with a slice `!=` (a source assertion; no timing test).
#[test]
fn disclose_sender_compares_in_constant_time() {
    let t = pqz_src_tokens();
    let body = &t[t.find("fndisclose_sender(").unwrap()..t.find("fncache_key(").unwrap()];
    assert!(
        body.contains(".ct_eq(u)") && body.contains(".ct_eq(v)"),
        "ct_eq on u and v"
    );
    assert!(!body.contains("!="), "no slice `!=` in disclose_sender");
}

/// Fable P3-2 (T15l): `openMemo` compares the opened memo's `auditorOn` and UAs with the entry's in constant time (the opened
/// values come from the key's keystream), not with `Iterator::ne` or `!=` (a source assertion; the lengths are public). The
/// `run()` arm binds `chain_uid` by shorthand (`Req::OpenMemo { chain_uid,`); the constructors write `chain_uid:`.
#[test]
fn open_memo_compares_in_constant_time() {
    let t = pqz_src_tokens();
    let from = t.find("Req::OpenMemo{chain_uid,").unwrap();
    let arm = &t[from..from + t[from..].find("Ok(out.to_string())").unwrap()];
    assert!(
        arm.contains("l.1.ct_eq(w)") && arm.contains("u8::from(*a).ct_eq(&u8::from(aud))"),
        "ct_eq on the UAs and auditorOn"
    );
    assert!(
        !arm.contains(".ne(") && !arm.contains("*a!=aud"),
        "no variable-time compare of opened values"
    );
}

/// Every command, positive control first: a minimal well-formed request passes the decoder; with a `key` (or `seed32`, `s`,
/// `e`, `wit`) field at the top, or a `key` inside a leg, it is refused before anything reaches pqz-core.
#[test]
fn a_key_field_in_command_json_is_refused() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let (pk, t, id) = (hx(&k.pk()), hx(&balance(&k, 1000)), hx(&PQZL_ID));
    let leg = json!({"pk": pk, "ua": hx(&[2; 32]), "amount": 1});
    let secret = json!({"seed32": hx(&[0x11; 32]), "account": 0});
    for cmd in COMMANDS {
        let base = base_request(&k, cmd);
        assert!(
            PqzCmd::from_json(cmd, base.to_string().as_bytes()).is_ok(),
            "{cmd}: positive control"
        );
        for field in ["key", "seed32", "s", "e", "wit", "witness"] {
            let mut top = base.clone();
            top[field] = secret.clone();
            assert_eq!(
                PqzCmd::from_json(cmd, top.to_string().as_bytes()).err(),
                Some(Error::Argument),
                "{cmd}: top-level {field}"
            );
            assert_eq!(
                call(&k, cmd, &top).err(),
                Some(Error::Argument),
                "{cmd}: call with {field}"
            );
        }
    }
    let mut nested = merge(
        header(1),
        json!({"proofSystemId": id, "legs": [leg.clone()], "T": t, "mode": "HASH", "memoHash": hx(&[0; 32])}),
    );
    nested["legs"][0]["key"] = secret.clone();
    assert_eq!(
        PqzCmd::from_json("rawProveTransferMulti", nested.to_string().as_bytes()).err(),
        Some(Error::Argument),
        "key inside a leg"
    );
    #[cfg(feature = "vectors")]
    {
        nested["legs"][0].as_object_mut().unwrap().remove("key");
        assert!(
            PqzCmd::from_json("rawProveTransferMulti", nested.to_string().as_bytes()).is_ok(),
            "positive control: without the key"
        );
    }
    // a field of one command on another, an unknown command
    let reg = json!({"proofSystemId": id, "kind": 0x0131, "ua": hx(&[1; 32]), "T": t});
    assert_eq!(
        PqzCmd::from_json("proveRegister", reg.to_string().as_bytes()).err(),
        Some(Error::Argument),
        "T on proveRegister"
    );
    assert_eq!(
        PqzCmd::from_json("prove", b"{}").err(),
        Some(Error::Argument)
    );
}

/// Spec §9.3: 4 MiB (T15e: a debit's raw words; was 1 MiB) and depth 8; only `u64` numbers; keys and ciphertexts of this set's length and canonical.
#[test]
fn command_json_is_bounded_and_typed() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let pk = hx(&k.pk());
    let mut ok = json!({"pks": [pk], "values": [1]}).to_string().into_bytes();
    assert!(PqzCmd::from_json("enc", &ok).is_ok());
    ok.resize(4 << 20, b' ');
    assert!(PqzCmd::from_json("enc", &ok).is_ok(), "at 4 MiB");
    ok.push(b' ');
    assert_eq!(
        PqzCmd::from_json("enc", &ok).err(),
        Some(Error::Argument),
        "4 MiB + 1"
    );
    let deep = format!(
        "{{\"pks\": [{pk:?}], \"values\": [1], \"x\": {}1{}}}",
        "[".repeat(7),
        "]".repeat(7)
    );
    assert_eq!(
        PqzCmd::from_json("enc", deep.as_bytes()).err(),
        Some(Error::Argument),
        "depth 8 parses, x not allowed"
    );
    let deeper = format!("{{\"values\": {}1{}}}", "[".repeat(8), "]".repeat(8));
    assert_eq!(
        PqzCmd::from_json("enc", deeper.as_bytes()).err(),
        Some(Error::Argument),
        "depth 9"
    );
    for bad in [json!(1.5), json!(-1), json!("1"), json!(1e20)] {
        assert_eq!(
            PqzCmd::from_json(
                "enc",
                json!({"pks": [pk], "values": [bad]}).to_string().as_bytes()
            )
            .err(),
            Some(Error::Argument)
        );
    }
    let short = hx(&k.pk()[1..]);
    assert_eq!(
        PqzCmd::from_json(
            "enc",
            json!({"pks": [short], "values": [1]})
                .to_string()
                .as_bytes()
        )
        .err(),
        Some(Error::Argument)
    );
    let mut big = k.pk();
    big[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        PqzCmd::from_json(
            "enc",
            json!({"pks": [hx(&big)], "values": [1]})
                .to_string()
                .as_bytes()
        )
        .err(),
        Some(Error::Argument),
        "coefficient ≥ q"
    );
    #[cfg(feature = "vectors")]
    assert_eq!(
        PqzCmd::from_json(
            "dec",
            json!({"ct": hx(&balance(&k, 1)), "window": 4})
                .to_string()
                .as_bytes()
        )
        .err(),
        Some(Error::Argument)
    );
}

/// Op 1 end to end: Alice pays Bob 300 with fee 7 from a balance of 1,000, the auditor Carol copied; the proof verifies,
/// Bob, Alice and Carol each decrypt their part; the encryption seed is CTR-PQZ-0019's (recomputed here from the exported leaf
/// and the statement's salt); `SENDER_S`, `RECEIVER_X` and `AUDITOR` disclosures verify; an overdraft is refused.
#[cfg(feature = "vectors")]
#[test]
fn transfer_and_disclosures_verify() {
    unlock();
    let w = wallet();
    let (a, b, c) = (
        w.pqz_key(0, 0).unwrap(),
        w.pqz_key(1, 0).unwrap(),
        w.pqz_key(2, 0).unwrap(),
    );
    let t = balance(&a, 1000);
    let req = merge(
        header((1 << 32) + 3), // owner 2026-12-02 (final): a counter above 2^32, the 32-byte word in seed_enc
        json!({"proofSystemId": hx(&PQZL_ID), "toUA": hx(&[0xB0; 32]), "pkT": hx(&b.pk()), "pkA": hx(&c.pk()),
        "T": hx(&t), "amount": 300, "memoHash": hx(&[0xD1; 32])}),
    );
    let p = call(&a, "rawProveTransfer", &req).unwrap();
    let (stmt, proof) = (h(&p["stmt"]), h(&p["proof"]));
    assert!(verify(1, &stmt, &proof));
    let Stmt::Debit(d) = st::parse(1, &stmt).unwrap() else {
        panic!()
    };
    assert_eq!(
        (d.form, d.t, d.fee(), d.header[st::H_MEMO_HASH]),
        (Form::Transfer, &t[..], 7, [0xD1; 32])
    );
    let ct = |v: &[u8]| [d.u, v].concat();
    assert_eq!(dec(&b, &ct(d.v_t.unwrap()), 0), Ok(300));
    assert_eq!(dec(&a, &ct(d.v_f), 0), Ok(693));
    assert_eq!(dec(&c, &ct(d.v_a.unwrap()), 0), Ok(300));
    // CTR-PQZ-0019
    let salt: [u8; 16] = d.header[st::H_SALT][16..].try_into().unwrap();
    let leaf = w.export_pqz_leaf_raw(0, 0, AllowSecretExport).unwrap();
    let info = [
        &[0xC1; 32][..],
        &[0x11; 20],
        &[0xA1; 32],
        &[[0u8; 24].as_slice(), &((1u64 << 32) + 3).to_be_bytes()].concat(),
        &salt,
    ]
    .concat();
    let mut seed = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"SCAAS-PQZ-ENC-V2"), &*leaf)
        .expand(&info, &mut seed)
        .unwrap();
    let dg = pqz_ffi::selftest::digits;
    let (bp, ap, cp) = (b.pk(), a.pk(), c.pk());
    let e = pqz_ffi::pqzl::enc(
        &[
            (&bp[..]).try_into().unwrap(),
            (&ap[..]).try_into().unwrap(),
            (&cp[..]).try_into().unwrap(),
        ],
        &[dg(300), dg(693), dg(300)],
        &seed,
    )
    .unwrap();
    assert_eq!(
        (&e.u[..], &e.vs[0][..], &e.vs[1][..]),
        (d.u, d.v_t.unwrap(), d.v_f),
        "seed_enc = HKDF(seed32, SCAAS-PQZ-ENC-V2, …)"
    );
    // a second build at the same counter draws a fresh salt: another u
    let p2 = call(&a, "rawProveTransfer", &req).unwrap();
    assert_ne!(h(&p2["stmt"]), stmt);
    // disclosures
    let ss = disclosure(
        Form::DiscloseSender,
        &PQZL_ID,
        0,
        300,
        &b.pk(),
        d.u,
        d.v_t.unwrap(),
    );
    let origin = json!({"stmt": hx(&ss), "fromUA": hx(&[0xA1; 32]), "sendCounter": (1u64 << 32) + 3, "salt": hx(&salt), "auditorOn": true});
    let s = call(&a, "rawProveDiscloseSender", &origin).unwrap();
    assert!(verify(4, &ss, &h(&s["proof"])));
    let wrong = merge(origin.clone(), json!({"sendCounter": 3})); // the low 32 bits alone: another seed
    refused_before_the_prover("another counter: another seed", || {
        call(&a, "rawProveDiscloseSender", &wrong)
    });
    let rx = disclosure(
        Form::DiscloseReceiver,
        &PQZL_ID,
        1,
        300,
        &b.pk(),
        d.u,
        d.v_t.unwrap(),
    );
    assert!(verify(
        5,
        &rx,
        &h(&call(&b, "rawProveDisclose", &json!({"stmt": hx(&rx)})).unwrap()["proof"])
    ));
    refused_before_the_prover("not Alice's key", || {
        call(&a, "rawProveDisclose", &json!({"stmt": hx(&rx)}))
    });
    let au = disclosure(
        Form::DiscloseAuditor,
        &PQZL_ID,
        2,
        300,
        &c.pk(),
        d.u,
        d.v_a.unwrap(),
    );
    assert!(verify(
        5,
        &au,
        &h(&call(&c, "rawProveDisclose", &json!({"stmt": hx(&au)})).unwrap()["proof"])
    ));
    // overdraft: 994 + 7 > 1,000
    let over = merge(req, json!({"amount": 994}));
    refused_before_the_prover("overdraft", || call(&a, "rawProveTransfer", &over));
}

/// Op 2: burn and refresh verify; the new balance decrypts.
#[cfg(feature = "vectors")]
#[test]
fn burn_and_refresh_verify() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let t = balance(&k, 1000);
    let burn = merge(
        header(4),
        json!({"proofSystemId": hx(&PQZL_ID), "amount": 100, "recipient": hx(&[3; 32]), "T": hx(&t), "memoHash": hx(&[0xD1; 32])}),
    );
    let p = call(&k, "rawProveBurn", &burn).unwrap();
    let stmt = h(&p["stmt"]);
    assert!(verify(2, &stmt, &h(&p["proof"])));
    let Stmt::Debit(d) = st::parse(2, &stmt).unwrap() else {
        panic!()
    };
    assert_eq!(
        (d.form, d.amount(), d.header[st::H_RECIPIENT]),
        (Form::Burn, 100, [3; 32])
    );
    assert_eq!(dec(&k, &[d.u, d.v_f].concat(), 0), Ok(893));
    // CTR-PQZ-0019: a burn's randomness is fresh on every build (never fixed by the counter)
    let again = h(&call(&k, "rawProveBurn", &burn).unwrap()["stmt"]);
    let Stmt::Debit(d2) = st::parse(2, &again).unwrap() else {
        panic!()
    };
    assert_ne!(
        d2.u, d.u,
        "a second burn of the same balance at the same counter: another u"
    );
    let refresh = merge(
        header(5),
        json!({"proofSystemId": hx(&PQZL_ID), "T": hx(&t), "memoHash": hx(&[0xD1; 32])}),
    );
    let p = call(&k, "rawProveRefresh", &refresh).unwrap();
    let stmt = h(&p["stmt"]);
    assert!(verify(2, &stmt, &h(&p["proof"])));
    let Stmt::Debit(d) = st::parse(2, &stmt).unwrap() else {
        panic!()
    };
    assert_eq!(d.form, Form::Refresh);
    assert_eq!(dec(&k, &[d.u, d.v_f].concat(), 0), Ok(993));
}

/// Op 7 with the auditor: two legs (Bob 250, a decoy 0); the proof verifies; the memo opens under the sender's key to the
/// legs; the auditor decrypts each copy at its window; the sender discloses leg 0 (`SENDER_S`, re-derived).
#[cfg(feature = "vectors")]
#[test]
fn transfer_multi_memo_and_sender_disclosure() {
    unlock();
    let w = wallet();
    let (a, b, c, z) = (
        w.pqz_key(0, 0).unwrap(),
        w.pqz_key(1, 0).unwrap(),
        w.pqz_key(2, 0).unwrap(),
        w.pqz_key(3, 0).unwrap(),
    );
    let t = balance(&a, 1000);
    let legs = json!([{"pk": hx(&b.pk()), "ua": hx(&[0xB0; 32]), "amount": 250}, {"pk": hx(&z.pk()), "ua": hx(&[0xB1; 32]), "amount": 0}]);
    let req = merge(
        header(9),
        json!({"proofSystemId": hx(&PQZL_ID), "legs": legs, "pkA": hx(&c.pk()), "T": hx(&t), "mode": "HASH", "memoHash": hx(&[0xD1; 32])}),
    );
    let p = call(&a, "rawProveTransferMulti", &req).unwrap();
    let (stmt, memo) = (h(&p["stmt"]), h(&p["memo"]));
    assert!(verify(7, &stmt, &h(&p["proof"])));
    let Stmt::Multi(m) = st::parse(7, &stmt).unwrap() else {
        panic!()
    };
    assert_eq!(
        m.header[st::H_MEMO_HASH],
        [0xD1; 32],
        "the raw form: the given word (3h's formula: facade_pqz_state.rs)"
    );
    assert_eq!(
        m.header[st::H_RECIPIENTS_HASH],
        scaas_ua::keccak256(&[[0xB0; 32], [0xB1; 32]].concat())
    );
    assert_eq!(dec(&b, &[m.u(0), m.v(0)].concat(), 0), Ok(250));
    assert_eq!(dec(&a, &[m.u(0), m.v_f].concat(), 0), Ok(743));
    for j in 0..2 {
        assert_eq!(
            dec(&c, &[m.u(0), m.v_a(j).unwrap()].concat(), j as u64),
            Ok([250, 0][j]),
            "auditor copy {j}"
        );
    }
    let salt: [u8; 16] = m.header[st::H_SALT][16..].try_into().unwrap();
    let mref = json!({"chainUid": hx(&[0xC1; 32]), "token": hx(&[0x11; 20]), "fromUA": hx(&[0xA1; 32]), "sendCounter": 9, "memo": hx(&memo)});
    let o = call(&a, "rawOpenMemo", &mref).unwrap();
    assert_eq!(
        o,
        json!({"auditorOn": true, "legs": [{"amount": 250, "ua": hx(&[0xB0; 32])}, {"amount": 0, "ua": hx(&[0xB1; 32])}]})
    );
    assert_eq!(
        call(&b, "rawOpenMemo", &mref).err(),
        Some(Error::Argument),
        "another key's memo"
    );
    let ss = disclosure(
        Form::DiscloseSender,
        &PQZL_ID,
        0,
        250,
        &b.pk(),
        m.u(0),
        m.v(0),
    );
    let origin = json!({"stmt": hx(&ss), "fromUA": hx(&[0xA1; 32]), "sendCounter": 9, "salt": hx(&salt), "auditorOn": true, "M": 2, "leg": 0});
    assert!(verify(
        4,
        &ss,
        &h(&call(&a, "rawProveDiscloseSender", &origin).unwrap()["proof"])
    ));
    refused_before_the_prover("leg 1 is not Bob's", || {
        call(
            &a,
            "rawProveDiscloseSender",
            &merge(origin, json!({"leg": 1})),
        )
    });
    // M not built (3), and a leg past M
    let three = merge(req, json!({"legs": [legs[0], legs[1], legs[1]]}));
    assert_eq!(
        call(&a, "rawProveTransferMulti", &three).err(),
        Some(Error::Argument)
    );
}

/// CLI-SGN-0089, the check of a debit's leg by itself (no pool): op 1's leg and each of op 7's give their amounts; each input of the
/// encryption changed alone is `Refused`; a question the key cannot answer and a locked store are errors, for a true leg and a false
/// one alike. Nothing is decrypted.
#[cfg(feature = "vectors")]
#[test]
fn a_leg_is_checked_or_refused_or_a_fault() {
    use scaas_ua::facade::pqz::{vectors_decrypts, LegCheck, OwnLeg};
    unlock();
    let w = wallet();
    let [a, b, c, z] = [0, 1, 2, 3].map(|i| w.pqz_key(i, 0).unwrap());
    let to = json!([{"pk": hx(&b.pk()), "ua": hx(&[0xB0; 32]), "amount": 250}, {"pk": hx(&z.pk()), "ua": hx(&[0xB1; 32]), "amount": 40}]);
    let req = merge(
        header(9),
        json!({"proofSystemId": hx(&PQZL_ID), "legs": to, "pkA": hx(&c.pk()), "T": hx(&balance(&a, 1000)), "mode": "HASH", "memoHash": hx(&[0xD1; 32])}),
    );
    let stmt = h(&call(&a, "rawProveTransferMulti", &req).unwrap()["stmt"]);
    let Stmt::Multi(m) = st::parse(7, &stmt).unwrap() else {
        panic!()
    };
    let req = merge(
        header(8),
        json!({"proofSystemId": hx(&PQZL_ID), "toUA": hx(&[0xB0; 32]), "pkT": hx(&b.pk()), "T": hx(&balance(&a, 1000)), "amount": 77, "memoHash": hx(&[0; 32])}),
    );
    let one = h(&call(&a, "rawProveTransfer", &req).unwrap()["stmt"]);
    let Stmt::Debit(d) = st::parse(1, &one).unwrap() else {
        panic!()
    };
    let (sm, s1): ([u8; 16], [u8; 16]) = (
        m.header[st::H_SALT][16..].try_into().unwrap(),
        d.header[st::H_SALT][16..].try_into().unwrap(),
    );
    let (apk, bpk, cpk, zpk) = (a.pk(), b.pk(), c.pk(), z.pk());
    let (c8, c9) = (st::u64_word(8), st::u64_word(9));
    let leg7 = |j: usize| OwnLeg {
        id: &PQZL_ID,
        chain_uid: &[0xC1; 32],
        token: &[0x11; 20],
        from_ua: &[0xA1; 32],
        send_counter: &c9,
        salt: &sm,
        pk_f: &apk,
        pk_t: [&bpk, &zpk][j],
        aud: true,
        multi: Some((2, j)),
        u: m.u(j / st::legs_per_group(true)),
        v: m.v(j),
    };
    let leg1 = OwnLeg {
        send_counter: &c8,
        salt: &s1,
        pk_t: d.pk_t.unwrap(),
        aud: d.form.audited(),
        multi: None,
        u: d.u,
        v: d.v_t.unwrap(),
        ..leg7(0)
    };
    // op 7 with M = 4 (OA-4), proved before the count of decryptions starts
    let (k4, k5) = (w.pqz_key(4, 0).unwrap(), w.pqz_key(5, 0).unwrap());
    let four = json!([{"pk": hx(&b.pk()), "ua": hx(&[0xB0; 32]), "amount": 1}, {"pk": hx(&z.pk()), "ua": hx(&[0xB1; 32]), "amount": 2},
        {"pk": hx(&k4.pk()), "ua": hx(&[0xB2; 32]), "amount": 3}, {"pk": hx(&k5.pk()), "ua": hx(&[0xB3; 32]), "amount": 4}]);
    let req4 = merge(
        header(9),
        json!({"proofSystemId": hx(&PQZL_ID), "legs": four, "pkA": hx(&c.pk()), "T": hx(&balance(&a, 1000)), "mode": "HASH", "memoHash": hx(&[0xD1; 32])}),
    );
    let stmt4 = h(&call(&a, "rawProveTransferMulti", &req4).unwrap()["stmt"]);
    let Stmt::Multi(m4) = st::parse(7, &stmt4).unwrap() else {
        panic!()
    };
    let s4: [u8; 16] = m4.header[st::H_SALT][16..].try_into().unwrap();
    let decrypts = vectors_decrypts();
    let read = |l: &OwnLeg| match a.vectors_leg_amount(l) {
        Ok(LegCheck::Checked(x)) => Ok(Some(x.get())),
        Ok(LegCheck::Refused) => Ok(None),
        Err(e) => Err(e),
    };
    assert_eq!(read(&leg1), Ok(Some(77)), "op 1");
    assert_eq!(
        (read(&leg7(0)), read(&leg7(1))),
        (Ok(Some(250)), Ok(Some(40))),
        "op 7"
    );
    let flip = |x: &[u8], at: usize| {
        let mut x = x.to_vec();
        x[at] ^= 1;
        x
    };
    for (n, l) in [("op 1", leg1), ("op 7", leg7(1))] {
        let (u, v) = (flip(l.u, 7), flip(l.v, 7));
        // the counter word as the statement holds it: +1, and +2^64 (its high bytes are no less the word: CTR-PQZ-0019, A-1)
        let (next, high) = (flip(l.send_counter, 31), flip(l.send_counter, 23));
        let (next, high): ([u8; 32], [u8; 32]) =
            (next.try_into().unwrap(), high.try_into().unwrap());
        for (what, x) in [
            (
                "chainUid",
                OwnLeg {
                    chain_uid: &[0xC2; 32],
                    ..l
                },
            ),
            (
                "token",
                OwnLeg {
                    token: &[0x12; 20],
                    ..l
                },
            ),
            (
                "fromUA",
                OwnLeg {
                    from_ua: &[0xA2; 32],
                    ..l
                },
            ),
            (
                "sendCounter",
                OwnLeg {
                    send_counter: &next,
                    ..l
                },
            ),
            (
                "sendCounter + 2^64",
                OwnLeg {
                    send_counter: &high,
                    ..l
                },
            ),
            (
                "salt",
                OwnLeg {
                    salt: &[7; 16],
                    ..l
                },
            ),
            ("recipient's key", OwnLeg { pk_t: &cpk, ..l }),
            ("u", OwnLeg { u: &u, ..l }),
            ("v", OwnLeg { v: &v, ..l }),
            ("v cut", OwnLeg { v: &l.v[8..], ..l }),
            // cut at its end: the high digits must not go missing (OA-1, A-2)
            (
                "v cut at its end",
                OwnLeg {
                    v: &l.v[..l.v.len() - 8],
                    ..l
                },
            ),
            ("v empty", OwnLeg { v: &[], ..l }),
            ("u empty", OwnLeg { u: &[], ..l }),
        ] {
            assert_eq!(read(&x), Ok(None), "{n}: {what} changed");
        }
        let argument = Err(Error::Argument);
        assert_eq!(
            read(&OwnLeg { pk_f: &bpk, ..l }),
            argument,
            "{n}: another key debited"
        );
        assert_eq!(
            read(&OwnLeg { pk_t: &[], ..l }),
            argument,
            "{n}: no recipient's key"
        );
    }
    // The limit the docs state (review F1, OA-2): a genuine leg with `Δ·δ` added to lane i of `v` is the encryption of digit
    // `d_i + δ` under the same randomness: `Checked` as that amount while `d_i + δ ≤ 15`, else `Refused`. Op 1's 77 is 0x4D.
    let shift = |v: &[u8], i: usize, d: u64| {
        let mut v = v.to_vec();
        let lane = u64::from_be_bytes(v[8 * i..8 * i + 8].try_into().unwrap());
        let moved = (lane % st::Q + d * st::DELTA.unsigned_abs()) % st::Q;
        v[8 * i..8 * i + 8].copy_from_slice(&moved.to_be_bytes());
        v
    };
    let (up, over) = (shift(leg1.v, 1, 1), shift(leg1.v, 0, 3));
    assert_eq!(
        read(&OwnLeg { v: &up, ..leg1 }),
        Ok(Some(0x5D)),
        "digit 1 moved by 1"
    );
    assert_eq!(
        read(&OwnLeg { v: &over, ..leg1 }),
        Ok(None),
        "digit 0 moved past 15"
    );
    // op 7 with M = 4: leg 3 sits in the second group of three legs (OA-4)
    let fpk = k5.pk();
    let leg3 = OwnLeg {
        salt: &s4,
        pk_t: &fpk,
        multi: Some((4, 3)),
        u: m4.u(3 / st::legs_per_group(true)),
        v: m4.v(3),
        ..leg7(1)
    };
    assert_eq!(read(&leg3), Ok(Some(4)), "op 7, M = 4: leg 3");
    let past = OwnLeg {
        multi: Some((2, 2)),
        ..leg7(0)
    };
    assert_eq!(read(&past), Err(Error::Argument), "no such leg");
    let other = OwnLeg {
        multi: Some((2, 1)),
        ..leg7(0)
    };
    assert_eq!(read(&other), Ok(None), "leg 0 as leg 1");
    assert_eq!(vectors_decrypts(), decrypts, "nothing decrypted");
    w.lock();
    let v = flip(leg1.v, 7);
    for (what, l) in [("true", leg1), ("false", OwnLeg { v: &v, ..leg1 })] {
        assert_eq!(
            read(&l),
            Err(Error::KeyRevoked),
            "a locked store, a {what} leg"
        );
    }
}

/// T15b (F10, owner 2026-11-06): an op 7 request for `M` legs of `mode`, from a balance of 1,000 (the raw form: `memoHash` given).
#[cfg(feature = "vectors")]
fn multi_req(a: &PqzKey, b: &PqzKey, mode: &str) -> Value {
    let legs = json!([{"pk": hx(&b.pk()), "ua": hx(&[0xB0; 32]), "amount": 250}]);
    merge(
        header(9),
        json!({"proofSystemId": hx(&PQZL_ID), "legs": legs, "T": hx(&balance(a, 1000)), "mode": mode, "memoHash": hx(&[0; 32])}),
    )
}

/// The raw op 7 per `mode` (T20d2: the raw debits take `memoHash` as the vector files give it, 3h's formula is the words
/// command's, `multi_*` in facade_pqz_state.rs): HASH answers the memo `salt ‖ sealedMemo`, BUNDLE none; the given word in both
/// statements, which verify.
#[cfg(feature = "vectors")]
#[test]
fn multi_raw_memo_per_mode() {
    unlock();
    let w = wallet();
    let (a, b) = (w.pqz_key(0, 0).unwrap(), w.pqz_key(1, 0).unwrap());
    for mode in ["HASH", "BUNDLE"] {
        let p = call(
            &a,
            "rawProveTransferMulti",
            &merge(
                multi_req(&a, &b, mode),
                json!({"memoHash": hx(&[0xD1; 32])}),
            ),
        )
        .unwrap();
        let stmt = h(&p["stmt"]);
        assert!(verify(7, &stmt, &h(&p["proof"])), "{mode}");
        let Stmt::Multi(m) = st::parse(7, &stmt).unwrap() else {
            panic!()
        };
        assert_eq!(
            m.header[st::H_MEMO_HASH],
            [0xD1; 32],
            "{mode}: the given word"
        );
        assert_eq!(
            p.get("memo").map(|x| h(x).len()),
            (mode == "HASH").then_some(16 + 2 + 40),
            "{mode}: the memo"
        );
    }
}

/// No default mode: a request without `mode`, or with any other value, is refused before the key is used.
#[cfg(feature = "vectors")]
#[test]
fn multi_without_mode_refused() {
    unlock();
    let w = wallet();
    let (a, b) = (w.pqz_key(0, 0).unwrap(), w.pqz_key(1, 0).unwrap());
    let req = multi_req(&a, &b, "HASH");
    assert!(
        PqzCmd::from_json("rawProveTransferMulti", req.to_string().as_bytes()).is_ok(),
        "positive control"
    );
    let mut none = req.clone();
    none.as_object_mut().unwrap().remove("mode");
    refused_before_the_prover("no mode", || call(&a, "rawProveTransferMulti", &none));
    for bad in [
        json!("hash"),
        json!("NONE"),
        json!("COMPACT"),
        json!(0),
        json!(1),
        json!(null),
        json!(["HASH"]),
    ] {
        let r = merge(req.clone(), json!({"mode": bad}));
        refused_before_the_prover(&format!("mode {bad}"), || {
            call(&a, "rawProveTransferMulti", &r)
        });
    }
    // T20d2: the raw form has no formula of its own: no `memoHash`, no statement
    let mut no_hash = req.clone();
    no_hash.as_object_mut().unwrap().remove("memoHash");
    refused_before_the_prover("no memoHash", || {
        call(&a, "rawProveTransferMulti", &no_hash)
    });
}

/// The `setPqzKey` `R_REG` (`ua_message(0x0142, PURPOSE_PQZ_KEY, pqzKeyDigest(ua, pqzKeyHash))`, ua_portable's `pqz_reg_message`
/// field) verifies; group 3g (T15o): version v ≥ 1 of the key `pqz_key_version(0, 0, v)` over `UAPqzKeyVersion{ua, v,
/// pqzKeyHash}` (ua_portable's version record), a proof of one version is not the other's, and `version` has no default.
#[test]
fn key_record_register_verifies() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let ua = [0x42; 32];
    let p = call(
        &k,
        "proveKeyRecord",
        &json!({"proofSystemId": hx(&PQZL_ID), "ua": hx(&ua), "version": 0}),
    )
    .unwrap();
    let kd = w.ua_key(0x0131, 0, 0).unwrap().key_data();
    let rec = scaas_ua::ua_portable::pqz_key_record_message(
        0x0131,
        &ua,
        &kd,
        &k.pk(),
        None,
        Some(&[9; 32]),
        false,
    )
    .unwrap();
    assert_eq!(p["message"], hx(&rec.pqz_reg_message));
    assert!(verify(3, &h(&p["stmt"]), &h(&p["proof"])));
    let k1 = w.pqz_key_version(0, 0, 1).unwrap();
    let stored = [(
        0,
        scaas_ua::key_hash_of(scaas_ua::PQZ_SCHEME, &k.pk())
            .unwrap()
            .unwrap(),
    )];
    let v1 = scaas_ua::ua_portable::pqz_key_version_record_message(
        0x0131,
        &ua,
        &kd,
        1,
        &k1.pk(),
        None,
        Some(&[9; 32]),
        &stored,
        &|_| None,
    )
    .unwrap();
    let p1 = call(
        &k1,
        "proveKeyRecord",
        &json!({"proofSystemId": hx(&PQZL_ID), "ua": hx(&ua), "version": 1}),
    )
    .unwrap();
    assert_eq!(p1["message"], hx(&v1.pqz_reg_message), "version 1");
    assert_ne!(p1["message"], p["message"]);
    assert!(verify(3, &h(&p1["stmt"]), &h(&p1["proof"])));
    let p2 = call(
        &k1,
        "proveKeyRecord",
        &json!({"proofSystemId": hx(&PQZL_ID), "ua": hx(&ua), "version": 2}),
    )
    .unwrap();
    assert_ne!(
        p2["message"], p1["message"],
        "the version is in the message"
    );
    assert_eq!(
        call(
            &k1,
            "proveKeyRecord",
            &json!({"proofSystemId": hx(&PQZL_ID), "ua": hx(&ua)})
        )
        .err(),
        Some(Error::Argument),
        "no default"
    );
}

/// The cache box: AES-256-GCM under `HKDF-SHA256(seed32, no salt, "scaas-pqz-balance-cache-v1", 32)`, AAD `pqz-cache:<set>`,
/// recomputed here from the exported leaf; another key's box does not open.
#[test]
fn cache_box_key_and_label() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let entries = br#"{"T":"0x01","value":1000}"#;
    let b = k.seal_balance_cache(entries).unwrap();
    assert_eq!(&k.open_balance_cache(b.as_bytes()).unwrap()[..], entries);
    let v: Value = serde_json::from_str(&b).unwrap();
    let un = |s: &Value| base64ct::Base64UrlUnpadded::decode_vec(s.as_str().unwrap()).unwrap();
    use base64ct::Encoding;
    let leaf = w.export_pqz_leaf_raw(0, 0, AllowSecretExport).unwrap();
    let key = hkdf_sha256(&*leaf, &[], b"scaas-pqz-balance-cache-v1", 32).unwrap();
    let aad = format!("pqz-cache:{}", st::SET);
    let iv: [u8; 12] = un(&v["iv"]).try_into().unwrap();
    assert_eq!(
        &aead_open(
            Alg::Aes256Gcm,
            &key[..].try_into().unwrap(),
            &iv,
            aad.as_bytes(),
            &un(&v["ct"])
        )
        .unwrap()[..],
        entries
    );
    assert_eq!(
        w.pqz_key(0, 1)
            .unwrap()
            .open_balance_cache(b.as_bytes())
            .err(),
        Some(Error::Aead)
    );
    assert_eq!(
        k.open_balance_cache(br#"{"iv":"AA"}"#).err(),
        Some(Error::Argument)
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// The vector files of this build's set, through the facade (feature `vectors`: the generator's keys and randomness).
// ---------------------------------------------------------------------------------------------------------------------------

#[cfg(feature = "vectors")]
mod vectors {
    use super::*;
    use scaas_ua::facade::pqz::Draw;

    fn pv(name: &str) -> Value {
        let dir = if st::SET == "n2048-kmax1024" {
            String::new()
        } else {
            format!("{}/", st::SET)
        };
        let p = format!(
            "{}/../../smartcontracts/vectors/pqz/{dir}{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}")))
            .unwrap()
    }
    fn s32(v: &Value) -> [u8; 32] {
        h(v).try_into().unwrap()
    }
    fn key(v: &Value) -> PqzKey {
        PqzKey::vectors_from_seed32(&s32(&v["keygen"])).unwrap()
    }
    fn pk_of(v: &Value) -> Vec<u8> {
        pqz_ffi::pqzl::keygen(&s32(&v["keygen"]))
            .unwrap()
            .pk
            .to_vec()
    }
    /// 20-byte values as words (the generator left-pads every field).
    fn word(v: &Value) -> String {
        let b = h(v);
        hx(&[vec![0u8; 32 - b.len()], b].concat())
    }
    fn with_id(stmt: &[u8], id: &Word) -> Vec<u8> {
        let mut s = stmt.to_vec();
        s[32..64].copy_from_slice(id);
        s
    }
    /// A vector row's header as a caller sends it.
    fn header_of(r: &Value) -> Value {
        let f = &r["header"];
        let mut o = json!({});
        for k in [
            "chainId",
            "fee",
            "sendCounter",
            "p",
            "validUntilBlock",
            "shieldIn",
        ] {
            o[k] = f[k].clone();
        }
        for k in ["token", "registry"] {
            o[k] = json!(hx(&h(&f[k])));
        }
        for k in ["fromUA", "beneficiaryUA", "chainUid", "envelopeBinding"] {
            if !f[k].is_null() {
                o[k] = json!(word(&f[k]));
            }
        }
        o
    }
    fn salt(r: &Value) -> Option<[u8; 16]> {
        r["header"]["salt"]
            .as_str()
            .map(|_| h(&r["header"]["salt"]).try_into().unwrap())
    }
    fn row(file: &Value, f: impl Fn(&Value) -> bool) -> &Value {
        file["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| f(r))
            .unwrap()
    }

    #[test]
    fn keygen_rows_through_the_facade() {
        unlock();
        let rows = pv("keygen.json")["rows"].as_array().unwrap().clone();
        assert!(!rows.is_empty());
        for r in rows {
            let k = PqzKey::vectors_from_seed32(&s32(&r["seed"])).unwrap();
            assert_eq!(
                hx(&scaas_ua::keccak256(&k.pk())),
                hx(&h(&r["pk_keccak"])),
                "{}",
                r["seed"]
            );
        }
    }

    /// `memo_open`: the sender's memo (and its edits: resize, flip) opened under the row's key seed through `openMemo`; a
    /// `"none"` result is `Argument`.
    #[test]
    fn memo_open_rows_through_the_facade() {
        unlock();
        let f = pv("statement_transfer_multi.json");
        let mut n = 0;
        for r in f["memo_open"].as_array().unwrap() {
            let case = row(&f, |x| x["case"] == r["case"]);
            let hd = &case["header"];
            let mut memo = h(&case["memo"]["memo"]);
            for e in r["edits"].as_array().unwrap() {
                if let Some(l) = e["resize"].as_u64() {
                    memo.resize(l as usize, 0);
                } else {
                    memo[e["flip"][0].as_u64().unwrap() as usize] ^=
                        1 << e["flip"][1].as_u64().unwrap();
                }
            }
            let k = PqzKey::vectors_from_seed32(&s32(&r["key_seed"])).unwrap();
            let req = json!({"chainUid": word(&hd["chainUid"]), "token": hx(&h(&hd["token"])), "fromUA": word(&hd["fromUA"]),
                "sendCounter": hd["sendCounter"], "memo": hx(&memo)});
            let o = call(&k, "rawOpenMemo", &req);
            let name = r["name"].as_str().unwrap();
            if r["result"] == "none" {
                assert_eq!(o.err(), Some(Error::Argument), "{name}");
            } else {
                let o = o.unwrap();
                assert_eq!(o["auditorOn"], r["result"]["auditorOn"], "{name}");
                let want: Vec<Value> = r["result"]["legs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|l| json!({"amount": l[0], "ua": word(&l[1])}))
                    .collect();
                assert_eq!(o["legs"], json!(want), "{name}");
            }
            n += 1;
        }
        assert_eq!(n, f["memo_open"].as_array().unwrap().len());
        assert!(n > 0);
    }

    /// T15b (F10): every op 7 statement row at the generator's randomness, per `mode`, the row's `memoHash` given (T20d2:
    /// pqz-core's rows carry `keccak256(salt ‖ sealedMemo)`, a statement word and not a release's formula): HASH gives the row's
    /// statement and its memo; BUNDLE the same statement and no memo. No word or byte depends on the mode.
    #[test]
    fn multi_rows_per_mode() {
        unlock();
        let f = pv("statement_transfer_multi.json");
        let mut n = 0;
        for st_row in f["rows"].as_array().unwrap() {
            let want = h(&st_row["stmt"]);
            let Stmt::Multi(m) = st::parse(7, &want).unwrap() else {
                panic!()
            };
            let o = &st_row["objects"];
            let legs: Vec<Value> = (0..m.m)
                .map(|j| json!({"pk": hx(&pk_of(&o["pks"][j])), "ua": word(&o["uas"][j]), "amount": o["out"]["values"][j]}))
                .collect();
            let mut req = merge(
                header_of(st_row),
                json!({"proofSystemId": hx(&PQZL_ID), "legs": legs, "T": hx(m.t), "memoHash": word(&st_row["header"]["memoHash"])}),
            );
            if m.pk_a.is_some() {
                req["pkA"] = json!(hx(&pk_of(&o["pk_a"])));
            }
            let k = key(&o["pk_f"]);
            let d = Draw::vectors(
                [7; 32],
                Some(s32(&o["out"]["seed_enc"])),
                salt(st_row),
                Some(s32(&st_row["memo"]["key_seed"])),
            );
            let run = |mode: &str| -> Value {
                serde_json::from_str(
                    &k.vectors_call(
                        "rawProveTransferMulti",
                        merge(req.clone(), json!({"mode": mode}))
                            .to_string()
                            .as_bytes(),
                        &d,
                    )
                    .unwrap(),
                )
                .unwrap()
            };
            let case = st_row["case"].as_str().unwrap();
            let hash = run("HASH");
            assert_eq!(
                h(&hash["stmt"]),
                with_id(&want, &PQZL_ID),
                "{case}: HASH statement"
            );
            let memo = h(&hash["memo"]);
            assert_eq!(memo, h(&st_row["memo"]["memo"]), "{case}: HASH memo");
            // the contract's `_memoHash`: keccak256(memo ‖ ownTag), the row's own_tag (early audit 2026-12-02, Codex PQH-4)
            assert_eq!(
                m.header[st::H_MEMO_HASH],
                scaas_ua::keccak256(&[&memo[..], &h(&st_row["memo"]["own_tag"])[..]].concat()),
                "{case}: the row's memoHash (pqz-core's word)"
            );
            let bundle = run("BUNDLE");
            assert_eq!(
                h(&bundle["stmt"]),
                with_id(&want, &PQZL_ID),
                "{case}: BUNDLE statement"
            );
            assert_eq!(bundle.get("memo"), None, "{case}: BUNDLE memo");
            n += 1;
        }
        assert!(n > 0);
    }

    /// One proof row: its statement rebuilt through the facade equals the statement file's, and the proof equals the row's.
    fn check(sys: &str, id: &Word, r: &Value, got: &Value, want_stmt: &[u8]) {
        let name = format!("{sys} {} {}", r["form"], r["statement"]);
        assert_eq!(h(&got["stmt"]), with_id(want_stmt, id), "{name}: statement");
        assert_eq!(
            scaas_ua::keccak256(&h(&got["proof"])).to_vec(),
            h(&r["proof_keccak"]),
            "{name}: proof"
        );
    }

    /// Every row of `proof_pqzl.json` and `proof_pqzh.json` (where this set has PQZH): statement and proof through the facade.
    #[test]
    fn proof_rows_through_the_facade() {
        unlock();
        let files = [
            ("statement_transfer.json", pv("statement_transfer.json")),
            ("statement_burn.json", pv("statement_burn.json")),
            ("statement_refresh.json", pv("statement_refresh.json")),
            ("statement_register.json", pv("statement_register.json")),
            ("statement_disclose.json", pv("statement_disclose.json")),
            (
                "statement_transfer_multi.json",
                pv("statement_transfer_multi.json"),
            ),
        ];
        let file = |n: &Value| &files.iter().find(|f| f.0 == n.as_str().unwrap()).unwrap().1;
        let mut systems = vec![("pqzl", PQZL_ID, pv("proof_pqzl.json"))];
        if pqz_ffi::PQZH {
            systems.push(("pqzh", PQZH_ID, pv("proof_pqzh.json")));
        }
        let mut n = 0;
        for (sys, id, proofs) in &systems {
            for r in proofs["rows"].as_array().unwrap() {
                let s = &r["statement"];
                let f = file(&s["file"]);
                let rnd: [u8; 32] = s32(&r["rnd32"]);
                let d = |seed: &Value, salt: Option<[u8; 16]>, memo: Option<[u8; 32]>| {
                    Draw::vectors(rnd, seed.as_str().map(|_| s32(seed)), salt, memo)
                };
                let idh = hx(id);
                let (got, want) = if let Some(c) = s["case"].as_str() {
                    // op 7
                    let st_row = row(f, |x| x["case"] == c);
                    let want = h(&st_row["stmt"]);
                    let Stmt::Multi(m) = st::parse(7, &want).unwrap() else {
                        panic!()
                    };
                    let o = &st_row["objects"];
                    let legs: Vec<Value> = (0..m.m)
                        .map(|j| json!({"pk": hx(&pk_of(&o["pks"][j])), "ua": word(&o["uas"][j]), "amount": o["out"]["values"][j]}))
                        .collect();
                    let mut req = merge(
                        header_of(st_row),
                        json!({"proofSystemId": idh, "legs": legs, "T": hx(m.t), "mode": "HASH",
                        "memoHash": word(&st_row["header"]["memoHash"])}),
                    );
                    if m.pk_a.is_some() {
                        req["pkA"] = json!(hx(&pk_of(&o["pk_a"])));
                    }
                    let k = key(&o["pk_f"]);
                    let got: Value = serde_json::from_str(
                        &k.vectors_call(
                            "rawProveTransferMulti",
                            req.to_string().as_bytes(),
                            &d(
                                &o["out"]["seed_enc"],
                                salt(st_row),
                                Some(s32(&st_row["memo"]["key_seed"])),
                            ),
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    assert_eq!(h(&got["memo"]), h(&st_row["memo"]["memo"]), "{c}: memo");
                    (got, want)
                } else if let Some(c) = s["disclosure"].as_str() {
                    let dr = f["disclosures"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|x| x["case"] == c)
                        .unwrap();
                    let want = h(&dr["stmt"]);
                    let k = key(&dr["objects"]["pk"]);
                    let got = k.vectors_call(
                        "rawProveDisclose",
                        json!({"stmt": hx(&with_id(&want, id))})
                            .to_string()
                            .as_bytes(),
                        &d(&Value::Null, None, None),
                    );
                    (serde_json::from_str(&got.unwrap()).unwrap(), want)
                } else {
                    let form = s["form"].as_str().unwrap();
                    let st_row = row(f, |x| x["form"] == form);
                    let want = h(&st_row["stmt"]);
                    let o = &st_row["objects"];
                    let got = match form {
                        "REGISTER" => {
                            let (stmt, proof) = key(&o["pk"])
                                .vectors_register_message(
                                    id,
                                    &s32(&st_row["words"]["message"]),
                                    &rnd,
                                )
                                .unwrap();
                            json!({"stmt": hx(&stmt), "proof": hx(&proof)})
                        }
                        "DISCLOSE-SENDER" | "DISCLOSE-RECEIVER" | "DISCLOSE-AUDITOR" => {
                            let (k, cmd, req) = if form == "DISCLOSE-SENDER" {
                                let req = json!({"stmt": hx(&with_id(&want, id)), "fromUA": hx(&[0xA1; 32]), "sendCounter": 3,
                                    "salt": hx(&[0x5A; 16]), "auditorOn": o["ct"]["recipients"].as_array().unwrap().len() == 3});
                                // any sender handle: the witness is the encryption's; pk_f stands in for the other recipients
                                (
                                    PqzKey::vectors_from_seed32(&s32(&o["ct"]["recipients"][1]))
                                        .unwrap(),
                                    "rawProveDiscloseSender",
                                    req,
                                )
                            } else {
                                (
                                    key(&o["pk"]),
                                    "rawProveDisclose",
                                    json!({"stmt": hx(&with_id(&want, id))}),
                                )
                            };
                            serde_json::from_str(
                                &k.vectors_call(
                                    cmd,
                                    req.to_string().as_bytes(),
                                    &d(&o["ct"]["seed_enc"], None, None),
                                )
                                .unwrap(),
                            )
                            .unwrap()
                        }
                        _ => {
                            let op = r["op"].as_u64().unwrap() as u8;
                            let Stmt::Debit(db) = st::parse(op, &want).unwrap() else {
                                panic!()
                            };
                            let hd = &st_row["header"];
                            let mut req = merge(
                                header_of(st_row),
                                json!({"proofSystemId": idh, "T": hx(db.t), "memoHash": word(&hd["memoHash"])}),
                            );
                            let cmd = match form {
                                "TRANSFER" | "TRANSFER0" => {
                                    req["toUA"] = json!(word(&hd["toUA"]));
                                    req["pkT"] = json!(hx(db.pk_t.unwrap()));
                                    req["amount"] = o["out"]["values"][0].clone();
                                    if let Some(a) = db.pk_a {
                                        req["pkA"] = json!(hx(a));
                                    }
                                    "rawProveTransfer"
                                }
                                "BURN" => {
                                    req["amount"] = hd["amount"].clone();
                                    req["recipient"] = json!(word(&hd["recipient"]));
                                    "rawProveBurn"
                                }
                                "REFRESH" => "rawProveRefresh",
                                other => panic!("{other}"),
                            };
                            let k = key(&o["pk_f"]);
                            serde_json::from_str(
                                &k.vectors_call(
                                    cmd,
                                    req.to_string().as_bytes(),
                                    &d(&o["out"]["seed_enc"], salt(st_row), None),
                                )
                                .unwrap(),
                            )
                            .unwrap()
                        }
                    };
                    (got, want)
                };
                check(sys, id, r, &got, &want);
                n += 1;
            }
        }
        let want_rows: usize = systems
            .iter()
            .map(|s| s.2["rows"].as_array().unwrap().len())
            .sum();
        assert_eq!(n, want_rows);
        eprintln!("proof rows through the facade: {n}");
    }
}

/// T15n (CTR-UA-0029, owner 2026-11-07): `pickDecoys` through the PQZ facade, op 7's decoys from the reading layer's candidates
/// (the `0x0142` list up to the sync point): `count` distinct candidates, never an excluded UA, uniform by default and weighted
/// by the optional activity filter's `weights`; too few is `Argument`; no key (a revoked handle still answers). The
/// distribution is `facade::decoys`'s unit tests (chi-square at a fixed seed).
#[test]
fn pick_decoys() {
    unlock();
    let w = wallet();
    let k = w.pqz_key(0, 0).unwrap();
    let c: Vec<String> = (1u8..=8).map(|i| hx(&[i; 32])).collect();
    let ex = [c[0].clone(), c[5].clone()];
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..50 {
        let d = call(
            &k,
            "pickDecoys",
            &json!({"candidates": c, "exclude": ex, "count": 3}),
        )
        .unwrap()["decoys"]
            .clone();
        let d: Vec<String> = serde_json::from_value(d).unwrap();
        assert_eq!(d.len(), 3);
        assert_eq!(
            d.iter().collect::<std::collections::BTreeSet<_>>().len(),
            3,
            "no duplicates"
        );
        assert!(
            d.iter().all(|u| c.contains(u) && !ex.contains(u)),
            "candidates only, never excluded"
        );
        seen.extend(d);
    }
    assert_eq!(
        seen.len(),
        6,
        "every eligible candidate drawn at some point"
    );
    // `recipient` (excluded implicitly): `legs` the recipient and the decoys, the recipient once, in a shuffled order
    let (mut first, mut last) = (0, 0);
    for _ in 0..50 {
        let o = call(
            &k,
            "pickDecoys",
            &json!({"candidates": c, "exclude": ex, "count": 3, "recipient": c[2]}),
        )
        .unwrap();
        let (d, legs): (Vec<String>, Vec<String>) = (
            serde_json::from_value(o["decoys"].clone()).unwrap(),
            serde_json::from_value(o["legs"].clone()).unwrap(),
        );
        assert!(
            !d.contains(&c[2])
                && legs.len() == 4
                && legs.iter().filter(|u| **u == c[2]).count() == 1,
            "{o}"
        );
        assert!(d.iter().all(|u| legs.contains(u)));
        first += usize::from(legs[0] == c[2]);
        last += usize::from(legs[3] == c[2]);
    }
    assert!(
        first > 0 && last > 0 && first < 50 && last < 50,
        "the recipient's position varies: {first} first, {last} last"
    );
    // the filter's weights: weight 0 never drawn; every positive one needed
    let d = call(
        &k,
        "pickDecoys",
        &json!({"candidates": c, "exclude": ex, "count": 2, "weights": [1, 1, 0, 5, 0, 0, 0, 0]}),
    )
    .unwrap();
    let mut d: Vec<String> = serde_json::from_value(d["decoys"].clone()).unwrap();
    d.sort();
    assert_eq!(d, [c[1].clone(), c[3].clone()]);
    assert_eq!(
        call(
            &k,
            "pickDecoys",
            &json!({"candidates": c, "exclude": ex, "count": 7})
        )
        .err(),
        Some(Error::Argument),
        "too few"
    );
    assert_eq!(
        call(&k, "pickDecoys", &json!({"candidates": c, "count": 1})).err(),
        Some(Error::Argument),
        "exclude is named"
    );
    w.lock();
    assert_eq!(
        call(
            &k,
            "pickDecoys",
            &json!({"candidates": c, "exclude": ex, "count": 6})
        )
        .unwrap()["decoys"]
            .as_array()
            .unwrap()
            .len(),
        6,
        "no key used"
    );
}

/// Plan T16 part 3: `pqz_auth_message` of each debit statement row and its `auth_proof` (the bytes `proofHash` binds,
/// ARCH-POS-0033) gives, typed in the token's domain, the row's `auth_digest` (`PqzCore.authDigest`, pqz-core `pqz-vectors`);
/// another proof gives another digest; the named auditor (ABS-0001) is the row's, 0 without the copies; a refused `op`, a
/// statement shorter than its header and an auditor named without its copy are `Argument`.
#[test]
fn pqz_auth_message_rows() {
    use scaas_ua::facade::pqz::{pqz_auth_message, NamedAuditor};
    // the rows' named auditor (pqz-core `pqz-vectors`, `AUTH_AUDITOR`)
    let on = NamedAuditor {
        ua: scaas_ua::keccak256(b"pqz-vectors: PqzAuth.auditorUA"),
        key_version: 7,
        check: 2,
    };
    let none = NamedAuditor::default();
    let mut audited = 0;
    let set = pqz_set().name;
    for (file, op) in [
        ("statement_transfer", 1u8),
        ("statement_burn", 2),
        ("statement_transfer_multi", 7),
    ] {
        // n2048-kmax1024's vectors sit at the directory's root, every other set's in its own directory
        let dir = if set == "n2048-kmax1024" {
            String::new()
        } else {
            format!("{set}/")
        };
        let p = format!(
            "{}/../../smartcontracts/vectors/pqz/{dir}{file}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        for r in v["rows"].as_array().unwrap() {
            let stmt = hex::decode(r["stmt"].as_str().unwrap()).unwrap();
            assert_eq!(
                hex::encode(scaas_ua::keccak256(&stmt)),
                r["stmt_keccak"]["pqzl"].as_str().unwrap(),
                "{file}"
            );
            let proof = hex::decode(r["auth_proof"].as_str().unwrap()).unwrap();
            let w = |i: usize| &stmt[i * 32..i * 32 + 32];
            let aud = if w(14)[31] == 1 { &on } else { &none };
            audited += usize::from(aud == &on);
            let m = pqz_auth_message(op, &stmt, &proof, aud).unwrap();
            let chain_id = u64::from_be_bytes(w(2)[24..].try_into().unwrap());
            let td = scaas_ua::wallet::scaas_typed_data(
                "PqzAuth",
                Some("SCaaS PqzToken"),
                &w(3)[12..].try_into().unwrap(),
                chain_id,
                &w(16).try_into().unwrap(),
                &m,
            )
            .unwrap();
            assert_eq!(
                hex::encode(td.digest().unwrap()),
                r["auth_digest"]["pqzl"].as_str().unwrap(),
                "{file}"
            );
            let other = pqz_auth_message(op, &stmt, &proof[1..], aud).unwrap();
            assert_ne!(
                m["proofHash"], other["proofHash"],
                "{file}: the proof is bound"
            );
        }
    }
    assert!(audited > 0, "a row with the auditor's copies");
    let stmt = vec![0u8; 700];
    assert!(pqz_auth_message(1, &stmt, b"p", &none).is_ok(), "control");
    assert_eq!(
        pqz_auth_message(1, &stmt, b"p", &on).unwrap_err(),
        Error::Argument,
        "an auditor named without its copy"
    );
    assert_eq!(
        pqz_auth_message(3, &stmt, b"p", &none).unwrap_err(),
        Error::Argument
    );
    assert_eq!(
        pqz_auth_message(1, &stmt[..639], b"p", &none).unwrap_err(),
        Error::Argument
    );
}

/// CLI-SGN-0089: a cosigner of an `msig`'s op 1 and op 7. With the group's PQZ key each leg's amount is recovered from the
/// statement; without it the amounts are the building member's word, flagged; either way the signature is the slot's of `PqzAuth`.
/// A leg that does not compare, a debit of another UA, another op and a token with the opening give nothing to sign; what the
/// statement alone refuses is refused before the key is used, and nothing is decrypted.
#[cfg(feature = "vectors")]
#[test]
fn an_msig_cosigner_checks_the_amounts_or_is_told_they_are_not() {
    use scaas_ua::facade::pqz::{
        vectors_decrypts, vectors_key_uses, CosignLeg, CosignTerms, NamedAuditor,
    };
    use scaas_ua::ua_portable::check_authorization_current;
    use scaas_ua::wallet::{scaas_purpose, scaas_typed_data, Slot, UaKey};
    unlock();
    let w = wallet();
    let [a, b, c, z] = [0, 1, 2, 3].map(|i| w.pqz_key(i, 0).unwrap());
    let id = |k: &UaKey| scaas_ua::derive_ua(0x0131, &k.key_data(), false).unwrap();
    // the members ascend by their ids
    let mut keys = [0, 1].map(|i| w.ua_key(0x0131, 0, i).unwrap());
    keys.sort_by_key(id);
    let [k0, k1] = keys;
    let msig = |t| scaas_ua::encode_msig(t, &[(0x0131, id(&k0), 1), (0x0131, id(&k1), 1)]);
    let (first, other) = (msig(1), msig(2));
    let group = scaas_ua::derive_ua(0x0120, &first, false).unwrap();
    let from = json!({"fromUA": hx(&group), "proofSystemId": hx(&PQZL_ID), "T": hx(&balance(&a, 1000)), "memoHash": hx(&[0xD1; 32])});
    let out = |cmd: &str, ctr: u64, own: Value| {
        let o = call(&a, cmd, &merge(header(ctr), merge(from.clone(), own))).unwrap();
        (h(&o["stmt"]), h(&o["proof"]))
    };
    let to = json!([{"pk": hx(&b.pk()), "ua": hx(&[0xB0; 32]), "amount": 250}, {"pk": hx(&z.pk()), "ua": hx(&[0xB1; 32]), "amount": 40}]);
    let seven = json!({"legs": to, "mode": "HASH", "pkA": hx(&c.pk())});
    let seven = out("rawProveTransferMulti", 9, seven);
    let one =
        json!({"toUA": hx(&[0xB0; 32]), "pkT": hx(&b.pk()), "pkA": hx(&c.pk()), "amount": 77});
    let one = out("rawProveTransfer", 8, one);
    let burn = json!({"amount": 5, "recipient": hx(&[7; 32])});
    let burn = out("rawProveBurn", 9, burn);
    let leg = |k: &PqzKey, amount| CosignLeg {
        pqz_key_hash: scaas_ua::key_hash_of(0x0142, &k.pk()).unwrap().unwrap(),
        amount,
    };
    let sign = |t: &CosignTerms, first: &[u8]| {
        let slot = Slot::Member { index: 1, key: &k1 };
        t.cosign(first, &|_, _| None, &|_| None, None, &slot)
    };
    let decrypts = vectors_decrypts();
    let aud = NamedAuditor {
        ua: [0xA0; 32],
        key_version: 3,
        check: 0,
    };
    let none = NamedAuditor::default();
    for (op, (s, p), want) in [
        (1, &one, vec![leg(&b, 77)]),
        (7, &seven, vec![leg(&b, 250), leg(&z, 40)]),
    ] {
        let checked = CosignTerms::checked(op, s, p, &aud, &a).unwrap();
        assert!(checked.amounts_checked(), "op {op}");
        assert!(checked.legs() == want, "op {op}: each leg in its order");
        let text = format!("{checked:?}");
        assert!(!text.contains("77") && !text.contains("250"), "{text}");
        // without the key: the member's word, which may lie, and the flag says that nobody checked it
        let lie: Vec<u64> = want.iter().map(|l| l.amount + 1).collect();
        let stated = CosignTerms::stated(op, s, p, &aud, &lie).unwrap();
        assert!(!stated.amounts_checked(), "op {op}");
        assert_eq!(stated.legs()[0].amount, want[0].amount + 1);
        assert!(stated.legs()[0].pqz_key_hash == want[0].pqz_key_hash);
        for n in [0, want.len() + 1] {
            let e = CosignTerms::stated(op, s, p, &aud, &vec![1; n]).err();
            assert_eq!(e, Some(Error::Argument), "op {op}: {n} amounts");
        }

        // the slot's signature is the group's authorization of `PqzAuth` in the token's domain
        let auth = scaas_ua::facade::pqz::pqz_auth_message(op, s, p, &aud).unwrap();
        assert_eq!((checked.auth(), stated.auth()), (&auth, &auth));
        assert_eq!(auth["auditorUA"], hx(&aud.ua), "op {op}: the auditor named");
        assert_eq!(auth["auditorKeyVersion"], "3");
        let (token, uid) = ([0x11; 20], [0xC1; 32]);
        let td = scaas_typed_data("PqzAuth", None, &token, 22779, &uid, &auth).unwrap();
        let (purpose, digest) = (scaas_purpose(&td).unwrap(), td.digest().unwrap());
        let domain = scaas_ua::Domain {
            generation: 1,
            chain_id: 22779,
            registry: [0x22; 20],
            chain_uid: uid,
        };
        let member = |m: [u8; 32]| {
            let k = [&k0, &k1].into_iter().find(|k| id(k) == m)?;
            Some((0x0131, k.key_data().to_vec()))
        };
        for t in [&checked, &stated] {
            let sig = [sign(t, &first).unwrap()];
            let ok = check_authorization_current(
                &first,
                &group,
                &purpose,
                &digest,
                &[],
                &sig,
                &domain,
                &member,
                &|_, _| None,
                Some(&|_, _| true),
            );
            assert!(ok.is_ok(), "op {op}: {ok:?}");
            assert_eq!(sign(t, &other).err(), Some(Error::Argument), "another msig");
        }

        // each leg's `u` and `v` changed alone: nothing to approve
        let parts: Vec<&[u8]> = match st::parse(op, s).unwrap() {
            Stmt::Debit(d) => vec![d.u, d.v_t.unwrap()],
            Stmt::Multi(m) => vec![m.u(0), m.v(0), m.v(1)],
            _ => panic!("a transfer"),
        };
        for (i, x) in parts.iter().enumerate() {
            let mut moved = s.clone();
            moved[x.as_ptr() as usize - s.as_ptr() as usize + 7] ^= 1;
            let e = CosignTerms::checked(op, &moved, p, &aud, &a).err();
            assert_eq!(e, Some(Error::PolicyRefused), "op {op}: part {i}");
        }
        let uses = vectors_key_uses();
        let mut split = s.clone();
        split[32..64].copy_from_slice(&st::PQZL_SPLIT_ID);
        let e = CosignTerms::checked(op, &split, p, &aud, &a).err();
        assert_eq!(e, Some(Error::PqzSetMismatch), "op {op}: the opening");
        let e = CosignTerms::stated(op, &split, p, &aud, &lie).err();
        assert_eq!(e, Some(Error::PqzSetMismatch), "op {op}: the opening");
        let e = CosignTerms::checked(op, s, p, &aud, &b).err();
        assert_eq!(e, Some(Error::Argument), "op {op}: another PQZ key");
        assert_eq!(vectors_key_uses(), uses, "op {op}: before the key");
    }
    // PQP-0005: a hidden pool deposit's step 1 is signed by its own checked call, never here
    let mut sunk = one.0.clone();
    sunk[st::H_TO * 32..][..32].copy_from_slice(&scaas_ua::pqz_pool_sink());
    let sunk = CosignTerms::stated(1, &sunk, &one.1, &aud, &[77]).unwrap();
    assert_eq!(
        sign(&sunk, &first).err(),
        Some(Error::Argument),
        "to the pool's sink"
    );
    // op 2 names its amount in the clear
    let e = CosignTerms::checked(2, &burn.0, &burn.1, &none, &a).err();
    assert_eq!(e, Some(Error::Argument));
    let e = CosignTerms::stated(2, &burn.0, &burn.1, &none, &[5]).err();
    assert_eq!(e, Some(Error::Argument));
    assert_eq!(vectors_decrypts(), decrypts, "nothing decrypted");
    w.lock();
    let e = CosignTerms::checked(1, &one.0, &one.1, &aud, &a).err();
    assert_eq!(e, Some(Error::KeyRevoked), "a locked store is no verdict");
}
