// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! T20b second sync: the factory's chain-neutral creation address (chain-neutral releases spec §2.1, §4, §6.4; CTR-TOK-0029), the
//! CREATE3 predictor a signer shows before a `UACreateToken` / `UACreateDex` / `UACreateInstance`, against
//! `smartcontracts/vectors/factory/create3_kat.json` (written by forge, `test/v2/Create3Kat.t.sol`; clientkeys `factory.js` reads
//! the same rows). UNAUDITED.
use scaas_ua::factory::{
    clone_env, clone_runtime, create3_address, create3_salt, create_public_wraps_calldata,
    decode_created_public_wraps, decode_public_wraps, env_bytes, public_wrap_address,
    public_wrap_salt, Create3, PublicWrapError, PublicWrapPlaces, PublicWraps, WrapKind,
    PROXY_INITCODE, PROXY_INITCODE_HASH,
};
use scaas_ua::keccak256;
use serde_json::Value;

fn kat() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/factory/create3_kat.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn fixed<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn small(v: &Value) -> u16 {
    v.as_u64().unwrap().try_into().unwrap()
}

/// The proxy's init code and its hash are the pinned ones; every row `(factory, creatorId, contractClass, kind, salt)` gives the
/// row's `s`, CREATE2 proxy and CREATE3 instance (a native and a derived creator, classes 1 to 3, a zero and a non-zero salt);
/// one changed input at a time gives another address.
#[test]
fn create3_kat_rows() {
    let k = kat();
    assert_eq!(PROXY_INITCODE.to_vec(), bytes(&k["proxyInitCode"]));
    assert_eq!(PROXY_INITCODE_HASH, fixed::<32>(&k["proxyInitCodeHash"]));
    assert_eq!(keccak256(&PROXY_INITCODE), PROXY_INITCODE_HASH);
    let factory: [u8; 20] = fixed(&k["factory"]);
    let rows = k["rows"].as_array().unwrap();
    for r in rows {
        let (id, class, kind, salt) = (
            fixed::<32>(&r["creatorId"]),
            small(&r["contractClass"]),
            small(&r["kind"]),
            fixed::<32>(&r["salt"]),
        );
        let s = create3_salt(&id, class, kind, &salt);
        assert_eq!(s, fixed::<32>(&r["s"]), "s");
        let Create3 {
            s: s2,
            proxy,
            instance,
        } = create3_address(&factory, &id, class, kind, &salt);
        assert_eq!(
            (s2, proxy, instance),
            (s, fixed::<20>(&r["proxy"]), fixed::<20>(&r["instance"])),
            "{r}"
        );
        let other = |f: &[u8; 20], i: &[u8; 32], c: u16, kd: u16, sl: &[u8; 32]| {
            create3_address(f, i, c, kd, sl).instance
        };
        let mut flip = id;
        flip[31] ^= 1;
        assert_ne!(
            other(&factory, &flip, class, kind, &salt),
            instance,
            "another creator"
        );
        assert_ne!(
            other(&factory, &id, class ^ 1, kind, &salt),
            instance,
            "another class"
        );
        assert_ne!(
            other(&factory, &id, class, kind ^ 1, &salt),
            instance,
            "another kind"
        );
        let mut fsalt = salt;
        fsalt[0] ^= 1;
        assert_ne!(
            other(&factory, &id, class, kind, &fsalt),
            instance,
            "another salt"
        );
        let mut ff = factory;
        ff[19] ^= 1;
        assert_ne!(
            other(&ff, &id, class, kind, &salt),
            instance,
            "another factory"
        );
    }
    assert_eq!(rows.len(), 6);
}

/// The clone's runtime and its `ChainEnv` (chain-neutral spec §2, §6.4; owner 2026-11-08: the reference readers check `--registry`
/// against it): every KAT env (plain, PQZ, Zether, PqChat) parses from its clone's runtime (the init code less its 10-byte
/// prefix) to the env's fields, and builds back to the same bytes; a runtime that is not that proxy, or an env cut short,
/// lengthened, or past its bounds, is no env.
#[test]
fn chain_env_kat_rows() {
    let k = kat();
    let implementation: [u8; 20] = fixed(&k["implementation"]);
    for e in k["envs"].as_array().unwrap() {
        let (env, init) = (bytes(&e["env"]), bytes(&e["cloneInitCode"]));
        assert_eq!(env.len() as u64, e["envLength"].as_u64().unwrap());
        let runtime = &init[10..];
        assert_eq!(
            keccak256(runtime),
            fixed::<32>(&e["cloneRuntimeHash"]),
            "{}",
            e["name"]
        );
        let (imp, c) = clone_env(runtime).unwrap_or_else(|| panic!("{}", e["name"]));
        assert_eq!(imp, implementation);
        assert_eq!(
            (c.chain_uid.to_vec(), c.registry.to_vec()),
            (env[..32].to_vec(), env[32..52].to_vec()),
            "{}",
            e["name"]
        );
        assert_eq!(
            (c.gov_router.to_vec(), c.smart_key_account_impl.to_vec()),
            (env[52..72].to_vec(), env[72..92].to_vec())
        );
        assert_eq!(env_bytes(&c), env, "{}: the env builds back", e["name"]);
        assert_eq!(
            clone_runtime(&imp, &c),
            runtime.to_vec(),
            "{}: the runtime builds back",
            e["name"]
        );
        // not an env: another proxy byte, one byte short or long, the implementation's own code
        let mut head = runtime.to_vec();
        head[0] ^= 1;
        assert!(clone_env(&head).is_none(), "another proxy head");
        let mut tail = runtime.to_vec();
        tail[30] ^= 1;
        assert!(clone_env(&tail).is_none(), "another proxy tail");
        assert!(
            clone_env(&runtime[..runtime.len() - 1]).is_none(),
            "one byte short"
        );
        assert!(
            clone_env(&[runtime, &[0][..]].concat()).is_none(),
            "one byte more"
        );
        assert!(clone_env(&runtime[..45]).is_none(), "the proxy alone");
        assert!(clone_env(&[]).is_none(), "no code");
    }
    // the bounds: at most 5 deps (zether-pool L2 Task 13, the KAT's `zether-pool` row above) and 2 params, `hedera` a bool
    let c = clone_env(&bytes(&k["envs"][0]["cloneInitCode"])[10..])
        .unwrap()
        .1;
    let at = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut rt = clone_runtime(&implementation, &c);
        f(&mut rt);
        clone_env(&rt)
    };
    assert!(at(&|_| {}).is_some(), "positive control");
    assert!(at(&|rt| rt[45 + 92] = 2).is_none(), "hedera 2");
    assert!(
        at(&|rt| {
            rt[45 + 93] = 6;
            rt.splice(45 + 94..45 + 94, [0u8; 120]);
        })
        .is_none(),
        "six deps"
    );
}

fn pw() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/factory/public_wraps.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn wrap_kind(v: &Value) -> WrapKind {
    match v.as_u64().unwrap() {
        0 => WrapKind::Zether,
        1 => WrapKind::Pqz,
        k => panic!("wrap_kind {k}"),
    }
}

/// Public wraps (PWR-0004, PWR-0015, PWR-0016): every row of `public_wraps.json` gives its salt and address, the token kind
/// 3 / 5 only inside the formula; `d` outside {0, 2, 6} is refused.
#[test]
fn public_wraps_address_rows() {
    let k = pw();
    let factory: [u8; 20] = fixed(&k["factory"]);
    let rows = k["rows"].as_array().unwrap();
    for r in rows {
        let (u, wk, d) = (
            fixed::<20>(&r["underlying"]),
            wrap_kind(&r["wrap_kind"]),
            r["d"].as_u64().unwrap() as u8,
        );
        assert_eq!(wk.token_kind(), small(&r["token_kind"]), "{r}");
        assert_eq!(
            public_wrap_salt(&u, d).unwrap(),
            fixed::<32>(&r["salt"]),
            "{r}"
        );
        assert_eq!(
            public_wrap_address(&factory, &u, wk, d).unwrap(),
            fixed::<20>(&r["address"]),
            "{r}"
        );
    }
    assert_eq!(rows.len(), 12);
    let u = fixed::<20>(&rows[0]["underlying"]);
    for d in [1u8, 3, 7, 255] {
        assert_eq!(
            public_wrap_address(&factory, &u, WrapKind::Zether, d),
            Err(PublicWrapError::D(d)),
            "d = {d}"
        );
    }
    assert!(
        public_wrap_address(&factory, &u, WrapKind::Zether, 6).is_ok(),
        "control"
    );
}

/// The entry's calldata from named fields equals the vector's `calldata` column byte for byte.
#[test]
fn public_wraps_calldata_rows() {
    let k = pw();
    let calls = k["calls"].as_array().unwrap();
    for c in calls {
        assert_eq!(
            create_public_wraps_calldata(&fixed(&c["underlying"]), wrap_kind(&c["wrap_kind"])),
            bytes(&c["calldata"]),
            "{c}"
        );
    }
    assert_eq!(calls.len(), 4);
}

/// `publicWraps`'s six words decode into the `answer` column's six named places; the entry's three words into the
/// `returned` column's three; neither decoder takes the other's length, a length one off, or a word with a high byte.
#[test]
fn public_wraps_decoders() {
    let k = pw();
    let (a, r) = (&k["answer"], &k["returned"]);
    let (ab, rb) = (bytes(&a["bytes"]), bytes(&r["bytes"]));
    let p = |v: &Value, n: &str| fixed::<20>(&v["places"][n]);
    let w = decode_public_wraps(&ab).unwrap();
    assert_eq!(
        w,
        PublicWraps {
            zether: PublicWrapPlaces {
                d0: p(a, "zether_d0"),
                d2: p(a, "zether_d2"),
                d6: p(a, "zether_d6"),
            },
            pqz: PublicWrapPlaces {
                d0: p(a, "pqz_d0"),
                d2: p(a, "pqz_d2"),
                d6: p(a, "pqz_d6"),
            },
        }
    );
    assert_eq!(
        decode_created_public_wraps(&rb).unwrap(),
        PublicWrapPlaces {
            d0: p(r, "d0"),
            d2: p(r, "d2"),
            d6: p(r, "d6"),
        }
    );
    assert_eq!(ab.len(), 192);
    assert_eq!(rb.len(), 96);
    for n in [191, 193] {
        let mut b = ab.clone();
        b.resize(n, 0);
        assert_eq!(decode_public_wraps(&b), Err(PublicWrapError::Length(n)));
    }
    assert_eq!(decode_public_wraps(&rb), Err(PublicWrapError::Length(96)));
    for n in [95, 97] {
        let mut b = rb.clone();
        b.resize(n, 0);
        assert_eq!(
            decode_created_public_wraps(&b),
            Err(PublicWrapError::Length(n))
        );
    }
    assert_eq!(
        decode_created_public_wraps(&ab),
        Err(PublicWrapError::Length(192))
    );
    for i in [0, 11] {
        let mut b = ab.clone();
        b[32 * 2 + i] = 1;
        assert_eq!(
            decode_public_wraps(&b),
            Err(PublicWrapError::NotAnAddress(2))
        );
        let mut b = rb.clone();
        b[32 + i] = 1;
        assert_eq!(
            decode_created_public_wraps(&b),
            Err(PublicWrapError::NotAnAddress(1))
        );
    }
}
