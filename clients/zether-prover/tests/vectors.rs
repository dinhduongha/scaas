//! Committed vector files equal a fresh deterministic regeneration, and every proof in them
//! verifies through the JSON API (the same path the CLI and WASM use).

use serde_json::{json, Value};

#[cfg(not(feature = "bn254"))] // the legacy feature also generates the bn254 files, which now live in vectors/legacy/ua6/
#[test]
fn committed_vectors_are_current_and_verify() {
    let dir = format!("{}/vectors", env!("CARGO_MANIFEST_DIR"));
    for (name, v) in zether_prover::vectors::generate() {
        let on_disk: Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{dir}/{name}")).unwrap_or_else(|_| {
                panic!("{name} missing: run `cargo run --bin zether-cli vectors vectors`")
            }),
        )
        .unwrap();
        assert_eq!(
            on_disk, v,
            "{name} drifted: run `cargo run --bin zether-cli vectors vectors`"
        );
        let cmd = if name.starts_with("transfer_multi_") {
            "verifyTransferMulti"
        } else if name.starts_with("transfer_") {
            "verifyTransfer"
        } else if name.starts_with("burn_") {
            "verifyBurn"
        } else {
            continue;
        };
        let req = json!({"curve": v["curve"], "statement": v["statement"], "proof": v["proof"]});
        let out: Value =
            serde_json::from_str(&zether_prover::api::call(cmd, &req.to_string()).unwrap())
                .unwrap();
        assert_eq!(out["ok"], json!(true), "{name}: {out}");
        // A flipped bit in the proof is rejected.
        let mut p = v["proof"].as_str().unwrap().to_string();
        let i = p.len() - 1;
        p.replace_range(i.., if p.ends_with('0') { "1" } else { "0" });
        let req = json!({"curve": v["curve"], "statement": v["statement"], "proof": p});
        let out: Value =
            serde_json::from_str(&zether_prover::api::call(cmd, &req.to_string()).unwrap())
                .unwrap();
        assert_eq!(out["ok"], json!(false), "{name}");
    }
}

/// The committed `r33_keys.json` PoPs are portable (UA-8 P1): no chain fields, and they verify under `verify_pop`.
#[test]
fn r33_keys_reproduced() {
    use zether_prover::curve::{decode_point, Bls12381};
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/");
    let r: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}r33_keys.json")).unwrap())
            .unwrap();
    let h = |v: &serde_json::Value| hex::decode(&v.as_str().unwrap()[2..]).unwrap();
    let mut n = 0;
    for k in r["bls12381"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k.get("pop").is_some())
    {
        let pop = &k["pop"];
        for f in ["chainId", "chainUid", "registry", "pqzKeyHash"] {
            assert!(pop.get(f).is_none(), "{f}");
        }
        let y = decode_point::<Bls12381>(&h(&k["Y"])).unwrap();
        zether_prover::schnorr::verify_pop(&y, &h(&pop["pop"])).unwrap();
        n += 1;
    }
    assert!(n >= 2);
}

#[cfg(feature = "hazmat")] // ARCH-POS-0013: the raw commands (api::HAZMAT) exist only under `hazmat`
#[test]
fn api_roundtrip_mnemonic_keygen_prove_decrypt() {
    let mnemonic = zether_prover::vectors::MNEMONIC;
    let call = |cmd: &str, v: Value| -> Value {
        serde_json::from_str(&zether_prover::api::call(cmd, &v.to_string()).unwrap()).unwrap()
    };
    for curve in ["bls12381"] {
        let k0 = json!({"mnemonic": mnemonic, "coin": 60, "account": 0});
        let k1 = json!({"mnemonic": mnemonic, "coin": 60, "account": 1});
        let a = call("keygen", json!({"curve": curve, "key": k0}));
        let b = call("keygen", json!({"curve": curve, "key": k1}));
        let acc = call(
            "encrypt",
            json!({"curve": curve, "Y": a["Y"], "amount": 5000}),
        );
        let req = json!({
            "curve": curve, "key": k0, "chainId": 31337, "chainUid": "0x".to_string() + &"24".repeat(32),
            "token": "0x5fbdb2315678afecb367f032d93f642f64180aa3",
            "sendCounter": 0, "accSeq": 1, "validUntilBlock": 100, "acc": acc, "balance": 5000, "yTo": b["Y"], "amount": 1200,
        });
        let t = call("proveTransfer", req.clone());
        // review T2 M3: `unwrapBinding` only on a burn, never with `envelopeBinding`; an unwrap-bound burn gets no
        // `mtxUnshield` calldata (the token would refuse it).
        let ub = json!("0x".to_string() + &"cd".repeat(32));
        let with = |mut r: Value, k: &str| {
            r[k] = ub.clone();
            r
        };
        let err = |cmd: &str, r: Value| zether_prover::api::call(cmd, &r.to_string()).unwrap_err();
        assert!(err("proveTransfer", with(req.clone(), "unwrapBinding")).contains("proveBurn"));
        let mut burn = req.clone();
        burn["recipient"] = json!("0x".to_string() + &"ee".repeat(20));
        let ub_burn = with(burn.clone(), "unwrapBinding");
        assert!(call("proveBurn", ub_burn.clone())
            .get("directCalldata")
            .is_none());
        assert!(call("proveBurn", burn).get("directCalldata").is_some());
        assert!(err("proveBurn", with(ub_burn, "envelopeBinding")).contains("exclusive"));
        assert!(
            t.get("witness").is_none(),
            "secrets must not leave the API unless asked"
        );
        let single = hex::encode(zether_prover::envelope::selector(&format!(
            "mtxConfidentialTransferSingle({},bytes32,uint8,bytes)",
            zether_prover::envelope::single_type()
        )));
        assert!(
            t["directCalldata"]
                .as_str()
                .unwrap()
                .starts_with(&format!("0x{single}")),
            "direct selector (CTR-ZTH-45)"
        );
        let ok = call(
            "verifyTransfer",
            json!({"curve": curve, "statement": t["statement"], "proof": t["proof"]}),
        );
        assert_eq!(ok["ok"], json!(true));
        let d = call(
            "decrypt",
            json!({"curve": curve, "key": k0, "ct": acc, "tableBits": 18, "boundBits": 20}),
        );
        assert_eq!(
            d["amount"],
            json!("5000"),
            "amounts leave the API as decimal strings (> 2^53)"
        );
        let p = call(
            "decryptPending",
            json!({"curve": curve, "key": k0, "pending": acc, "tableBits": 18, "boundBits": 20}),
        );
        assert_eq!(p["amount"], json!("5000"));
        assert_eq!(
            call(
                "checkBalance",
                json!({"curve": curve, "key": k0, "acc": acc, "balance": 5000})
            )["ok"],
            json!(true)
        );
        assert_eq!(
            call(
                "checkBalance",
                json!({"curve": curve, "key": k1, "acc": acc, "balance": 5000})
            )["ok"],
            json!(false)
        );
        let pop = call("pop", json!({"curve": curve, "key": k0}));
        assert_eq!(pop["UA"], a["UA"]);
        assert_eq!(pop["popDigest"].as_str().unwrap().len(), 66);
        let own = call(
            "ownerAuth",
            json!({"curve": curve, "key": k0, "digest": "0x".to_string() + &"77".repeat(32)}),
        );
        let own_raw = hex::decode(&own["sig"].as_str().unwrap()[2..]).unwrap();
        assert_eq!(
            own_raw.len(),
            128 + 32,
            "R || z, what `UASig.signature` carries"
        );
        let own_y = zether_prover::curve::decode_point::<zether_prover::curve::Bls12381>(
            &hex::decode(&a["Y"].as_str().unwrap()[2..]).unwrap(),
        )
        .unwrap();
        let own_m: [u8; 32] = hex::decode(&own["uaMsg"].as_str().unwrap()[2..])
            .unwrap()
            .try_into()
            .unwrap();
        zether_prover::schnorr::verify::<zether_prover::curve::Bls12381>(&own_y, &own_m, &own_raw)
            .unwrap();
        let sig = call(
            "uaSig",
            json!({"curve": curve, "key": k0, "purpose": "metatx", "digest": "0x".to_string() + &"78".repeat(32)}),
        );
        let digest: [u8; 32] = [0x78; 32];
        let m = zether_prover::schnorr::ua_message::<zether_prover::curve::Bls12381>(
            &zether_prover::schnorr::purpose_tag("metatx"),
            &digest,
        );
        assert_eq!(sig["uaMsg"], json!(zether_prover::api::hx(&m)));
        let raw = hex::decode(&sig["sig"].as_str().unwrap()[2..]).unwrap();
        assert_eq!(raw.len(), 128 + 32, "R || z");
        let y = zether_prover::curve::decode_point::<zether_prover::curve::Bls12381>(
            &hex::decode(&a["Y"].as_str().unwrap()[2..]).unwrap(),
        )
        .unwrap();
        zether_prover::schnorr::verify::<zether_prover::curve::Bls12381>(&y, &m, &raw).unwrap();
        // review S-7: the pool purpose's message (a hidden depositor, an `aspUA`; ZAP-0015, ZAP-0026) against kinds.json's
        // `0x0141` `zether-pool` row, the registry's `uaMessage` (UAKinds.t.sol reads the same row); zether-pool L3 Task 16
        // (R3-4): the `uaSig` command refuses that purpose (below), only ua-rs's checked calls sign under it
        let kinds: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../smartcontracts/vectors/ua/kinds.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let row = kinds["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == json!(0x0141) && r["purpose"] == json!("zether-pool"))
            .expect("kinds.json: the 0x0141 zether-pool row");
        let rd: [u8; 32] = hex::decode(&row["digest"].as_str().unwrap()[2..])
            .unwrap()
            .try_into()
            .unwrap();
        let pm = zether_prover::schnorr::ua_message::<zether_prover::curve::Bls12381>(
            &zether_prover::schnorr::purpose_tag("zether-pool"),
            &rd,
        );
        assert_eq!(
            json!(zether_prover::api::hx(&pm)),
            row["uaMsg"],
            "the registry's message"
        );
        for bad in ["pop", "nope", "member", "zether-auth", "zether-pool"] {
            let r = json!({"curve": curve, "key": k0, "purpose": bad, "digest": "0x".to_string() + &"78".repeat(32)});
            assert!(
                zether_prover::api::call("uaSig", &r.to_string()).is_err(),
                "{bad}"
            );
        }
    }
    assert!(
        zether_prover::api::call("keygen", r#"{"curve":"secp256k1","key":{"x":"0x01"}}"#).is_err()
    );
    // 2^32 + 60 must not silently alias coin 60.
    let wide = json!({"curve": "bls12381", "key": {"mnemonic": mnemonic, "coin": 4294967356u64, "account": 0}});
    assert!(zether_prover::api::call("keygen", &wide.to_string()).is_err());
    // review L1: a JSON Number above 2^53 − 1 may already be rounded by the JS caller — refuse it and
    // require a decimal string; at or below 2^53 − 1 a Number is exact and accepted.
    let y = call(
        "keygen",
        json!({"curve": "bls12381", "key": {"mnemonic": mnemonic, "coin": 60, "account": 0}}),
    )["Y"]
        .clone();
    let enc = |amount: Value| {
        zether_prover::api::call(
            "encrypt",
            &json!({"curve": "bls12381", "Y": y, "amount": amount}).to_string(),
        )
    };
    assert!(enc(json!(9007199254740993u64))
        .unwrap_err()
        .contains("decimal string"));
    assert!(enc(json!(9007199254740991u64)).is_ok());
    assert!(enc(json!("9007199254740993")).is_ok());
    let bad_y = json!({"curve": "bls12381", "Y": "0x".to_string() + &"11".repeat(64), "amount": 1});
    assert!(zether_prover::api::call("shieldCalldata", &bad_y.to_string()).is_err());
}

/// ZAP-0079: the pool rows this crate generates (`smartcontracts/vectors/zether-pool/`: `derive.json` with `poolId`,
/// `H_pool` and labels; `transfer_pool.json`, the transfer under both pool opTags) equal a fresh regeneration, and each
/// pool transfer verifies under its pool decoder and is refused by the plain one.
#[test]
fn committed_pool_vectors_are_current_and_verify() {
    use zether_prover::bulletproofs::Gens;
    use zether_prover::curve::Bls12381;
    use zether_prover::zether::{
        verify_transfer_multi, MultiTransferProof, MultiTransferStatement,
    };
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool"
    );
    let mut n = 0;
    for (name, v) in zether_prover::vectors::pool() {
        let on_disk: Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{dir}/{name}")).unwrap_or_else(|_| {
                panic!("{name} missing: run `cargo run --bin zether-cli pool-vectors ../../smartcontracts/vectors/zether-pool`")
            }),
        )
        .unwrap();
        assert_eq!(on_disk, v, "{name} drifted: run `zether-cli pool-vectors`");
        for row in v["transfers"].as_array().into_iter().flatten() {
            let h = |k: &str| hex::decode(&row[k].as_str().unwrap()[2..]).unwrap();
            let st = MultiTransferStatement::<Bls12381>::decode_pool(&h("statement")).unwrap();
            let p = MultiTransferProof::<Bls12381>::decode(&h("proof"), 1).unwrap();
            verify_transfer_multi(&Gens::<Bls12381>::new(), &st, &p).unwrap();
            assert!(MultiTransferStatement::<Bls12381>::decode(&h("statement")).is_err());
            n += 1;
        }
    }
    assert_eq!(n, 2);
}

/// Review Z-18 (Codex X-6): no number in the pool rows this crate writes is above JavaScript's safe integer (2^53 − 1);
/// a larger value (a label's nonce up to `u64::MAX`) is a decimal string, so a `clientkeys` reader parses it exactly.
#[test]
fn pool_vectors_numbers_are_js_safe() {
    fn walk(v: &Value, at: &str) {
        match v {
            Value::Number(n) => assert!(
                n.as_u64().is_some_and(|x| x < 1 << 53),
                "{at}: {n} is not a JS-safe integer; write it as a decimal string"
            ),
            Value::Array(a) => a
                .iter()
                .enumerate()
                .for_each(|(i, x)| walk(x, &format!("{at}[{i}]"))),
            Value::Object(m) => m.iter().for_each(|(k, x)| walk(x, &format!("{at}.{k}"))),
            _ => {}
        }
    }
    for (name, v) in zether_prover::vectors::pool() {
        walk(&v, &name);
    }
}

/// Review CX3 X-1 (Codex round 3): `zether-cli pool-vectors` writes a regular file or nothing at each name, never
/// through a link (a benign link to a scratch file here); the link's target stays unchanged.
#[cfg(unix)]
#[test]
fn pool_vectors_refuse_a_linked_output() {
    // a fresh directory of its own (create_dir fails on an existing name), the only one removed (review CX4 A-2)
    let t = (0..)
        .map(|i| {
            std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pool-vectors-link-{i}"))
        })
        .find(|t| match std::fs::create_dir(t) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => panic!("{e}"),
        })
        .unwrap();
    std::fs::write(t.join("elsewhere.json"), b"{}").unwrap();
    std::os::unix::fs::symlink(t.join("elsewhere.json"), t.join("derive.json")).unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_zether-cli"))
        .arg("pool-vectors")
        .arg(&t)
        .output()
        .expect("zether-cli runs");
    assert!(!o.status.success(), "wrote through a linked output");
    assert!(String::from_utf8_lossy(&o.stderr).contains("NOT_A_FILE"));
    assert_eq!(
        std::fs::read(t.join("elsewhere.json")).unwrap(),
        b"{}",
        "the link's target changed"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

/// The taxed payment's files (spec 2026-12-22-zether-taxed-payment §6.7), read without the features that wrote them: every
/// proof verifies and its statement is rebuilt from the named arguments; every negative and wraparound row is refused beside
/// its control; the challenges of the transcript.
#[test]
fn tax_rows_verify() {
    use zether_prover::bulletproofs::Gens;
    use zether_prover::curve::{encode_scalar, keccak256, Bls12381};
    use zether_prover::tax::TaxStatement;
    use zether_prover::tax_proof::verify_tax;
    use zether_prover::transcript::{hash_to_scalar, Op};
    type C = Bls12381;
    let load = |n: &str| -> Value {
        let p = format!(
            "{}/../../smartcontracts/vectors/zether/{n}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    };
    let h = |v: &Value| hex::decode(&v.as_str().unwrap()[2..]).unwrap();
    let g = Gens::<C>::wide();
    let verify = |p: &Value| verify_tax(&g, &h(&p["statement"]), &h(&p["proof"]));
    let proofs = load("tax_proofs.json");
    let rows = proofs["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 17);
    let mut forms = std::collections::BTreeSet::new();
    let word = |v: &Value| {
        let mut o = [0u8; 32];
        o[16..].copy_from_slice(&v.as_str().unwrap().parse::<u128>().unwrap().to_be_bytes());
        o.to_vec()
    };
    for r in rows {
        verify(r).unwrap_or_else(|e| panic!("{}: {e}", r["id"]));
        let (a, c, b) = (&r["args"], &r["context"], h(&r["statement"]));
        let relayed = c["relayed"] == true;
        let tag: &[u8] = if relayed {
            b"ZTX_V1_RELAYED"
        } else {
            b"ZTX_V1_DIRECT"
        };
        let memo = h(&r["memo"]);
        assert_eq!(memo, [h(&a["salt"]), h(&a["sealedMemo"])].concat());
        let w = &r["words"];
        let mut want = [
            b[..64].to_vec(),
            word(&c["chainId"]),
            h(&c["chainUid"]),
            [vec![0; 12], h(&c["token"])].concat(),
            keccak256(tag).to_vec(),
            h(&c["envelopeBinding"]),
            word(&a["sendCounter"]),
            word(&a["accSeq"]),
            word(&c["fee"]),
            h(&a["beneficiaryUA"]),
            vec![0; 64],
            [vec![0; 16], h(&a["salt"])].concat(),
            keccak256(&memo).to_vec(),
            word(&a["validUntilBlock"]),
            h(&w["payee"]),
            h(&w["taxAccount"]),
            h(&w["feePayee"]),
        ]
        .concat();
        for k in [
            "taxRateLo",
            "taxFloor",
            "taxRateHi",
            "taxCap",
            "minAmt",
            "feeRateLo",
            "feeFloor",
        ] {
            assert_eq!(a[k], w[k]);
            want.extend(word(&a[k]));
        }
        want.extend([h(&a["payId"]), h(&w["envHash"])].concat());
        want.extend([vec![0; 31], vec![a["taxClass"].as_u64().unwrap() as u8]].concat());
        let head = [
            &a["yFrom"],
            &c["auditorKey"],
            &c["accC"],
            &c["accD"],
            &a["dOut"],
            &a["cDeb"],
        ];
        head.iter().for_each(|p| want.extend(h(p)));
        let legs = if r["feeLeg"] == true {
            &["net", "tax", "relayFee"][..]
        } else {
            &["net", "tax"]
        };
        for l in legs {
            ["yTo", "cOut", "cAud", "dAud"]
                .iter()
                .for_each(|k| want.extend(h(&a[*l][*k])));
        }
        assert_eq!(b, want, "{}: the statement from its arguments", r["id"]);
        let st = TaxStatement::<C>::decode(&b).unwrap();
        assert_eq!(st.record(), h(&r["record"]));
        assert_eq!(memo.len(), 17 + 40 * legs.len());
        forms.insert((r["feeLeg"] == true, r["auditorOn"] == true));
    }
    assert_eq!(forms.len(), 4);
    let v = load("tax_negative.json");
    let mut n = 0;
    for k in ["decoder", "rule", "shift"] {
        for r in v[k].as_array().unwrap() {
            verify(&r["control"]).unwrap_or_else(|e| panic!("{}: {e}", r["id"]));
            assert!(verify(&r["bad"]).is_err(), "{}", r["id"]);
            n += 1;
        }
    }
    for k in ["equalKeys", "sigma", "shape"] {
        for c in v[k]["controls"].as_array().unwrap() {
            verify(c).unwrap_or_else(|e| panic!("{k}: a control: {e}"));
        }
        for r in v[k]["rows"].as_array().unwrap() {
            assert!(verify(&r["bad"]).is_err(), "{k} {}", r["id"]);
            n += 1;
        }
    }
    let v = load("tax_wrap.json");
    for r in v["rows"].as_array().unwrap() {
        verify(&r["control"]).unwrap();
        assert!(verify(&r["bad"]).is_err(), "{}", r["id"]);
        n += 1;
    }
    assert_eq!(n, 15 + 7 + 3 + 6 + 13 + 29 + 3);
    let v = load("tax_transcript.json");
    let rows_t = v["rows"].as_array().unwrap();
    assert_eq!(rows_t.len(), 4);
    for t in rows_t {
        let row = rows.iter().find(|r| r["id"] == t["of"]).unwrap();
        let tr = verify(row).unwrap();
        let got: Vec<Value> = (tr.ops.iter().zip(&tr.states))
            .filter_map(|(op, st)| match op {
                Op::Challenge { label } => {
                    let x = encode_scalar::<C>(&hash_to_scalar::<C>(st));
                    let hx = zether_prover::api::hx;
                    Some(json!({"label": label, "state": hx(st), "value": hx(&x)}))
                }
                Op::Absorb { .. } => None,
            })
            .collect();
        assert_eq!(t["challenges"], json!(got), "{}", t["of"]);
    }
    // one changed byte turns the reader red
    let mut bad = rows[0].clone();
    let p = bad["proof"].as_str().unwrap().to_string();
    let last = if p.ends_with('0') { "1" } else { "0" };
    bad["proof"] = json!(format!("{}{last}", &p[..p.len() - 1]));
    assert!(verify(&bad).is_err());
}

/// The committed files are the generator's (`zether-cli tax-vectors <dir> --check`), and a row written under another salt, a
/// changed byte or a missing file is refused by name.
#[cfg(feature = "test-hooks")]
#[test]
fn tax_check_refuses_another_row() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether"
    );
    let run = |d: &std::path::Path| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_zether-cli"))
            .arg("tax-vectors")
            .arg(d)
            .arg("--check")
            .output()
            .expect("zether-cli runs");
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let (ok, err) = run(std::path::Path::new(dir));
    assert!(ok, "{err}");
    let t = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("tax-vectors-{}", std::process::id()));
    std::fs::create_dir(&t).unwrap();
    let names = [
        "generators_ext_bls12381",
        "tax_ids",
        "tax_ranges",
        "tax_proofs",
        "tax_transcript",
        "tax_negative",
    ];
    for n in names {
        std::fs::copy(format!("{dir}/{n}.json"), t.join(format!("{n}.json"))).unwrap();
    }
    // one hex digit of a salt changed, the same length (review ZT2-U3-5: this shows a one-byte edit refused, not that a
    // whole row under another salt is)
    let p = t.join("tax_proofs.json");
    let text = std::fs::read_to_string(&p).unwrap();
    let at = text.find("\"salt\": \"0x").unwrap() + 11;
    let other = if &text[at..at + 1] == "0" { "1" } else { "0" };
    std::fs::write(&p, format!("{}{other}{}", &text[..at], &text[at + 1..])).unwrap();
    let (ok, err) = run(&t);
    std::fs::remove_dir_all(&t).unwrap();
    assert!(
        !ok && err.contains("STALE tax_proofs.json") && err.contains("STALE tax_wrap.json"),
        "{err}"
    );
    assert_eq!(err.matches("STALE").count(), 2, "{err}");
}
