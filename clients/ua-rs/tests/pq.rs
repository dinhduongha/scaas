// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `scaas_ua::pq` (feature `pq`: ml-dsa, slh-dsa, the vendored PQClean Falcon) against the PQ vectors of smartcontracts/vectors/ua: the
//! deterministic keys and signatures of pq_kat.json with their mutations, the published vectors of pq_external.json (ACVP,
//! the EIP-8051 / EIP-8355 rows, Falcon KATs) and pq_signatures.json. Every vector was written by noble (or imported and
//! re-checked with it), so a pass here means two implementations agree; a kind whose crate disagrees would be refused by
//! `pq::verify` (C14); none does.
use scaas_ua::pq;
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!(
        "{}/../../smartcontracts/vectors/ua/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().unwrap()
}
fn arr<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}
const KINDS: [(&str, u16); 6] = [
    ("mldsa44", 0x0130),
    ("mldsa65", 0x0131),
    ("fndsa512", 0x0132),
    ("slhdsa128s", 0x0133),
    ("mldsa87", 0x0134),
    ("fndsa1024", 0x0135),
];

#[test]
fn pq_kat_verifies() {
    let v = load("pq_kat.json");
    let mut mutations = 0;
    for (name, kind) in KINDS {
        let k = &v["kinds"][name];
        let (pk, msg, sig) = (bytes(&k["pk"]), b32(&k["ua_msg"]), bytes(&k["sig"]));
        assert_eq!(
            pq::signed_message(kind, &msg),
            bytes(&k["signed_message"]),
            "{name}"
        );
        assert!(pq::verify(kind, &pk, &msg, &sig), "{name}");
        // another kind's key length, another kind's tag: never accepted
        for (other, okind) in KINDS.into_iter().filter(|(_, o)| *o != kind) {
            assert!(!pq::verify(okind, &pk, &msg, &sig), "{name} as {other}");
        }
        for m in arr(k, "mutations") {
            let got = pq::verify(
                kind,
                &bytes(&m["pk"]),
                &b32(&m["ua_msg"]),
                &bytes(&m["sig"]),
            );
            assert_eq!(got, m["valid"].as_bool().unwrap(), "{name}: {}", m["what"]);
            mutations += 1;
        }
    }
    assert_eq!(mutations, 45); // + mldsa87's 9 (CTR-UA-0039), fndsa1024's 6 (CTR-UA-0040)
    println!("6 kinds, {mutations} mutations refused");
}

/// `kind` of a parameter-set name or, for the EIP rows, of the key's length.
fn kind_of(c: &Value) -> u16 {
    match c["set"].as_str() {
        Some("ML-DSA-44") => 0x0130,
        Some("ML-DSA-65") => 0x0131,
        Some("ML-DSA-87") => 0x0134,
        Some("SLH-DSA-SHA2-128s") => 0x0133,
        Some(s) => panic!("{s}"),
        None => match bytes(&c["pk"]).len() {
            1312 => 0x0130,
            1952 => 0x0131,
            n => panic!("key of {n} B"),
        },
    }
}

/// Published vectors over `M'`, the message the FIPS core verifies (the path `pq::verify` itself takes).
#[test]
fn pq_external_verifies() {
    let v = load("pq_external.json");
    let (mut good, mut bad) = (0, 0);
    let mut one = |kind: u16, pk: &[u8], m: &[u8], sig: &[u8], valid: bool, what: &str| {
        assert_eq!(pq::verify_raw(kind, pk, m, sig), valid, "{what}");
        if valid {
            good += 1
        } else {
            bad += 1
        }
    };
    for set in ["acvp_mldsa", "acvp_slhdsa", "eip8051_nist_kat", "eip8355"] {
        for c in arr(&v[set], "cases")
            .iter()
            .filter(|c| c.get("pk").is_some())
        {
            let what = format!("{set} {} {} {}", c["set"], c["tc"], c["name"]);
            one(
                kind_of(c),
                &bytes(&c["pk"]),
                &bytes(&c["mprime"]),
                &bytes(&c["sig"]),
                c["valid"].as_bool().unwrap(),
                &what,
            );
        }
    }
    for c in arr(&v["falcon_kat"], "cases") {
        one(
            0x0132,
            &bytes(&c["pk"]),
            &bytes(&c["msg"]),
            &bytes(&c["sig"]),
            c["valid"].as_bool().unwrap(),
            &format!("falcon {}", c["count"]),
        );
    }
    for c in arr(&v["falcon1024_kat"], "cases") {
        let what = format!("falcon1024 {}", c["count"]);
        one(
            0x0135,
            &bytes(&c["pk"]),
            &bytes(&c["msg"]),
            &bytes(&c["sig"]),
            c["valid"].as_bool().unwrap(),
            &what,
        );
    }
    // + ACVP ML-DSA-87: 6 / 24; + the NIST round-3 Falcon-1024 KATs: 10 / 0
    assert_eq!(
        (good, bad),
        (53, 97),
        "accepted, refused: every row with a key"
    );
    println!("{good} accepted, {bad} refused");
}

/// pq_signatures.json: `pop` / `popOther` / `popPqz` and the `sigs` verify under the key; every negative refuses (each is
/// one field off a row above, and that row is the positive control).
#[test]
fn pq_signatures_verify() {
    let v = load("pq_signatures.json");
    let (mut ok, mut no) = (0, 0);
    let mut rows: Vec<&Value> = arr(&v, "kinds").iter().collect();
    rows.extend(arr(&v, "extraKeys"));
    for k in rows {
        let (kind, pk) = (k["kind"].as_u64().unwrap() as u16, bytes(&k["keyData"]));
        let mut good: Vec<&Value> = ["pop", "popOther", "popPqz"]
            .iter()
            .filter_map(|f| k.get(f))
            .collect();
        good.extend(
            k.get("sigs")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        );
        for s in good {
            assert!(
                pq::verify(kind, &pk, &b32(&s["message"]), &bytes(&s["sig"])),
                "{} {s}",
                k["name"]
            );
            ok += 1;
        }
        for n in k
            .get("negatives")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            assert!(
                !pq::verify(kind, &pk, &b32(&n["message"]), &bytes(&n["sig"])),
                "{} {}",
                k["name"],
                n["name"]
            );
            no += 1;
        }
    }
    assert_eq!((ok, no), (31, 50)); // + mldsa87: 5 / 9; + fndsa1024: 5 / 8
    println!("{ok} accepted, {no} refused");
}

/// Only the PQ kinds: the positive control is every row above.
#[test]
fn pq_other_kinds_refused() {
    assert!(
        !pq::verify(0x0136, &[0; 32], &[0; 32], &[0; 64]),
        "not a PQ kind"
    );
    assert!(
        !pq::verify(0x0120, &[0; 32], &[0; 32], &[0; 64]),
        "not a PQ kind"
    );
}

/// CTR-UA-0039: `mldsa87` (0x0134) in the table (2,592 B, group `mldsa87`), a PQZ holder (Q2) and PQ weight in an `msig` (Q3); the
/// verifier takes the pq_kat.json row (the KAT test above) and no other kind's.
#[test]
fn mldsa87_kind_holder_and_weight() {
    let k = scaas_ua::kind_info(0x0134).unwrap();
    assert_eq!(
        (k.name, k.lengths, k.group),
        ("mldsa87", &[2592usize][..], Some("mldsa87"))
    );
    assert!(
        scaas_ua::is_signing(0x0134)
            && scaas_ua::is_pqz_holder(0x0134)
            && !scaas_ua::is_pqz_holder(0x0133)
    );
    let v = load("pq_kat.json");
    let r = &v["kinds"]["mldsa87"];
    let (pk, msg, sig) = (bytes(&r["pk"]), b32(&r["ua_msg"]), bytes(&r["sig"]));
    assert!(pq::verify(0x0134, &pk, &msg, &sig));
    assert!(!pq::verify(0x0131, &pk, &msg, &sig) && !pq::verify(0x0135, &pk, &msg, &sig));
    let d = scaas_ua::encode_msig(2, &[(0x0101, [0x11; 32], 1), (0x0134, [0x22; 32], 1)]);
    assert_eq!(scaas_ua::msig_pqz_eligible(&d), Ok(true));
    let d = scaas_ua::encode_msig(1, &[(0x0101, [0x11; 32], 1), (0x0134, [0x22; 32], 1)]);
    assert_eq!(scaas_ua::msig_pqz_eligible(&d), Ok(false));
}

/// CTR-UA-0040: `fndsa1024` (0x0135) in the table (1,793 B, group `fndsa1024`, header `0x0A` and every `h_i < q`), a PQZ holder (Q2)
/// and PQ weight in an `msig` (Q3); it verifies its pq_kat.json row over `ua_msg` itself and refuses a Falcon-512 signature length.
#[test]
fn fndsa1024_kind_holder_and_weight() {
    let k = scaas_ua::kind_info(0x0135).unwrap();
    assert_eq!(
        (k.name, k.lengths, k.group),
        ("fndsa1024", &[1793usize][..], Some("fndsa1024"))
    );
    assert!(
        scaas_ua::is_signing(0x0135)
            && scaas_ua::is_pqz_holder(0x0135)
            && !scaas_ua::is_pqz_holder(0x0136)
    );
    let v = load("pq_kat.json");
    let r = &v["kinds"]["fndsa1024"];
    let (pk, msg, sig) = (bytes(&r["pk"]), b32(&r["ua_msg"]), bytes(&r["sig"]));
    assert_eq!(
        pq::signed_message(0x0135, &msg),
        msg.to_vec(),
        "Falcon signs ua_msg"
    );
    assert!(pq::verify(0x0135, &pk, &msg, &sig));
    assert!(!pq::verify(0x0132, &pk, &msg, &sig) && !pq::verify(0x0135, &pk, &msg, &sig[..666]));
    assert_eq!(scaas_ua::validate_key_data(0x0135, &pk, false), Ok(()));
    let mut bad = pk.clone();
    bad[0] = 0x09;
    assert_eq!(
        scaas_ua::validate_key_data(0x0135, &bad, false),
        Err(scaas_ua::UAError::KeyData("header"))
    );
    let d = scaas_ua::encode_msig(2, &[(0x0101, [0x11; 32], 1), (0x0135, [0x22; 32], 1)]);
    assert_eq!(scaas_ua::msig_pqz_eligible(&d), Ok(true));
    let d = scaas_ua::encode_msig(1, &[(0x0101, [0x11; 32], 1), (0x0135, [0x22; 32], 1)]);
    assert_eq!(scaas_ua::msig_pqz_eligible(&d), Ok(false));
}
