// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 17 (1/2): the withdraws' proving path (ZAP-0074 "Proving", ZAP-0020, ZAP-0062, ZAP-0068),
//! under `vectors`: each row of the six L2 withdraw files reproduced byte for byte from its fixture through the
//! facade's one path (its statement, its raw witness at the generator's seed), each file's count asserted, a forged row
//! refused by the reference verifier as the row records; a product proof per variant bit accepted; two hidden
//! withdraws of one note at different amounts give different masks (R-1); two proofs of one statement share no nonce of
//! the credit's or the auditor link's Σ in any coordinate (the pool crate's draw log). UNAUDITED.

use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::wallet::{vectors_withdraw_row, RowProver, WithdrawBytes, WithdrawRow};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use zether_pool::plonk::VerifyingKey;
use zether_pool::sigma::verify_withdraw_bytes;

fn read(name: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/zether-pool/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

fn hw(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn keys() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(PoolKeys::vectors_test_string)
}

/// The test string's verifying key of `id` (the generator's).
fn vk(id: u8) -> VerifyingKey {
    let p = zether_pool::setup::Powers::test_insecure(16_384 + 3, 2, zether_pool::kat::SRS_SEED);
    zether_pool::keys::preprocess_id(&p.srs().unwrap(), id)
        .unwrap()
        .1
}

/// The six files and their row counts on `dev` (a loop over an empty list is a failure).
const FILES: [(&str, usize); 6] = [
    ("withdraw", 8),
    ("link", 3),
    ("hidden", 7),
    ("asp", 1),
    ("exclude", 2),
    ("integrated", 2),
];

/// Every honest fixture row by circuit, the first of each.
fn honest_by_circuit() -> BTreeMap<u8, Value> {
    let mut by = BTreeMap::new();
    for (f, _) in FILES {
        for r in read(&format!("{f}-fixture.json"))["rows"]
            .as_array()
            .unwrap()
        {
            if r.get("forge").is_none() && r["name"] != "foreign_chainuid" {
                by.entry(r["circuitId"].as_u64().unwrap() as u8)
                    .or_insert_with(|| r.clone());
            }
        }
    }
    by
}

/// The entry row's fields the call made, in the generator's form.
fn as_entry(row: &WithdrawRow, fix: &Value) -> Value {
    let o: &WithdrawBytes = &row.out;
    let st = &row.statement;
    let hidden = row.circuit_id & 8 != 0;
    let mut w = serde_json::json!({"chainUid": hw(&st.domain.chain_uid), "root": hw(&o.root),
        "aspRoot": hw(&o.asp_root), "nullifier": hw(&o.nf), "changeLeaf": hw(&o.change_leaf),
        "recipient": hw(&st.recipient), "relayer": hw(&st.relayer), "fee": st.fee,
        "validUntilBlock": st.valid_until});
    if hidden {
        w["wMemo"] = hw(&o.wmemo).into();
    } else {
        w["leg"] = st.leg.into();
        w["amount"] = fix["amount"].clone();
    }
    let mut e = serde_json::json!({"w": w, "deliveryHash": hw(&st.delivery_hash), "digest": hw(&o.digest),
        "ctx": hw(&o.ctx), "proof": hw(&o.proof)});
    if o.link.is_some() || o.credit.is_some() {
        e["keyEpoch"] = st.key_epoch.into();
    }
    if let Some(l) = &o.link {
        e["link"] = serde_json::json!({"cA": hw(&l.c_a), "dA": hw(&l.d_a), "cCp": hw(&l.ccp), "a1": hw(&l.a1),
            "a2": hw(&l.a2), "a3": hw(&l.a3), "zL": hw(&l.z_l), "zT": hw(&l.z_t), "zR0": hw(&l.z_r0),
            "zR1": hw(&l.z_r1), "pok": hw(&l.pok)});
    }
    if let Some(c) = &o.credit {
        e["credit"] = serde_json::json!({"cW": hw(&c.c_w), "dW": hw(&c.d_w), "cWa": hw(&c.c_wa),
            "dWa": hw(&c.d_wa), "cCpW": hw(&c.ccp_w)});
        e["sigma"] = serde_json::json!({"a1": hw(&c.a[0]), "a2": hw(&c.a[1]), "a3": hw(&c.a[2]),
            "a4": hw(&c.a[3]), "a5": hw(&c.a[4]), "zW": hw(&c.z_w), "zS": hw(&c.z_s), "zT": hw(&c.z_t),
            "zR0": hw(&c.z_r0), "zR1": hw(&c.z_r1), "pok": hw(&c.pok)});
    }
    e
}

/// The committed entry row in the same form (the PoKs by their bytes).
fn committed(e: &Value) -> Value {
    let mut c = serde_json::json!({"w": e["w"], "deliveryHash": e["deliveryHash"], "digest": e["digest"],
        "ctx": e["ctx"], "proof": e["proof"]});
    for k in ["link", "sigma"] {
        if let Some(x) = e.get(k) {
            let mut x = x.clone();
            x["pok"] = x["pok"]["bytes"].clone();
            c[k] = x;
        }
    }
    for k in ["credit", "keyEpoch"] {
        if let Some(x) = e.get(k) {
            c[k] = x.clone();
        }
    }
    c
}

/// Each row of the six files reproduced byte for byte; an honest row verified, a forged one refused as recorded.
#[test]
fn rows_reproduced() {
    let mut vks = BTreeMap::new();
    for (f, count) in FILES {
        let fix = read(&format!("{f}-fixture.json"));
        let ent = read(&format!("{f}-entries.json"));
        let (fr, er) = (
            fix["rows"].as_array().unwrap(),
            ent["rows"].as_array().unwrap(),
        );
        assert_eq!((fr.len(), er.len()), (count, count), "{f}: the row count");
        for (r, e) in fr.iter().zip(er) {
            let name = format!("{f}/{}", r["name"].as_str().unwrap());
            assert_eq!(r["name"], e["name"], "{name}: order");
            let seed = [r["seed"].as_u64().unwrap() as u8; 32];
            let row = vectors_withdraw_row(keys(), r, RowProver::Seeded(seed))
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(as_entry(&row, r), committed(e), "{name}: the row's bytes");
            let vk = vks
                .entry(row.circuit_id)
                .or_insert_with(|| vk(row.circuit_id));
            let verdict = verify_withdraw_bytes(vk, row.circuit_id, &row.statement, &row.out);
            match e.get("refusedBy") {
                None => assert_eq!(verdict, Ok(()), "{name}: verified"),
                Some(by) => assert_eq!(
                    Some(format!("{:?}", verdict.expect_err(&name))),
                    by.as_str().map(String::from),
                    "{name}: the recorded refusal"
                ),
            }
        }
    }
}

/// A product proof (its seed from the OS) of each circuit the files cover, so each variant bit on and off, accepted by
/// the pool crate's verifier.
#[test]
fn product_proof_per_variant_bit() {
    let by = honest_by_circuit();
    let ids: Vec<u8> = by.keys().copied().collect();
    for bit in [1u8, 2, 4, 8] {
        assert!(
            ids.iter().any(|i| i & bit != 0) && ids.iter().any(|i| i & bit == 0),
            "bit {bit}"
        );
    }
    for (id, r) in &by {
        let row = vectors_withdraw_row(keys(), r, RowProver::Product).unwrap();
        assert_eq!(row.circuit_id, *id);
        assert_eq!(
            verify_withdraw_bytes(&vk(*id), *id, &row.statement, &row.out),
            Ok(()),
            "circuit {id}: the product proof"
        );
    }
}

/// `x + 1` of a big-endian word (no carry out of the top byte in these rows).
fn plus_one(mut x: [u8; 32]) -> [u8; 32] {
    for b in x.iter_mut().rev() {
        let (s, c) = b.overflowing_add(1);
        *b = s;
        if !c {
            break;
        }
    }
    x
}

/// R-1: two hidden withdraws of one note at amounts `w` and `w + 1` give different masks: `wMemo′ ≠ wMemo + 1`.
#[test]
fn hidden_masks_differ_by_amount() {
    let hidden = read("hidden-fixture.json");
    let r = &hidden["rows"][0];
    let mut r2 = r.clone();
    r2["amount"] = (r["amount"].as_u64().unwrap() + 1).into();
    let a = vectors_withdraw_row(keys(), r, RowProver::Seeded([1; 32])).unwrap();
    let b = vectors_withdraw_row(keys(), &r2, RowProver::Seeded([1; 32])).unwrap();
    assert_ne!(a.out.change_leaf, b.out.change_leaf);
    assert_ne!(
        b.out.wmemo,
        plus_one(a.out.wmemo),
        "the hidden withdraw's mask is keyed to the attempt"
    );
}

/// ZAP-0068 (plan review U-23): two fresh proofs of one statement with a credit (its copy on) and the auditor link share
/// no nonce of the credit's or the link's Σ in any coordinate, by the pool crate's draw log.
#[test]
fn sigma_nonces_fresh_per_proof() {
    let integrated = read("integrated-fixture.json");
    let r = &integrated["rows"][0];
    let a = vectors_withdraw_row(keys(), r, RowProver::Traced).unwrap();
    let b = vectors_withdraw_row(keys(), r, RowProver::Traced).unwrap();
    let nonces = |row: &WithdrawRow| -> Vec<(&'static str, &'static str, [u8; 32])> {
        row.draws
            .iter()
            .filter(|d| d.link == "credit Σ" || d.link == "auditor Σ")
            .map(|d| (d.link, d.coord, d.value))
            .collect()
    };
    let (na, nb) = (nonces(&a), nonces(&b));
    for link in ["credit Σ", "auditor Σ"] {
        assert!(na.iter().any(|n| n.0 == link), "{link}: no nonce logged");
    }
    assert_eq!(na.len(), nb.len());
    for (l, c, v) in &na {
        assert!(
            nb.iter().all(|n| n.2 != *v),
            "{l} {c}: a nonce coordinate shared by two proofs"
        );
    }
}
