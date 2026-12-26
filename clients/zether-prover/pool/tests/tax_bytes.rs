// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed withdraw's form in bytes (`tax_bytes`) over `tax_proofs.json`: every row verifies through it, and every word of a row
//! moved alone is refused. Proofs over an INSECURE seeded test string (feature `test-hooks`). UNAUDITED.
#![cfg(feature = "test-hooks")]

mod tax_common;

use serde_json::Value;
use tax_common::*;
use zether_pool::keys::preprocess_id;
use zether_pool::plonk::VerifyingKey;
use zether_pool::setup::Powers;
use zether_pool::sigma::{Domain, LinkBytes, SigmaError};
use zether_pool::tax_bytes::*;
use zether_prover::tax_build::{Envelope, Role};

fn b<const N: usize>(v: &Value) -> [u8; N] {
    hx(v).try_into().unwrap()
}
fn pok(v: &Value) -> [u8; 224] {
    let p = [hx(&v["a"]), hx(&v["zV"]), hx(&v["zR0"]), hx(&v["zR1"])];
    p.concat().try_into().unwrap()
}

fn row(r: &Value) -> (TaxWithdrawStmtBytes, TaxWithdrawBytes) {
    let (d, c, s) = (&r["domain"], &r["credit"], &r["sigma"]);
    // the words that fit a JSON number are one
    let mut a = r["args"].clone();
    for v in a.as_object_mut().unwrap().values_mut() {
        if v.is_u64() {
            *v = v.to_string().into();
        }
    }
    let a = &a;
    let int = |k: &str| num(&a[k]) as u64;
    let mut block = block(a);
    block.pay_id = b(&a["payId"]);
    let copies = r["creditCopies"].as_bool().unwrap();
    let st = TaxWithdrawStmtBytes {
        domain: Domain {
            chain_uid: b(&d["chainUid"]),
            chain_id: d["chainId"].as_u64().unwrap(),
            token: b(&d["token"]),
        },
        pool_id: b(&r["poolId"]),
        relayer: b(&a["relayer"]),
        fee: int("fee"),
        valid_until: int("validUntilBlock"),
        delivery_hash: b(&r["deliveryHash"]),
        block,
        tax_class: int("taxClass") as u8,
        keys: r["keys"].as_array().unwrap().iter().map(b).collect(),
        y_a: Some(b(&r["auditorKey"])),
        key_epoch: r["keyEpoch"].as_u64().unwrap(),
        credit_copies: copies,
    };
    let legs = c["legs"].as_array().unwrap().iter();
    let l = &r["auditorLink"];
    let out = TaxWithdrawBytes {
        root: b(&a["root"]),
        asp_root: b(&a["aspRoot"]),
        nf: b(&a["nullifier"]),
        change_leaf: b(&a["changeLeaf"]),
        wmemo: b(&a["wMemo"]),
        ctx: b(&r["ctx"]),
        digest: b(&r["digest"]),
        proof: hx(&r["proof"]),
        d_w: b(&c["dW"]),
        ccp_w: b(&c["cCpW"]),
        a1: b(&s["a1"]),
        a5: b(&s["a5"]),
        z_s: b(&s["zS"]),
        z_r0: b(&s["zR0"]),
        z_r1: b(&s["zR1"]),
        legs: legs
            .zip(s["legs"].as_array().unwrap())
            .map(|(c, s)| TaxLegBytes {
                c: b(&c["c"]),
                c_a: b(&c["cA"]),
                d_a: b(&c["dA"]),
                v: b(&c["V"]),
                a2: b(&s["a2"]),
                a3: b(&s["a3"]),
                a4: b(&s["a4"]),
                a6: b(&s["a6"]),
                z_v: b(&s["zV"]),
                z_t: b(&s["zT"]),
                z_g: b(&s["zG"]),
            })
            .collect(),
        pok: pok(&r["pok"]),
        range_proofs: hx(&r["rangeProofs"]),
        envelopes: r["envelopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Envelope {
                role: [Role::Payee, Role::TaxAccount][e["role"].as_u64().unwrap() as usize],
                kem_version: num(&e["kemVersion"]) as u64,
                bytes: hx(&e["bytes"]),
            })
            .collect(),
        split_memo: b(&r["splitMemo"]),
        link: l.is_object().then(|| LinkBytes {
            c_a: b(&l["cA"]),
            d_a: b(&l["dA"]),
            ccp: b(&l["cCp"]),
            a1: b(&l["a1"]),
            a2: b(&l["a2"]),
            a3: b(&l["a3"]),
            z_l: b(&l["zL"]),
            z_t: b(&l["zT"]),
            z_r0: b(&l["zR0"]),
            z_r1: b(&l["zR1"]),
            pok: pok(&l["pok"]),
        }),
    };
    (st, out)
}

fn vk(id: u8) -> VerifyingKey {
    let p = Powers::test_insecure(16_384 + 3, 2, zether_pool::kat::SRS_SEED);
    preprocess_id(&p.srs().unwrap(), id).unwrap().1
}

#[test]
fn tax_rows_verify_in_bytes() {
    let file = load("zether-pool/tax_proofs.json");
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 24);
    for id in [9u8, 12] {
        let vk = vk(id);
        for r in rows.iter().filter(|r| r["circuitId"] == id) {
            let (st, out) = row(r);
            let got = verify_tax_withdraw_bytes(&vk, id, &st, &out);
            assert_eq!(got, Ok(()), "{}", r["id"]);
        }
    }
}

#[test]
fn tax_words_moved_alone_refused() {
    let file = load("zether-pool/tax_proofs.json");
    // three legs, the copies and the auditor link
    let r = file["rows"].as_array().unwrap().iter().find(|r| {
        r["circuitId"] == 9 && r["keys"].as_array().unwrap().len() == 3 && r["creditCopies"] == true
    });
    let (st, good) = row(r.unwrap());
    let vk = vk(9);
    let check =
        |st: &TaxWithdrawStmtBytes, o: &TaxWithdrawBytes| verify_tax_withdraw_bytes(&vk, 9, st, o);
    assert_eq!(check(&st, &good), Ok(()));
    type Edit = fn(&mut TaxWithdrawBytes);
    let edits: [(&str, Edit); 21] = [
        ("root", |o| o.root[31] ^= 1),
        ("nf", |o| o.nf[31] ^= 1),
        ("changeLeaf", |o| o.change_leaf[31] ^= 1),
        ("wMemo", |o| o.wmemo[31] ^= 1),
        ("dW", |o| o.d_w = o.legs[0].c),
        ("cCpW", |o| o.ccp_w = o.d_w),
        ("a1", |o| o.a1 = o.a5),
        ("a5", |o| o.a5 = o.a1),
        ("zS", |o| o.z_s[31] ^= 1),
        ("zR0", |o| o.z_r0[31] ^= 1),
        ("zR1", |o| o.z_r1[31] ^= 1),
        ("two legs exchanged", |o| o.legs.swap(0, 1)),
        ("a leg left out", |o| o.legs.truncate(2)),
        ("cA", |o| o.legs[1].c_a = o.legs[0].c_a),
        ("a6", |o| o.legs[2].a6 = o.legs[1].a6),
        ("zG", |o| o.legs[2].z_g[31] ^= 1),
        ("pok", |o| o.pok[223] ^= 1),
        ("rangeProofs", |o| o.range_proofs[600] ^= 1),
        ("splitMemo", |o| o.split_memo[0] ^= 1),
        ("an envelope", |o| o.envelopes[0].bytes[9] ^= 1),
        ("no link", |o| o.link = None),
    ];
    for (what, edit) in edits {
        let mut o = good.clone();
        edit(&mut o);
        assert!(check(&st, &o).is_err(), "{what}");
    }
    // the same scalar mod r in another word is refused at the decoding
    let mut o = good.clone();
    o.z_s = [0xff; 32];
    assert_eq!(check(&st, &o), Err(SigmaError::Input("zS")));
    let mut other = st.clone();
    other.block.payee = other.block.tax_account;
    assert!(check(&other, &good).is_err(), "another payee");
}

/// A list of another count or a string of another length is refused by its size, before a byte of it is decoded: what is added here
/// is no point, so a decoder that met it first would name the point.
#[test]
fn tax_sizes_refused_before_decoding() {
    let file = load("zether-pool/tax_proofs.json");
    let r = file["rows"].as_array().unwrap().iter().find(|r| {
        r["circuitId"] == 9
            && r["envelopes"].as_array().unwrap().len() == 2
            && r["keys"].as_array().unwrap().len() == 3
    });
    let (st, good) = row(r.unwrap());
    let vk = vk(9);
    assert_eq!(verify_tax_withdraw_bytes(&vk, 9, &st, &good), Ok(()));
    type Edit = fn(&mut TaxWithdrawStmtBytes, &mut TaxWithdrawBytes);
    let edits: [(&str, Edit); 12] = [
        ("keys: count", |s, _| s.keys.extend([[0xff; 128]; 1000])),
        ("keys: count", |s, _| s.keys.truncate(2)),
        ("legs: count", |_, o| {
            let mut l = o.legs[0];
            l.c = [0xff; 128];
            o.legs.extend([l; 1000]);
        }),
        ("legs: count", |_, o| o.legs.clear()),
        ("rangeProofs: length", |_, o| o.range_proofs.push(0)),
        ("rangeProofs: length", |_, o| o.range_proofs.clear()),
        ("envelopes: count", |_, o| {
            o.envelopes.push(o.envelopes[0].clone())
        }),
        ("envelopes: count", |_, o| o.envelopes.swap(0, 1)),
        ("envelope: length", |_, o| o.envelopes[1].bytes.push(0)),
        ("envelope: length", |_, o| o.envelopes[0].bytes.clear()),
        ("proof: length", |_, o| o.proof.push(0)),
        // one role twice, side by side
        ("envelopes: count", |_, o| {
            o.envelopes[1] = o.envelopes[0].clone()
        }),
    ];
    for (i, (what, edit)) in edits.into_iter().enumerate() {
        let (mut s, mut o) = (st.clone(), good.clone());
        edit(&mut s, &mut o);
        // no later part of the proof is one that decodes
        o.d_w = [0xff; 128];
        let got = verify_tax_withdraw_bytes(&vk, 9, &s, &o);
        assert_eq!(got, Err(SigmaError::Input(what)), "edit {i}");
    }
}
