// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `verify_offchain`, the off-chain verifier's entry (three-key spec K3-0004; UNAUDITED): the split transfer of
//! proof_pqzl_split.json (PQZL_SPLIT_ID, R_TXS / R_TXS0) accepted there and refused by `verify_input` / the precompile;
//! the PQZL TRANSFER accepted by both (the control of the id rows), refused by both under PQZL_SPLIT_ID; the split
//! statement under PQZL_ID / PQZH_ID refused; a tampered split proof or statement refused. Every negative changes one
//! thing against an input the test first shows accepted. cross_id_transcript_binding: a proof under one live id
//! re-labelled to the other refused, beside its control.
use pqz_ffi::stmt::{self as st, PQZL_SPLIT_ID};
use pqz_ffi::{precompile, verify_input, INVALID, PQZH_ID, PQZL_ID, VALID};
use pqz_offchain::verify_offchain;

fn dir() -> String {
    let set = if st::SET == "n2048-kmax1024" {
        String::new()
    } else {
        format!("{}/", st::SET)
    };
    format!(
        "{}/../../../smartcontracts/vectors/pqz/{set}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// the hex values of `"key": "…"` in a vector file, in file order (the files are flat rows of named fields)
fn values(file: &str, key: &str) -> Vec<Vec<u8>> {
    let t = std::fs::read_to_string(format!("{}{file}", dir()))
        .unwrap_or_else(|e| panic!("{file}: {e}"));
    let pat = format!("\"{key}\": \"");
    t.match_indices(&pat)
        .map(|(i, _)| {
            let h = &t[i + pat.len()..];
            let h = &h[..h.find('"').unwrap()];
            (0..h.len())
                .step_by(2)
                .map(|j| u8::from_str_radix(&h[j..j + 2], 16).unwrap())
                .collect()
        })
        .collect()
}

fn with_id(s: &[u8], id: &[u8; 32]) -> Vec<u8> {
    let mut s = s.to_vec();
    s[32..64].copy_from_slice(id);
    s
}

#[test]
fn split_offchain_only() {
    let (stmts, proofs) = (
        values("proof_pqzl_split.json", "stmt"),
        values("proof_pqzl_split.json", "proof"),
    );
    assert_eq!(
        (stmts.len(), proofs.len()),
        (2, 2),
        "TRANSFER-SPLIT, TRANSFER-SPLIT0"
    );
    for (s, p) in stmts.iter().zip(&proofs) {
        assert_eq!(&s[32..64], &PQZL_SPLIT_ID);
        let inp = st::input(1, s, p);
        // positive control: the honest split input off-chain
        assert_eq!(
            verify_offchain(&inp),
            Ok(true),
            "honest split, {} B",
            s.len()
        );
        // the precompile never serves the split id
        assert_eq!(verify_input(&inp), Ok(false));
        assert_eq!(precompile(&inp), Ok(INVALID));
        // R_TXS under PQZL_ID / PQZH_ID: the decoder ties the split forms to PQZL_SPLIT_ID
        for id in [PQZL_ID, PQZH_ID, [0; 32]] {
            assert_eq!(
                verify_offchain(&st::input(1, &with_id(s, &id), p)),
                Ok(false)
            );
        }
        // tampered: a proof bit, the proof's length, u_f's low bit
        let mut q = p.clone();
        q[p.len() / 2] ^= 8;
        assert_eq!(
            verify_offchain(&st::input(1, s, &q)),
            Ok(false),
            "proof bit"
        );
        assert_eq!(
            verify_offchain(&st::input(1, s, &p[..p.len() - 1])),
            Ok(false),
            "proof truncated"
        );
        let mut t = s.clone();
        *t.last_mut().unwrap() ^= 1;
        assert_eq!(verify_offchain(&st::input(1, &t, p)), Ok(false), "u_f bit");
        // the other split form's proof
        let other = proofs.iter().find(|x| *x != p).unwrap();
        assert_eq!(
            verify_offchain(&st::input(1, s, other)),
            Ok(false),
            "other form's proof"
        );
    }
}

#[test]
fn transfer_under_split_id() {
    let s = &values("statement_transfer.json", "stmt")[0]; // TRANSFER, then TRANSFER0
    let p = &values("proof_pqzl.json", "proof")[0]; // TRANSFER
    let inp = st::input(1, &with_id(s, &PQZL_ID), p);
    // positive control: the PQZL TRANSFER through both entries
    assert_eq!(verify_input(&inp), Ok(true));
    assert_eq!(verify_offchain(&inp), Ok(true));
    assert_eq!(precompile(&inp), Ok(VALID));
    // R_TX under PQZL_SPLIT_ID: not a split form (decoder), refused by both
    let inp = st::input(1, &with_id(s, &PQZL_SPLIT_ID), p);
    assert_eq!(verify_offchain(&inp), Ok(false));
    assert_eq!(verify_input(&inp), Ok(false));
    // garbage and the self-test input are false, never a panic
    assert_eq!(verify_offchain(&[]), Ok(false));
    assert_eq!(verify_offchain(&[6, 0, 0, 0, 0]), Ok(false));
}

/// One row of a vector file by its form (the first row of that form): the JSON object.
fn row(file: &str, form: &str) -> serde_json::Value {
    let t = std::fs::read_to_string(format!("{}{file}", dir()))
        .unwrap_or_else(|e| panic!("{file}: {e}"));
    let j: serde_json::Value = serde_json::from_str(&t).unwrap();
    j["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["form"] == form && r.get("case").is_none())
        .unwrap_or_else(|| panic!("{file}: no {form}"))
        .clone()
}

fn hx(v: &serde_json::Value) -> Vec<u8> {
    let h = v.as_str().unwrap();
    (0..h.len())
        .step_by(2)
        .map(|j| u8::from_str_radix(&h[j..j + 2], 16).unwrap())
        .collect()
}

/// Cross-id test (three-key spec §14.8, K3-0004; the transcript binds the proofSystemId word, statement bytes 32..63):
/// the forms both PQZL ids serve (BURN, REFRESH, DISCLOSE-SENDER) decode under either id, so a proof re-labelled to
/// the other id reaches the verifier and must fail there. PQZL_ID's proofs come from proof_pqzl.json; PQZL_SPLIT_ID's
/// are proved here from the same statement (id word aside), witness and rnd32 (the vectors hold none). Positive
/// control beside each: the proof under its own id is accepted. Then the op 1 forms, which each id serves apart: an
/// R_TX / R_TX0 proof re-labelled PQZL_SPLIT_ID and an R_TXS / R_TXS0 proof re-labelled PQZL_ID are refused by the
/// decoder (Length: the length then names the other id's form). PQZH (a set with it): its proofs under PQZL_SPLIT_ID
/// are refused (the decoder's ProofLength above PQZL's MAX_PROOF, else the PQZL verifier).
#[test]
fn cross_id_transcript_binding() {
    let files = [
        ("BURN", "statement_burn.json"),
        ("REFRESH", "statement_refresh.json"),
        ("DISCLOSE-SENDER", "statement_disclose.json"),
    ];
    let pqzh = std::path::Path::new(&format!("{}proof_pqzh.json", dir())).exists();
    let mut n = 0;
    for (form, file) in files {
        let s = hx(&row(file, form)["stmt"]);
        let pr = row("proof_pqzl.json", form);
        let (op, p) = (pr["op"].as_u64().unwrap() as u8, hx(&pr["proof"]));
        let (sl, ss) = (with_id(&s, &PQZL_ID), with_id(&s, &PQZL_SPLIT_ID));
        // positive control: the PQZL proof under PQZL_ID, both entries
        assert_eq!(
            verify_input(&st::input(op, &sl, &p)),
            Ok(true),
            "{form}: control (PQZL_ID)"
        );
        assert_eq!(
            verify_offchain(&st::input(op, &sl, &p)),
            Ok(true),
            "{form}: control off-chain (PQZL_ID)"
        );
        // re-labelled PQZL_SPLIT_ID: decodes (the split id serves the form), the verifier refuses
        let x = st::input(op, &ss, &p);
        assert!(
            pqz_ffi::decode(&x).is_ok(),
            "{form}: decodes under PQZL_SPLIT_ID"
        );
        assert_eq!(
            verify_offchain(&x),
            Ok(false),
            "{form}: PQZL proof under PQZL_SPLIT_ID"
        );
        assert_eq!(
            verify_input(&x),
            Ok(false),
            "{form}: the precompile never serves PQZL_SPLIT_ID"
        );
        // the reverse: a proof under PQZL_SPLIT_ID (control), re-labelled PQZL_ID
        let rnd: [u8; 32] = hx(&pr["rnd32"]).try_into().unwrap();
        let q = pqz_ffi::prove(op, &ss, &hx(&pr["wit"]), &rnd).expect("prove under PQZL_SPLIT_ID");
        assert_ne!(q, p, "{form}: the id is in the transcript (another proof)");
        assert_eq!(
            verify_offchain(&st::input(op, &ss, &q)),
            Ok(true),
            "{form}: control (PQZL_SPLIT_ID)"
        );
        let y = st::input(op, &sl, &q);
        assert!(pqz_ffi::decode(&y).is_ok());
        assert_eq!(
            verify_input(&y),
            Ok(false),
            "{form}: split proof under PQZL_ID (precompile)"
        );
        assert_eq!(
            verify_offchain(&y),
            Ok(false),
            "{form}: split proof under PQZL_ID (off-chain)"
        );
        if pqzh {
            let h = hx(&row("proof_pqzh.json", form)["proof"]);
            let z = st::input(op, &with_id(&s, &PQZH_ID), &h);
            assert_eq!(
                (verify_input(&z), verify_offchain(&z)),
                (Ok(true), Ok(true)),
                "{form}: control (PQZH_ID)"
            );
            // under PQZL_SPLIT_ID: the decoder refuses a PQZH proof over PQZL's MAX_PROOF (ProofLength), else the PQZL
            // verifier does
            let z = st::input(op, &ss, &h);
            let want = (h.len() > st::MAX_PROOF_PQZL).then_some(st::Reject::ProofLength);
            assert_eq!(
                pqz_ffi::decode(&z).err(),
                want,
                "{form}: PQZH proof ({} B) under PQZL_SPLIT_ID: decoder",
                h.len()
            );
            assert_eq!(
                verify_offchain(&z),
                Ok(false),
                "{form}: PQZH proof under PQZL_SPLIT_ID"
            );
        }
        n += 1;
    }
    // op 1: R_TX / R_TX0 re-labelled split, R_TXS / R_TXS0 re-labelled PQZL_ID: the decoder (Length)
    for (tx, sp) in [
        ("TRANSFER", "TRANSFER-SPLIT"),
        ("TRANSFER0", "TRANSFER-SPLIT0"),
    ] {
        let (s, p) = (
            with_id(&hx(&row("statement_transfer.json", tx)["stmt"]), &PQZL_ID),
            hx(&row("proof_pqzl.json", tx)["proof"]),
        );
        assert_eq!(
            verify_offchain(&st::input(1, &s, &p)),
            Ok(true),
            "{tx}: control"
        );
        let x = st::input(1, &with_id(&s, &PQZL_SPLIT_ID), &p);
        assert_eq!(
            pqz_ffi::decode(&x).err(),
            Some(st::Reject::Length),
            "{tx} under PQZL_SPLIT_ID: decoder"
        );
        assert_eq!(
            (verify_offchain(&x), verify_input(&x)),
            (Ok(false), Ok(false))
        );
        let r = row("proof_pqzl_split.json", sp);
        let (s, p) = (hx(&r["stmt"]), hx(&r["proof"]));
        assert_eq!(
            verify_offchain(&st::input(1, &s, &p)),
            Ok(true),
            "{sp}: control"
        );
        let y = st::input(1, &with_id(&s, &PQZL_ID), &p);
        assert_eq!(
            pqz_ffi::decode(&y).err(),
            Some(st::Reject::Length),
            "{sp} under PQZL_ID: decoder"
        );
        assert_eq!(
            (verify_offchain(&y), verify_input(&y)),
            (Ok(false), Ok(false))
        );
    }
    eprintln!("cross_id_transcript_binding ({}): {n} forms both ways{}, 4 op 1 forms re-labelled (decoder Length)", st::SET, if pqzh { " + PQZH" } else { "" });
}

/// core-l0 F-PQP-4: negative.json's split_rows and tax_rows (op 16) and negative_aud2.json (ops 18, 19 and 5) through `verify_offchain`: each row's input rebuilt from its
/// base (the split form of proof_pqzl_split.json, TRANSFER / TRANSFER0 under PQZL_ID, or a case of proof_pqzl_tax.json or
/// proof_pqzl_aud2.json, which
/// the off-chain entry accepts) and its edits as pqz_kat.py's
/// apply_edits, the row's input_bytes and input_sha3 checked, then `Ok(false)` (the row's offchain "0"), never a fault,
/// and the precompile's `…00` (the row's expect "0").
#[test]
fn negative_rows_reject() {
    use sha3::{Digest, Sha3_256};
    let t = std::fs::read_to_string(format!("{}negative.json", dir())).unwrap();
    let j: serde_json::Value = serde_json::from_str(&t).unwrap();
    let of = |k: &str| j[k].as_array().filter(|r| !r.is_empty()).expect("rows");
    let read = |n: &str| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(format!("{}{n}", dir())).unwrap()).unwrap()
    };
    let (tax, aud2) = (read("proof_pqzl_tax.json"), read("proof_pqzl_aud2.json"));
    let neg2 = read("negative_aud2.json");
    let rows = |j: &serde_json::Value, k: &str| j[k].as_array().unwrap().clone();
    let mut cases = rows(&tax, "rows");
    cases.extend(rows(&aud2, "rows"));
    cases.extend(rows(&aud2, "disclosures"));
    let taxed = |case: &str| {
        let r = cases.iter().find(|r| r["case"] == case).expect("a case");
        (
            r["op"].as_u64().unwrap() as u8,
            hx(&r["stmt"]),
            hx(&r["proof"]),
        )
    };
    for r in &cases {
        let (op, s, p) = taxed(r["case"].as_str().unwrap());
        let x = st::input(op, &s, &p);
        assert_eq!(verify_offchain(&x), Ok(true), "control: {}", r["case"]);
    }
    let neg2 = rows(&neg2, "rows");
    assert!(!neg2.is_empty());
    for r in of("split_rows").iter().chain(of("tax_rows")).chain(&neg2) {
        // a row of negative_aud2.json names its case alone
        let form = r["form"].as_str().unwrap_or("TRANSFER-TAX");
        let name = r["name"].as_str().unwrap();
        let (mut op, mut s, mut p) = if form == "TRANSFER-TAX" {
            taxed(r["case"].as_str().unwrap())
        } else if r["id"] == "pqzl_split" {
            let b = row("proof_pqzl_split.json", form);
            (
                b["op"].as_u64().unwrap() as u8,
                hx(&b["stmt"]),
                hx(&b["proof"]),
            )
        } else {
            assert_eq!(r["id"], "pqzl", "{name}");
            let sf = row("statement_transfer.json", form);
            let pr = row("proof_pqzl.json", form);
            (
                pr["op"].as_u64().unwrap() as u8,
                with_id(&hx(&sf["stmt"]), &PQZL_ID),
                hx(&pr["proof"]),
            )
        };
        for e in r["edits"].as_array().unwrap() {
            let (k, v) = e.as_object().unwrap().iter().next().unwrap();
            let at = |i: usize| v[i].as_u64().unwrap() as usize;
            match k.as_str() {
                "op" => op = v.as_u64().unwrap() as u8,
                "tax_proof_from" => p = taxed(v.as_str().unwrap()).2,
                "stmt_set" => {
                    let b = hx(&v[1]);
                    let o = at(0);
                    drop(s.splice(o..(o + b.len()).min(s.len()), b));
                }
                "stmt_resize" => s.resize(v.as_u64().unwrap() as usize, 0),
                "proof_resize" => p.resize(v.as_u64().unwrap() as usize, 0),
                "stmt_flip" => s[at(0)] ^= 1 << at(1),
                "proof_flip" => p[at(0)] ^= 1 << at(1),
                _ => panic!("{name}: edit {k}"),
            }
        }
        let inp = st::input(op, &s, &p);
        assert_eq!(
            inp.len() as u64,
            r["input_bytes"].as_u64().unwrap(),
            "{name}: input_bytes"
        );
        let h: String = Sha3_256::digest(&inp)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        assert_eq!(h, r["input_sha3"].as_str().unwrap(), "{name}: input_sha3");
        assert_eq!(
            (&r["offchain"], &r["expect"]),
            (&"0".into(), &"0".into()),
            "{name}"
        );
        assert_eq!(verify_offchain(&inp), Ok(false), "{name}");
        assert_eq!(precompile(&inp), Ok(INVALID), "{name}");
    }
}

/// Op 16, the taxed payment (PTX-0021): `verify_offchain` serves both tax ids, `verify_input` and the precompile
/// `PQZL_TAX_ID` alone. Then every cross of an id and a form: a taxed statement under each of the other ids, and op 1's
/// under the tax ids, is refused by the decoder; the transcript binds the form, so no form's proof passes on another's
/// statement.
#[test]
fn taxed_payment_both_ids() {
    use st::tax::{OP_TRANSFER_TAX as OP, PQZL_TAX_ID, PQZL_TAX_SPLIT_ID};
    let mut all = Vec::new();
    for split in [false, true] {
        for c in pqz_ffi::fixture::tax_cases(split).expect("the taxed cases") {
            let p = pqz_ffi::prove(OP, &c.stmt, &c.wit, &[0x33; 32]).expect("prove op 16");
            let x = st::input(OP, &c.stmt, &p);
            assert_eq!(verify_offchain(&x), Ok(true), "{:?}: honest", c.form);
            assert_eq!(verify_input(&x), Ok(!split), "{:?}", c.form);
            let want = if split { INVALID } else { VALID };
            assert_eq!(precompile(&x), Ok(want), "{:?}", c.form);
            let other = if split {
                PQZL_TAX_ID
            } else {
                PQZL_TAX_SPLIT_ID
            };
            for id in [other, PQZL_ID, PQZL_SPLIT_ID, PQZH_ID, [0; 32]] {
                let y = st::input(OP, &with_id(&c.stmt, &id), &p);
                assert!(pqz_ffi::decode(&y).is_err(), "{:?}: {:02x}", c.form, id[0]);
                assert_eq!(verify_offchain(&y), Ok(false));
            }
            let mut q = p.clone();
            q[p.len() / 2] ^= 8;
            let y = st::input(OP, &c.stmt, &q);
            assert_eq!(verify_offchain(&y), Ok(false), "{:?}: a proof bit", c.form);
            all.push((c, p));
        }
    }
    assert_eq!(all.len(), 8);
    for (i, (c, _)) in all.iter().enumerate() {
        for (j, (d, p)) in all.iter().enumerate().filter(|(j, _)| *j != i) {
            let y = st::input(OP, &c.stmt, p);
            assert!(pqz_ffi::decode(&y).is_ok(), "{i} {j}: decodes");
            assert_eq!(
                verify_offchain(&y),
                Ok(false),
                "{:?} on {:?}",
                d.form,
                c.form
            );
        }
    }
    let s = &values("statement_transfer.json", "stmt")[0];
    let p = &values("proof_pqzl.json", "proof")[0];
    let x = st::input(1, &with_id(s, &PQZL_ID), p);
    assert_eq!(verify_offchain(&x), Ok(true), "op 1's control");
    for id in [PQZL_TAX_ID, PQZL_TAX_SPLIT_ID] {
        let y = st::input(1, &with_id(s, &id), p);
        assert_eq!(verify_offchain(&y), Ok(false), "op 1 under a tax id");
    }
}
