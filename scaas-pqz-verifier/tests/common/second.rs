// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The requests of the entries with a second auditor (SAU-0030, SAU-0039) made of their built twins': the words their structs add, each
//! value of its own, without those the new ones take the place of. The tests' base and `src/wire.rs`'s rows. UNAUDITED.
use serde_json::{json, Value};

/// The request of the entry `name` from `q`, its built twin's.
pub fn second_request(mut q: Value, name: &str) -> Value {
    let word = |n: u8| json!(format!("0x{}", hex(&[n; 32])));
    let long = |n: u8, len: usize| json!(format!("0x{}", hex(&vec![n; len])));
    let opening = |n: u8| json!({"mlkemCt": long(n, 37), "x25519Eph": word(n + 1), "sealedSeed": long(n + 2, 35)});
    let version = |n: u8| json!((7_777_777_000 + u64::from(n)).to_string());
    assert_eq!(
        q["op"]["entry"],
        name.strip_suffix("SecondAuditor").unwrap()
    );
    q["op"]["entry"] = name.into();
    let state =
        json!({"auditorUA": word(0x61), "auditorKeyVersion": version(0x62), "auditorCheck": 2});
    let mut a = match name {
        "mtxConfidentialTransferSecondAuditor" => {
            json!({"vSecondAuditor": [long(0x65, 33), long(0x66, 34)], "uFrom": long(0x67, 36), "openingTo": opening(0x68),
            "openingAuditor": opening(0x6b), "openingSecondAuditor": opening(0x6e), "payId": word(0x71), "recordMode": 1})
        }
        "mtxConfidentialPayWithTaxSecondAuditor" => {
            json!({"vNetSecondAuditor": long(0x65, 33), "uTax": long(0x67, 36), "openingSecondAuditor": opening(0x6e)})
        }
        "mtxPoolWithdrawHiddenSecondAuditor" => {
            json!({"payId": word(0x71), "vSecondAuditor": long(0x65, 33), "openingSecondAuditor": opening(0x6e)})
        }
        "mtxPoolWithdrawStepASecondAuditor" => json!({"payId": word(0x71)}),
        "mtxPoolWithdrawStepBSecondAuditor" => {
            json!({"vSecondAuditor": long(0x65, 33), "openingSecondAuditor": opening(0x6e)})
        }
        "mtxPoolPayWithTaxSecondAuditor" => {
            let args = &mut q["op"]["args"];
            args["b"].as_object_mut().unwrap().remove("payId").unwrap();
            args["b"]["secondAuditorKeyVersion"] = version(0x64);
            args["out"]["vNetSecondAuditor"] = long(0x65, 33);
            args["out"]["uTax"] = long(0x67, 36);
            args["out"]["openingSecondAuditor"] = opening(0x6e);
            return q;
        }
        _ => return q, // the disclosure has its twin's own arguments
    };
    if name.starts_with("mtxConfidential") {
        // a payment names the token's auditor in its own struct
        for (k, v) in state.as_object().unwrap() {
            a[k] = v.clone();
            q["op"].as_object_mut().unwrap().remove(k).unwrap();
        }
        let t = q["op"]["args"].take();
        q["op"]["args"] = json!({"t": t});
    }
    if name != "mtxPoolWithdrawStepBSecondAuditor" {
        a["secondAuditorUA"] = word(0x63);
    }
    if name != "mtxPoolWithdrawStepASecondAuditor" {
        a["secondAuditorKeyVersion"] = version(0x64);
    }
    q["op"]["args"]["a"] = a;
    q
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
