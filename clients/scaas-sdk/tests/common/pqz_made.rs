// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the SDK's PQZ tests made of real operations, held against the files the verifier service and the node read. Apart from
//! `fake_chain.rs`, which crates without the feature `pqz` include; beside it in the module that includes both.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use super::fake_chain::fake_verifier::same_form;
use serde_json::{json, Value};

/// The verdict request `body` the SDK made of a real operation is the one `tests/data/verdict_requests/<route>-<entry>.json` holds, but for
/// its values: the verifier service decodes those files in its own test (`wire.rs`, `the_sdks_requests_decode`), so a form that moves
/// on either side is red. A file has `body` with its long bytes cut, and `requestId` over what is left (`lean` alone).
/// `SDK_VERDICT_REQUESTS=write` writes it instead.
pub fn made(route: &str, body: &Value) {
    let mut body = body.clone();
    cut(&mut body);
    let mut row = json!({ "body": body });
    if route == "lean" {
        let id = scaas_ua::facade::pqz_pool::pqz_request_id(&row["body"]).unwrap();
        row["requestId"] = format!("0x{}", alloy::hex::encode(id)).into();
    }
    let entry = body["op"]["entry"].as_str().unwrap();
    held(&format!("verdict_requests/{route}-{entry}"), &row);
}

/// The job `op` the SDK posted at `POST /v1/op`, its verdict with it, is the one `tests/data/gateway_ops/<entry>.json` holds but for its
/// values, as [`made`]: `scaas-node` reads those files as its gateway does (`the_sdks_ops_are_read`) and builds the `calldata` beside
/// each; a file is of a token that takes its proof whole ([`carried`] reads the other's field). `sent`: the operation's own calldata, for an entry with no envelope; a file's is of its `op`, its long bytes cut, and an
/// enveloped entry's has no verdict, which the node puts in itself.
pub fn posted(op: &Value, sent: Option<&str>) {
    use scaas_ua::wallet::entries::{entry, unsigned_entry, unsigned_rows};
    let name = op["entry"].as_str().unwrap();
    let mut op = op.clone();
    op["args"].as_object_mut().unwrap().remove("proof_hash");
    let op = &op;
    let call = |op: &Value| {
        let token = alloy::hex::decode(op["token"].as_str().unwrap()).unwrap();
        let (token, args) = (token.try_into().unwrap(), &op["args"]);
        let Some(envelope) = op["envelope"].as_object() else {
            let mut rows = unsigned_rows().into_iter();
            let row = rows.find(|r| (r.kind, r.entry) == ("pqz", name)).unwrap();
            return unsigned_entry(row.name, &token, args).unwrap();
        };
        let mut message = args.clone();
        let of = message.as_object_mut().unwrap();
        let auth = of.remove("pqzAuth").unwrap();
        for k in ["pqz_verdict", "pqz_fee"] {
            of.remove(k).unwrap_or_else(|| panic!("{name}: no {k}"));
        }
        of.extend(envelope.clone());
        let z = format!("0x{:064x}", 0);
        let none = json!({"pqzVerdict": {"token": format!("0x{:040x}", 0), "chainId": "0", "proofSystemId": z, "statementHash": z,
            "proofHash": z, "pqzVerifierEpoch": "0", "validUntil": "0"},
            "sig": {"keyData": "0x", "signature": "0x", "members": []}});
        let extra = json!({"pqzAuth": auth, "pqzVerdict": none});
        let of = op["struct"].as_str().unwrap();
        entry(of, "pqz", &token, &message, &extra, &op["auth"]).unwrap()
    };
    let hex = |b: Vec<u8>| format!("0x{}", alloy::hex::encode(b));
    assert_eq!(sent.is_none(), op["envelope"].is_object(), "{name}");
    if let Some(sent) = sent {
        assert_eq!(
            hex(call(op).calldata),
            sent,
            "{name}: what is signed and sent"
        );
    }
    let mut op = op.clone();
    cut(&mut op);
    let row = json!({"calldata": hex(call(&op).calldata), "op": op});
    held(&format!("gateway_ops/{name}"), &row);
}

/// CTR-PQZ-0082 (job-api.md#pqz-proof-carry): the job `op` names the proof beside it by its hash on a token that takes one so, and has no
/// such field on any other.
pub fn carried(op: &Value, hash: bool) {
    let args = &op["args"];
    let proof = alloy::hex::decode(args["proof"].as_str().unwrap()).unwrap();
    let of = format!("0x{}", alloy::hex::encode(scaas_ua::keccak256(&proof)));
    let name = op["entry"].as_str().unwrap();
    assert_eq!(
        args.get("proof_hash"),
        hash.then(|| json!(of)).as_ref(),
        "{name}"
    );
    // a pool entry's verdict stands in its own arguments, and is of the same proof
    if let Some(v) = args.pointer("/pqzVerdict/pqzVerdict/proofHash") {
        assert_eq!(*v, of, "{name}: the verdict's");
    }
}

/// The long bytes of `v` cut to 5, no width of a fixed type.
fn cut(v: &mut Value) {
    match v {
        Value::Object(o) => o.values_mut().for_each(cut),
        Value::Array(a) => a.iter_mut().for_each(cut),
        Value::String(s) if s.starts_with("0x") && s.len() > 2 + 64 => s.truncate(12),
        _ => {}
    }
}

/// `row` has the form of the file `tests/data/<name>.json`, or is written there.
fn held(name: &str, row: &Value) {
    let name = format!("tests/data/{name}.json");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&name);
    if std::env::var("SDK_VERDICT_REQUESTS").is_ok_and(|v| v == "write") {
        let text = serde_json::to_string_pretty(row).unwrap() + "\n";
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        return;
    }
    let held = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{name}: {e}"));
    let held: Value = serde_json::from_str(&held).unwrap();
    assert!(
        same_form(row, &held),
        "{name} is not what the SDK makes: {row}"
    );
}
