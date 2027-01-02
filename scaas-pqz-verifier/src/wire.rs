// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The generator and the check of `smartcontracts/vectors/pqz/verdict_wire.json` (spec 2026-12-08-verdict-wire-fixture.md,
//! VWF-0001 to VWF-0005): what this service reads and writes, for the clients that call it. The file is regenerated here from
//! the door's own decode path ([`decode_bytes`], [`Plan::of`]) and serializer and compared byte for byte on every test run;
//! `SCAAS_PQZ_VERIFIER_WRITE_WIRE=1` writes it. A named case that does not come out as named stops the generator (VWF-0004).
//! The file's `lean` section is the lean routes and a store's rows, written by [`crate::lean`] over
//! clientkeys' and forge's known answers (VWF-0012). Tests only: nothing here is in the service. UNAUDITED.

use alloy::primitives::{keccak256, Address, Bytes, FixedBytes, B256, U256};
use axum::response::IntoResponse;
use axum::Json;
use serde_json::{json, Map, Value};

use crate::abi::{
    PqzBurnArgs, PqzLeg, PqzMultiArgs, PqzOpening, PqzPayWithTaxArgs, PqzPoolDigest,
    PqzTransferArgs, PqzVerdict, Unwrap,
};
use crate::held::StateRecord;
use crate::http::decode_bytes;
use crate::lean::{
    pending, read_row, result_abi, result_json, result_row, row_abi, Encoding, Held, Outcome,
    SignedForm, CODES, SIG_MAX_LEAST,
};
use crate::{refuse, DisclosureArgs, Plan, ProbeRequest, Refusal, Signed, VerdictRequest, WireSig};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../smartcontracts/vectors/pqz/verdict_wire.json"
);
/// forge's known answers, read by this path at every set of the build (VWF-0004).
const VERDICTS: &str = include_str!("../../smartcontracts/vectors/pqz/n2304-kmax4096/verdict.json");
/// clientkeys' known answers of the lean request: its bodies and their `requestId`s.
const SIGNER: &str =
    include_str!("../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed-signer.json");
/// clientkeys' known answers of the pool's structs: a taxed payment's value.
const TYPED: &str = include_str!("../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed.json");
#[path = "../tests/common/second.rs"]
mod second;

const VERDICT: &str = "/v1/pqz-verdict";
const VERIFY: &str = "/v1/pqz-verify";
const PROBE: &str = "/v1/pqz-verdict/probe";
const CHAIN: u64 = 22779;

/// A decoded value as the file states it: an integer as a decimal string, bytes as `0x` hex.
trait Named {
    fn named(&self) -> Value;
}

macro_rules! by_text { ($($t:ty),*) => { $(impl Named for $t {
    fn named(&self) -> Value { self.to_string().to_lowercase().into() }
})* } }
by_text!(u8, u32, u64, U256, B256, FixedBytes<16>, Bytes, Address);

impl<T: Named> Named for Vec<T> {
    fn named(&self) -> Value {
        self.iter().map(Named::named).collect()
    }
}

/// Every field by its name; a field left out here does not compile.
macro_rules! named {
    ($($t:ident { $($f:ident $(as $n:literal)?),* $(,)? })*) => { $(impl Named for $t {
        #[allow(non_snake_case)]
        fn named(&self) -> Value {
            let $t { $($f),* } = self;
            let mut m = Map::new();
            $(m.insert(named!(@ $f $($n)?).into(), $f.named());)*
            m.into()
        }
    })* };
    (@ $f:ident $n:literal) => { $n };
    (@ $f:ident) => { stringify!($f) };
}
named! {
    PqzOpening { mlkemCt, x25519Eph, sealedSeed }
    PqzLeg { ua, v, vAuditor }
    PqzTransferArgs { p, validUntilBlock, shieldIn, fromUA, keyVersion, toUA, beneficiaryUA, salt, ownTag, u, vTo, vFrom,
        vAuditor, uFrom, sealedMemo, openingTo, openingAuditor }
    PqzMultiArgs { p, validUntilBlock, shieldIn, fromUA, keyVersion, beneficiaryUA, decoyFee, salt, ownTag, u, legs, vFrom,
        sealedMemo }
    PqzBurnArgs { p, validUntilBlock, shieldIn, fromUA, keyVersion, beneficiaryUA, ownTag, u, vFrom }
    Unwrap { underlying, recipient, amount, minOut }
    PqzPayWithTaxArgs { p, validUntilBlock, shieldIn, fromUA, keyVersion, beneficiaryUA, salt, ownTag, vFrom, uFrom,
        sealedMemo, payee, taxAccount, feePayee, taxClass, taxRateLo, taxFloor, taxRateHi, taxCap, minAmt, feeRateLo,
        feeFloor, payId, envelopePayee, kemVersionPayee, envelopeTax, kemVersionTax, sealedRef, uPay, vNet, vTax,
        vNetAuditor, vTaxAuditor, uFee, vFee, vFeeAuditor, openingPayee, openingTax, openingAuditor, openingFeePayee,
        openingFeeAuditor }
    DisclosureArgs { entry_ref as "entryRef", leg, amount, kind, key_version as "keyVersion" }
    PqzVerdict { token, chainId, proofSystemId, statementHash, proofHash, pqzVerifierEpoch, validUntil }
}

/// The door's path on a body: decoded with unknown fields refused, the entry looked up, its argument struct; no configured value
/// read (VWF-0001). The request's meaning, read back from what was decoded.
fn meaning(route: &str, body: &[u8]) -> Result<Value, Refusal> {
    if route == PROBE {
        let ProbeRequest {
            token,
            chain_id,
            proposal,
        } = decode_bytes(body)?;
        return Ok(
            json!({"token": token.named(), "chainId": chain_id.named(), "proposal": proposal}),
        );
    }
    let r: VerdictRequest = decode_bytes(body)?;
    let (plan, binding) = Plan::of(&r.op)?;
    let mut m = json!({"token": r.token.named(), "chainId": r.chain_id.named(), "pqzVerifierEpoch": r.pqz_verifier_epoch.named(),
        "statement": r.statement.named(), "proof": r.proof.named(), "entry": r.op.entry, "binding": binding.named()});
    if let Plan::Multi(_, n) | Plan::Single(_, n) | Plan::Tax(_, n) = &plan {
        m["auditorUA"] = n.ua.named();
        m["auditorKeyVersion"] = n.key_version.named();
        m["auditorCheck"] = n.check.named();
    }
    m["args"] = match &plan {
        Plan::Multi(t, _) => t.named(),
        Plan::Single(t, _) => t.named(),
        Plan::Burn(b, amount, recipient) => {
            (m["amount"], m["recipient"]) = (amount.named(), recipient.named());
            b.named()
        }
        Plan::Unwrap(b, x) => {
            m["unwrap"] = x.named();
            b.named()
        }
        Plan::Disclose(d) => d.named(),
        Plan::Tax(t, _) => t.named(),
        p => panic!("{p:?}: no entry of the kept route"),
    };
    Ok(m)
}

/// `n` bytes `x`.
fn x(b: u8, n: usize) -> String {
    alloy::primitives::hex::encode_prefixed(vec![b; n])
}

fn opening(b: u8) -> Value {
    json!({"mlkemCt": x(b, 3), "x25519Eph": x(b + 1, 32), "sealedSeed": x(b + 2, 2)})
}

fn args(entry: &str) -> Value {
    let head = json!({"p": 7, "validUntilBlock": "123456", "shieldIn": "340282366920938463463374607431768211456",
        "fromUA": x(0x11, 32), "keyVersion": 2, "beneficiaryUA": x(0x12, 32), "ownTag": x(0x13, 32), "vFrom": x(0x14, 3)});
    let with = |more: Value| {
        let mut m = head.as_object().unwrap().clone();
        m.extend(more.as_object().unwrap().clone());
        Value::Object(m)
    };
    let leg = |b: u8| json!({"ua": x(b, 32), "v": x(b + 1, 2), "vAuditor": x(b + 2, 2)});
    match entry {
        "mtxConfidentialTransfer" | "mtxConfidentialTransferCompact" => {
            with(json!({"decoyFee": "9", "salt": x(0x15, 16),
            "u": [x(0x16, 2), x(0x17, 2)], "legs": [leg(0x20), leg(0x30)], "sealedMemo": x(0x18, 2)}))
        }
        "mtxConfidentialTransferSingle" | "mtxConfidentialTransferSingleCompact" => {
            with(json!({"toUA": x(0x15, 32),
            "salt": x(0x16, 16), "u": x(0x17, 2), "vTo": x(0x18, 2), "vAuditor": x(0x19, 2), "uFrom": x(0x1a, 2),
            "sealedMemo": x(0x1b, 2), "openingTo": opening(0x40), "openingAuditor": opening(0x50)}))
        }
        "mtxUnshield" | "mtxUnshieldUnwrap" => with(json!({"u": x(0x15, 2)})),
        "mtxConfidentialPayWithTax" => with(
            json!({"salt": x(0x15, 16), "uFrom": x(0x16, 2), "sealedMemo": x(0x17, 2),
            "payee": x(0x18, 32), "taxAccount": x(0x19, 32), "feePayee": x(0x1a, 32), "taxClass": 1, "taxRateLo": 100_000,
            "taxFloor": 5, "taxRateHi": 200_000, "taxCap": 6, "minAmt": 8, "feeRateLo": 2_500, "feeFloor": 3,
            "payId": x(0x1b, 32), "envelopePayee": x(0x1c, 2), "kemVersionPayee": 4, "envelopeTax": x(0x1d, 2),
            "kemVersionTax": 9, "sealedRef": x(0x1e, 2), "uPay": x(0x1f, 2), "vNet": x(0x20, 2), "vTax": x(0x21, 2),
            "vNetAuditor": x(0x22, 2), "vTaxAuditor": x(0x23, 2), "uFee": x(0x24, 2), "vFee": x(0x25, 2),
            "vFeeAuditor": x(0x26, 2), "openingPayee": opening(0x40), "openingTax": opening(0x50),
            "openingAuditor": opening(0x60), "openingFeePayee": opening(0x70), "openingFeeAuditor": opening(0x80)}),
        ),
        "verifyTransferAmount" => {
            json!({"entryRef": x(0x11, 32), "leg": "1", "amount": "250", "kind": 0, "keyVersion": 2})
        }
        e => panic!("{e}: no arguments here"),
    }
}

/// The service's entry table, [`Plan::of`]'s arms, from its source: an entry added there and not here is a named failure.
fn entry_table() -> Vec<&'static str> {
    let s = include_str!("lib.rs");
    let from = s.find("let plan = match e {").expect("the entry table");
    let s = &s[from..][..s[from..].find("UNKNOWN_ENTRY").expect("its last arm")];
    let mut v: Vec<_> = (s.split('"').skip(1).step_by(2))
        .filter(|w| !w.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn request(entry: &str, binding: Option<String>) -> Value {
    let mut op = json!({"entry": entry, "args": args(entry)});
    if let Some(b) = binding {
        op["binding"] = b.into();
    }
    match entry {
        "mtxUnshield" => {
            (op["amount"], op["recipient"]) = ("250".into(), x(0x1c, 32).into());
        }
        "mtxUnshieldUnwrap" => {
            op["unwrap"] = json!({"underlying": x(0x1d, 20), "recipient": x(0x1e, 32), "amount": "250", "minOut": "240"});
        }
        // ABS-0010: a payment names its auditor, that key's version and the check flag
        e if e != "verifyTransferAmount" => {
            op["auditorUA"] = x(0x1f, 32).into();
            op["auditorKeyVersion"] = 5.into();
            op["auditorCheck"] = 2.into();
        }
        _ => {}
    }
    json!({"token": x(0x5c, 20), "chainId": CHAIN, "op": op, "statement": "0x01020304", "proof": "0x0a0b",
        "pqzVerifierEpoch": 3})
}

/// VWF-0003's requests: `(name, route, body)`.
fn requests() -> Vec<(String, &'static str, Value)> {
    let mut v = vec![];
    for e in entry_table() {
        v.push((format!("{e}/direct"), VERDICT, request(e, Some(x(0, 32)))));
        if e != "verifyTransferAmount" {
            v.push((
                format!("{e}/signed"),
                VERDICT,
                request(e, Some(x(0x77, 32))),
            ));
        }
    }
    let e = "mtxConfidentialTransferSingle";
    v.push((format!("{e}/binding-absent"), VERDICT, request(e, None)));
    let probe = json!({"token": x(0x5c, 20), "chainId": CHAIN});
    let mut proposal = probe.clone();
    proposal["proposal"] = true.into();
    v.push(("probe".into(), PROBE, probe));
    v.push(("probe/proposal".into(), PROBE, proposal));
    v
}

/// VWF-0003's refusals, each one difference from the request row `of`: `(name, of, difference, the change, code, status)`.
type Refused = (
    &'static str,
    &'static str,
    &'static str,
    fn(&mut Value),
    &'static str,
    u16,
);
const REFUSED: [Refused; 9] = [
    (
        "unknown-top-level-field",
        SINGLE,
        "the field `extra` added",
        |b| b["extra"] = 1.into(),
        "BAD_REQUEST",
        400,
    ),
    (
        "unknown-field-in-op",
        SINGLE,
        "the field `op.extra` added",
        |b| b["op"]["extra"] = 1.into(),
        "BAD_REQUEST",
        400,
    ),
    (
        "p-as-a-string",
        SINGLE,
        "`op.args.p` a decimal string",
        |b| b["op"]["args"]["p"] = "7".into(),
        "BAD_REQUEST",
        400,
    ),
    (
        "key-version-as-a-string",
        SINGLE,
        "`op.args.keyVersion` a decimal string",
        |b| b["op"]["args"]["keyVersion"] = "2".into(),
        "BAD_REQUEST",
        400,
    ),
    (
        "proof-missing",
        SINGLE,
        "the field `proof` left out",
        |b| drop(b.as_object_mut().unwrap().remove("proof")),
        "BAD_REQUEST",
        400,
    ),
    (
        "unknown-entry",
        SINGLE,
        "`op.entry` names no entry",
        |b| b["op"]["entry"] = "mtxNoSuchEntry".into(),
        "UNKNOWN_ENTRY",
        400,
    ),
    (
        "over-the-depth-bound",
        "mtxConfidentialTransfer/direct",
        "`op.args.legs[0].ua` an object: one level over the bound",
        |b| b["op"]["args"]["legs"][0]["ua"] = json!({"x": {}}),
        "JSON_TOO_DEEP",
        400,
    ),
    (
        "probe-unknown-field",
        "probe",
        "the field `extra` added",
        |b| b["extra"] = 1.into(),
        "BAD_REQUEST",
        400,
    ),
    (
        "probe-chain-id-missing",
        "probe",
        "the field `chainId` left out",
        |b| drop(b.as_object_mut().unwrap().remove("chainId")),
        "BAD_REQUEST",
        400,
    ),
];
const SINGLE: &str = "mtxConfidentialTransferSingle/direct";

async fn text(r: axum::response::Response) -> (u16, String) {
    let status = r.status().as_u16();
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8(b.to_vec()).unwrap())
}

/// The answers this service writes: forge's rows, by the native signer (`keyData` empty, no members).
/// The last two of a token whose transactions may carry the proof's hash alone: kept, and not (VS-0081).
fn answers() -> Vec<(String, &'static str, Signed)> {
    let v: Value = serde_json::from_str(VERDICTS).unwrap();
    let row = |route, i: usize| {
        let r = &v["rows"][i];
        let t = |v: &Value| v.as_str().unwrap().to_owned();
        let s = Signed {
            pqz_verdict: PqzVerdict {
                token: t(&v["domain"]["verifyingContract"]).parse().unwrap(),
                chainId: U256::from(v["domain"]["chainId"].as_u64().unwrap()),
                proofSystemId: t(&v["proofSystemId"]).parse().unwrap(),
                statementHash: t(&r["statementHash"]).parse().unwrap(),
                proofHash: t(&r["proofHash"]).parse().unwrap(),
                pqzVerifierEpoch: r["pqzVerifierEpoch"].as_u64().unwrap() as u32,
                validUntil: r["validUntil"].as_u64().unwrap(),
            },
            pqz_verdict_sig: WireSig {
                key_data: Bytes::new(),
                signature: t(&r["signature"]).parse().unwrap(),
                members: vec![],
            },
            kept: None,
            kept_reason: None,
        };
        (format!("{route} {}", t(&r["form"])), route, s)
    };
    let held = |h: Option<&'static str>| {
        let (_, route, s) = row(VERDICT, 0);
        let (kept, kept_reason) = (Some(h.is_none()), h);
        let name = format!("{route} {}", h.map_or("kept", |_| "not kept"));
        let s = Signed {
            kept,
            kept_reason,
            ..s
        };
        (name, route, s)
    };
    let Held::No(full) = Held::FULL else {
        unreachable!()
    };
    let plain = [row(VERDICT, 0), row(VERDICT, 2), row(PROBE, 1)];
    plain
        .into_iter()
        .chain([held(None), held(Some(full))])
        .collect()
}

/// Every code a door answers, from the source: each `refuse("CODE"`; `VERIFIER_NOT_USABLE` stops the start and no door writes it. A
/// code of the routes beside the old one alone stands in the `lean` part. `UNKNOWN_LINK_PROOF` is of the link proof store's own route
/// (VS-0027), which this file does not hold.
fn codes() -> Vec<&'static str> {
    let mut v = vec![];
    for s in [include_str!("lib.rs"), include_str!("http.rs")] {
        for part in s.split("refuse(").skip(1) {
            if let Some(s) = part.trim_start().strip_prefix('"') {
                v.push(&s[..s.find('"').unwrap()]);
            }
        }
    }
    v.sort();
    v.dedup();
    let lean = crate::lean::CODES.iter();
    let lean: Vec<_> = lean
        .filter(|l| !l.2.contains(&VERDICT))
        .map(|l| l.0)
        .collect();
    let not_here = ["VERIFIER_NOT_USABLE", "UNKNOWN_LINK_PROOF"];
    v.retain(|c| !not_here.contains(c) && !lean.contains(c));
    v
}

/// Every code a source of the crate refuses with has its row, the old route's or the lean ones': `http.rs` gives a code of no arm 422,
/// so a missing row shows nowhere else.
#[test]
fn every_code_of_the_sources_has_a_row() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut rows = codes();
    rows.extend(crate::lean::CODES.iter().map(|c| c.0));
    // it stops the start: no door writes it
    rows.push("VERIFIER_NOT_USABLE");
    // of the link proof store's own route (VS-0027), which is none of the file's two
    rows.push("UNKNOWN_LINK_PROOF");
    let missing = |code: &str| -> Vec<String> {
        let code = code.split("#[cfg(test)]\nmod tests {").next().unwrap();
        let calls = ["refuse(", "refusal(", "by_request("].into_iter();
        let quoted = calls.flat_map(|c| code.split(c).skip(1)).filter_map(|p| {
            let (code, _) = p.trim_start().strip_prefix('"')?.split_once('"')?;
            Some(code)
        });
        // `chain_refusal("eth_getCode", ..)` names a read, not a code
        let is_code = |c: &&str| c.chars().all(|c| c.is_ascii_uppercase() || c == '_');
        let no_row = |c: &&str| !rows.contains(c);
        quoted
            .filter(is_code)
            .filter(no_row)
            .map(String::from)
            .collect()
    };
    let mut files = 0;
    for f in std::fs::read_dir(dir).unwrap() {
        let path = f.unwrap().path();
        // this file, which is a test
        if path.ends_with("wire.rs") {
            continue;
        }
        files += 1;
        let code = std::fs::read_to_string(&path).unwrap();
        assert_eq!(missing(&code), Vec::<String>::new(), "{path:?}");
    }
    assert!(files > 8);
    assert_eq!(missing("Err(refuse(\n    \"NO_ROW\", x))"), ["NO_ROW"]);
}

fn keys(body: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(body).unwrap();
    assert!(v["detail"].is_string());
    v.as_object().unwrap().keys().cloned().collect()
}

/// The row of a taxed pool payment (PPX-0063), asked by its relayer: the head of the request `of`, clientkeys' value of the struct in
/// VS-0007's spelling, every field of the output another value. `requestId` and the ABI form are this service's own encoding, held to
/// `scaas-ua`'s by the SDK.
fn tax_row(of: &Value, encode: impl Fn(&Value) -> Result<(Vec<u8>, B256), Refusal>) -> Value {
    let typed: Value = serde_json::from_str(TYPED).unwrap();
    let mut rows = typed["ctx"].as_array().unwrap().iter();
    let row = rows.find(|r| r["relation"] == "NOTE-OUT-TAX-FEE2" && r["matrix"] == "mds");
    let mut b = row.unwrap()["value"].clone();
    for (k, v) in b.as_object_mut().unwrap() {
        let n = v.as_u64().or(v.as_str().and_then(|s| s.parse().ok()));
        match n {
            // the integers under 64 bits are numbers
            Some(n) if matches!(&**k, "taxClass" | "taxRateLo" | "taxRateHi" | "feeRateLo") => {
                *v = n.into()
            }
            Some(n) => *v = n.to_string().into(),
            None => {}
        }
    }
    for w in ["w0", "w1"] {
        let word: U256 = b["nullifier"][w].as_str().unwrap().parse().unwrap();
        b["nullifier"][w] = word.to_string().into();
    }
    let out = json!({"uPay": x(0xc1, 65), "vNet": x(0xc2, 33), "vTax": x(0xc3, 31), "vNetAuditor": x(0xc4, 34),
        "vTaxAuditor": x(0xc5, 30), "vFee": x(0xc6, 35), "vFeeAuditor": x(0xc7, 29), "uFee": x(0xc8, 64),
        "openingPayee": opening(0xd1), "openingTax": opening(0xd2), "openingAuditor": opening(0xd3), "openingFee": opening(0xd4),
        "openingFeeAuditor": opening(0xd5), "envPayee": x(0xe1, 36), "envPayeeKemVersion": "5", "envTax": x(0xe2, 37),
        "envTaxKemVersion": "6", "sealedRef": x(0xe3, 38)});
    let mut body = of.clone();
    body["subject"] = format!(
        "0x{}{}",
        "00".repeat(12),
        &b["relayer"].as_str().unwrap()[2..]
    )
    .into();
    body["op"] = json!({"entry": "mtxPoolPayWithTax", "args": {"b": b, "out": out}});
    let (abi, id) = encode(&body).unwrap();
    let mut unknown = body.clone();
    unknown["op"]["args"]["out"]["memo"] = "0x".into();
    assert!(encode(&unknown).is_err(), "a field no struct has");
    json!({"name": "payWithTax/relayer", "route": VERIFY, "class": "poolNoteOut", "requestId": id,
        "abi": alloy::primitives::hex::encode_prefixed(abi), "body": body})
}

/// A refusal of step 1 as VWF-0003 states one: `(name, encoding, difference, the row's body with that one change, code)`.
type LeanRefused = (
    &'static str,
    Encoding,
    &'static str,
    fn(&Value, &[u8]) -> Vec<u8>,
    &'static str,
);

fn set(body: &Value, at: &str, v: Value) -> Vec<u8> {
    let (parent, field) = at.rsplit_once('/').unwrap();
    let mut b = body.clone();
    b.pointer_mut(parent).unwrap()[field] = v;
    b.to_string().into_bytes()
}

/// VS-0001, VS-0005, VS-0007: what the decode of a request refuses, each one change from the row [`SINGLE_DEBIT`].
const LEAN_REFUSED: [LeanRefused; 15] = [
    (
        "unknown-top-level-field",
        Encoding::Json,
        "the field `extra` added",
        |b, _| set(b, "/extra", json!(1)),
        "BAD_REQUEST",
    ),
    (
        "unknown-field-in-op",
        Encoding::Json,
        "the field `op.extra` added",
        |b, _| set(b, "/op/extra", json!(1)),
        "BAD_REQUEST",
    ),
    (
        "duplicate-key",
        Encoding::Json,
        "the field `v` twice",
        |b, _| b.to_string().replacen('{', "{\"v\":1,", 1).into(),
        "BAD_REQUEST",
    ),
    (
        "inactive-field-present",
        Encoding::Json,
        "`op.amount`, which another entry has",
        |b, _| set(b, "/op/amount", json!("0")),
        "BAD_REQUEST",
    ),
    (
        "second-authentication",
        Encoding::Json,
        "`requestSig` beside the entry's own `pqzAuth`",
        |b, _| set(b, "/requestSig", b["pqzAuth"].clone()),
        "BAD_REQUEST",
    ),
    (
        "u64-as-a-number",
        Encoding::Json,
        "`expiresAt` a number",
        |b, _| set(b, "/expiresAt", json!(1_800_000_240)),
        "BAD_REQUEST",
    ),
    (
        "u32-as-a-string",
        Encoding::Json,
        "`pqzVerifierEpoch` a string",
        |b, _| set(b, "/pqzVerifierEpoch", json!("2")),
        "BAD_REQUEST",
    ),
    (
        "u64-with-a-leading-zero",
        Encoding::Json,
        "`expiresAt` with a leading zero",
        |b, _| set(b, "/expiresAt", json!("01800000240")),
        "BAD_REQUEST",
    ),
    (
        "u64-in-hex",
        Encoding::Json,
        "`expiresAt` in hex",
        |b, _| set(b, "/expiresAt", json!("0x6b49d2f0")),
        "BAD_REQUEST",
    ),
    (
        "u64-over-its-width",
        Encoding::Json,
        "`expiresAt` 2^64",
        |b, _| set(b, "/expiresAt", json!("18446744073709551616")),
        "BAD_REQUEST",
    ),
    (
        "unknown-entry",
        Encoding::Json,
        "`op.entry` names no entry",
        |b, _| set(b, "/op/entry", json!("mtxNoSuchEntry")),
        "UNKNOWN_ENTRY",
    ),
    (
        "over-the-depth-bound",
        Encoding::Json,
        "`op.args.u` an array six levels deep",
        |b, _| set(b, "/op/args/u", json!([[[[[[]]]]]])),
        "JSON_TOO_DEEP",
    ),
    (
        "abi-word-after-the-end",
        Encoding::Abi,
        "a zero word after the encoding",
        |_, a| [a, &[0; 32]].concat(),
        "BAD_REQUEST",
    ),
    (
        "abi-last-word-missing",
        Encoding::Abi,
        "the last word left out",
        |_, a| a[..a.len() - 32].to_vec(),
        "BAD_REQUEST",
    ),
    (
        "abi-dirty-high-byte",
        Encoding::Abi,
        "the token's word with a byte over its 20",
        |_, a| {
            let mut a = a.to_vec();
            a[32 * 3] = 1;
            a
        },
        "BAD_REQUEST",
    ),
];
/// The row each of [`LEAN_REFUSED`] differs from.
const SINGLE_DEBIT: &str = "mtxConfidentialTransferSingle";

/// `body` in its encoding: JSON as text, ABI as hex.
fn written(e: Encoding, body: &[u8]) -> (&'static str, Value) {
    match e {
        Encoding::Json => ("text", std::str::from_utf8(body).unwrap().into()),
        Encoding::Abi => ("abi", alloy::primitives::hex::encode_prefixed(body).into()),
    }
}

/// The body a row of the file holds, and its encoding.
fn body_of(row: &Value) -> (Encoding, Vec<u8>) {
    match (row["text"].as_str(), row["abi"].as_str()) {
        (Some(t), None) => (Encoding::Json, t.into()),
        (None, Some(a)) => (Encoding::Abi, alloy::primitives::hex::decode(a).unwrap()),
        _ => panic!("one body a row"),
    }
}

/// The two rows of a store (VS-0032, VS-0034): the request `q` as a mailbox holds it, with a debit's signed form and without, and the
/// result `o` of it as its writer publishes it; each in both encodings.
fn store_rows(q: &Value, form: &Value, id: B256, writer: B256, o: &Outcome) -> Value {
    let r = decode(Encoding::Json, q.to_string().as_bytes()).unwrap();
    let word = |n: u64| B256::from(U256::from(n));
    let mut requests = vec![];
    for (name, form) in [("request/signed-form", Some(form)), ("request", None)] {
        let mut row =
            json!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q});
        if let Some(f) = form {
            row["signedForm"] = f.clone();
        }
        let form: SignedForm = form.map_or_else(SignedForm::default, |f| {
            serde_json::from_value(f.clone()).unwrap()
        });
        let head = [word(1), r.verifier, word(r.expires_at)].concat();
        for (e, b) in [
            (Encoding::Json, row.to_string().into_bytes()),
            (Encoding::Abi, row_abi(head, &r, &form)),
        ] {
            let got = read_row(&b, e, SIG_MAX_LEAST).unwrap_or_else(|| panic!("{name} is no row"));
            assert_eq!(got.id, r.id, "{name}");
            let (form, body) = written(e, &b);
            requests.push(json!({"name": format!("{name} {form}"), "contentType": e.content_type(), "requestId": r.id, form: body}));
        }
    }
    let expires = 1_800_086_400; // a whole hour, as a result row's end is
    let results = [Encoding::Json, Encoding::Abi].map(|e| {
        let result = match e {
            Encoding::Json => result_json(id, writer, o).into_bytes(),
            Encoding::Abi => result_abi(id, writer, o),
        };
        let (form, body) = written(e, &result_row(e, id, writer, expires, &result));
        json!({"name": format!("result {form}"), "contentType": e.content_type(), "requestId": id, "writer": writer,
            "expiresAt": expires.to_string(), form: body})
    });
    json!({"requests": requests, "results": results})
}

fn decode(e: Encoding, b: &[u8]) -> Result<crate::lean::Request, Refusal> {
    crate::lean::read(b, e, SIG_MAX_LEAST)
}

/// The lean routes' rows (VWF-0012): a request per entry and authentication field, clientkeys' own with its `requestId`, in both
/// encodings, the taxed pool payment's ([`tax_row`]) and the seven with a second auditor; the refusals of step 1; each outcome and the pending answer in both encodings;
/// a store's rows; every code with its status and the routes that write it as an error body.
fn lean() -> Value {
    let request = |b: &Value| decode(Encoding::Json, b.to_string().as_bytes());
    let hex = |b: &[u8]| alloy::primitives::hex::encode_prefixed(b);
    let signer: Value = serde_json::from_str(SIGNER).unwrap();
    let mut requests = vec![];
    for r in signer["verifyRequests"].as_array().unwrap() {
        let mut body = r["request"].clone();
        body["requestSig"] = json!({"keyData": "0x", "signature": x(0x77, 65), "members": []});
        let q = request(&body).unwrap_or_else(|e| panic!("{}: {e:?}", r["name"]));
        assert_eq!(json!(q.id), r["requestId"], "clientkeys' own encoding");
        requests.push(json!({"name": r["name"], "route": VERIFY, "class": r["class"], "requestId": r["requestId"],
            "abi": hex(&q.abi()), "body": body}));
    }
    requests.push(tax_row(&requests[0]["body"], |b| {
        request(b).map(|r| (r.abi(), r.id))
    }));
    // the debits, under the token's own authentication, and the ragequit under the pool's
    for r in signer["verifyWire"].as_array().unwrap() {
        let (name, auth) = (r["name"].as_str().unwrap(), &r["auth"]);
        if auth == "requestSig" {
            continue;
        }
        let body = &r["request"];
        let q = request(body).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            json!(q.id),
            r["requestId"],
            "{name}: clientkeys' own encoding"
        );
        let class = match name {
            "mtxUnshield" => "burn",
            "mtxUnshieldUnwrap" => "unwrap",
            "mtxPoolRagequit" => "poolRagequit",
            _ => "transfer",
        };
        requests.push(
            json!({"name": name, "route": VERIFY, "class": class, "requestId": r["requestId"],
            "abi": hex(&q.abi()), "body": body}),
        );
    }
    // the entries with a second auditor (SAU-0073), each of its twin's row: `requestId` and the ABI form are this service's own
    // encoding, held to `scaas-ua`'s by its own test
    for entry in crate::lean::ENTRIES {
        let Some(built) = entry.strip_suffix("SecondAuditor") else {
            continue;
        };
        let mut all = requests.iter();
        let of = all.find(|r: &&Value| r["body"]["op"]["entry"] == built);
        let of = of.unwrap_or_else(|| panic!("{built}: no row")).clone();
        let body = second::second_request(of["body"].clone(), entry);
        let q = request(&body).unwrap_or_else(|e| panic!("{entry}: {e:?}"));
        requests.push(
            json!({"name": entry, "route": VERIFY, "class": of["class"], "requestId": q.id,
            "abi": hex(&q.abi()), "body": body}),
        );
    }
    let of = requests.iter().find(|r| r["name"] == SINGLE_DEBIT).unwrap();
    let abi = alloy::primitives::hex::decode(of["abi"].as_str().unwrap()).unwrap();
    let refusals = LEAN_REFUSED
        .iter()
        .map(|(name, e, difference, change, code)| {
            let body = change(&of["body"], &abi);
            let got = decode(*e, &body).err().map(|e| e.error);
            assert_eq!(got, Some(*code), "{name}: refused with another code");
            let status = CODES.iter().find(|c| c.0 == *code).unwrap().1;
            let (form, body) = written(*e, &body);
            json!({"name": name, "route": VERIFY, "of": SINGLE_DEBIT, "difference": difference,
            "contentType": e.content_type(), form: body, "error": code, "status": status})
        });
    let refusals: Vec<Value> = refusals.collect();
    let v: Value = serde_json::from_str(VERDICTS).unwrap();
    let t = |v: &Value| v.as_str().unwrap().to_owned();
    let row = &v["rows"][0];
    let verdict = PqzVerdict {
        token: t(&v["domain"]["verifyingContract"]).parse().unwrap(),
        chainId: U256::from(v["domain"]["chainId"].as_u64().unwrap()),
        proofSystemId: t(&v["proofSystemId"]).parse().unwrap(),
        statementHash: t(&row["statementHash"]).parse().unwrap(),
        proofHash: t(&row["proofHash"]).parse().unwrap(),
        pqzVerifierEpoch: row["pqzVerifierEpoch"].as_u64().unwrap() as u32,
        validUntil: row["validUntil"].as_u64().unwrap(),
    };
    let signature: Bytes = t(&row["signature"]).parse().unwrap();
    let (writer, id) = (
        t(&v["verifierUA"]).parse().unwrap(),
        B256::repeat_byte(0x1d),
    );
    let outcomes = [
        (
            "verdict",
            Outcome::Verdict {
                verdict: verdict.clone(),
                key_data: Bytes::new(),
                signature: signature.clone(),
                held: None,
            },
        ),
        (
            "verdict/key-data",
            Outcome::Verdict {
                verdict: verdict.clone(),
                key_data: Bytes::from(vec![0x4b; 96]),
                signature: signature.clone(),
                held: None,
            },
        ),
        (
            "part",
            Outcome::Part {
                verdict: verdict.clone(),
                index: 3,
                sig: signature.clone(),
                held: None,
            },
        ),
        (
            "refusal",
            Outcome::refusal("VERDICT_ZERO", "the proof does not verify"),
        ),
        // of a token whose transactions may carry the proof's hash alone (VS-0081)
        (
            "verdict/kept",
            Outcome::Verdict {
                verdict: verdict.clone(),
                key_data: Bytes::new(),
                signature: signature.clone(),
                held: Some(Held::Yes),
            },
        ),
        (
            "verdict/full",
            Outcome::Verdict {
                verdict: verdict.clone(),
                key_data: Bytes::new(),
                signature: signature.clone(),
                held: Some(Held::FULL),
            },
        ),
        (
            "part/off",
            Outcome::Part {
                verdict: verdict.clone(),
                index: 3,
                sig: signature.clone(),
                held: Some(Held::OFF),
            },
        ),
    ];
    let answers: Vec<Value> = outcomes
        .iter()
        .map(|(name, o)| {
            let mut values = match o {
                Outcome::Verdict { key_data, signature, .. } => json!({"keyData": key_data.named(), "signature": signature.named()}),
                Outcome::Part { index, sig, .. } => json!({"index": index.to_string(), "sig": sig.named()}),
                Outcome::Refusal { code, .. } => json!({"code": code}),
            };
            match o.held() {
                None => {}
                Some(Held::Yes) => values["kept"] = true.into(),
                Some(Held::No(why)) => {
                    values["kept"] = false.into();
                    values["keptReason"] = why.into();
                }
            }
            json!({"name": name, "route": VERIFY, "status": 200, "requestId": id.named(), "writer": B256::named(&writer),
                "values": values, "text": result_json(id, writer, o), "abi": hex(&result_abi(id, writer, o))})
        })
        .collect();
    let errors: Vec<Value> = CODES
        .iter()
        .map(|(c, s, routes)| json!({"error": c, "status": s, "routes": routes, "keys": ["error", "code", "detail"]}))
        .collect();
    let state_keys = state_keys();
    let form = &signer["verifyStoreRows"][0]["row"]["signedForm"];
    let store = store_rows(&of["body"], form, id, writer, &outcomes[0].1);
    json!({
        "note": "VS-0001, VS-0007, VS-0010, VS-0020, VS-0032, VS-0034 (VWF-0012), as the service reads and writes them; the requests are clientkeys', from pqz-pool/n2304-kmax4096/typed-signer.json, those with a second auditor made of them. UNAUDITED",
        "counts": {"requests": requests.len(), "requestRefusals": refusals.len(), "answers": answers.len(), "errorBodies": errors.len(),
            "storeRequests": store["requests"].as_array().unwrap().len(), "storeResults": store["results"].as_array().unwrap().len(),
            "stateKeys": state_keys.len()},
        "verdict": {"token": verdict.token.named(), "chainId": verdict.chainId.named(), "proofSystemId": verdict.proofSystemId.named(),
            "statementHash": verdict.statementHash.named(), "proofHash": verdict.proofHash.named(),
            "pqzVerifierEpoch": verdict.pqzVerifierEpoch.named(), "validUntil": verdict.validUntil.named()},
        "requests": requests, "requestRefusals": refusals, "storeRequests": store["requests"], "storeResults": store["results"],
        "answers": answers, "pending": {"status": 202, "body": pending()}, "errorBodies": errors, "stateKeys": state_keys,
    })
}

/// VS-0081: how a reader names a kept proof by the record of state that holds its hash, a row a form of record, its words chosen here.
fn state_keys() -> Vec<Value> {
    let nf = PqzPoolDigest {
        w0: U256::from_be_bytes([0x21; 32]),
        w1: U256::from(7),
    };
    let digest = json!({"w0": B256::from(nf.w0).named(), "w1": B256::from(nf.w1).named()});
    let ua = B256::repeat_byte(0xa1);
    let debit = json!({"ua": ua.named(), "counter": "258"});
    let of = |f: fn(PqzPoolDigest) -> StateRecord| f(nf.clone());
    let views = [
        ("pqzDebitRecord", StateRecord::Debit(ua, 258), debit),
        ("poolDeposit", StateRecord::Deposit(17), json!({"n": "17"})),
        ("poolNullifier", of(StateRecord::Nullifier), digest.clone()),
        ("poolStepA", of(StateRecord::StepA), digest.clone()),
        (
            "poolStepASecondAuditor",
            of(StateRecord::StepASecond),
            digest.clone(),
        ),
        ("poolLink", of(StateRecord::Link), digest),
    ];
    let row = |(view, r, of): (&str, StateRecord, Value)| json!({"view": view, "of": of, "recordKey": r.key().named()});
    views.into_iter().map(row).collect()
}

async fn generate() -> Value {
    let mut requests_ = vec![];
    for (name, route, body) in requests() {
        let m = meaning(route, body.to_string().as_bytes())
            .unwrap_or_else(|r| panic!("{name} does not decode: {r:?}"));
        requests_.push(json!({"name": name, "route": route, "values": m, "body": body}));
    }
    let mut refusals = vec![];
    for (name, of, difference, change, error, status) in REFUSED {
        let row = requests_.iter().find(|r| r["name"] == *of).expect(of);
        let route = if row["route"] == PROBE {
            PROBE
        } else {
            VERDICT
        };
        let mut body = row["body"].clone();
        change(&mut body);
        let r = meaning(route, body.to_string().as_bytes()).expect_err(name);
        let got = (r.error, r.into_response().status().as_u16());
        assert_eq!(
            got,
            (error, status),
            "{name}: refused with another code or status"
        );
        refusals.push(
            json!({"name": name, "route": route, "of": of, "difference": difference, "body": body,
            "error": error, "status": status}),
        );
    }
    let mut answers_ = vec![];
    for (name, route, s) in answers() {
        let mut m = s.pqz_verdict.named();
        let g = &s.pqz_verdict_sig;
        m["keyData"] = g.key_data.named();
        m["signature"] = g.signature.named();
        m["members"] = g.members.clone().into();
        if let Some(kept) = s.kept {
            m["kept"] = kept.into();
        }
        if let Some(why) = s.kept_reason {
            m["keptReason"] = why.into();
        }
        let (status, body) = text(Json(s).into_response()).await;
        assert_eq!(status, 200);
        answers_.push(json!({"name": name, "route": route, "values": m, "text": body}));
    }
    let mut errors = vec![];
    for code in codes() {
        let (status, body) = text(refuse(code, "why").into_response()).await;
        errors.push(json!({"error": code, "status": status, "keys": keys(&body)}));
    }
    json!({
        "file": "pqz/verdict_wire.json",
        "generator": "scaas-pqz-verifier/src/wire.rs (SCAAS_PQZ_VERIFIER_WRITE_WIRE=1 cargo test --lib wire)",
        "description": "The verdict exchange as scaas-pqz-verifier reads and writes it (spec 2026-12-08-verdict-wire-fixture.md, \
            VWF-0001 to VWF-0004): bodies through the decode path only, short statement and proof bytes; no trust anchor. UNAUDITED.",
        "verifierUA": serde_json::from_str::<Value>(VERDICTS).unwrap()["verifierUA"],
        "counts": {"requests": requests_.len(), "requestRefusals": refusals.len(), "answers": answers_.len(),
            "errorBodies": errors.len()},
        "lean": lean(),
        "requests": requests_, "requestRefusals": refusals, "answers": answers_, "errorBodies": errors,
    })
}

/// VWF-0004: the file is this generator's output, byte for byte.
#[tokio::test]
async fn verdict_wire_file_is_the_generators() {
    let want = serde_json::to_string_pretty(&generate().await).unwrap() + "\n";
    if std::env::var_os("SCAAS_PQZ_VERIFIER_WRITE_WIRE").is_some() {
        std::fs::write(PATH, &want).unwrap();
    }
    let got = std::fs::read_to_string(PATH).expect(PATH);
    assert!(
        got == want,
        "verdict_wire.json is not what the service reads and writes: regenerate it"
    );
}

/// VWF-0003's closed list, written out here: a case the generator leaves out, or one it adds, is a failure by name.
#[tokio::test]
async fn cases_are_vwf_0003s() {
    let f = generate().await;
    let names = |s: &str| -> Vec<String> {
        let rows = f[s].as_array().unwrap().iter();
        rows.map(|r| r["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let mut want = vec![];
    for e in [
        "mtxConfidentialPayWithTax",
        "mtxConfidentialTransfer",
        "mtxConfidentialTransferCompact",
        "mtxConfidentialTransferSingle",
        "mtxConfidentialTransferSingleCompact",
        "mtxUnshield",
        "mtxUnshieldUnwrap",
    ] {
        want.extend([format!("{e}/direct"), format!("{e}/signed")]);
    }
    want.extend(
        [
            "verifyTransferAmount/direct",
            "mtxConfidentialTransferSingle/binding-absent",
            "probe",
            "probe/proposal",
        ]
        .map(String::from),
    );
    assert_eq!(names("requests"), want);
    let refused = [
        "unknown-top-level-field",
        "unknown-field-in-op",
        "p-as-a-string",
        "key-version-as-a-string",
        "proof-missing",
        "unknown-entry",
        "over-the-depth-bound",
        "probe-unknown-field",
        "probe-chain-id-missing",
    ];
    assert_eq!(names("requestRefusals"), refused);
    // the optional members of `op`, each present: `binding` above, the burns' two forms, a payment's auditor
    for (entry, member) in [
        ("mtxUnshield", "amount"),
        ("mtxUnshield", "recipient"),
        ("mtxUnshieldUnwrap", "unwrap"),
        ("mtxConfidentialTransfer", "auditorUA"),
    ] {
        let rows = f["requests"].as_array().unwrap();
        let of = |r: &&Value| r["body"]["op"]["entry"] == entry;
        assert!(
            rows.iter()
                .filter(of)
                .all(|r| !r["body"]["op"][member].is_null()),
            "{entry}: {member}"
        );
    }
}

/// A section's rows, refused unless both the section and the file's own count are `n`.
fn section(f: &Value, s: &str, n: usize) -> Result<Vec<Value>, String> {
    let v = f[s].as_array().ok_or(s)?;
    if v.len() != n || f["counts"][s] != json!(n) {
        return Err(format!("{s}: {} rows, not {n}", v.len()));
    }
    Ok(v.clone())
}

const SECTIONS: [(&str, usize); 4] = [
    ("requests", 18),
    ("requestRefusals", 9),
    ("answers", 5),
    ("errorBodies", 36),
];

/// The lean part's sections, as [`SECTIONS`].
const LEAN_SECTIONS: [(&str, usize); 7] = [
    ("requests", 26),
    ("requestRefusals", 15),
    ("answers", 7),
    ("errorBodies", 47),
    ("storeRequests", 4),
    ("storeResults", 2),
    ("stateKeys", 6),
];

/// The rows of a section of the file's lean part.
fn lean_rows(s: &str) -> Vec<Value> {
    let f: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let n = LEAN_SECTIONS.iter().find(|x| x.0 == s).unwrap().1;
    section(&f["lean"], s, n).unwrap()
}

/// VS-0001, VS-0007: each request row of the file, in each encoding it has, is one request with the row's id; read, it is written again
/// byte for byte.
#[test]
fn lean_request_rows_decode_to_their_values() {
    let mut fields = std::collections::BTreeMap::new();
    let mut abis = 0;
    for r in lean_rows("requests") {
        let (name, body) = (&r["name"], r["body"].to_string());
        let q = decode(Encoding::Json, body.as_bytes()).unwrap();
        assert_eq!(json!(q.id), r["requestId"], "{name}");
        let auth = ["pqzAuth", "poolAuth", "requestSig"];
        let auth = auth.into_iter().find(|a| !r["body"][a].is_null());
        *fields.entry(auth.unwrap()).or_insert(0) += 1;
        if let Some(abi) = r["abi"].as_str() {
            let abi = alloy::primitives::hex::decode(abi).unwrap();
            let a = decode(Encoding::Abi, &abi).unwrap();
            assert_eq!((a.id, a.abi()), (q.id, abi), "{name} in ABI");
            assert_eq!(q.abi(), a.abi(), "{name}: one request in both");
            abis += 1;
        }
    }
    assert_eq!(
        fields,
        [("poolAuth", 1), ("pqzAuth", 10), ("requestSig", 15)].into()
    );
    assert_eq!(abis, 26);
}

/// The requests the SDK makes, written by its own tests from real operations (`clients/scaas-sdk/tests/common/pqz_made.rs`, `made`), one
/// an entry and route, read here by the routes' own decoders with the values that stand in them. A form that moves on either side is red.
#[test]
fn the_sdks_requests_decode() {
    /// `v` as [`meaning`] names it: every number as text.
    fn text(v: &Value) -> Value {
        match v {
            Value::Number(n) => n.to_string().into(),
            Value::Array(a) => a.iter().map(text).collect(),
            Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), text(v))).collect(),
            v => v.clone(),
        }
    }
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../clients/scaas-sdk/tests/data/verdict_requests"
    );
    let mut met = std::collections::BTreeMap::new();
    for f in std::fs::read_dir(dir).unwrap() {
        let name = f.unwrap().file_name().into_string().unwrap();
        let row = std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
        let row: Value = serde_json::from_str(&row).unwrap();
        let (route, entry) = name.trim_end_matches(".json").split_once('-').unwrap();
        let (body, bytes) = (&row["body"], row["body"].to_string());
        assert_eq!(body["op"]["entry"], entry);
        match route {
            "lean" => {
                let q = decode(Encoding::Json, bytes.as_bytes())
                    .unwrap_or_else(|e| panic!("{name}: {}", e.detail));
                // the SDK's own id over the same values, each of them bound (VS-0002)
                assert_eq!(json!(q.id), row["requestId"], "{name}");
            }
            "kept" => {
                let m = meaning(VERDICT, bytes.as_bytes())
                    .unwrap_or_else(|e| panic!("{name}: {}", e.detail));
                let mut want = text(body);
                let op = want.as_object_mut().unwrap().remove("op").unwrap();
                want.as_object_mut()
                    .unwrap()
                    .extend(op.as_object().unwrap().clone());
                assert_eq!(m, want, "{name}");
            }
            x => panic!("{x}: no route"),
        }
        *met.entry(route.to_owned()).or_insert(0) += 1;
    }
    // every entry the SDK asks for: all but the merged withdraw and the disclosure; the debits alone on the other route
    assert_eq!(
        met,
        [("kept".to_owned(), 7), ("lean".to_owned(), 15)].into()
    );
}

/// VS-0018 step 1: each body of the file is refused by its code; the row it differs from is taken.
#[tokio::test]
async fn lean_refusal_rows() {
    for r in lean_rows("requestRefusals") {
        let (e, body) = body_of(&r);
        let got = decode(e, &body).unwrap_err();
        assert_eq!(got.error, r["error"], "{}", r["name"]);
        let status = got.into_response().status().as_u16();
        assert_eq!(json!(status), r["status"], "{}", r["name"]);
        assert_eq!(r["contentType"], e.content_type());
        assert_eq!(r["of"], SINGLE_DEBIT);
    }
    let names =
        |rows: Vec<Value>| -> Vec<Value> { rows.iter().map(|r| r["name"].clone()).collect() };
    let want: Vec<Value> = LEAN_REFUSED.iter().map(|r| json!(r.0)).collect();
    assert_eq!(names(lean_rows("requestRefusals")), want);
}

/// VS-0010: the file's answers are what the result writers give for their values.
#[test]
fn lean_answer_rows_are_the_writers_bytes() {
    let f: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let t = |v: &Value| v.as_str().unwrap().to_owned();
    let v = &f["lean"]["verdict"];
    let verdict = || PqzVerdict {
        token: t(&v["token"]).parse().unwrap(),
        chainId: t(&v["chainId"]).parse().unwrap(),
        proofSystemId: t(&v["proofSystemId"]).parse().unwrap(),
        statementHash: t(&v["statementHash"]).parse().unwrap(),
        proofHash: t(&v["proofHash"]).parse().unwrap(),
        pqzVerifierEpoch: t(&v["pqzVerifierEpoch"]).parse().unwrap(),
        validUntil: t(&v["validUntil"]).parse().unwrap(),
    };
    for r in lean_rows("answers") {
        let x = &r["values"];
        let b = |k: &str| -> Bytes { t(&x[k]).parse().unwrap() };
        let held = x["kept"]
            .as_bool()
            .map(|kept| match x["keptReason"].as_str() {
                None if kept => Held::Yes,
                Some("PROOF_STORE_FULL") if !kept => Held::FULL,
                Some("PROOFS_NOT_KEPT") if !kept => Held::OFF,
                why => panic!("{kept}, {why:?}"),
            });
        let o = if x["code"].is_string() {
            let text: Value = serde_json::from_str(r["text"].as_str().unwrap()).unwrap();
            Outcome::refusal(&t(&x["code"]), &t(&text["refusal"]["detail"]))
        } else if x["index"].is_string() {
            let index = t(&x["index"]).parse().unwrap();
            Outcome::Part {
                verdict: verdict(),
                index,
                sig: b("sig"),
                held,
            }
        } else {
            let (key_data, signature) = (b("keyData"), b("signature"));
            Outcome::Verdict {
                verdict: verdict(),
                key_data,
                signature,
                held,
            }
        };
        let (id, writer) = (
            t(&r["requestId"]).parse().unwrap(),
            t(&r["writer"]).parse().unwrap(),
        );
        assert_eq!(
            json!(result_json(id, writer, &o)),
            r["text"],
            "{}",
            r["name"]
        );
        let abi = alloy::primitives::hex::encode_prefixed(result_abi(id, writer, &o));
        assert_eq!(json!(abi), r["abi"], "{}", r["name"]);
    }
}

/// VS-0081: the key of each form of record, made here from its rule and not by the service's own encoder.
#[test]
fn state_keys_are_their_rules() {
    for r in lean_rows("stateKeys") {
        let of = &r["of"];
        let word = |k: &str| -> B256 { of[k].as_str().unwrap().parse().unwrap() };
        let number = |k: &str| B256::from(of[k].as_str().unwrap().parse::<U256>().unwrap());
        let hashed = |a: B256, b: B256| keccak256([a, b].concat());
        let want = match r["view"].as_str().unwrap() {
            "pqzDebitRecord" => hashed(word("ua"), number("counter")),
            "poolDeposit" => number("n"),
            _ => hashed(word("w0"), word("w1")),
        };
        assert_eq!(r["recordKey"], json!(want), "{}", r["view"]);
    }
}

/// VS-0020: a code's status and its keys, as the routes answer it.
#[tokio::test]
async fn lean_error_bodies() {
    for r in lean_rows("errorBodies") {
        let (code, status, routes) = CODES.iter().find(|c| r["error"] == c.0).unwrap();
        assert_eq!(
            (json!(status), json!(routes)),
            (r["status"].clone(), r["routes"].clone())
        );
        let (got, _) = text(refuse(code, "why").into_response()).await;
        assert_eq!(got, *status, "{code}");
        let body: Value = serde_json::from_str(&crate::lean::error_body(code, "why")).unwrap();
        let keys: Vec<Value> = body.as_object().unwrap().keys().map(|k| json!(k)).collect();
        let mut want = r["keys"].as_array().unwrap().clone();
        want.sort_by_key(|k| k.to_string());
        assert_eq!(keys, want, "{code}");
    }
}

/// VS-0032, VS-0034: a mailbox's request row in each encoding is its request; a result row's result stands in it as its record keeps it.
#[test]
fn store_rows_decode() {
    for r in lean_rows("storeRequests") {
        let (e, body) = body_of(&r);
        let q = read_row(&body, e, SIG_MAX_LEAST).unwrap();
        assert_eq!(json!(q.id), r["requestId"], "{}", r["name"]);
        assert_eq!(r["contentType"], e.content_type());
    }
    let answer = &lean_rows("answers")[0];
    for r in lean_rows("storeResults") {
        let (e, body) = body_of(&r);
        let result = match e {
            Encoding::Json => answer["text"].as_str().unwrap().as_bytes().to_vec(),
            Encoding::Abi => {
                alloy::primitives::hex::decode(answer["abi"].as_str().unwrap()).unwrap()
            }
        };
        let word = |k: &str| r[k].as_str().unwrap().parse().unwrap();
        let expires = r["expiresAt"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            result_row(e, word("requestId"), word("writer"), expires, &result),
            body
        );
    }
}

/// VWF-0005's counts can fail: a copy of the file without one row, or with another count, is refused in each section.
#[test]
fn section_counts_asserted() {
    let f: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let lean = LEAN_SECTIONS.map(|(s, n)| (&f["lean"], s, n));
    let old = SECTIONS.map(|(s, n)| (&f, s, n));
    for (f, s, n) in old.into_iter().chain(lean) {
        assert_eq!(section(f, s, n).map(|v| v.len()), Ok(n));
        let mut short = f.clone();
        short[s].as_array_mut().unwrap().pop();
        assert!(section(&short, s, n).is_err(), "{s}: a row removed");
        let mut count = f.clone();
        count["counts"][s] = json!(n - 1);
        assert!(section(&count, s, n).is_err(), "{s}: another count");
    }
    assert_eq!(
        f["lean"]["counts"].as_object().unwrap().len(),
        LEAN_SECTIONS.len()
    );
}

/// VWF-0005: the file read back through the service, each section's count asserted here, not taken from the file.
#[tokio::test]
async fn verdict_wire_file_reads_back() {
    let f: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let rows = |s: &str| {
        let n = SECTIONS.iter().find(|x| x.0 == s).unwrap().1;
        section(&f, s, n).unwrap()
    };
    let t = |v: &Value| v.as_str().unwrap().to_owned();
    for r in rows("requests") {
        let got = meaning(&t(&r["route"]), r["body"].to_string().as_bytes()).unwrap();
        assert_eq!(got, r["values"], "{}", r["name"]);
    }
    for r in rows("requestRefusals") {
        let e = meaning(&t(&r["route"]), r["body"].to_string().as_bytes()).unwrap_err();
        assert_eq!(e.error, t(&r["error"]), "{}", r["name"]);
        assert_eq!(json!(e.into_response().status().as_u16()), r["status"]);
    }
    for r in rows("answers") {
        let v = &r["values"];
        let s = Signed {
            pqz_verdict: PqzVerdict {
                token: t(&v["token"]).parse().unwrap(),
                chainId: t(&v["chainId"]).parse().unwrap(),
                proofSystemId: t(&v["proofSystemId"]).parse().unwrap(),
                statementHash: t(&v["statementHash"]).parse().unwrap(),
                proofHash: t(&v["proofHash"]).parse().unwrap(),
                pqzVerifierEpoch: t(&v["pqzVerifierEpoch"]).parse().unwrap(),
                validUntil: t(&v["validUntil"]).parse().unwrap(),
            },
            pqz_verdict_sig: WireSig {
                key_data: t(&v["keyData"]).parse().unwrap(),
                signature: t(&v["signature"]).parse().unwrap(),
                members: v["members"].as_array().unwrap().clone(),
            },
            kept: v.get("kept").map(|k| k.as_bool().unwrap()),
            kept_reason: v.get("keptReason").map(|k| {
                let Held::No(why) = Held::FULL else {
                    unreachable!()
                };
                assert_eq!(k, why);
                why
            }),
        };
        assert_eq!(text(Json(s).into_response()).await, (200, t(&r["text"])));
    }
    for r in rows("errorBodies") {
        let code = codes().into_iter().find(|c| r["error"] == *c).unwrap();
        let (status, body) = text(refuse(code, "why").into_response()).await;
        assert_eq!(
            (json!(status), json!(keys(&body))),
            (r["status"].clone(), r["keys"].clone())
        );
    }
}
