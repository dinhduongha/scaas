// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The token's current request count through the JSON door of both pool families (ZAP-0054, PQP-0114): `poolSignGroupRequest` and
//! `poolCosignPaymentRequest` sign the record at the count alone, not one below or above it.
use scaas_ua::ua_portable::PaymentRequestRecord;
use scaas_ua::wallet::{Error, Result};
use serde_json::{json, Value};

/// `record` through `call` (the command and its JSON), signed by the slot `index` of the `msig` `first` (signer 0) and by the
/// handle's UA key.
pub fn at_the_count_alone(
    record: &PaymentRequestRecord,
    first: &[u8],
    index: u16,
    call: impl Fn(&str, &[u8]) -> Result<String>,
) {
    let hx = |b: &[u8]| {
        let s: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!("0x{s}")
    };
    let r = record;
    let hash = hx(&r.kem_pk_hash);
    let body = json!({
        "record": {"ua": hx(&r.ua), "family": r.family, "chainUid": hx(&r.chain_uid), "token": hx(&r.token),
            "seq": r.seq, "kemVersion": r.kem_version, "kemPkHash": hash, "k": r.k, "aK": hx(&r.a_k)},
        "registered": hash,
        "shown": {"chainUid": hx(&r.chain_uid), "token": hx(&r.token), "version": r.kem_version, "k": r.k,
            "kemPkHash": hash, "zeroLimit": false},
    });
    let by = json!({"msig": {"first": hx(first), "structures": [], "inner": [],
        "slot": {"index": index, "signer": 0}}});
    for (cmd, by) in [
        ("poolSignGroupRequest", Some(by)),
        ("poolCosignPaymentRequest", None),
    ] {
        for (count, want) in [
            (r.seq, None),
            (r.seq - 1, Some(Error::Argument)),
            (r.seq + 1, Some(Error::Argument)),
        ] {
            let mut b: Value = body.clone();
            b["count"] = json!(count);
            if let Some(by) = &by {
                b["by"] = by.clone();
            }
            let got = call(cmd, b.to_string().as_bytes());
            assert_eq!(got.err(), want, "{cmd}: seq {}, count {count}", r.seq);
        }
    }
}
