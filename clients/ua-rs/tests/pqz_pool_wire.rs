// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 5 (ua-rs spec PQP-0115 "Wire forms"): the payment request, its payout-key bundle and the resend as
//! named fields of fixed length, every length checked before any field is decoded, each refusal `Argument` beside its
//! accept twin; family 2, `k = 0` refused and `k = 2^32 − 1` taken, every `a_k` word `< q`, the bundle only off a published
//! (note-only) request, its scope and opening fields, the resend's sentinels. Every row of the build's set's
//! `smartcontracts/vectors/pqz-pool/<set>/requests.json` (clientkeys `scripts/pqz-pool-vectors.mjs forms`). The
//! counters (a field decoded, a line derived) need feature `vectors`. UNAUDITED.
use pqz_ffi::pool::hash::PoolSet;
use scaas_ua::facade::pqz_pool::{PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolResend};
use scaas_ua::wallet::Result;
use serde_json::Value;

/// The build's pool set (`None` at `n2816-kmax65536`, which has no pool).
fn own() -> Option<PoolSet> {
    PoolSet::from_name(pqz_ffi::stmt::SET)
}

#[cfg(not(target_arch = "wasm32"))]
fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
/// In wasm32 (Task 24's Node run, tests/fndsa/wasm): the file compiled into the harness.
#[cfg(target_arch = "wasm32")]
fn load(f: &str) -> Value {
    serde_json::from_str(crate::vector(f)).unwrap()
}

/// The rows of `set` (the default pool set's where the build has none: its `PqzSetMismatch` is shown on them).
fn file() -> Value {
    let set = own().unwrap_or(PoolSet::N2304Kmax4096);
    let v = load(&format!("pqz-pool/{}/requests.json", set.name()));
    assert_eq!(v["set"], set.name());
    v
}

fn origin(r: &Value) -> PqzPoolRequestOrigin {
    match r["origin"].as_str().unwrap() {
        "offchain" => PqzPoolRequestOrigin::OffChain,
        "published" => PqzPoolRequestOrigin::Published,
        o => panic!("origin {o}"),
    }
}

fn read(r: &Value) -> Result<PqzPoolRequest> {
    PqzPoolRequest::read(&r["fields"], origin(r))
}

fn row<'a>(rows: &'a [Value], name: &str) -> &'a Value {
    rows.iter().find(|r| r["name"] == name).unwrap()
}

fn dec(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

fn words(v: &Value) -> [u64; 8] {
    let w: Vec<u64> = v.as_array().unwrap().iter().map(dec).collect();
    w.try_into().unwrap()
}

fn code<T>(r: Result<T>) -> String {
    r.map(|_| "accept".into())
        .unwrap_or_else(|e| e.code().into())
}

/// The build's own rows, or none at `n2816-kmax65536`, where every form answers `PqzSetMismatch` (controller call 8).
fn pool_rows() -> Option<(Vec<Value>, Vec<Value>)> {
    let v = file();
    let (req, rs) = (
        v["requests"].as_array().unwrap().clone(),
        v["resends"].as_array().unwrap().clone(),
    );
    if own().is_none() {
        for r in &req {
            assert_eq!(code(read(r)), "PqzSetMismatch", "{}", r["name"]);
        }
        for r in &rs {
            assert_eq!(
                code(PqzPoolResend::read(&r["fields"])),
                "PqzSetMismatch",
                "{}",
                r["name"]
            );
        }
        return None;
    }
    assert_eq!(
        v["pqzKeyLen"].as_u64().unwrap() as usize,
        pqz_ffi::pqzl::PK_BYTES
    );
    assert_eq!(dec(&v["q"]), pqz_ffi::stmt::Q);
    Some((req, rs))
}

/// Every accepted request row read, its named outputs the row's; every refused one refused (`wire_refusals` reads
/// those). The count asserted.
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn request_rows() {
    let Some((rows, _)) = pool_rows() else { return };
    assert_eq!(rows.len(), 57);
    let mut accepted = 0;
    for r in &rows {
        let name = r["name"].as_str().unwrap();
        let got = read(r);
        if r["accept"] != true {
            assert!(got.is_err(), "{name}");
            continue;
        }
        let q = got.unwrap_or_else(|e| panic!("{name}: {}", e.code()));
        assert_eq!(q.kem_version(), dec(&r["kemVersion"]), "{name}");
        assert_eq!(u64::from(q.k()), r["k"].as_u64().unwrap(), "{name}");
        assert_eq!(q.a_k(), words(&r["aK"]), "{name}");
        match q.bundle() {
            Some(b) => {
                assert_eq!(u64::from(b.scope()), r["scope"].as_u64().unwrap(), "{name}");
                assert_eq!(b.version(), dec(&r["bundleVersion"]), "{name}");
            }
            None => assert!(r.get("scope").is_none(), "{name}"),
        }
        accepted += 1;
    }
    assert_eq!(accepted, 8);
}

/// Every accepted resend row read, its integers the row's.
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn resend_rows() {
    let Some((_, rows)) = pool_rows() else { return };
    assert_eq!(rows.len(), 19);
    let mut accepted = 0;
    for r in &rows {
        let name = r["name"].as_str().unwrap();
        let got = PqzPoolResend::read(&r["fields"]);
        if r["accept"] != true {
            assert!(got.is_err(), "{name}");
            continue;
        }
        let s = got.unwrap_or_else(|e| panic!("{name}: {}", e.code()));
        assert_eq!(s.deposit_no(), dec(&r["depositNo"]), "{name}");
        assert_eq!(
            u64::from(s.leaf_index()),
            r["leafIndex"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(s.kem_version(), dec(&r["kemVersion"]), "{name}");
        accepted += 1;
    }
    assert_eq!(accepted, 3);
}

/// Every refusal row of both forms: its code (`Argument`, the one the row names), nothing returned, its twin an accepted
/// row. The count asserted.
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn wire_refusals() {
    let Some((req, rs)) = pool_rows() else { return };
    let mut n = 0;
    for (rows, resend) in [(&req, false), (&rs, true)] {
        for r in rows.iter().filter(|r| r.get("error").is_some()) {
            let name = r["name"].as_str().unwrap();
            assert_eq!(r["error"], "Argument", "{name}");
            let got = if resend {
                code(PqzPoolResend::read(&r["fields"]))
            } else {
                code(read(r))
            };
            assert_eq!(got, "Argument", "{name}: nothing returned, the one code");
            assert_eq!(
                row(rows, r["twin"].as_str().unwrap())["accept"],
                true,
                "{name}"
            );
            n += 1;
        }
    }
    assert_eq!(n, 49 + 16);
}

/// A length refusal (a field one byte short or long, one missing or one more) decodes no field: the field counter is
/// unchanged; an accepted row, the positive control, decodes every field.
#[cfg(feature = "vectors")]
#[test]
fn length_checked_before_parse() {
    use scaas_ua::facade::pqz_pool::vectors_pqz_pool_wire_decodes as decodes;
    let Some((req, rs)) = pool_rows() else { return };
    let length = |n: &str| {
        n.ends_with("/short")
            || n.ends_with("/long")
            || n.starts_with("fields/")
            || n == "bundle/extra"
            || n == "bundle/not-fields"
    };
    let mut n = 0;
    for r in req.iter().filter(|r| length(r["name"].as_str().unwrap())) {
        let before = decodes();
        assert!(read(r).is_err());
        assert_eq!(
            decodes(),
            before,
            "{}: a field decoded before its length",
            r["name"]
        );
        n += 1;
    }
    for r in rs.iter().filter(|r| length(r["name"].as_str().unwrap())) {
        let before = decodes();
        assert!(PqzPoolResend::read(&r["fields"]).is_err());
        assert_eq!(
            decodes(),
            before,
            "{}: a field decoded before its length",
            r["name"]
        );
        n += 1;
    }
    assert_eq!(n, 18 + 12 + 4 + 14 + 2);
    let before = decodes();
    read(row(&req, "genuine/hidden-payout")).unwrap();
    assert_eq!(decodes(), before + 9 + 6, "the control decodes every field");
}

/// `a_k`'s words: each one, at `q` of the set, refused; at `q − 1`, taken (the rows' `aK/word-q` twins, then every word).
#[test]
fn ak_word_at_q_refused_below_q_accepted() {
    let Some((rows, _)) = pool_rows() else { return };
    assert_eq!(code(read(row(&rows, "aK/word-q"))), "Argument", "aK/word-q");
    assert_eq!(
        code(read(row(&rows, "aK/word-q-1"))),
        "accept",
        "aK/word-q-1"
    );
    let base = row(&rows, "genuine/note-only");
    for i in 0..8 {
        for (w, want) in [
            (pqz_ffi::stmt::Q, "Argument"),
            (pqz_ffi::stmt::Q - 1, "accept"),
        ] {
            let mut a = words(&base["aK"]);
            a[i] = w;
            let mut r = base.clone();
            let hex: String = a.iter().map(|x| format!("{x:016x}")).collect();
            r["fields"]["aK"] = format!("0x{hex}").into();
            assert_eq!(code(read(&r)), want, "word {i} at {w}");
        }
    }
}

/// The resend's sentinels are values: `depositNo = 2^64 − 1` (a record no deposit wrote) and `leafIndex = 2^32 − 1` (a
/// hidden deposit still in the sink), each read back as given.
#[test]
fn sentinels_accepted() {
    let Some((_, rows)) = pool_rows() else { return };
    let d = PqzPoolResend::read(&row(&rows, "sentinel/depositNo")["fields"]).unwrap();
    assert_eq!(d.deposit_no(), u64::MAX);
    let l = PqzPoolResend::read(&row(&rows, "sentinel/leafIndex")["fields"]).unwrap();
    assert_eq!(l.leaf_index(), u32::MAX);
}

/// `k = 0` (the unversioned self address `d_0`) refused before any derivation, for a request and for a published one;
/// `k = 2^32 − 1` taken by both, and its `a_k` the one the payee's seed derives at that `k` (P-10; R2-14).
#[cfg(feature = "vectors")]
#[test]
fn k_zero_refused_max_taken() {
    use pqz_ffi::pool::hash::PoolMatrix;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_chain, vectors_pqz_pool_derivations as derivations,
        vectors_pqz_pool_derive, Line, Out,
    };
    let Some((rows, _)) = pool_rows() else { return };
    let set = own().unwrap();
    for (zero, max) in [("k/0", "k/max"), ("published/k-0", "published/k-max")] {
        let before = derivations();
        assert_eq!(code(read(row(&rows, zero))), "Argument", "{zero}");
        assert_eq!(derivations(), before, "{zero}: a line derived");
        let q = read(row(&rows, max)).unwrap();
        assert_eq!(q.k(), u32::MAX, "{max}");
        assert_eq!(q.a_k(), words(&row(&rows, max)["aK"]), "{max}");
    }
    // the payee's a_k at k = 2^32 − 1 (seeds.json's UA 1, KEM version 1, the Cauchy instance) is the row's
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let keys: Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../smartcontracts/vectors/ua/keys.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let m = keys["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap();
    let w = scaas_ua::wallet::Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let seed = *w.vectors_seed().unwrap();
    let ua: [u8; 32] = hex::decode(file()["ua"].as_str().unwrap().trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap();
    let w = |l: Line| match vectors_pqz_pool_derive(set, &seed, &ua, &l).unwrap() {
        Out::W(e) => e,
        Out::Bytes(_) => panic!("a field element"),
    };
    let d = w(Line::Dk {
        version: 1,
        k: u32::MAX,
    });
    let (_, _, a) =
        vectors_pqz_pool_chain(set, PoolMatrix::Mds, &w(Line::Ask), &w(Line::Nk), &d).unwrap();
    assert_eq!(a, words(&row(&rows, "k/max")["aK"]));
}
