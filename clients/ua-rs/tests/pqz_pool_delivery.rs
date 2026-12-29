// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 8 (contract spec PQP-0081, ZAP-0054's delivery KDF and AAD with family 2; ua-rs spec PQP-0090's
//! creator memo key): the payer's seal under fixed encapsulation randomness equals clientkeys' rows; the payee's open,
//! on every tier, answers the row's public outputs and never `ρ` or `seedLeg`; the anchor is the deposit record's
//! `commitment` for a record a deposit wrote, else `leaves[leafIndex]`, and it binds both the key and the associated
//! data; a creator memo's `id` makes its key single-use; every malformed form is one refusal, `Argument`, before the
//! key where the input shows it (RFP-0009: the KEM use counter). A sealed `k = 2^32 − 1` opens, also as a resend read
//! by `PqzPoolResend::read` (R2-14), beside the sealed `k = 0` refused (P-10). Rows: `pqz-pool/<set>/delivery.json`
//! (clientkeys `delivery`). The seal, the open, the memo and the counter are test accessors: this file needs feature `vectors`. UNAUDITED.
use pqz_ffi::pool::hash::PoolMatrix;
use pqz_ffi::pool::hash::PoolSet;
use scaas_ua::facade::pqz_pool::{
    Elem, PqzPoolDeliveryAt, PqzPoolOpened, PqzPoolResend, PqzPoolSpend,
};
use scaas_ua::facade::pqz_pool::{MemoId, PqzPoolToken};
use scaas_ua::wallet::{Result, Wallet};
use serde_json::Value;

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
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn elem(v: &Value) -> Elem {
    let w: Vec<u64> = v.as_array().unwrap().iter().map(num).collect();
    w.try_into().unwrap()
}
fn code<T>(r: Result<T>) -> String {
    r.map(|_| "accept".into())
        .unwrap_or_else(|e| e.code().into())
}

/// The build's pool set: `None` at `n2816-kmax65536` ([`no_pool_build_refuses`]).
fn own() -> Option<PoolSet> {
    PoolSet::from_name(pqz_ffi::stmt::SET)
}

/// `delivery.json` of the build's set (the default pool set's at `n2816-kmax65536`).
fn rows() -> Value {
    let set = own().unwrap_or(PoolSet::N2304Kmax4096);
    let v = load(&format!("pqz-pool/{}/delivery.json", set.name()));
    assert_eq!(
        (&v["set"], &v["mnemonic"]),
        (&Value::from(set.name()), &Value::from("pq_kat"))
    );
    v
}
fn wallet() -> Wallet {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap()
        .clone();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}
fn list<'a>(v: &'a Value, l: &str) -> &'a Vec<Value> {
    v[l].as_array().unwrap()
}
fn row<'a>(v: &'a Value, l: &str, name: &str) -> &'a Value {
    list(v, l).iter().find(|r| r["name"] == name).unwrap()
}
fn accepted(v: &Value, l: &str) -> Vec<Value> {
    list(v, l)
        .iter()
        .filter(|r| r["accept"] == true)
        .cloned()
        .collect()
}
fn refused(v: &Value, l: &str) -> Vec<Value> {
    list(v, l)
        .iter()
        .filter(|r| r.get("error").is_some())
        .cloned()
        .collect()
}

/// A row's location and raw words, as the open takes them.
fn at(r: &Value) -> PqzPoolDeliveryAt {
    PqzPoolDeliveryAt {
        chain_uid: arr(&r["chainUid"]),
        token: arr(&r["token"]),
        deposit_no: num(&r["depositNo"]),
        kem_version: num(&r["kemVersion"]),
        kem_ct: bytes(&r["kemCt"]),
        sealed_note: bytes(&r["sealedNote"]),
        commitment: r.get("commitment").map(elem),
        leaf: r.get("leaf").map(elem),
    }
}
fn opened(r: &Value) -> PqzPoolOpened {
    let o = &r["opened"];
    PqzPoolOpened {
        v: num(&o["v"]),
        beta: num(&o["beta"]) == 1,
        deposit_no: num(&o["depositNo"]),
        k: num(&o["k"]) as u32,
    }
}
fn memo_id(r: &Value) -> MemoId {
    let id = &r["memoId"];
    match id.get("nf") {
        Some(nf) => MemoId::Passed {
            nf: elem(nf),
            salt: arr(&id["salt"]),
        },
        None => MemoId::Deposit(arr(&id["salt"])),
    }
}
fn anchor(r: &Value) -> Elem {
    elem(&r[r["anchor"].as_str().unwrap()])
}
fn payee(w: &Wallet, v: &Value) -> PqzPoolSpend {
    w.pqz_pool_spend(arr(&v["payee"])).unwrap()
}
fn token(r: &Value) -> PqzPoolToken {
    PqzPoolToken {
        chain_uid: arr(&r["chainUid"]),
        token: arr(&r["token"]),
        set: own().unwrap(),
        matrix: PoolMatrix::Mds,
        pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
    }
}
fn kem_uses() -> usize {
    scaas_ua::facade::pqz_pool::vectors_pqz_pool_kem_uses()
}

mod seal {
    use super::*;
    use scaas_ua::facade::pqz_pool::{
        PqzPoolDelivery, PqzPoolNote, PqzPoolRequest, PqzPoolRequestOrigin,
    };

    pub fn payer(w: &Wallet, v: &Value) -> PqzPoolSpend {
        w.pqz_pool_spend(arr(&v["payer"])).unwrap()
    }
    pub fn note(r: &Value) -> PqzPoolNote {
        let n = &r["note"];
        PqzPoolNote {
            v: num(&n["v"]),
            beta: num(&n["beta"]) == 1,
            rho: elem(&n["rho"]),
            deposit_no: num(&n["depositNo"]),
            seed_leg: arr(&n["seedLeg"]),
        }
    }
    pub fn request(r: &Value) -> PqzPoolRequest {
        PqzPoolRequest::read(&r["request"], PqzPoolRequestOrigin::OffChain).unwrap()
    }
    /// The payer's seal of the row's note at the row's `m`, `e`, for `anchor` under `id`.
    pub fn sealed(
        h: &PqzPoolSpend,
        r: &Value,
        req: &PqzPoolRequest,
        anchor: &Elem,
        id: &MemoId,
    ) -> PqzPoolDelivery {
        h.vectors_seal(
            req,
            &token(r),
            &note(r),
            anchor,
            id,
            &arr(&r["m"]),
            &arr(&r["e"]),
        )
        .unwrap()
    }
    /// `r` with its sealed fields and anchor words replaced.
    pub fn with(r: &Value, d: &PqzPoolDelivery, field: &str, a: &Elem) -> Value {
        let mut r = r.clone();
        r["kemCt"] = Value::from(format!("0x{}", hex::encode(&d.kem_ct)));
        r["sealedNote"] = Value::from(format!("0x{}", hex::encode(&d.sealed_note)));
        r[field] = Value::from(a.iter().map(|w| w.to_string()).collect::<Vec<_>>());
        r
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn delivery_rows() {
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let h = payee(&w, &v);
    let full = h.full_view().unwrap();
    let inc = h.incoming_view(None).unwrap();
    let one = h.incoming_view(Some(1)).unwrap();
    let rs = accepted(&v, "deliveries");
    assert_eq!(rs.len(), 4);
    for r in &rs {
        let name = r["name"].as_str().unwrap();
        let (at, want) = (at(r), opened(r));
        assert_eq!(h.vectors_open_delivery(&at), Ok(want), "{name}: opened");
        assert_eq!(
            full.vectors_open_delivery(&at),
            Ok(want),
            "{name}: opened (full)"
        );
        assert_eq!(
            inc.vectors_open_delivery(&at),
            Ok(want),
            "{name}: opened (incoming)"
        );
        assert_eq!(
            one.vectors_open_delivery(&at),
            Ok(want),
            "{name}: opened (version 1)"
        );
    }
    // the deposit's record holds both words: its anchor is the commitment, never the leaf
    let dep = row(&v, "deliveries", "deposit");
    assert!(dep.get("commitment").is_some() && dep.get("leaf").is_some());
    // R2-14: the sealed k = 2^32 − 1 read back as a resend (PQP-0039), then opened
    let km = row(&v, "deliveries", "k-max");
    let resend = PqzPoolResend::read(&km["resend"]).unwrap();
    let ra = resend.at(None, Some(elem(&km["leaf"])));
    assert_eq!(ra, at(km));
    assert_eq!(
        h.vectors_open_delivery(&ra).map(|o| o.k),
        Ok(u32::MAX),
        "k-max: the resend opened"
    );
    {
        let p = seal::payer(&w, &v);
        for r in &rs {
            let name = r["name"].as_str().unwrap();
            let d = seal::sealed(&p, r, &seal::request(r), &anchor(r), &memo_id(r));
            assert_eq!(d.kem_ct, bytes(&r["kemCt"]), "{name}: kemCt");
            assert_eq!(d.sealed_note, bytes(&r["sealedNote"]), "{name}: sealedNote");
            assert_eq!(
                d.creator_memo,
                bytes(&r["creatorMemo"]),
                "{name}: creatorMemo"
            );
        }
        // the creator memos open under the payer's key to the payee's a_k and β
        let pf = p.full_view().unwrap();
        for r in accepted(&v, "memos") {
            let name = r["name"].as_str().unwrap();
            let o = &r["opened"];
            let want = Ok((elem(&o["a"]), num(&o["beta"]) == 1));
            let (c, t, m) = (
                arr(&r["chainUid"]),
                arr(&r["token"]),
                bytes(&r["creatorMemo"]),
            );
            assert_eq!(
                p.vectors_memo_open(&c, &t, &memo_id(&r), &m),
                want,
                "{name}: memo"
            );
            assert_eq!(
                pf.vectors_memo_open(&c, &t, &memo_id(&r), &m),
                want,
                "{name}: memo (full)"
            );
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn delivery_refusals() {
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let h = payee(&w, &v);
    let rs = refused(&v, "deliveries");
    assert_eq!(rs.len(), 16);
    for r in &rs {
        let name = r["name"].as_str().unwrap();
        assert_eq!(code(h.vectors_open_delivery(&at(r))), r["error"], "{name}");
        assert_eq!(
            row(&v, "deliveries", r["twin"].as_str().unwrap())["accept"],
            true,
            "{name}: its twin"
        );
    }
    {
        let p = seal::payer(&w, &v);
        let ms = refused(&v, "memos");
        assert_eq!(ms.len(), 9);
        for r in &ms {
            let name = r["name"].as_str().unwrap();
            let got = p.vectors_memo_open(
                &arr(&r["chainUid"]),
                &arr(&r["token"]),
                &memo_id(r),
                &bytes(&r["creatorMemo"]),
            );
            assert_eq!(code(got), r["error"], "memo {name}");
            assert_eq!(
                row(&v, "memos", r["twin"].as_str().unwrap())["accept"],
                true,
                "memo {name}: its twin"
            );
        }
    }
}

/// The production seal draws `m` and `e` afresh: two seals of one note share neither KEM part, and both open.
#[test]
fn seal_draws_fresh_randomness() {
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let (h, p) = (payee(&w, &v), seal::payer(&w, &v));
    let r = row(&v, "deliveries", "deposit");
    let (req, note, a) = (seal::request(r), seal::note(r), anchor(r));
    let one = || {
        p.vectors_seal_os(&req, &token(r), &note, &a, &memo_id(r))
            .unwrap()
    };
    let (x, y) = (one(), one());
    assert_ne!(x.kem_ct[..1568], y.kem_ct[..1568], "mlkemCt");
    assert_ne!(x.kem_ct[1568..], y.kem_ct[1568..], "x25519Eph");
    for d in [&x, &y] {
        let there = seal::with(r, d, "commitment", &a);
        assert_eq!(h.vectors_open_delivery(&at(&there)), Ok(opened(r)));
    }
}

/// The seal's refusals, each one change from a row that seals: another chain or token, a KEM key other than the
/// request's hash names, an anchor word `= q`, and a KEM key the encapsulation refuses under its own matching hash.
#[test]
fn seal_refusals() {
    let Some(set) = own() else { return };
    let v = rows();
    let w = wallet();
    let p = seal::payer(&w, &v);
    let r = row(&v, "deliveries", "deposit");
    let (note, t, a) = (seal::note(r), token(r), anchor(r));
    let go = |r: &Value, t: &PqzPoolToken, a: &Elem| {
        code(p.vectors_seal_os(&seal::request(r), t, &note, a, &memo_id(r)))
    };
    assert_eq!(go(r, &t, &a), "accept", "the control");

    let (mut chain, mut tok) = (token(r), token(r));
    chain.chain_uid[31] ^= 1;
    tok.token[19] ^= 1;
    assert_eq!(go(r, &chain, &a), "AnonRequestForeign", "another chain");
    assert_eq!(go(r, &tok, &a), "AnonRequestForeign", "another token");

    let hexed = |b: &[u8]| Value::from(format!("0x{}", hex::encode(b)));
    let mut bad = r.clone();
    let mut hash = bytes(&r["request"]["kemPkHash"]);
    hash[31] ^= 1;
    bad["request"]["kemPkHash"] = hexed(&hash);
    assert_eq!(go(&bad, &t, &a), "KemHashMismatch", "another kemPkHash");

    let mut over = a;
    over[7] = pqz_ffi::pool::hash::constants(set, PoolMatrix::Mds).q;
    assert_eq!(go(r, &t, &over), "Argument", "an anchor word = q");

    // a small-order X25519 part, the hash made to match
    let mut bad = r.clone();
    let mut pk = bytes(&r["request"]["kemPk"]);
    let n = pk.len();
    pk[n - 32..].fill(0);
    bad["request"]["kemPk"] = hexed(&pk);
    bad["request"]["kemPkHash"] = hexed(&scaas_ua::keccak256(&pk));
    assert_eq!(go(&bad, &t, &a), "KemCheck", "a refused KEM key");
}

/// The same plaintext sealed under another anchor does not open at the first (PQP-0081: the anchor in the key).
#[test]
fn anchor_binds_key() {
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let (h, p) = (payee(&w, &v), seal::payer(&w, &v));
    let r = row(&v, "deliveries", "deposit");
    let other = elem(&row(&v, "deliveries", "anchor/other")["commitment"]);
    assert_ne!(other, anchor(r));
    let d = seal::sealed(&p, r, &seal::request(r), &other, &memo_id(r));
    let moved = seal::with(r, &d, "commitment", &anchor(r));
    assert_eq!(
        code(h.vectors_open_delivery(&at(&moved))),
        "Argument",
        "opened at the first anchor"
    );
    // control: at the anchor it was sealed for, it opens
    let there = seal::with(r, &d, "commitment", &other);
    assert_eq!(h.vectors_open_delivery(&at(&there)), Ok(opened(r)));
}

/// The delivery key held fixed and the anchor changed in the associated data alone: no open (P-26). The key and the AAD
/// are built here from ZAP-0054's bytes, not through the library.
#[test]
fn aad_binds_anchor_under_a_fixed_key() {
    use scaas_ua::wallet::{aead_seal, hkdf_sha256, Alg};
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let h = payee(&w, &v);
    let r = row(&v, "deliveries", "deposit");
    let req = row(&v, "deliveries", "deposit")["request"].clone();
    let (c, t): ([u8; 32], [u8; 20]) = (arr(&r["chainUid"]), arr(&r["token"]));
    let be = |e: &Elem| e.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>();
    let (a, b) = (
        be(&anchor(r)),
        be(&elem(&row(&v, "deliveries", "anchor/other")["commitment"])),
    );
    let (ct, eph, ss) =
        scaas_ua::wallet::kem::vectors_encaps(&bytes(&req["kemPk"]), &arr(&r["m"]), &arr(&r["e"]))
            .unwrap();
    let info = [&b"SCAAS-POOL-DELIVERY-V1"[..], &[2], &c, &t, &a].concat();
    let key: [u8; 32] = hkdf_sha256(&*ss, &[], &info, 32).unwrap()[..]
        .try_into()
        .unwrap();
    let n = &r["note"];
    let plain = [
        &num(&n["v"]).to_be_bytes()[..],
        &[num(&n["beta"]) as u8],
        &be(&elem(&n["rho"])),
        &num(&n["depositNo"]).to_be_bytes(),
        &1u32.to_be_bytes(),
        &bytes(&n["seedLeg"]),
    ]
    .concat();
    let aad = |x: &[u8]| [&[2u8][..], &c, &t, x].concat();
    let sealed = |x: &[u8]| aead_seal(Alg::Aes256GcmSiv, &key, &[0; 12], &aad(x), &plain).unwrap();
    let mut d = at(r);
    d.kem_ct = [ct, eph.to_vec()].concat();
    // control: ZAP-0054's key and AAD at the record's anchor give the row's bytes and open
    d.sealed_note = sealed(&a);
    assert_eq!(
        d.sealed_note,
        bytes(&r["sealedNote"]),
        "the control's bytes"
    );
    assert_eq!(
        h.vectors_open_delivery(&d),
        Ok(opened(r)),
        "the control opens"
    );
    d.sealed_note = sealed(&b);
    assert_eq!(
        code(h.vectors_open_delivery(&d)),
        "Argument",
        "another anchor in the AAD alone opened"
    );
}

/// A rebuilt withdraw with another `a′` takes the withdraw's fresh salt, so another creator memo key (PQP-0090's `id`).
#[test]
fn creator_memo_id_single_use() {
    use scaas_ua::facade::pqz_pool::{Line, Out};
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let p = seal::payer(&w, &v);
    let r = row(&v, "deliveries", "pass");
    let first = memo_id(r);
    let MemoId::Passed { nf, .. } = first.clone() else {
        panic!("a pass's id is nf ‖ salt")
    };
    let rebuilt = memo_id(row(&v, "memos", "memoId/rebuilt-withdraw-salt"));
    assert!(
        matches!(rebuilt, MemoId::Passed { nf: n, .. } if n == nf),
        "the same spent note"
    );
    let key = |id: &MemoId| -> Out {
        p.vectors_derive(
            own().unwrap(),
            &Line::CreatorMemoKey {
                chain_uid: arr(&r["chainUid"]),
                token: arr(&r["token"]),
                id: id.clone(),
            },
        )
        .unwrap()
    };
    assert_ne!(key(&first), key(&rebuilt), "another salt takes another key");
    // the rebuilt withdraw pays another a′ (the payee's next address): its memo opens under its own id only
    let mut req = r.clone();
    req["request"] = row(&v, "deliveries", "hidden-opening")["request"].clone();
    let d1 = seal::sealed(&p, r, &seal::request(r), &anchor(r), &first);
    let d2 = seal::sealed(&p, r, &seal::request(&req), &anchor(r), &rebuilt);
    assert_ne!(d1.creator_memo, d2.creator_memo);
    let (c, t) = (arr(&r["chainUid"]), arr(&r["token"]));
    assert_eq!(
        code(p.vectors_memo_open(&c, &t, &rebuilt, &d1.creator_memo)),
        "Argument",
        "the first memo opened under the rebuilt withdraw's id"
    );
    let a2 = p
        .vectors_memo_open(&c, &t, &rebuilt, &d2.creator_memo)
        .unwrap();
    let a1 = p
        .vectors_memo_open(&c, &t, &first, &d1.creator_memo)
        .unwrap();
    assert_ne!(a1.0, a2.0, "another a′");
}

/// The open's answer is its public outputs: its fields listed (a field added fails to compile here), no `ρ` word and
/// no `seedLeg` among them.
#[test]
fn open_returns_no_rho_no_seedleg() {
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let h = payee(&w, &v);
    for r in accepted(&v, "deliveries") {
        let name = r["name"].as_str().unwrap();
        let o = h.vectors_open_delivery(&at(&r)).unwrap();
        let PqzPoolOpened {
            v: value,
            beta,
            deposit_no,
            k,
        } = o;
        let shown = format!("{o:?}");
        // its public outputs, all named above, are the row's; printed, none is told
        let answered = (value, beta, deposit_no, k);
        let want = opened(&r);
        assert_eq!(
            answered,
            (want.v, want.beta, want.deposit_no, want.k),
            "{name}: its public outputs"
        );
        assert_eq!(shown, "PqzPoolOpened { .. }", "{name}: printed");
        for w in elem(&r["note"]["rho"]) {
            assert!(
                !shown.contains(&w.to_string()),
                "{name}: a ρ word in the answer"
            );
        }
        let leg = bytes(&r["note"]["seedLeg"]);
        for x in leg.chunks(8) {
            let w = u64::from_be_bytes(x.try_into().unwrap());
            assert!(
                w == 0 || !shown.contains(&w.to_string()),
                "{name}: seedLeg in the answer"
            );
        }
    }
}

/// Codex P5-3: a genuine delivery under payment KEM version 2 beside one under version 1: the spend, the full and the shared handle
/// open both, a per-version handle its own alone.
#[test]
fn each_version_handle_opens_its_own() {
    use scaas_ua::facade::pqz_pool::{PqzPoolIssueRead, PqzPoolRequest, PqzPoolRequestOrigin};
    if own().is_none() {
        return;
    }
    let (v, w) = (rows(), wallet());
    let h = payee(&w, &v);
    let r = row(&v, "deliveries", "deposit");
    let (one, t) = (at(r), token(r));
    let read = PqzPoolIssueRead {
        kem_pk_hash: h.payment_kem_key(2).unwrap().kem_pk_hash(),
        record: None,
        reads_agreed: true,
    };
    let f = h.issue_request(&t, 2, 9, &read, None).unwrap();
    let q = PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap();
    let note = scaas_ua::facade::pqz_pool::PqzPoolNote {
        v: 77,
        beta: true,
        rho: [6; 8],
        deposit_no: u64::MAX,
        seed_leg: [0; 32],
    };
    let anchor = one.commitment.unwrap();
    let d = h
        .vectors_seal_os(&q, &t, &note, &anchor, &MemoId::Deposit([9; 16]))
        .unwrap();
    let mut two = one.clone();
    (two.kem_version, two.kem_ct, two.sealed_note) = (2, d.kem_ct, d.sealed_note);
    let (full, inc) = (h.full_view().unwrap(), h.incoming_view(None).unwrap());
    for (n, x) in [(1, &one), (2, &two)] {
        assert!(h.vectors_open_delivery(x).is_ok(), "spend, version {n}");
        assert!(full.vectors_open_delivery(x).is_ok(), "full, version {n}");
        assert!(inc.vectors_open_delivery(x).is_ok(), "shared, version {n}");
    }
    let o = h.vectors_open_delivery(&two).unwrap();
    assert_eq!((o.v, o.beta, o.k), (77, true, 9));
    for (mine, own, other) in [(1, &one, &two), (2, &two, &one)] {
        let i = h.incoming_view(Some(mine)).unwrap();
        assert!(
            i.vectors_open_delivery(own).is_ok(),
            "handle {mine}: its own"
        );
        assert_eq!(
            code(i.vectors_open_delivery(other)),
            "Argument",
            "handle {mine}: the other"
        );
    }
}

/// Every refusal of the open is `Argument`, no second code; one before the key leaves the KEM key unused, one after it
/// used it once (RFP-0009, `tests/no_oracle.rs`'s form).
#[test]
fn open_refusal_one_code() {
    if own().is_none() {
        return;
    }
    let v = rows();
    let w = wallet();
    let h = payee(&w, &v);
    const BEFORE: [&str; 7] = [
        "kemCt/short",
        "kemCt/long",
        "sealedNote/short",
        "sealedNote/long",
        "anchor/word-q",
        "anchor/not-given",
        "anchor/leaf-not-given",
    ];
    for r in refused(&v, "deliveries") {
        let name = r["name"].as_str().unwrap();
        let uses = kem_uses();
        assert_eq!(
            code(h.vectors_open_delivery(&at(&r))),
            "Argument",
            "{name}: one code"
        );
        assert_eq!(
            kem_uses(),
            uses + usize::from(!BEFORE.contains(&name)),
            "{name}: the key's uses"
        );
    }
    // a one-version handle asked another version: refused before the key
    let r = row(&v, "deliveries", "deposit");
    let mut other = at(r);
    other.kem_version = 2;
    let one = h.incoming_view(Some(1)).unwrap();
    let uses = kem_uses();
    assert_eq!(code(one.vectors_open_delivery(&other)), "Argument");
    assert_eq!(kem_uses(), uses, "another version: the key unused");
    // the positive control: the row opens, the key used once
    let uses = kem_uses();
    assert_eq!(h.vectors_open_delivery(&at(r)), Ok(opened(r)));
    assert_eq!(kem_uses(), uses + 1);
    // the one other answer: the wallet gone (CLI-UAL-0023)
    drop(w);
    assert_eq!(code(h.vectors_open_delivery(&at(r))), "KeyRevoked");
}

/// Codex P1-03: a delivery names its KEM version, so an open keeps no key of it: over refused opens under versions a stranger
/// picks, and an accepted one, the store holds what it held; the holder's own `payment_kem_key` keeps its key (the control).
#[test]
fn an_open_keeps_no_key() {
    if own().is_none() {
        return;
    }
    let (v, w) = (rows(), wallet());
    let h = payee(&w, &v);
    let (full, inc) = (h.full_view().unwrap(), h.incoming_view(None).unwrap());
    let good = at(row(&v, "deliveries", "deposit"));
    let used = || w.vectors_arena_used().unwrap();
    let before = used();
    for version in [2, 3, 1 << 40, u64::MAX] {
        let mut d = good.clone();
        d.kem_version = version;
        for r in [
            h.vectors_open_delivery(&d),
            full.vectors_open_delivery(&d),
            inc.vectors_open_delivery(&d),
        ] {
            assert_eq!(code(r), "Argument", "version {version}");
        }
        assert_eq!(
            used(),
            before,
            "a refused open of version {version} kept a key"
        );
    }
    assert!(h.vectors_open_delivery(&good).is_ok());
    assert_eq!(
        used(),
        before,
        "an accepted open: no leaf rebuilt here, nothing kept"
    );
    h.payment_kem_key(7).unwrap();
    assert!(used() > before, "control: the holder's own key is kept");
    let mut d = good.clone();
    d.kem_version = 7;
    let held = used();
    assert_eq!(code(h.vectors_open_delivery(&d)), "Argument");
    assert_eq!(used(), held, "a held key is used, not stored again");
}

/// A build without a pool (`n2816-kmax65536`): the open answers `PqzSetMismatch` (controller call 8).
#[test]
fn no_pool_build_refuses() {
    if own().is_some() {
        return;
    }
    let v = rows();
    let w = wallet();
    let h = payee(&w, &v);
    let r = row(&v, "deliveries", "deposit");
    assert_eq!(code(h.vectors_open_delivery(&at(r))), "PqzSetMismatch");
}
