// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 6 (ua-rs spec PQP-0090's issuance, bundle and published-request paragraphs; PQP-0092's payer checks;
//! PQP-0115; ZAP-0054's `kemPkHash` word, owner 2026-12-13): a request is issued, and a `UAPaymentRequestRecord` signed,
//! only when `a_k` and the family-2 KEM key come from one seed, the rebuilt key hashes to the registered one, a bundle
//! equals the issuer's record, the reads agreed, the instance is the token's `poolPsid`'s and the record's `seq` the
//! current count; the payer refuses another chain word or token, a `kemPk` off its hash, a bundle off its own hashes or
//! the held key, and a note-only request for a hidden PQZ-account payout before any proving call. The shared pieces
//! (`wallet/request.rs`) are the Zether round's, called with family 2. Rows: `pqz-pool/<set>/requests.json` (clientkeys
//! `forms`), `ua/kinds.json`'s `pqzKey`, `ua/pqz3k_kat.json`'s `handles[0]` and `scopedKeyRecords[2]`,
//! `ua/payment_request.json`. The counters (a line derived, a proving call, a signature) need feature `vectors`.
//! UNAUDITED.
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use scaas_ua::facade::pqz_pool::{
    pqz_key_hash, PqzPoolIssueRead, PqzPoolKeyRecord, PqzPoolPayout, PqzPoolPublishRead,
    PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolSpend, PqzPoolToken,
};
use scaas_ua::keccak256;
use scaas_ua::ua_portable::{check_payment_request_record, Members, PaymentRequestRecord, UASig};
use scaas_ua::wallet::{RequestShown, Result, UaKey, Wallet};
use serde_json::Value;

#[path = "support/record_custody.rs"]
mod record_custody;
use record_custody::Group;

type Word = [u8; 32];
const NO_MEMBERS: &Members = &|_| None;
const MSIG: Word = [0x4d; 32];

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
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
fn hx(b: &[u8]) -> Value {
    Value::String(format!("0x{}", hex::encode(b)))
}
fn code<T>(r: Result<T>) -> String {
    r.map(|_| "accept".into())
        .unwrap_or_else(|e| e.code().into())
}
fn wallet_of(words: &str, pass: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, pass).unwrap()
}
fn wallet(id: &str) -> Wallet {
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    wallet_of(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
}

/// The build's pool set: `None` at `n2816-kmax65536`, where every call answers `PqzSetMismatch` (controller call 8;
/// [`no_pool_build_refuses`]).
fn own() -> Option<PoolSet> {
    PoolSet::from_name(pqz_ffi::stmt::SET)
}
fn psid(m: PoolMatrix) -> Word {
    match m {
        PoolMatrix::Mds => pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
        PoolMatrix::P2 => pqz_ffi::stmt::pool::PQZH_POOL_ID_P2,
    }
}

/// `requests.json` of the build's set (the default pool set's at `n2816-kmax65536`).
struct Rows(Value);
impl Rows {
    fn load() -> Rows {
        let set = own().unwrap_or(PoolSet::N2304Kmax4096);
        let v = load(&format!("pqz-pool/{}/requests.json", set.name()));
        assert_eq!(
            (&v["set"], &v["mnemonic"]),
            (&Value::from(set.name()), &Value::from("pq_kat"))
        );
        Rows(v)
    }
    fn fields(&self, name: &str) -> Value {
        self.0["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()["fields"]
            .clone()
    }
    fn ua(&self) -> Word {
        arr(&self.0["ua"])
    }
    /// The rows' token at the instance of `m` (Cauchy: the rows' own `a_k`).
    fn token(&self, m: PoolMatrix) -> PqzPoolToken {
        let f = self.fields("genuine/note-only");
        PqzPoolToken {
            chain_uid: arr(&f["chainUid"]),
            token: arr(&f["token"]),
            set: own().unwrap_or(PoolSet::N2304Kmax4096),
            matrix: m,
            pool_psid: psid(m),
        }
    }
}

/// The issuer's record equal to a bundle in the request's form.
fn record_of(b: &Value) -> PqzPoolKeyRecord {
    PqzPoolKeyRecord {
        scope: arr::<1>(&b["scope"])[0],
        version: u64::from_be_bytes(arr(&b["version"])),
        pqz_key_hash: arr(&b["pqzKeyHash"]),
        open_kem_hash: b.get("openKemHash").map_or([0; 32], arr),
    }
}
fn read_of(kem_pk_hash: Word, b: Option<&Value>) -> PqzPoolIssueRead {
    PqzPoolIssueRead {
        kem_pk_hash,
        record: b.map(record_of),
        reads_agreed: true,
    }
}
fn registered(h: &PqzPoolSpend, version: u64) -> Word {
    h.payment_kem_key(version).unwrap().kem_pk_hash()
}
fn offchain(f: &Value) -> Result<PqzPoolRequest> {
    PqzPoolRequest::read(f, PqzPoolRequestOrigin::OffChain)
}
fn hidden(scope: u8) -> PqzPoolPayout<'static> {
    // the rows' scope-2 bundle carries the opening key, their scope-3 one none: a token of each kind
    PqzPoolPayout::HiddenAccount {
        scope,
        held: None,
        opening: scope == 2,
    }
}
fn addr(h: &PqzPoolSpend, m: PoolMatrix, version: u64, k: u32) -> Vec<u8> {
    let a = h.address(own().unwrap(), m, version, k).unwrap();
    a.iter().flat_map(|w| w.to_be_bytes()).collect()
}
#[cfg(feature = "vectors")]
fn derivations() -> usize {
    scaas_ua::facade::pqz_pool::vectors_pqz_pool_derivations()
}
#[cfg(feature = "vectors")]
fn signatures() -> u64 {
    scaas_ua::wallet::vectors_ua_signatures()
}

/// A published record of `h`'s UA for the rows' token, family 2.
fn record(
    h: &PqzPoolSpend,
    t: &PqzPoolToken,
    seq: u32,
    version: u64,
    k: u32,
    a_k: Vec<u8>,
    word: Word,
) -> PaymentRequestRecord {
    PaymentRequestRecord {
        ua: h.ua(),
        family: 2,
        chain_uid: t.chain_uid,
        token: t.token,
        seq,
        kem_version: version,
        kem_pk_hash: word,
        k,
        a_k,
    }
}
fn shown(r: &PaymentRequestRecord) -> RequestShown {
    RequestShown {
        chain_uid: r.chain_uid,
        token: r.token,
        version: r.kem_version,
        k: r.k,
        kem_pk_hash: r.kem_pk_hash,
        zero_limit: r.kem_pk_hash == [0; 32],
        not_own_seed: None,
    }
}
fn publish(kem_pk_hash: Word, request_count: u32) -> PqzPoolPublishRead {
    PqzPoolPublishRead {
        kem_pk_hash,
        request_count,
        reads_agreed: true,
    }
}
/// A single key's stored record signature checked as the registry does (`requirePortable`'s form).
fn verified(key: &UaKey, r: &PaymentRequestRecord, sig: Vec<u8>) -> bool {
    let s = UASig {
        key_data: vec![],
        signature: sig,
        members: vec![],
    };
    check_payment_request_record(
        key.kind(),
        &key.key_data(),
        r,
        &s,
        NO_MEMBERS,
        &|_, _| None,
        None,
    )
    .is_ok()
}

/// The payer's flow on a request: its checks, then the proving call (Task 12's; a counted placeholder here).
fn pay(
    h: &PqzPoolSpend,
    q: &PqzPoolRequest,
    t: &PqzPoolToken,
    p: &PqzPoolPayout<'_>,
) -> Result<()> {
    q.payer_check(t, p)?;
    h.prove()
}

/// The control: the rows' UA (mnemonic `pq_kat`) issues the rows' genuine requests byte for byte, note-only and with the
/// opening bundle off its record; every tier issues the same; the payer accepts both.
#[test]
fn issue_own_request() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let h = w.pqz_pool_spend(rows.ua()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let note = rows.fields("genuine/note-only");
    assert_eq!(reg, arr::<32>(&note["kemPkHash"]));
    assert_eq!(
        h.issue_request(&t, 1, 1, &read_of(reg, None), None)
            .unwrap(),
        note
    );
    let full = rows.fields("genuine/hidden-payout");
    let b = &full["bundle"];
    let f = h
        .issue_request(&t, 1, 1, &read_of(reg, Some(b)), Some(b))
        .unwrap();
    assert_eq!(f, full);
    let read = read_of(reg, Some(b));
    assert_eq!(
        h.full_view()
            .unwrap()
            .issue_request(&t, 1, 1, &read, Some(b))
            .unwrap(),
        full
    );
    for v in [None, Some(1)] {
        let i = h.incoming_view(v).unwrap();
        assert_eq!(i.issue_request(&t, 1, 1, &read, Some(b)).unwrap(), full);
    }
    let q = offchain(&f).unwrap();
    assert_eq!(q.payer_check(&t, &hidden(2)).map_err(|e| e.code()), Ok(()));
    assert_eq!(
        q.payer_check(&t, &PqzPoolPayout::Note)
            .map_err(|e| e.code()),
        Ok(())
    );
    for name in ["genuine/registry", "genuine/offchain-no-opening"] {
        let f = rows.fields(name);
        let b = &f["bundle"];
        assert_eq!(
            h.issue_request(&t, 1, 1, &read_of(reg, Some(b)), Some(b))
                .unwrap(),
            f,
            "{name}"
        );
    }
}

/// The same-seed check: the registered `kemPkHash` another seed made for this UA and version refused
/// (`KemHashMismatch`, nothing issued), beside the own seed's.
#[test]
fn issue_refused_kempkhash_of_other_seed() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let (w, wb) = (wallet("pq_kat"), wallet("bip39_test"));
    let (h, other) = (
        w.pqz_pool_spend(rows.ua()).unwrap(),
        wb.pqz_pool_spend(rows.ua()).unwrap(),
    );
    let t = rows.token(PoolMatrix::Mds);
    assert!(
        h.issue_request(&t, 1, 1, &read_of(registered(&h, 1), None), None)
            .is_ok(),
        "control"
    );
    let theirs = registered(&other, 1);
    assert_ne!(theirs, registered(&h, 1));
    assert_eq!(
        code(h.issue_request(&t, 1, 1, &read_of(theirs, None), None)),
        "KemHashMismatch",
        "another seed's kemPkHash"
    );
    assert_eq!(
        code(h.issue_request(&t, 1, 1, &read_of(registered(&h, 2), None), None)),
        "KemHashMismatch",
        "another version's hash"
    );
}

/// A bundle off the issuer's record, one field at a time (version, `pqzKeyHash`, `openKemHash`, the scope; no record):
/// `Argument`, nothing issued, beside the genuine record.
#[test]
fn issue_refused_bundle_off_record() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let h = w.pqz_pool_spend(rows.ua()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let f = rows.fields("genuine/hidden-payout");
    let b = &f["bundle"];
    let genuine = record_of(b);
    let issue = |r: Option<PqzPoolKeyRecord>| {
        let read = PqzPoolIssueRead {
            kem_pk_hash: reg,
            record: r,
            reads_agreed: true,
        };
        code(h.issue_request(&t, 1, 1, &read, Some(b)))
    };
    assert_eq!(issue(Some(genuine)), "accept", "control");
    let mut r = genuine;
    r.version += 1;
    assert_eq!(issue(Some(r)), "Argument", "version");
    let mut r = genuine;
    r.pqz_key_hash[0] ^= 1;
    assert_eq!(issue(Some(r)), "Argument", "pqzKeyHash");
    let mut r = genuine;
    r.open_kem_hash[0] ^= 1;
    assert_eq!(issue(Some(r)), "Argument", "openKemHash");
    let mut r = genuine;
    r.scope = 3;
    assert_eq!(issue(Some(r)), "Argument", "scope");
    assert_eq!(issue(None), "Argument", "no record read");
}

/// Reads that did not agree (ARCH-POS-0015's decryption-read rule): the issuance and the published record refused
/// (`Argument`) before any derivation and with nothing signed; the agreed reads as the control.
#[test]
fn issue_refused_nodes_disagree() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = w.pqz_pool_spend(key.ua().unwrap()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let mut read = read_of(reg, None);
    assert!(h.issue_request(&t, 1, 1, &read, None).is_ok(), "control");
    read.reads_agreed = false;
    #[cfg(feature = "vectors")]
    let n = derivations();
    assert_eq!(
        code(h.issue_request(&t, 1, 1, &read, None)),
        "Argument",
        "reads that disagree"
    );
    #[cfg(feature = "vectors")]
    assert_eq!(derivations(), n, "nothing derived");
    let r = record(&h, &t, 0, 1, 2, addr(&h, PoolMatrix::Mds, 1, 2), reg);
    let mut p = publish(reg, 0);
    assert!(verified(
        &key,
        &r,
        h.sign_payment_request(&key, &t, &r, &p, &shown(&r))
            .unwrap()
    ));
    p.reads_agreed = false;
    #[cfg(feature = "vectors")]
    let s = signatures();
    assert_eq!(
        code(h.sign_payment_request(&key, &t, &r, &p, &shown(&r))),
        "Argument",
        "reads that disagree"
    );
    #[cfg(feature = "vectors")]
    assert_eq!(signatures(), s, "nothing signed");
}

/// `pqzKeyHash` is the registry's `keyHashOf(0x0142, pqzKey)` (kinds.json's row), never the key's plain `keccak256`;
/// `openKemHash` the opening key's `keccak256` (pqz3k_kat.json's `handles[0]`, its opening KEM key rebuilt from the
/// mnemonic), zero on an opening-off record (`scopedKeyRecords[2]`), never `keccak256("")`. Each through the payer's
/// bundle check and the issuer's record check.
#[test]
fn bundle_hashes_from_registry_vectors() {
    let kinds = load("ua/kinds.json");
    let key = bytes(&kinds["pqzKey"]);
    assert_eq!(pqz_key_hash(&key).unwrap(), arr::<32>(&kinds["pqzKeyHash"]));
    assert_ne!(keccak256(&key), arr::<32>(&kinds["pqzKeyHash"]));
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let w = wallet("pq_kat");
    let h = w.pqz_pool_spend(rows.ua()).unwrap();
    let reg = registered(&h, 1);
    let with = |b: &Value| {
        let mut f = rows.fields("genuine/note-only");
        f["bundle"] = b.clone();
        f
    };
    let pay = |b: &Value, scope: u8| {
        code(offchain(&with(b)).and_then(|q| q.payer_check(&t, &hidden(scope))))
    };
    let issue = |b: &Value, r: PqzPoolKeyRecord| {
        let read = PqzPoolIssueRead {
            kem_pk_hash: reg,
            record: Some(r),
            reads_agreed: true,
        };
        code(h.issue_request(&t, 1, 1, &read, Some(b)))
    };
    // the rows' genuine bundle: its hash the registry's, and the plain keccak256 refused
    let b = rows.fields("genuine/hidden-payout")["bundle"].clone();
    assert_eq!(
        pqz_key_hash(&bytes(&b["pqzKey"])).unwrap(),
        arr::<32>(&b["pqzKeyHash"])
    );
    assert_eq!(pay(&b, 2), "accept", "control");
    let mut raw = b.clone();
    raw["pqzKeyHash"] = hx(&keccak256(&bytes(&b["pqzKey"])));
    assert_eq!(pay(&raw, 2), "Argument", "the plain keccak256 of the key");
    assert_eq!(
        issue(&raw, record_of(&raw)),
        "Argument",
        "the plain keccak256 of the key"
    );
    if pqz_ffi::stmt::SET != "n2304-kmax4096" {
        return; // pqz3k_kat.json's rows are of one set
    }
    let k = load("ua/pqz3k_kat.json");
    let kw = wallet_of(k["mnemonic"].as_str().unwrap(), "");
    let (ua, cu) = (arr::<32>(&k["ua"]), arr::<32>(&k["chainUid"]));
    let row = &k["handles"][0];
    assert_eq!(
        (row["keyClass"].as_str(), num(&row["version"])),
        (Some("offchain-shared"), 0)
    );
    let scope = |token: Option<[u8; 20]>, version| scaas_ua::pqz3k::Scope {
        account: 0,
        index: 0,
        ua,
        kind: 0x0130,
        chain_uid: cu,
        token,
        version,
    };
    let kh = kw.pqz_scoped_key(&scope(None, 0)).unwrap();
    let (pk, open) = (kh.pk(), kh.open_kem_pk());
    assert_eq!(keccak256(&open), arr::<32>(&row["openKemHash"]));
    let shared = serde_json::json!({
        "scope": "0x02", "version": hx(&0u64.to_be_bytes()), "pqzKey": hx(&pk),
        "pqzKeyHash": hx(&pqz_key_hash(&pk).unwrap()), "openKem": hx(&open), "openKemHash": row["openKemHash"],
    });
    assert_eq!(pay(&shared, 2), "accept");
    assert_eq!(issue(&shared, record_of(&shared)), "accept");
    // scopedKeyRecords[2]: an offchain-token record without the opening, its openKemHash word zero
    let rec = &k["scopedKeyRecords"][2];
    assert_eq!(num(&rec["keyClass"]), 3);
    assert_eq!(arr::<32>(&rec["openKemHash"]), [0; 32]);
    let off = serde_json::json!({
        "scope": "0x03", "version": hx(&num(&rec["version"]).to_be_bytes()), "pqzKey": hx(&pk),
        "pqzKeyHash": hx(&pqz_key_hash(&pk).unwrap()), "openKemHash": rec["openKemHash"],
    });
    let r = PqzPoolKeyRecord {
        scope: 3,
        version: num(&rec["version"]),
        pqz_key_hash: pqz_key_hash(&pk).unwrap(),
        open_kem_hash: arr(&rec["openKemHash"]),
    };
    assert_eq!(pay(&off, 3), "accept");
    assert_eq!(issue(&off, r), "accept");
    let empty = keccak256(&[]);
    let mut bad = off.clone();
    bad["openKemHash"] = hx(&empty);
    assert_eq!(
        pay(&bad, 3),
        "Argument",
        "keccak256(\"\") for no opening key"
    );
    assert_eq!(
        issue(
            &bad,
            PqzPoolKeyRecord {
                open_kem_hash: empty,
                ..r
            }
        ),
        "Argument"
    );
    assert_eq!(
        issue(
            &off,
            PqzPoolKeyRecord {
                open_kem_hash: empty,
                ..r
            }
        ),
        "Argument"
    );
}

/// A group whose operator drew its PQZ key fresh (CLI-SGN-0049): member A issues the `msig`'s request with the bundle of
/// the group's record, a key no member's seed derives (the rows' key, a tag stream); the payer accepts it.
#[test]
fn group_bundle_from_record_not_seed() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let a = wallet("pq_kat");
    let ha = a.pqz_pool_spend(MSIG).unwrap();
    let b = rows.fields("genuine/hidden-payout")["bundle"].clone();
    let f = ha
        .issue_request(&t, 1, 1, &read_of(registered(&ha, 1), Some(&b)), Some(&b))
        .unwrap();
    assert_eq!(f["bundle"], b);
    let q = offchain(&f).unwrap();
    assert_eq!(code(q.payer_check(&t, &hidden(2))), "accept");
    assert_eq!(
        q.a_k()
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect::<Vec<_>>(),
        addr(&ha, PoolMatrix::Mds, 1, 1)
    );
}

/// A published record built by this seed (its `a_k` at the instance, `seq` the count, `kemPkHash` the rebuilt key's)
/// signed and verified by the registry's check.
#[test]
fn published_request_signed_after_check() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = w.pqz_pool_spend(key.ua().unwrap()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let r = record(&h, &t, 5, 1, 2, addr(&h, PoolMatrix::Mds, 1, 2), reg);
    let sig = h
        .sign_payment_request(&key, &t, &r, &publish(reg, 5), &shown(&r))
        .unwrap();
    assert!(verified(&key, &r, sig.clone()));
    let mut moved = r.clone();
    moved.k = 3;
    assert!(!verified(&key, &moved, sig), "the check's positive control");
}

/// PQP-0114's published-request row: the chain, the token, the version, `k` and `kemPkHash`, each shown changed alone:
/// refused, nothing signed.
#[test]
fn published_request_terms() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = w.pqz_pool_spend(key.ua().unwrap()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let r = record(&h, &t, 0, 1, 2, addr(&h, PoolMatrix::Mds, 1, 2), reg);
    let sign = |s: &RequestShown| h.sign_payment_request(&key, &t, &r, &publish(reg, 0), s);
    type Change = fn(&mut RequestShown);
    let changes: [(&str, Change); 5] = [
        ("chain", |s| s.chain_uid[0] ^= 1),
        ("token", |s| s.token[0] ^= 1),
        ("version", |s| s.version += 1),
        ("k", |s| s.k += 1),
        ("kemPkHash", |s| s.kem_pk_hash[0] ^= 1),
    ];
    #[cfg(feature = "vectors")]
    let n = signatures();
    for (what, change) in changes {
        let mut s = shown(&r);
        change(&mut s);
        assert_eq!(code(sign(&s)), "Argument", "changed: {what}");
    }
    #[cfg(feature = "vectors")]
    assert_eq!(signatures(), n, "nothing signed");
    assert!(sign(&shown(&r)).is_ok(), "control");
}

/// On a group UA a request whose `kemPkHash` is zero is signed only once ZAP-0054's stated limit was shown; with the word set
/// the shown terms name the key's hash and no limit is due (the control).
#[test]
fn published_request_zero_word_on_a_group_ua_shows_the_limit() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
    let (member, cosigner) = (
        a.ua_key(0x0108, 0, 0).unwrap(),
        b.ua_key(0x0108, 0, 0).unwrap(),
    );
    let g = Group::new(&a, &[&member, &cosigner]);
    let ha = a.pqz_pool_spend(g.ua).unwrap();
    let reg = registered(&ha, 1);
    let a_k = addr(&ha, PoolMatrix::Mds, 1, 1);
    for word in [[0; 32], reg] {
        let r = record(&ha, &t, 0, 1, 1, a_k.clone(), word);
        let attested = g.of_request(&r, &reg);
        for limit in [false, true] {
            let mut s = shown(&r);
            s.zero_limit = limit;
            let want = limit || word == reg;
            let built = ha.sign_payment_request(&member, &t, &r, &publish(reg, 0), &s);
            let co = cosigner.cosign_payment_request(&r, &reg, &s, &g.custody(&attested), r.seq);
            assert_eq!(built.is_ok(), want, "limit shown {limit}");
            assert_eq!(co.is_ok(), want, "a cosigner, limit shown {limit}");
        }
    }
}

/// A published record whose `a_k` another seed derived for this UA: `Argument`, nothing signed.
#[test]
fn published_request_ak_of_other_seed_not_signed() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let (w, wb) = (wallet("pq_kat"), wallet("bip39_test"));
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let (h, other) = (
        w.pqz_pool_spend(ua).unwrap(),
        wb.pqz_pool_spend(ua).unwrap(),
    );
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let own_r = record(&h, &t, 0, 1, 2, addr(&h, PoolMatrix::Mds, 1, 2), reg);
    assert!(
        h.sign_payment_request(&key, &t, &own_r, &publish(reg, 0), &shown(&own_r))
            .is_ok(),
        "control"
    );
    let theirs = record(&h, &t, 0, 1, 2, addr(&other, PoolMatrix::Mds, 1, 2), reg);
    #[cfg(feature = "vectors")]
    let s = signatures();
    assert_eq!(
        code(h.sign_payment_request(&key, &t, &theirs, &publish(reg, 0), &shown(&theirs))),
        "Argument"
    );
    #[cfg(feature = "vectors")]
    assert_eq!(signatures(), s, "nothing signed");
}

/// The payer refuses a request of another token (`AnonRequestForeign`), before any proving call.
#[test]
fn payer_refuses_other_token() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let q = offchain(&rows.fields("genuine/note-only")).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    assert_eq!(
        code(q.payer_check(&t, &PqzPoolPayout::Note)),
        "accept",
        "control"
    );
    let other = PqzPoolToken {
        token: [0x22; 20],
        ..t
    };
    assert_eq!(
        code(q.payer_check(&other, &PqzPoolPayout::Note)),
        "AnonRequestForeign",
        "another token"
    );
}

/// The payer refuses a request of another chain word (`AnonRequestForeign`).
#[test]
fn payer_refuses_other_chain_word() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let q = offchain(&rows.fields("genuine/note-only")).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    assert_eq!(
        code(q.payer_check(&t, &PqzPoolPayout::Note)),
        "accept",
        "control"
    );
    let other = PqzPoolToken {
        chain_uid: [0x08; 32],
        ..t
    };
    assert_eq!(
        code(q.payer_check(&other, &PqzPoolPayout::Note)),
        "AnonRequestForeign"
    );
}

/// The payer refuses a `kemPk` whose `keccak256` is not the request's `kemPkHash` (`KemHashMismatch`): another hash, and
/// another key under the same hash.
#[test]
fn payer_refuses_kempk_off_hash() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let f = rows.fields("genuine/note-only");
    let check = |f: &Value| code(offchain(f).and_then(|q| q.payer_check(&t, &PqzPoolPayout::Note)));
    assert_eq!(check(&f), "accept", "control");
    let mut g = f.clone();
    g["kemPkHash"] = hx(&[0x5a; 32]);
    assert_eq!(check(&g), "KemHashMismatch", "another hash");
    let w = wallet("pq_kat");
    let other = w
        .pqz_pool_spend(rows.ua())
        .unwrap()
        .payment_kem_key(2)
        .unwrap()
        .kem_pk();
    let mut g = f.clone();
    g["kemPk"] = hx(&other);
    assert_eq!(check(&g), "KemHashMismatch", "another key");
}

/// A note-only request (no bundle) used for a hidden PQZ-account payout (a merged hidden withdraw or a step A naming
/// it): refused before any derivation or proving call, the counters unchanged; the request with its bundle reaches the
/// proving call, and so does the note-only request for a note.
#[test]
fn note_only_request_refused_for_hidden_payout() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let w = wallet("pq_kat");
    let h = w.pqz_pool_spend(rows.ua()).unwrap();
    let note = offchain(&rows.fields("genuine/note-only")).unwrap();
    let full = offchain(&rows.fields("genuine/hidden-payout")).unwrap();
    #[cfg(feature = "vectors")]
    let (d, p) = (
        derivations(),
        scaas_ua::facade::pqz_pool::vectors_pqz_pool_proves(),
    );
    assert_eq!(
        code(pay(&h, &note, &t, &hidden(2))),
        "Argument",
        "note-only for a hidden payout"
    );
    #[cfg(feature = "vectors")]
    assert_eq!(
        (
            derivations(),
            scaas_ua::facade::pqz_pool::vectors_pqz_pool_proves()
        ),
        (d, p),
        "refused before any derivation or proving call"
    );
    // the controls reach the proving call (Task 12's; the placeholder refuses `KindUnavailable`)
    assert_eq!(code(pay(&h, &full, &t, &hidden(2))), "KindUnavailable");
    assert_eq!(
        code(pay(&h, &note, &t, &PqzPoolPayout::Note)),
        "KindUnavailable"
    );
    #[cfg(feature = "vectors")]
    assert_eq!(scaas_ua::facade::pqz_pool::vectors_pqz_pool_proves(), p + 2);
}

/// A `secp256k1` UA (no PQZ account key, CTR-PQZ-0012) issues a note-only request and signs its published record; its
/// request pays a note and no hidden PQZ-account payout.
#[test]
fn secp256k1_ua_issues_note_only_request() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    assert_eq!(key.kind(), 0x0108);
    let h = w.pqz_pool_spend(key.ua().unwrap()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let f = h
        .issue_request(&t, 1, 4, &read_of(reg, None), None)
        .unwrap();
    let q = offchain(&f).unwrap();
    assert!(q.bundle().is_none());
    assert_eq!(code(q.payer_check(&t, &PqzPoolPayout::Note)), "accept");
    assert_eq!(code(q.payer_check(&t, &hidden(2))), "Argument");
    let r = record(&h, &t, 0, 1, 4, addr(&h, PoolMatrix::Mds, 1, 4), reg);
    assert!(verified(
        &key,
        &r,
        h.sign_payment_request(&key, &t, &r, &publish(reg, 0), &shown(&r))
            .unwrap()
    ));
}

/// PQP-0090's vector: a two-member `msig` with two seeds, member A's family-2 KEM version published: member B's request
/// under A's version refused (`KemHashMismatch`), A's accepted and its address A's.
#[test]
fn two_seed_msig_request() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
    let (ha, hb) = (
        a.pqz_pool_spend(MSIG).unwrap(),
        b.pqz_pool_spend(MSIG).unwrap(),
    );
    let reg = registered(&ha, 1);
    assert_eq!(
        code(hb.issue_request(&t, 1, 1, &read_of(reg, None), None)),
        "KemHashMismatch"
    );
    let f = ha
        .issue_request(&t, 1, 1, &read_of(reg, None), None)
        .unwrap();
    let q = offchain(&f).unwrap();
    assert_eq!(code(q.payer_check(&t, &PqzPoolPayout::Note)), "accept");
    assert_eq!(
        q.a_k()
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect::<Vec<_>>(),
        addr(&ha, PoolMatrix::Mds, 1, 1)
    );
    // B's own record of the msig under A's version is not signed either
    let member = b.ua_key(0x0108, 0, 0).unwrap();
    let r = record(&hb, &t, 0, 1, 1, addr(&hb, PoolMatrix::Mds, 1, 1), reg);
    assert_eq!(
        code(hb.sign_payment_request(&member, &t, &r, &publish(reg, 0), &shown(&r))),
        "KemHashMismatch"
    );
}

/// Codex P0: a published request signed by the UA's own key for a handle of another wallet's store: this seed opened a second time,
/// so nothing but the store differs. `Argument` before any derivation; the matching stores sign.
#[test]
fn published_request_of_two_wallets_refused() {
    if own().is_none() {
        return;
    }
    let t = Rows::load().token(PoolMatrix::Mds);
    let (w, again) = (wallet("pq_kat"), wallet("pq_kat"));
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let ua = key.ua().unwrap();
    let (h, h2) = (
        w.pqz_pool_spend(ua).unwrap(),
        again.pqz_pool_spend(ua).unwrap(),
    );
    let reg = registered(&h, 1);
    let r = record(&h, &t, 0, 1, 4, addr(&h, PoolMatrix::Mds, 1, 4), reg);
    let sign =
        |h: &PqzPoolSpend| code(h.sign_payment_request(&key, &t, &r, &publish(reg, 0), &shown(&r)));
    #[cfg(feature = "vectors")]
    let before = derivations();
    assert_eq!(sign(&h2), "Argument", "another store's handle");
    #[cfg(feature = "vectors")]
    assert_eq!(derivations(), before, "no key used");
    assert_eq!(sign(&h), "accept", "control");
}

/// `ua/payment_request.json`'s family-2 rows (Task 25d): the record's struct hash, digest and message built with the
/// `kemPkHash` word, a zero and a non-zero one, and each stored signature verified.
#[test]
fn request_digest_rows_zero_and_nonzero_word() {
    let v = load("ua/payment_request.json");
    let signer = &v["signer"];
    let (kind, key_data) = (num(&signer["kind"]) as u16, bytes(&signer["keyData"]));
    let mut words = vec![];
    for row in v["rows"].as_array().unwrap() {
        let x = &row["record"];
        if num(&x["family"]) != 2 {
            continue;
        }
        let r = PaymentRequestRecord {
            ua: arr(&x["ua"]),
            family: 2,
            chain_uid: arr(&x["chainUid"]),
            token: arr(&x["token"]),
            seq: num(&x["seq"]) as u32,
            kem_version: num(&x["kemVersion"]),
            kem_pk_hash: arr(&x["kemPkHash"]),
            k: num(&x["k"]) as u32,
            a_k: bytes(&x["aK"]),
        };
        assert_eq!(r.a_k.len(), 64);
        assert_eq!(
            r.hash().unwrap(),
            arr::<32>(&row["hashStruct"]),
            "the row's hashStruct"
        );
        assert_eq!(r.digest().unwrap(), arr::<32>(&row["digest"]));
        assert_eq!(r.message(kind).unwrap(), arr::<32>(&row["message"]));
        let s = UASig {
            key_data: vec![],
            signature: bytes(&row["signature"]),
            members: vec![],
        };
        assert!(check_payment_request_record(
            kind,
            &key_data,
            &r,
            &s,
            NO_MEMBERS,
            &|_, _| None,
            None
        )
        .is_ok());
        let mut zeroed = r.clone();
        zeroed.kem_pk_hash = if r.kem_pk_hash == [0; 32] {
            [1; 32]
        } else {
            [0; 32]
        };
        assert_ne!(
            zeroed.digest().unwrap(),
            r.digest().unwrap(),
            "the word is signed"
        );
        words.push(r.kem_pk_hash == [0; 32]);
    }
    words.sort();
    assert_eq!(words, [false, true], "a non-zero and a zero word");
}

/// The issuing handle signs the rebuilt key's hash (the default) and zero (the caller's explicit choice, its stated limit
/// shown), and the off-chain form carries the rebuilt key's hash.
#[test]
fn issue_signs_key_hash_by_default_zero_on_request() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = w.pqz_pool_spend(key.ua().unwrap()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let f = h
        .issue_request(&t, 1, 2, &read_of(reg, None), None)
        .unwrap();
    assert_eq!(f["kemPkHash"], hx(&reg));
    let a_k = addr(&h, PoolMatrix::Mds, 1, 2);
    for word in [reg, [0; 32]] {
        let r = record(&h, &t, 0, 1, 2, a_k.clone(), word);
        let sig = h
            .sign_payment_request(&key, &t, &r, &publish(reg, 0), &shown(&r))
            .unwrap();
        assert!(verified(&key, &r, sig));
    }
    let r = record(&h, &t, 0, 1, 2, a_k, [0; 32]);
    let mut s = shown(&r);
    s.zero_limit = false;
    assert_eq!(
        code(h.sign_payment_request(&key, &t, &r, &publish(reg, 0), &s)),
        "Argument",
        "the limit not shown"
    );
}

/// Any other `kemPkHash` word (another version's key, any value) refused (`KemHashMismatch`), nothing signed.
#[test]
fn issue_refuses_any_other_kempkhash() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = w.pqz_pool_spend(key.ua().unwrap()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let a_k = addr(&h, PoolMatrix::Mds, 1, 2);
    let control = record(&h, &t, 0, 1, 2, a_k.clone(), reg);
    assert!(h
        .sign_payment_request(&key, &t, &control, &publish(reg, 0), &shown(&control))
        .is_ok());
    for word in [registered(&h, 2), [0x77; 32]] {
        let r = record(&h, &t, 0, 1, 2, a_k.clone(), word);
        #[cfg(feature = "vectors")]
        let s = signatures();
        assert_eq!(
            code(h.sign_payment_request(&key, &t, &r, &publish(reg, 0), &shown(&r))),
            "KemHashMismatch",
            "another kemPkHash word"
        );
        #[cfg(feature = "vectors")]
        assert_eq!(signatures(), s, "nothing signed");
    }
}

/// An `msig` cosigner (P-1) signs the record the issuing member built when its `kemPkHash` is zero or the version's
/// registered hash, and refuses any other (`KemHashMismatch`): the shared check with a family-2 record.
#[test]
fn msig_cosigner_accepts_zero_or_registered_hash_only() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
    let cosigner = b.ua_key(0x0108, 0, 0).unwrap();
    let g = Group::new(&a, &[&cosigner]);
    let (ha, hb) = (
        a.pqz_pool_spend(g.ua).unwrap(),
        b.pqz_pool_spend(g.ua).unwrap(),
    );
    let reg = registered(&ha, 1);
    let cosign = |r: &PaymentRequestRecord| {
        let attested = g.of_request(r, &reg);
        cosigner.cosign_payment_request(r, &reg, &shown(r), &g.custody(&attested), r.seq)
    };
    let a_k = addr(&ha, PoolMatrix::Mds, 1, 1);
    for word in [reg, [0; 32]] {
        let r = record(&ha, &t, 0, 1, 1, a_k.clone(), word);
        assert!(cosign(&r).is_ok());
    }
    for word in [registered(&hb, 1), [0x33; 32]] {
        let r = record(&ha, &t, 0, 1, 1, a_k.clone(), word);
        assert_eq!(code(cosign(&r)), "KemHashMismatch");
    }
}

/// The record's `seq` is the token's current `paymentRequestCount` as read: any other `Argument`, nothing signed.
#[test]
fn issue_refused_seq_not_current_count() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0108, 0, 0).unwrap();
    let h = w.pqz_pool_spend(key.ua().unwrap()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    let reg = registered(&h, 1);
    let r = record(&h, &t, 3, 1, 2, addr(&h, PoolMatrix::Mds, 1, 2), reg);
    assert!(
        h.sign_payment_request(&key, &t, &r, &publish(reg, 3), &shown(&r))
            .is_ok(),
        "control"
    );
    for count in [2, 4] {
        #[cfg(feature = "vectors")]
        let s = signatures();
        assert_eq!(
            code(h.sign_payment_request(&key, &t, &r, &publish(reg, count), &shown(&r))),
            "Argument",
            "seq not the count"
        );
        #[cfg(feature = "vectors")]
        assert_eq!(signatures(), s, "nothing signed");
    }
}

/// The payer's bundle checks, one field at a time beside the genuine bundle: the scope against the token's, the key's
/// length against the set (the reader's), `pqzKeyHash` and `openKemHash` against the bytes. Each `Argument`.
#[test]
fn payer_refuses_bundle_field() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let f = rows.fields("genuine/hidden-payout");
    let check =
        |f: &Value, scope: u8| code(offchain(f).and_then(|q| q.payer_check(&t, &hidden(scope))));
    assert_eq!(check(&f, 2), "accept", "control");
    assert_eq!(check(&f, 3), "Argument", "the scope");
    let mut g = f.clone();
    let key = bytes(&f["bundle"]["pqzKey"]);
    g["bundle"]["pqzKey"] = hx(&key[1..]);
    assert_eq!(check(&g, 2), "Argument", "the key's length");
    let mut g = f.clone();
    let mut h = arr::<32>(&f["bundle"]["pqzKeyHash"]);
    h[31] ^= 1;
    g["bundle"]["pqzKeyHash"] = hx(&h);
    assert_eq!(check(&g, 2), "Argument", "pqzKeyHash");
    let mut g = f.clone();
    g["bundle"]["openKemHash"] = hx(&keccak256(&bytes(&f["kemPk"])));
    assert_eq!(check(&g, 2), "Argument", "openKemHash");
}

/// The key the caller already holds from the pages for the bundle's `(ua, version)`: equal accepted, another refused.
#[test]
fn payer_refuses_bundle_off_held_key() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let q = offchain(&rows.fields("genuine/hidden-payout")).unwrap();
    let held = bytes(&rows.fields("genuine/hidden-payout")["bundle"]["pqzKey"]);
    let with = |k: &[u8]| {
        code(q.payer_check(
            &t,
            &PqzPoolPayout::HiddenAccount {
                scope: 2,
                held: Some(k),
                opening: true,
            },
        ))
    };
    assert_eq!(with(&held), "accept", "control");
    let mut other = held.clone();
    other[0] ^= 1;
    assert_eq!(with(&other), "Argument");
}

/// `a_k` at the instance the token's `poolPsid` names (Codex ALL-1): a set or matrix the caller names that is not that
/// instance's, or a word that names no pool of the build, is `PqzSetMismatch` before any derivation; one key set gives
/// two addresses under the two matrices, the Cauchy one the rows'.
#[test]
fn address_at_the_psid_instance() {
    let Some(set) = own() else {
        return;
    };
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let h = w.pqz_pool_spend(rows.ua()).unwrap();
    let reg = registered(&h, 1);
    let read = read_of(reg, None);
    let mds = rows.token(PoolMatrix::Mds);
    let p2 = rows.token(PoolMatrix::P2);
    let other_set = PoolSet::ALL.into_iter().find(|s| *s != set).unwrap();
    let q = offchain(&rows.fields("genuine/note-only")).unwrap();
    for (t, what) in [
        (
            PqzPoolToken {
                matrix: PoolMatrix::P2,
                ..mds
            },
            "the other matrix named",
        ),
        (
            PqzPoolToken {
                matrix: PoolMatrix::Mds,
                ..p2
            },
            "the other matrix named",
        ),
        (
            PqzPoolToken {
                set: other_set,
                ..mds
            },
            "another set named",
        ),
        (
            PqzPoolToken {
                pool_psid: [0x42; 32],
                ..mds
            },
            "no pool's word",
        ),
    ] {
        #[cfg(feature = "vectors")]
        let n = derivations();
        assert_eq!(
            code(h.issue_request(&t, 1, 1, &read, None)),
            "PqzSetMismatch",
            "{what}"
        );
        #[cfg(feature = "vectors")]
        assert_eq!(derivations(), n, "{what}: nothing derived");
        assert_eq!(
            code(q.payer_check(&t, &PqzPoolPayout::Note)),
            "PqzSetMismatch",
            "{what}"
        );
    }
    let a = h.issue_request(&mds, 1, 1, &read, None).unwrap()["aK"].clone();
    let b = h.issue_request(&p2, 1, 1, &read, None).unwrap()["aK"].clone();
    assert_eq!(a, rows.fields("genuine/note-only")["aK"]);
    assert_ne!(a, b);
    assert_eq!(bytes(&b), addr(&h, PoolMatrix::P2, 1, 1));
}

/// A build without a pool (`n2816-kmax65536`, controller call 8): the issuance and the payer's check `PqzSetMismatch`.
#[test]
fn no_pool_build_refuses() {
    if own().is_some() {
        return;
    }
    let rows = Rows::load();
    let w = wallet("pq_kat");
    let h = w.pqz_pool_spend(rows.ua()).unwrap();
    let t = rows.token(PoolMatrix::Mds);
    assert_eq!(
        code(h.issue_request(&t, 1, 1, &read_of([0; 32], None), None)),
        "PqzSetMismatch"
    );
}

/// Codex P2-3: a scope-3 bundle's opening key follows its token's `pqzOpening`: the rows' scope-3 bundle (no opening key,
/// the zero hash) is taken for a token without openings and refused for one with them; a scope-2 bundle always carries
/// it (the wire refuses one without: the row `opening/shared-no-key`).
#[test]
fn scope3_opening_follows_the_token() {
    if own().is_none() {
        return;
    }
    let rows = Rows::load();
    let t = rows.token(PoolMatrix::Mds);
    let q = offchain(&rows.fields("genuine/offchain-no-opening")).unwrap();
    let with = |opening| {
        code(q.payer_check(
            &t,
            &PqzPoolPayout::HiddenAccount {
                scope: 3,
                held: None,
                opening,
            },
        ))
    };
    assert_eq!(with(false), "accept", "a token without openings");
    assert_eq!(with(true), "Argument", "a token with openings");
    assert_eq!(
        code(offchain(&rows.fields("opening/shared-no-key"))),
        "Argument"
    );
}
