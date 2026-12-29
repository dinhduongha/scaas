// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 3 (ua-rs spec PQP-0126, its two Changes of 2026-12-14; PQP-0114's view key row): the view keys'
//! wire form, the export after its confirmation, the import's checks in their order, the dedication entries and
//! `knownVersions` carried byte for byte, against `smartcontracts/vectors/pqz-pool/viewkeys.json` (clientkeys stage
//! `forms`): one file, read as the same bytes by every pool build (F-4), and the fields against each pool set's
//! `seeds.json`. Product calls in every cell; the parse and handle counters under feature `vectors`. UNAUDITED.
//! `n2816-kmax65536` has no pool: its view-key commands answer `PqzSetMismatch`, held in `pqz_pool_surface.rs`.
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
use pqz_ffi::pool::hash::{constants, PoolMatrix, PoolSet};
use scaas_ua::facade::pqz_pool::{
    Dedication, PqzPoolFull, PqzPoolIncoming, PqzPoolKemRead, PqzPoolKemRecord, PqzPoolSpend,
    PqzPoolViewExport, PqzPoolViewHandle, PqzPoolViewImported, PqzPoolViewTerms, ViewKeyAsk,
    POOL_VIEW_DEDICATIONS_MAX,
};
#[cfg(feature = "vectors")]
use scaas_ua::wallet::PaymentKemKey;
use scaas_ua::wallet::{Result, Wallet};
use serde_json::Value;

const CHAIN: [u8; 32] = [7; 32];
const HEAD: usize = 450;
const TAG: &[u8] = b"SCAAS-PQZ-POOL-VIEWKEY-V2";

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
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn code<T>(r: Result<T>) -> String {
    match r {
        Ok(_) => "accept".into(),
        Err(e) => e.code().into(),
    }
}
fn wallet(id: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}
fn file() -> Value {
    load("pqz-pool/viewkeys.json")
}
fn ua() -> [u8; 32] {
    arr(&file()["ua"])
}
fn row(list: &str, name: &str) -> Value {
    file()[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("{list} {name}"))
        .clone()
}
fn row_bytes(name: &str) -> Vec<u8> {
    bytes(&row("viewKeyMalformed", name)["bytes"])
}
fn deds(v: &Value) -> Vec<Dedication> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|e| Dedication {
            chain_uid: arr(&e["chainUid"]),
            token: arr(&e["token"]),
            version: num(&e["version"]),
        })
        .collect()
}
fn known(r: &Value) -> Option<Vec<u64>> {
    r.get("knownVersions")
        .map(|v| v.as_array().unwrap().iter().map(num).collect())
}
fn version(r: &Value) -> Option<u64> {
    r.get("version").map(num)
}
fn records() -> Vec<PqzPoolKemRecord> {
    file()["kemRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| PqzPoolKemRecord {
            version: num(&r["version"]),
            kem_pk_hash: arr(&r["kemPkHash"]),
        })
        .collect()
}
fn agreed(records: &[PqzPoolKemRecord]) -> PqzPoolKemRead<'_> {
    PqzPoolKemRead {
        records,
        reads_agreed: true,
    }
}
/// The import of `b` named `ua` against `viewkeys.json`'s registry records.
fn import(w: &Wallet, b: &[u8], ua: [u8; 32]) -> Result<PqzPoolViewImported> {
    w.pqz_pool_view_import(b, ua, CHAIN, &agreed(&records()))
}
fn full_of(i: PqzPoolViewImported) -> PqzPoolFull {
    match i.handle {
        PqzPoolViewHandle::Full(h) => h,
        PqzPoolViewHandle::Incoming(_) => panic!("an incoming handle"),
    }
}
fn incoming_of(i: PqzPoolViewImported) -> PqzPoolIncoming {
    match i.handle {
        PqzPoolViewHandle::Incoming(h) => h,
        PqzPoolViewHandle::Full(_) => panic!("a full handle"),
    }
}
/// `check` over `b`'s body again (`b` ends in a check).
fn recheck(b: &mut [u8]) {
    let n = b.len() - 32;
    let c = scaas_ua::keccak256(&[TAG, &b[..n]].concat());
    b[n..].copy_from_slice(&c);
}
#[cfg(feature = "vectors")]
fn parses() -> usize {
    scaas_ua::facade::pqz_pool::vectors_pqz_pool_view_parses()
}
#[cfg(feature = "vectors")]
fn views() -> usize {
    scaas_ua::facade::pqz_pool::vectors_pqz_pool_views()
}

/// A handle that exports.
enum H<'a> {
    S(&'a PqzPoolSpend),
    F(&'a PqzPoolFull),
    I(&'a PqzPoolIncoming),
}
impl H<'_> {
    fn export(&self, ask: &ViewKeyAsk<'_>) -> Result<PqzPoolViewExport> {
        match self {
            H::S(h) => h.view_key_export(ask),
            H::F(h) => h.view_key_export(ask),
            H::I(h) => h.view_key_export(ask),
        }
    }
    /// The export's terms (no bytes), then its bytes once those terms are confirmed.
    fn confirmed(
        &self,
        tier: u8,
        version: Option<u64>,
        d: &[Dedication],
        k: Option<&[u64]>,
    ) -> Result<(PqzPoolViewTerms, Vec<u8>)> {
        let mut ask = ViewKeyAsk {
            tier,
            version,
            dedications: d,
            known_versions: k,
            confirmed: None,
        };
        let shown = self.export(&ask)?;
        assert!(shown.bytes.is_none(), "bytes before the confirmation");
        ask.confirmed = Some(&shown.terms);
        let b = self.export(&ask)?.bytes.unwrap().to_vec();
        Ok((shown.terms, b))
    }
    /// The confirmed export of a `viewKeys` row's inputs.
    fn row(&self, r: &Value) -> Result<(PqzPoolViewTerms, Vec<u8>)> {
        let k = known(r);
        self.confirmed(
            r["tier"].as_u64().unwrap() as u8,
            version(r),
            &deds(&r["dedications"]),
            k.as_deref(),
        )
    }
}

/// A view key's fields read at PQP-0126's offsets (the test's own reader).
struct Fields {
    tier: u8,
    scope: u8,
    ua: [u8; 32],
    seed: Vec<u8>,
    keys: Vec<[u64; 8]>,
    version: Option<u64>,
    kem: Vec<u8>,
    entries: Vec<Dedication>,
    known: Option<Vec<u64>>,
}
fn fields(b: &[u8]) -> Fields {
    let u16_at = |i: usize| usize::from(u16::from_be_bytes([b[i], b[i + 1]]));
    let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap());
    let scope = b[1];
    let keys = (0..6)
        .map(|i| std::array::from_fn(|j| u64_at(66 + 64 * i + 8 * j)))
        .collect();
    let (version, kem, at) = if scope == 0 {
        (None, b[HEAD..HEAD + 32].to_vec(), HEAD + 32)
    } else {
        (
            Some(u64_at(HEAD)),
            b[HEAD + 8..HEAD + 104].to_vec(),
            HEAD + 104,
        )
    };
    let n = u16_at(at);
    let entries = (0..n)
        .map(|i| {
            let e = at + 2 + 60 * i;
            Dedication {
                chain_uid: b[e..e + 32].try_into().unwrap(),
                token: b[e + 32..e + 52].try_into().unwrap(),
                version: u64_at(e + 52),
            }
        })
        .collect();
    let end = at + 2 + 60 * n;
    let known = (scope == 0).then(|| (0..u16_at(end)).map(|i| u64_at(end + 2 + 8 * i)).collect());
    Fields {
        tier: b[0],
        scope,
        ua: b[2..34].try_into().unwrap(),
        seed: b[34..66].to_vec(),
        keys,
        version,
        kem,
        entries,
        known,
    }
}
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
/// The hash instances in PQP-0010's order.
fn instances() -> Vec<(PoolSet, PoolMatrix)> {
    PoolSet::ALL
        .iter()
        .flat_map(|s| PoolMatrix::BOTH.iter().map(move |m| (*s, *m)))
        .collect()
}
fn q(set: PoolSet) -> u64 {
    constants(set, PoolMatrix::Mds).q
}

/// `viewKeys`: every row exported by the spend handle from its inputs, byte for byte, its `check` the row's and shown in
/// full; each imports (the registry's records), its tier, scope, version, entries and `knownVersions` returned as carried.
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn viewkey_rows() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let keys = file()["viewKeys"].as_array().unwrap().clone();
    assert_eq!(keys.len(), 6);
    let mut ran = 0;
    for r in &keys {
        let name = r["name"].as_str().unwrap();
        let (t, b) = H::S(&s).row(r).unwrap();
        assert_eq!(hx(&b), r["bytes"].as_str().unwrap(), "{name}");
        assert_eq!(hx(&t.check), r["check"].as_str().unwrap(), "{name}");
        let i = import(&w, &b, ua()).unwrap();
        assert_eq!((i.tier, i.scope), (t.tier, t.scope), "{name}");
        assert_eq!(i.version, version(r), "{name}");
        assert_eq!(i.dedications, deds(&r["dedications"]), "{name}");
        assert_eq!(i.known_versions, known(r), "{name}");
        assert_eq!(i.check, t.check, "{name}");
        assert_eq!(i.chain_uid, CHAIN);
        ran += 1;
    }
    assert_eq!(ran, keys.len());
}

/// `viewKeyMalformed` (RFP-0004): every row run, the count equal to the list's; each row's outcome exactly (`error` the
/// code, `accept` an import); a refusal makes nothing (no handle, under `vectors` the handle count unchanged).
#[cfg_attr(not(target_arch = "wasm32"), test)]
pub(crate) fn viewkey_refusals() {
    let w = wallet("pq_kat");
    let all = file()["viewKeyMalformed"].as_array().unwrap().clone();
    let mut ran = 0;
    for r in &all {
        let name = r["name"].as_str().unwrap();
        #[cfg(feature = "vectors")]
        let before = views();
        let out = import(&w, &bytes(&r["bytes"]), arr(&r["ua"]));
        match r.get("error") {
            Some(e) => {
                assert_eq!(code(out), e.as_str().unwrap(), "{name}");
                #[cfg(feature = "vectors")]
                assert_eq!(views(), before, "{name}: a refusal made a handle");
            }
            None => {
                assert_eq!(r["accept"], true, "{name}");
                assert!(out.is_ok(), "{name}: {}", code(out));
                #[cfg(feature = "vectors")]
                assert_eq!(views(), before + 1, "{name}");
            }
        }
        ran += 1;
    }
    assert_eq!(ran, all.len());
}

/// Each form's exact fields against `seeds.json` of every pool set (the six instances); none a value of a higher tier,
/// scope or the spend branch. The spend handle is the issuer (`viewkey_rows`); a full handle's two incoming exports and a
/// shared handle's per-version export equal the spend handle's rows.
#[test]
fn view_key_fields_by_tier() {
    let seeds: Vec<Value> = PoolSet::ALL
        .iter()
        .map(|s| load(&format!("pqz-pool/{}/seeds.json", s.name()))["ua"][0].clone())
        .collect();
    let u = &seeds[0];
    assert_eq!(arr::<32>(&u["ua"]), ua());
    let line = |name: &str| {
        u["lines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["line"] == name)
            .map(|l| bytes(&l["out"]))
            .unwrap()
    };
    let ivk_v = |v: u64| {
        u["addresses"]["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| num(&x["version"]) == v)
            .map(|x| bytes(&x["ivkSeedV"]))
            .unwrap()
    };
    let kem_v = |v: u64| {
        u["kem"]["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| num(&x["version"]) == v)
            .map(|x| bytes(&x["seed"]))
            .unwrap()
    };
    let elems = |what: &str| -> Vec<[u64; 8]> {
        instances()
            .iter()
            .map(|(set, m)| {
                let i = PoolSet::ALL.iter().position(|x| x == set).unwrap();
                let name = if *m == PoolMatrix::Mds { "mds" } else { "p2" };
                let inst = seeds[i]["addresses"]["instances"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|x| x["matrix"] == name)
                    .unwrap();
                let w: Vec<u64> = inst[what].as_array().unwrap().iter().map(num).collect();
                w.try_into().unwrap()
            })
            .collect()
    };
    let (pool, fvk, ivk, root) = (
        bytes(&u["poolSeed"]),
        line("fvkSeed"),
        line("ivkSeed"),
        bytes(&u["kem"]["root"]),
    );
    let ak = elems("ak");
    for r in file()["viewKeys"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let b = bytes(&r["bytes"]);
        let f = fields(&b);
        assert_eq!(f.ua, ua(), "{name}");
        assert!(!contains(&b, &pool), "{name}: poolSeed");
        let ak_bytes: Vec<u8> = ak.iter().flatten().flat_map(|w| w.to_be_bytes()).collect();
        match (f.tier, f.scope) {
            (2, 0) => {
                assert_eq!(
                    (f.seed.clone(), f.keys.clone(), f.kem.clone()),
                    (fvk.clone(), ak.clone(), root.clone()),
                    "{name}"
                );
            }
            (1, 0) => {
                assert_eq!(
                    (f.seed.clone(), f.keys.clone(), f.kem.clone()),
                    (ivk.clone(), elems("o"), root.clone()),
                    "{name}"
                );
                assert!(
                    !contains(&b, &fvk) && !contains(&b, &ak_bytes[..64]),
                    "{name}: the full tier"
                );
            }
            (1, 1) => {
                let v = f.version.unwrap();
                assert_eq!(
                    (f.seed.clone(), f.keys.clone(), f.kem.clone()),
                    (ivk_v(v), elems("o"), kem_v(v)),
                    "{name}"
                );
                for higher in [&fvk, &ivk, &root, &ak_bytes[..64].to_vec()] {
                    assert!(
                        !contains(&b, higher),
                        "{name}: a value of a higher tier or scope"
                    );
                }
            }
            t => panic!("{name}: tier and scope {t:?}"),
        }
    }
    // the view handles' own exports equal the spend handle's rows
    let w = wallet("pq_kat");
    let fh = full_of(import(&w, &bytes(&row("viewKeys", "full/default")["bytes"]), ua()).unwrap());
    let sh = incoming_of(
        import(
            &w,
            &bytes(&row("viewKeys", "shared/default")["bytes"]),
            ua(),
        )
        .unwrap(),
    );
    for (h, rows) in [
        (
            H::F(&fh),
            &[
                "shared/default",
                "shared/entries",
                "version/258",
                "version/1",
            ][..],
        ),
        (H::I(&sh), &["version/258", "version/1"][..]),
    ] {
        for n in rows {
            let r = row("viewKeys", n);
            let (t, b) = h.row(&r).unwrap();
            assert_eq!(hx(&b), r["bytes"].as_str().unwrap(), "{n}");
            assert_eq!(
                (t.tier, t.scope, t.version),
                (1, u8::from(version(&r).is_some()), version(&r))
            );
        }
    }
}

/// An export refused unconfirmed: without a confirmation the terms and the `check` and no bytes; the shown terms
/// confirmed: the row's bytes (the control). On every exporting handle.
#[test]
fn export_refused_unconfirmed() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let fh = s.full_view().unwrap();
    let sh = s.incoming_view(None).unwrap();
    for (h, n) in [
        (H::S(&s), "full/default"),
        (H::F(&fh), "shared/default"),
        (H::I(&sh), "version/1"),
    ] {
        let r = row("viewKeys", n);
        let k = known(&r);
        let d = deds(&r["dedications"]);
        let ask = ViewKeyAsk {
            tier: r["tier"].as_u64().unwrap() as u8,
            version: version(&r),
            dedications: &d,
            known_versions: k.as_deref(),
            confirmed: None,
        };
        let shown = h.export(&ask).unwrap();
        assert!(shown.bytes.is_none(), "{n}: bytes before the confirmation");
        assert_eq!(hx(&shown.terms.check), r["check"].as_str().unwrap(), "{n}");
        let again = h
            .export(&ViewKeyAsk {
                confirmed: Some(&shown.terms),
                ..ask
            })
            .unwrap();
        assert_eq!(
            hx(&again.bytes.unwrap()),
            r["bytes"].as_str().unwrap(),
            "{n}"
        );
    }
}

/// One confirmed term changed per case (tier, UA, scope, version, a dedication entry, `knownVersions`, `check`):
/// `PolicyRefused`, no bytes; the unchanged terms: the bytes (the control).
#[test]
fn export_refused_on_changed_term() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let r = row("viewKeys", "shared/entries");
    let k = known(&r);
    let d = deds(&r["dedications"]);
    let ask = ViewKeyAsk {
        tier: 1,
        version: None,
        dedications: &d,
        known_versions: k.as_deref(),
        confirmed: None,
    };
    let t = s.view_key_export(&ask).unwrap().terms;
    type Change = fn(&mut PqzPoolViewTerms);
    let changes: [(&str, Change); 7] = [
        ("tier", |t| t.tier = 2),
        ("ua", |t| t.ua[0] ^= 1),
        ("scope", |t| t.scope = 1),
        ("version", |t| t.version = Some(1)),
        ("dedication", |t| t.dedications[0].version += 1),
        ("knownVersions", |t| {
            t.known_versions.as_mut().unwrap().push(u64::MAX)
        }),
        ("check", |t| t.check[31] ^= 1),
    ];
    for (name, change) in changes {
        let mut c = t.clone();
        change(&mut c);
        let e = s.view_key_export(&ViewKeyAsk {
            confirmed: Some(&c),
            ..ask
        });
        assert_eq!(code(e), "PolicyRefused", "{name}");
    }
    let ok = s
        .view_key_export(&ViewKeyAsk {
            confirmed: Some(&t),
            ..ask
        })
        .unwrap();
    assert_eq!(hx(&ok.bytes.unwrap()), r["bytes"].as_str().unwrap());
}

/// No handle exports its own tier and scope or one above: full → full and an incoming handle's full or shared export are
/// refused, a per-version handle exports nothing, the spend handle refuses a tier other than 1 and 2 and a full key of one
/// version (`Argument`); incoming from a full handle and a per-version key from a shared handle accepted (the controls).
/// Tier handles of the wallet and imported ones alike.
#[test]
fn no_export_above_own_tier() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let ex = |h: &H<'_>, tier: u8, version: Option<u64>| {
        let k = [1u64];
        code(h.export(&ViewKeyAsk {
            tier,
            version,
            dedications: &[],
            known_versions: version.is_none().then_some(&k[..]),
            confirmed: None,
        }))
    };
    let fi = full_of(import(&w, &bytes(&row("viewKeys", "full/default")["bytes"]), ua()).unwrap());
    let si = incoming_of(
        import(
            &w,
            &bytes(&row("viewKeys", "shared/default")["bytes"]),
            ua(),
        )
        .unwrap(),
    );
    let vi = incoming_of(import(&w, &bytes(&row("viewKeys", "version/1")["bytes"]), ua()).unwrap());
    let (fw, sw, vw) = (
        s.full_view().unwrap(),
        s.incoming_view(None).unwrap(),
        s.incoming_view(Some(1)).unwrap(),
    );
    for (f, sh, v) in [(&fi, &si, &vi), (&fw, &sw, &vw)] {
        assert_eq!(ex(&H::F(f), 2, None), "Argument", "full -> full");
        assert_eq!(ex(&H::I(sh), 2, None), "Argument", "shared -> full");
        assert_eq!(ex(&H::I(sh), 1, None), "Argument", "shared -> shared");
        assert_eq!(ex(&H::I(v), 1, Some(1)), "Argument", "version -> version");
        assert_eq!(ex(&H::I(v), 1, None), "Argument", "version -> shared");
        assert_eq!(ex(&H::F(f), 1, None), "accept", "full -> shared");
        assert_eq!(ex(&H::F(f), 1, Some(1)), "accept", "full -> version");
        assert_eq!(ex(&H::I(sh), 1, Some(1)), "accept", "shared -> version");
    }
    assert_eq!(ex(&H::S(&s), 3, None), "Argument");
    assert_eq!(ex(&H::S(&s), 0, None), "Argument");
    assert_eq!(ex(&H::S(&s), 2, Some(1)), "Argument");
    assert_eq!(ex(&H::S(&s), 2, None), "accept");
}

/// The length before any parse: one byte short and one long are `Argument` and the parser was not entered (feature
/// `vectors`: its counter unchanged); the genuine bytes enter it once (the control).
#[test]
fn import_length_before_parse() {
    let w = wallet("pq_kat");
    let g = row_bytes("genuine/shared");
    for (name, b) in [
        ("short", g[..g.len() - 1].to_vec()),
        ("long", [&g[..], &[0]].concat()),
    ] {
        #[cfg(feature = "vectors")]
        let before = parses();
        assert_eq!(code(import(&w, &b, ua())), "Argument", "{name}");
        #[cfg(feature = "vectors")]
        assert_eq!(parses(), before, "{name}: parsed before the length");
    }
    #[cfg(feature = "vectors")]
    let before = parses();
    assert_eq!(code(import(&w, &g, ua())), "accept");
    #[cfg(feature = "vectors")]
    assert_eq!(parses(), before + 1);
}

/// Every key word `< q` of its instance's set: a word equal to `q` in each instance, `check` recomputed, is `Argument`;
/// `q - 1` (canonical) imports (the control).
#[test]
fn import_word_at_q_refused() {
    let w = wallet("pq_kat");
    let g = row_bytes("genuine/shared");
    for (i, (set, _)) in instances().into_iter().enumerate() {
        for (x, want) in [(q(set), "Argument"), (q(set) - 1, "accept")] {
            let mut b = g.clone();
            let at = 66 + 64 * i + 8 * (i % 8);
            b[at..at + 8].copy_from_slice(&x.to_be_bytes());
            recheck(&mut b);
            assert_eq!(code(import(&w, &b, ua())), want, "instance {i} word {x}");
        }
    }
}

/// A per-version key whose version the registry does not list, or lists with another `kemPkHash`, is `Argument`; its
/// own record imports (the control).
#[test]
fn per_version_import_off_record_refused() {
    let w = wallet("pq_kat");
    let b = bytes(&row("viewKeys", "version/258")["bytes"]);
    let recs = records();
    let v1: Vec<_> = recs.iter().copied().filter(|r| r.version == 1).collect();
    let wrong: Vec<_> = recs
        .iter()
        .map(|r| PqzPoolKemRecord {
            version: r.version,
            kem_pk_hash: v1[0].kem_pk_hash,
        })
        .collect();
    let im = |r: &[PqzPoolKemRecord]| code(w.pqz_pool_view_import(&b, ua(), CHAIN, &agreed(r)));
    assert_eq!(im(&v1), "Argument", "not listed");
    assert_eq!(im(&wrong), "Argument", "another kemPkHash");
    assert_eq!(im(&[]), "Argument", "nothing listed");
    assert_eq!(im(&recs), "accept");
}

/// The registry read without the caller's statement that its reads agreed is `Argument` before the bytes are read; the
/// statement given imports (the control), with more than 2,048 records too (PQP-0126: the registry bounds no count; the
/// 2,048 cap is `knownVersions`' only).
#[test]
fn import_without_agreed_reads_refused() {
    let w = wallet("pq_kat");
    let b = row_bytes("genuine/shared");
    let recs = records();
    let no = PqzPoolKemRead {
        records: &recs,
        reads_agreed: false,
    };
    assert_eq!(
        code(w.pqz_pool_view_import(&b, ua(), CHAIN, &no)),
        "Argument"
    );
    let many: Vec<_> = (0..2049u64)
        .map(|v| PqzPoolKemRecord {
            version: v + 1000,
            kem_pk_hash: [0; 32],
        })
        .chain(recs.iter().copied())
        .collect();
    let i = w
        .pqz_pool_view_import(&b, ua(), CHAIN, &agreed(&many))
        .unwrap();
    assert_eq!(
        (i.rebuilt, i.outside.len()),
        (vec![1, 258], 2049),
        "more than 2,048 records"
    );
    assert_eq!(
        code(w.pqz_pool_view_import(&b, ua(), CHAIN, &agreed(&recs))),
        "accept"
    );
}

/// A shared (and a full) key whose root rebuilds no listed version is `Argument`: no record, or only another seed's; with
/// the registry's records it imports, every listed version rebuilt.
#[test]
fn shared_import_no_listed_version_refused() {
    let w = wallet("pq_kat");
    let other = wallet("bip39_test")
        .payment_kem_key(ua(), 2, 1)
        .unwrap()
        .kem_pk_hash();
    let foreign = [PqzPoolKemRecord {
        version: 1,
        kem_pk_hash: other,
    }];
    for n in ["shared/default", "full/default"] {
        let b = bytes(&row("viewKeys", n)["bytes"]);
        assert_eq!(
            code(w.pqz_pool_view_import(&b, ua(), CHAIN, &agreed(&[]))),
            "Argument",
            "{n}"
        );
        assert_eq!(
            code(w.pqz_pool_view_import(&b, ua(), CHAIN, &agreed(&foreign))),
            "Argument",
            "{n}"
        );
        let i = import(&w, &b, ua()).unwrap();
        assert_eq!((i.rebuilt, i.outside), (vec![1, 258], vec![]), "{n}");
    }
}

/// Two members of one `msig` UA with two seeds, A publishing version 1 and B version 7: A's shared key rebuilds 1 and
/// reports 7 outside, B's the reverse (PQP-0126's stated limit, controller call 70).
#[test]
fn two_seed_msig_shared_key() {
    let (a, b) = (wallet("pq_kat"), wallet("bip39_test"));
    let recs = [
        PqzPoolKemRecord {
            version: 1,
            kem_pk_hash: a.payment_kem_key(ua(), 2, 1).unwrap().kem_pk_hash(),
        },
        PqzPoolKemRecord {
            version: 7,
            kem_pk_hash: b.payment_kem_key(ua(), 2, 7).unwrap().kem_pk_hash(),
        },
    ];
    for (w, own, out) in [(&a, 1, 7), (&b, 7, 1)] {
        let s = w.pqz_pool_spend(ua()).unwrap();
        let k = [own];
        let (_, bytes) = H::S(&s).confirmed(1, None, &[], Some(&k)).unwrap();
        let i = a
            .pqz_pool_view_import(&bytes, ua(), CHAIN, &agreed(&recs))
            .unwrap();
        assert_eq!((i.rebuilt, i.outside), (vec![own], vec![out]));
    }
}

/// At most 1,024 entries: the export and the import of 1,024 accepted (the row's bytes), 1,025 `Argument` at both.
#[test]
fn dedications_1024_accepted_1025_refused() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let ok = row_bytes("dedications/1024");
    let bad = row_bytes("dedications/1025");
    let (e1024, e1025) = (fields(&ok).entries, fields(&bad).entries);
    assert_eq!(
        (e1024.len(), e1025.len()),
        (POOL_VIEW_DEDICATIONS_MAX, POOL_VIEW_DEDICATIONS_MAX + 1)
    );
    let k = [1u64];
    let (_, b) = H::S(&s).confirmed(1, None, &e1024, Some(&k)).unwrap();
    assert_eq!(b, ok);
    assert_eq!(
        code(H::S(&s).confirmed(1, None, &e1025, Some(&k))),
        "Argument",
        "1025 export"
    );
    assert_eq!(code(import(&w, &ok, ua())), "accept", "1024 import");
    assert_eq!(code(import(&w, &bad, ua())), "Argument", "1025 import");
}

/// The list's form (P-2): two versions for one pool, one version for two tokens of one chain, one version for a pool on
/// each of two chains: each `Argument` at export and at import; the well-formed list accepted at both (the control).
#[test]
fn dedication_list_form() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let k = [1u64];
    for (n, want) in [
        ("dedications/one-version-two-chains", "Argument"),
        ("dedications/two-versions-one-pool", "Argument"),
        ("dedications/one-version-two-tokens-one-chain", "Argument"),
        ("dedications/well-formed", "accept"),
    ] {
        let b = row_bytes(n);
        let e = fields(&b).entries;
        assert_eq!(
            code(H::S(&s).confirmed(1, None, &e, Some(&k))),
            want,
            "{n} export"
        );
        assert_eq!(code(import(&w, &b, ua())), want, "{n} import");
    }
}

/// The entries and `knownVersions` carried byte for byte: an import returns them in the bytes' order, and a full
/// handle's export of them carries the same entry bytes as the spend handle's.
#[test]
fn dedications_byte_for_byte() {
    let w = wallet("pq_kat");
    let r = row("viewKeys", "full/entries");
    let b = bytes(&r["bytes"]);
    let i = import(&w, &b, ua()).unwrap();
    assert_eq!(i.dedications, deds(&r["dedications"]));
    assert_eq!(i.dedications, fields(&b).entries);
    assert_eq!(i.known_versions, known(&r));
    let (d, k) = (i.dedications.clone(), i.known_versions.clone());
    let f = full_of(i);
    let (_, out) = H::F(&f).confirmed(1, None, &d, k.as_deref()).unwrap();
    assert_eq!(fields(&out).entries, d);
    let list = |x: &[u8]| {
        let at = HEAD + 32;
        x[at..at + 2 + 60 * d.len()].to_vec()
    };
    assert_eq!(list(&out), list(&b));
}

/// A stale `check` (P-2), each with the genuine KEM material and the old `check`: one word of `o` changed to another
/// canonical word, the `seed` changed, the tier byte changed, a dedication entry changed: `Argument`, nothing kept; the
/// unaltered bytes import (the controls).
#[test]
fn import_stale_check_refused() {
    let w = wallet("pq_kat");
    for (n, control) in [
        ("stale/o", "genuine/shared"),
        ("stale/seed", "genuine/shared"),
        ("stale/tier", "genuine/shared"),
        ("stale/dedication", "genuine/version"),
    ] {
        let b = row_bytes(n);
        let g = row_bytes(control);
        assert_eq!(b[b.len() - 32..], g[g.len() - 32..], "{n}: the old check");
        #[cfg(feature = "vectors")]
        let before = views();
        assert_eq!(code(import(&w, &b, ua())), "Argument", "{n}");
        #[cfg(feature = "vectors")]
        assert_eq!(views(), before, "{n}: kept");
        assert_eq!(code(import(&w, &g, ua())), "accept", "{n}: control");
    }
}

/// The import returns the `check` it recomputed (verdict P-1): `o` replaced by another canonical word, the KEM material
/// genuine and `check` recomputed, imports and returns a `check` other than the one the export's row showed; the
/// genuine bytes return the shown value.
#[test]
fn import_returns_the_check() {
    let w = wallet("pq_kat");
    let r = row("viewKeys", "shared/default");
    let g = bytes(&r["bytes"]);
    assert_eq!(
        hx(&import(&w, &g, ua()).unwrap().check),
        r["check"].as_str().unwrap()
    );
    let mut b = g.clone();
    let word = u64::from_be_bytes(b[66..74].try_into().unwrap());
    b[66..74].copy_from_slice(&((word + 1) % q(PoolSet::ALL[0])).to_be_bytes());
    recheck(&mut b);
    let i = import(&w, &b, ua()).unwrap();
    assert_ne!(hx(&i.check), r["check"].as_str().unwrap());
    assert_eq!(i.check[..], b[b.len() - 32..]);
}

/// A full key of a UA for which the seed made no family-2 version: the export's terms name the step that makes it
/// importable; the import is refused while the registry lists none, and imports once version 1 is published.
#[test]
fn full_export_of_ua_without_family2_version() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let k = [1u64];
    let (t, b) = H::S(&s).confirmed(2, None, &[], Some(&k)).unwrap();
    assert_eq!(t.publish_step, Some("pqz_anon_publish_kem"));
    assert_eq!(
        code(w.pqz_pool_view_import(&b, ua(), CHAIN, &agreed(&[]))),
        "Argument"
    );
    let published = [PqzPoolKemRecord {
        version: 1,
        kem_pk_hash: w.payment_kem_key(ua(), 2, 1).unwrap().kem_pk_hash(),
    }];
    let i = w
        .pqz_pool_view_import(&b, ua(), CHAIN, &agreed(&published))
        .unwrap();
    assert_eq!((i.tier, i.rebuilt), (2, vec![1]));
}

/// PQP-0126's Change of 2026-12-22: the terms of each of the three exportable forms name the step that makes the bytes
/// importable, and no byte moves (each form's are its row's).
#[test]
fn export_terms_name_the_publish_step_for_every_form() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    for n in ["full/default", "shared/default", "version/1"] {
        let r = row("viewKeys", n);
        let (k, d) = (known(&r), deds(&r["dedications"]));
        let tier = r["tier"].as_u64().unwrap() as u8;
        let (t, b) = H::S(&s)
            .confirmed(tier, version(&r), &d, k.as_deref())
            .unwrap();
        assert_eq!(t.publish_step, Some("pqz_anon_publish_kem"), "{n}");
        assert_eq!(hx(&b), r["bytes"].as_str().unwrap(), "{n}");
    }
}

/// The step is a term the caller confirms: a per-version export confirmed on terms without it, or naming another, gives no
/// bytes; the same terms with it do (the control).
#[test]
fn export_refused_when_the_confirmed_step_differs() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let ask = ViewKeyAsk {
        tier: 1,
        version: Some(1),
        dedications: &[],
        known_versions: None,
        confirmed: None,
    };
    let t = s.view_key_export(&ask).unwrap().terms;
    let of = |step| {
        let c = PqzPoolViewTerms {
            publish_step: step,
            ..t.clone()
        };
        s.view_key_export(&ViewKeyAsk {
            confirmed: Some(&c),
            ..ask
        })
    };
    for step in [None, Some("pqz_anon_request")] {
        assert_eq!(code(of(step)), "PolicyRefused", "step {step:?}");
    }
    let step = t.publish_step;
    assert!(of(step).unwrap().bytes.is_some(), "control");
}

/// One export in every pool build (F-4): each row's inputs exported by this build's spend handle give the shared row's
/// complete bytes and `check`, the six instances in PQP-0010's order (the file's `instances`). Its negative, in this
/// build: two instances exchanged (both canonical, each the genuine key of its own instance) and `check` recomputed
/// differ from the row on the bytes and on `check`; the unexchanged export passes (the control).
#[test]
fn export_same_bytes_in_every_pool_build() {
    let names: Vec<String> = instances()
        .iter()
        .map(|(s, m)| {
            format!(
                "{}/{}",
                s.name(),
                if *m == PoolMatrix::Mds { "mds" } else { "p2" }
            )
        })
        .collect();
    let listed: Vec<String> = file()["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, listed);
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    for r in file()["viewKeys"].as_array().unwrap() {
        let (t, b) = H::S(&s).row(r).unwrap();
        assert_eq!(hx(&b), r["bytes"].as_str().unwrap(), "{}", r["name"]);
        assert_eq!(hx(&t.check), r["check"].as_str().unwrap(), "{}", r["name"]);
    }
    let r = row("viewKeys", "full/default");
    let (_, b) = H::S(&s).row(&r).unwrap();
    assert_eq!(hx(&b), r["bytes"].as_str().unwrap(), "the control");
    let mut x = b.clone();
    let (i, j) = (66, 66 + 64);
    let first = x[i..i + 64].to_vec();
    x.copy_within(j..j + 64, i);
    x[j..j + 64].copy_from_slice(&first);
    recheck(&mut x);
    assert_ne!(hx(&x), r["bytes"].as_str().unwrap());
    assert_ne!(hx(&x[x.len() - 32..]), r["check"].as_str().unwrap());
}

/// `knownVersions` rows: the shared and the full form with {1} and no entry, and with more than 255 versions, one above
/// 2^32, beside entries: each export equals the row and imports.
#[test]
fn known_versions_rows() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    for n in [
        "full/default",
        "shared/default",
        "full/entries",
        "shared/entries",
    ] {
        let r = row("viewKeys", n);
        let kv = known(&r).unwrap();
        if n.ends_with("default") {
            assert_eq!(kv, vec![1]);
        } else {
            assert!(kv.len() > 255 && kv.iter().any(|v| *v > 1 << 32), "{n}");
        }
        let (_, b) = H::S(&s).row(&r).unwrap();
        assert_eq!(hx(&b), r["bytes"].as_str().unwrap(), "{n}");
        assert_eq!(
            import(&w, &b, ua()).unwrap().known_versions,
            Some(kv),
            "{n}"
        );
    }
}

/// `knownVersions` refused (`Argument`): out of order, a duplicate, 2,049, a scope-1 form with the field, a `check` under
/// `-V1`, one version changed (still ascending) under the original `check`; at the import (the rows) and, for the lists,
/// at the export; 2,048 ascending accepted at both (the control).
#[test]
fn known_versions_refusals() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    for (n, want) in [
        ("known/out-of-order", "Argument"),
        ("known/duplicate", "Argument"),
        ("known/2049", "Argument"),
        ("known/scope-1-with-field", "Argument"),
        ("check/v1", "Argument"),
        ("known/changed-version", "Argument"),
        ("known/2048", "accept"),
        ("known/ascending", "accept"),
    ] {
        assert_eq!(code(import(&w, &row_bytes(n), ua())), want, "{n} import");
    }
    let ex = |version: Option<u64>, k: &[u64]| code(H::S(&s).confirmed(1, version, &[], Some(k)));
    assert_eq!(ex(None, &[1, 3, 2]), "Argument");
    assert_eq!(ex(None, &[1, 2, 2]), "Argument");
    let many: Vec<u64> = (1..=2049).collect();
    assert_eq!(ex(None, &many), "Argument");
    assert_eq!(ex(Some(258), &[258]), "Argument", "scope 1 with the field");
    assert_eq!(
        code(H::S(&s).confirmed(1, None, &[], None)),
        "Argument",
        "scope 0 without it"
    );
    assert_eq!(ex(None, &many[..2048]), "accept");
}

/// The import returns `knownVersions` beside the entries, byte for byte, for a shared and a full key; none for a
/// per-version key.
#[test]
fn import_returns_the_known_versions() {
    let w = wallet("pq_kat");
    for n in ["shared/entries", "full/entries", "version/258"] {
        let r = row("viewKeys", n);
        let b = bytes(&r["bytes"]);
        let i = import(&w, &b, ua()).unwrap();
        assert_eq!(i.known_versions, known(&r), "{n}");
        assert_eq!(i.known_versions, fields(&b).known, "{n}");
    }
}

/// A scope-1 export carries no `knownVersions`: its terms none, its bytes end with its entries; the field handed to it is
/// `Argument`.
#[test]
fn scope_1_export_carries_no_known_versions() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let r = row("viewKeys", "version/258");
    let d = deds(&r["dedications"]);
    let (t, b) = H::S(&s).confirmed(1, Some(258), &d, None).unwrap();
    assert_eq!(t.known_versions, None);
    assert_eq!(b.len(), HEAD + 104 + 2 + 60 * d.len() + 32);
    assert_eq!(fields(&b).known, None);
    assert_eq!(
        code(H::S(&s).confirmed(1, Some(258), &d, Some(&[]))),
        "Argument"
    );
}

/// C-1: the import returns a per-version handle's scope, version and carried entries byte for byte, so the SDK decides
/// (an export with T → 2 and one with no entry).
#[test]
fn per_version_import_returns_scope_version_and_entries() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let recs: Vec<_> = [1, 2]
        .map(|v| PqzPoolKemRecord {
            version: v,
            kem_pk_hash: w.payment_kem_key(ua(), 2, v).unwrap().kem_pk_hash(),
        })
        .to_vec();
    let t = Dedication {
        chain_uid: CHAIN,
        token: [0x11; 20],
        version: 2,
    };
    for (v, d) in [(2, vec![t]), (1, vec![])] {
        let (_, b) = H::S(&s).confirmed(1, Some(v), &d, None).unwrap();
        let i = w
            .pqz_pool_view_import(&b, ua(), CHAIN, &agreed(&recs))
            .unwrap();
        assert_eq!((i.tier, i.scope, i.version), (1, 1, Some(v)));
        assert_eq!(i.dedications, d);
        assert_eq!(incoming_of(i).version(), Some(v));
    }
}

/// The imported handle's payment KEM key is its own seed's (Task 4's review carry): this wallet's own family-2 key of
/// `(ua, 2, v)` built first, another seed's view key for the same UA and versions imported into this wallet gives that
/// seed's key, never this wallet's; this wallet's own key is unchanged after the import.
#[test]
fn imported_kem_key_is_its_own_seeds() {
    let w = wallet("pq_kat");
    let other = wallet("bip39_test");
    let own: Vec<_> = [1, 7]
        .map(|v| w.payment_kem_key(ua(), 2, v).unwrap().kem_pk_hash())
        .to_vec();
    let theirs: Vec<_> = [1, 7]
        .map(|v| other.payment_kem_key(ua(), 2, v).unwrap().kem_pk_hash())
        .to_vec();
    assert_ne!(own, theirs);
    let recs = [1, 7].map(|v| PqzPoolKemRecord {
        version: v,
        kem_pk_hash: theirs[usize::from(v == 7)],
    });
    let o = other.pqz_pool_spend(ua()).unwrap();
    // this wallet's own tiers built first too
    let mine = w.pqz_pool_spend(ua()).unwrap();
    assert_eq!(mine.payment_kem_key(1).unwrap().kem_pk_hash(), own[0]);
    let k = [1u64, 7];
    let (_, shared) = H::S(&o).confirmed(1, None, &[], Some(&k)).unwrap();
    let (_, full) = H::S(&o).confirmed(2, None, &[], Some(&k)).unwrap();
    let (_, one) = H::S(&o).confirmed(1, Some(7), &[], None).unwrap();
    let si = incoming_of(
        w.pqz_pool_view_import(&shared, ua(), CHAIN, &agreed(&recs))
            .unwrap(),
    );
    let fi = full_of(
        w.pqz_pool_view_import(&full, ua(), CHAIN, &agreed(&recs))
            .unwrap(),
    );
    let vi = incoming_of(
        w.pqz_pool_view_import(&one, ua(), CHAIN, &agreed(&recs))
            .unwrap(),
    );
    for (i, v) in [1, 7].into_iter().enumerate() {
        assert_eq!(
            si.payment_kem_key(v).unwrap().kem_pk_hash(),
            theirs[i],
            "shared v{v}"
        );
        assert_eq!(
            fi.payment_kem_key(v).unwrap().kem_pk_hash(),
            theirs[i],
            "full v{v}"
        );
        assert_eq!(
            w.payment_kem_key(ua(), 2, v).unwrap().kem_pk_hash(),
            own[i],
            "own v{v}"
        );
        assert_eq!(
            mine.payment_kem_key(v).unwrap().kem_pk_hash(),
            own[i],
            "own tier v{v}"
        );
    }
    assert_eq!(vi.payment_kem_key(7).unwrap().kem_pk_hash(), theirs[1]);
}

/// Controller call 8 (open point 2, reading (a)): a build whose set has no pool (`n2816-kmax65536`) exports and imports
/// nothing (`PqzSetMismatch`); a pool set's build exports and imports (the control, the same calls).
#[test]
fn no_pool_build_exports_nothing() {
    let w = wallet("pq_kat");
    let s = w.pqz_pool_spend(ua()).unwrap();
    let k = [1u64];
    let ask = ViewKeyAsk {
        tier: 2,
        version: None,
        dedications: &[],
        known_versions: Some(&k),
        confirmed: None,
    };
    let b = row_bytes("genuine/full");
    let nopool = scaas_ua::build::PQZ_SETS[3];
    let want = if nopool { "PqzSetMismatch" } else { "accept" };
    assert_eq!(code(s.view_key_export(&ask)), want);
    assert_eq!(code(import(&w, &b, ua())), want);
}

/// `lock()` revokes an imported handle (it lives in the importing wallet's arena): its address, payment KEM key and
/// export each `KeyRevoked` after the lock; before it, each answers (the controls).
#[test]
fn lock_revokes_imported_handle() {
    let w = wallet("pq_kat");
    let f = full_of(import(&w, &row_bytes("genuine/full"), ua()).unwrap());
    let i = incoming_of(import(&w, &row_bytes("genuine/shared"), ua()).unwrap());
    let set = PoolSet::ALL[0];
    let ask = ViewKeyAsk {
        tier: 1,
        version: Some(1),
        dedications: &[],
        known_versions: None,
        confirmed: None,
    };
    let calls = |name: &str, want: Option<&str>| {
        let got = [
            ("full address", code(f.address(set, PoolMatrix::Mds, 0, 0))),
            ("full payment_kem_key", code(f.payment_kem_key(1))),
            ("full export", code(f.view_key_export(&ask))),
            (
                "incoming address",
                code(i.address(set, PoolMatrix::Mds, 0, 0)),
            ),
            ("incoming payment_kem_key", code(i.payment_kem_key(1))),
            ("incoming export", code(i.view_key_export(&ask))),
        ];
        for (call, c) in got {
            assert_eq!(c, want.unwrap_or("accept"), "{name}: {call}");
        }
    };
    calls("before lock", None);
    w.lock();
    calls("after lock", Some("KeyRevoked"));
}

/// The FIPS 203 §7.3 check runs on an imported key of another seed (review fix round 1): this wallet's own key of
/// `(ua, 2, v)` tested first, the first `payment_kem_key(v)` of each imported handle tests once more, a second call does
/// not.
#[cfg(feature = "vectors")]
#[test]
fn imported_kem_key_self_tested() {
    let w = wallet("pq_kat");
    let other = wallet("bip39_test");
    let theirs = |v| other.payment_kem_key(ua(), 2, v).unwrap().kem_pk_hash();
    let recs = [1, 7].map(|v| PqzPoolKemRecord {
        version: v,
        kem_pk_hash: theirs(v),
    });
    for v in [1, 7] {
        w.payment_kem_key(ua(), 2, v).unwrap();
    }
    let o = other.pqz_pool_spend(ua()).unwrap();
    let k = [1u64, 7];
    let (_, shared) = H::S(&o).confirmed(1, None, &[], Some(&k)).unwrap();
    let (_, one) = H::S(&o).confirmed(1, Some(7), &[], None).unwrap();
    let si = incoming_of(
        w.pqz_pool_view_import(&shared, ua(), CHAIN, &agreed(&recs))
            .unwrap(),
    );
    let vi = incoming_of(
        w.pqz_pool_view_import(&one, ua(), CHAIN, &agreed(&recs))
            .unwrap(),
    );
    for (name, h, v) in [("shared", &si, 1), ("shared", &si, 7), ("version", &vi, 7)] {
        let before = w.vectors_kem_self_tests().unwrap();
        assert_eq!(h.payment_kem_key(v).unwrap().kem_pk_hash(), theirs(v));
        assert_eq!(
            w.vectors_kem_self_tests().unwrap(),
            before + 1,
            "{name} v{v}: no self-test"
        );
        h.payment_kem_key(v).unwrap();
        assert_eq!(
            w.vectors_kem_self_tests().unwrap(),
            before + 1,
            "{name} v{v}: tested twice"
        );
    }
}

/// Codex P4-6 (PQP-0126): a handle imported for one chain serves that chain's pools: a request issued, a delivery opened, a memo
/// opened, a payout's seed and an SDK record of a pool's scope for another chain's token are `Argument` before any key use, on
/// both incoming scopes and the full key; the same bytes imported for the other chain serve it (the control), and a handle of
/// the seed serves both.
#[cfg(feature = "vectors")]
#[test]
fn an_imported_handle_keeps_its_chain() {
    use pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_derivations, vectors_pqz_pool_kem_uses, MemoId, PqzPoolDeliveryAt,
        PqzPoolIssueRead, PqzPoolNote, PqzPoolPayoutKeys, PqzPoolRecordScope, PqzPoolRequest,
        PqzPoolRequestOrigin, PqzPoolToken, POOL_NO_DEPOSIT,
    };
    use scaas_ua::wallet::Error;
    let Some(set) = PoolSet::from_name(pqz_ffi::stmt::SET) else {
        return;
    };
    const OTHER: [u8; 32] = [8; 32];
    let own = wallet("pq_kat");
    let h = own.pqz_pool_spend(ua()).unwrap();
    let hash = h.payment_kem_key(1).unwrap().kem_pk_hash();
    let records = [PqzPoolKemRecord {
        version: 1,
        kem_pk_hash: hash,
    }];
    let token = |chain_uid| PqzPoolToken {
        chain_uid,
        token: [0x11; 20],
        set,
        matrix: PoolMatrix::Mds,
        pool_psid: PQZH_POOL_ID_MDS,
    };
    let read = PqzPoolIssueRead {
        kem_pk_hash: hash,
        record: None,
        reads_agreed: true,
    };
    let id = MemoId::Deposit([1; 16]);
    // a delivery and its creator memo on each chain, made by the seed's own handle
    let sealed = |chain| {
        let t = token(chain);
        let f = h.issue_request(&t, 1, 1, &read, None).unwrap();
        let r = PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap();
        let n = PqzPoolNote {
            v: 5,
            beta: false,
            rho: [3; 8],
            deposit_no: POOL_NO_DEPOSIT,
            seed_leg: [0; 32],
        };
        let d = h.vectors_seal_os(&r, &t, &n, &[2; 8], &id).unwrap();
        let at = PqzPoolDeliveryAt {
            chain_uid: chain,
            token: t.token,
            deposit_no: 4,
            kem_version: 1,
            kem_ct: d.kem_ct,
            sealed_note: d.sealed_note,
            commitment: Some([2; 8]),
            leaf: None,
        };
        (at, d.creator_memo)
    };
    let (here, there) = (sealed(CHAIN), sealed(OTHER));
    let export = |tier, version: Option<u64>| {
        let ask = |confirmed| ViewKeyAsk {
            tier,
            version,
            dedications: &[],
            known_versions: version.is_none().then_some(&[1][..]),
            confirmed,
        };
        let terms = h.view_key_export(&ask(None)).unwrap().terms;
        h.view_key_export(&ask(Some(&terms)))
            .unwrap()
            .bytes
            .unwrap()
    };
    let pk = pqz_ffi::pqzl::keygen(&[2; 32]).unwrap().pk.to_vec();
    let payout = PqzPoolPayoutKeys::read(&serde_json::json!({"recipient": hx(&[1; 32]),
        "keyVersion": hx(&[0; 8]), "pqzKey": hx(&pk)}))
    .unwrap();
    let viewer = wallet("bip39_test");
    let uses = || (vectors_pqz_pool_derivations(), vectors_pqz_pool_kem_uses());
    let pool = |chain_uid| PqzPoolRecordScope::Pool {
        chain_uid,
        token: [0x11; 20],
    };
    let seal = |v: &PqzPoolViewHandle, scope: &PqzPoolRecordScope| match v {
        PqzPoolViewHandle::Incoming(v) => v.pool_record_seal(2, scope, b"a record"),
        PqzPoolViewHandle::Full(v) => v.pool_record_seal(2, scope, b"a record"),
    };
    let open = |v: &PqzPoolViewHandle, scope: &PqzPoolRecordScope, s: &str| match v {
        PqzPoolViewHandle::Incoming(v) => v.pool_record_open(2, scope, s).map(drop),
        PqzPoolViewHandle::Full(v) => v.pool_record_open(2, scope, s).map(drop),
    };
    for (tier, version) in [(1, None), (1, Some(1)), (2, None)] {
        let bytes = export(tier, version);
        let on = |chain| {
            viewer
                .pqz_pool_view_import(&bytes, ua(), chain, &agreed(&records))
                .unwrap()
                .handle
        };
        // a request, an open, and on a full key a memo and a payout's seed, for a pool of `chain`
        let run = |v: &PqzPoolViewHandle, chain, (at, memo): &(PqzPoolDeliveryAt, Vec<u8>)| {
            let t = token(chain);
            match v {
                PqzPoolViewHandle::Incoming(v) => vec![
                    v.issue_request(&t, 1, 2, &read, None).map(drop),
                    v.vectors_open_delivery(at).map(drop),
                ],
                PqzPoolViewHandle::Full(v) => vec![
                    v.issue_request(&t, 1, 2, &read, None).map(drop),
                    v.vectors_open_delivery(at).map(drop),
                    v.vectors_memo_open(&chain, &t.token, &id, memo).map(drop),
                    v.vectors_payout_leg_seed(&t, false, &[1; 8], [4; 16], &payout)
                        .map(drop),
                ],
            }
        };
        let v = on(CHAIN);
        let before = uses();
        for (i, r) in run(&v, OTHER, &there).into_iter().enumerate() {
            assert_eq!(
                r,
                Err(Error::Argument),
                "another chain: call {i} of tier {tier}"
            );
        }
        assert_eq!(uses(), before, "no key used");
        assert!(
            run(&v, CHAIN, &here).iter().all(|r| r.is_ok()),
            "control: its chain"
        );
        let again = run(&on(OTHER), OTHER, &there);
        assert!(again.iter().all(|r| r.is_ok()), "control: a second import");
        // the SDK's records: a pool's of its own chain, the UA's of any import
        let records_of = |v: &PqzPoolViewHandle, scope: PqzPoolRecordScope| {
            open(v, &scope, &seal(v, &scope).unwrap())
        };
        let theirs = seal(&on(OTHER), &pool(OTHER)).unwrap();
        let before = uses();
        assert_eq!(
            (
                seal(&v, &pool(OTHER)).map(drop),
                open(&v, &pool(OTHER), &theirs)
            ),
            (Err(Error::Argument), Err(Error::Argument)),
            "another chain: a record of tier {tier}"
        );
        assert_eq!(uses(), before, "no key used for a record");
        assert_eq!(records_of(&v, pool(CHAIN)), Ok(()), "control: its chain");
        assert_eq!(open(&on(OTHER), &pool(OTHER), &theirs), Ok(()), "control");
        assert_eq!(records_of(&v, PqzPoolRecordScope::Ua), Ok(()), "the UA's");
    }
    for scope in [pool(CHAIN), pool(OTHER)] {
        let r = h.pool_record_seal(2, &scope, b"a record").unwrap();
        assert!(h.pool_record_open(2, &scope, &r).is_ok(), "the seed's own");
    }
    for d in [&here.0, &there.0] {
        assert!(h.vectors_open_delivery(d).is_ok(), "the seed's own handle");
    }
}

/// An export leaves nothing in the store: not its terms, its bytes or a refusal, from the spend handle or an own view handle.
#[cfg(feature = "vectors")]
#[test]
fn an_export_keeps_no_slot() {
    let w = wallet("pq_kat");
    let h = w.pqz_pool_spend(ua()).unwrap();
    let shared = row_bytes("genuine/shared");
    let ivk_seed = &shared[34..66];
    let used = || w.vectors_arena_used().unwrap();
    let before = used();
    for (tier, version) in [(2, None), (1, None), (1, Some(7))] {
        let k = [1u64, 7];
        let known = version.is_none().then_some(&k[..]);
        let (terms, _) = H::S(&h).confirmed(tier, version, &[], known).unwrap();
        let other = PqzPoolViewTerms {
            check: [0; 32],
            ..terms
        };
        let ask = ViewKeyAsk {
            tier,
            version,
            dedications: &[],
            known_versions: known,
            confirmed: Some(&other),
        };
        assert_eq!(code(h.view_key_export(&ask)), "PolicyRefused");
        assert_eq!(used(), before, "tier {tier}, version {version:?}");
    }
    assert!(!w.vectors_arena_holds(ivk_seed).unwrap());
    // the control: the view handle of the same form is a slot, until `lock()` whether or not it is dropped, and exports no more
    let v = h.incoming_view(None).unwrap();
    assert!(used() > before && w.vectors_arena_holds(ivk_seed).unwrap());
    let held = used();
    H::I(&v).confirmed(1, Some(7), &[], None).unwrap();
    assert_eq!(used(), held, "a view handle's export");
    drop(v);
    assert!(
        w.vectors_arena_holds(ivk_seed).unwrap(),
        "its seed is there"
    );
}

/// An imported view key stands in the arena for its handle's life alone, with the payment KEM keys made from it; a second import
/// of the same bytes, and this wallet's own keys, are not the first one's to wipe.
#[cfg(feature = "vectors")]
#[test]
fn a_dropped_import_is_wiped() {
    for (name, kem_at, version) in [
        ("genuine/full", HEAD, 1),
        ("genuine/shared", HEAD, 1),
        ("genuine/version", HEAD + 8, 258),
    ] {
        let from = wallet("pq_kat");
        let b = row_bytes(name);
        let kem_len = if version == 258 { 96 } else { 32 };
        // every secret field: the seed, each element, the KEM part
        let mut parts: Vec<Vec<u8>> = b[34..HEAD].chunks(32).map(<[u8]>::to_vec).collect();
        parts.push(b[kem_at..kem_at + kem_len].to_vec());
        // the seed of the KEM key it gives: a one-version key's own is the KEM part
        let spend = from.pqz_pool_spend(ua()).unwrap();
        let (_, one) = H::S(&spend).confirmed(1, Some(version), &[], None).unwrap();
        parts.push(one[HEAD + 8..HEAD + 104].to_vec());

        // the importing wallet is another: nothing of the key is its own
        let w = wallet("bip39_test");
        let open = || match import(&w, &b, ua()).unwrap().handle {
            PqzPoolViewHandle::Full(h) => (Some(h), None),
            PqzPoolViewHandle::Incoming(h) => (None, Some(h)),
        };
        let kem = |(f, i): &(Option<PqzPoolFull>, Option<PqzPoolIncoming>)| match (f, i) {
            (Some(h), _) => h.payment_kem_key(version).unwrap(),
            (_, Some(h)) => h.payment_kem_key(version).unwrap(),
            _ => unreachable!(),
        };
        let held = || {
            let held = |p: &Vec<u8>| w.vectors_arena_holds(p).unwrap();
            parts.iter().map(held).collect::<Vec<_>>()
        };
        let (all, none) = (vec![true; parts.len()], vec![false; parts.len()]);
        assert_eq!(held(), none, "{name}: before");
        let (first, second) = (open(), open());
        let keys = (kem(&first), kem(&second));
        assert_eq!(held(), all, "{name}: the control");
        drop(first);
        assert_eq!(held(), all, "{name}: the second import's own copy");
        // a KEM key made from it answers nothing after it, never a use of the zero bytes; the second import's is as it was
        let (ct, eph) = ([0u8; 1568], [9u8; 32]);
        let of = |k: &PaymentKemKey| (k.vectors_seed(), k.vectors_decaps(&ct, &eph));
        let (seed, ss) = of(&keys.0);
        assert_eq!(
            (code(seed), code(ss)),
            ("KeyRevoked".into(), "KeyRevoked".into()),
            "{name}: the KEM key of a dropped import"
        );
        let (seed, ss) = of(&keys.1);
        assert_eq!(seed.unwrap()[..], parts[parts.len() - 1][..]);
        assert!(ss.is_ok());
        assert_eq!(keys.0.kem_pk_hash(), keys.1.kem_pk_hash(), "public");
        drop(second);
        assert_eq!(held(), none, "{name}: dropped");
        // after `lock()` a drop finds nothing to wipe
        let third = open();
        w.lock();
        drop(third);
    }
}
