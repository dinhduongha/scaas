// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 7 (ua-rs spec PQP-0115's published request; ZAP-0054's payer rule; controller calls 79, 93, 94,
//! 102, 105 and 106 of the overview): `PqzPoolRequest::published` over the registry's storage words and pointer code.
//! The check is `wallet::published`, one for both families (controller call 6; the Zether pool's
//! `tests/zether_pool_published.rs` runs it with family 1), here with family 2. Rows:
//! `ua/payment_request_state_family2.json` (forge `PaymentRequestState.t.sol`, `test_paymentRequestStateFamily2`: real
//! registrations and records, the forged rows by `vm.store` / `vm.etch`); the edits below are what a node serving forged
//! words gives, each beside the unchanged row as its control. The piece counter needs feature `vectors`. UNAUDITED.
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use scaas_ua::facade::pqz_pool::{
    PqzPoolPublishedStep, PqzPoolRequest, PqzPoolToken, PublishedCarry,
};
use scaas_ua::keccak256;
use serde_json::Value;

type Word = [u8; 32];
type Code = Vec<([u8; 20], Vec<u8>)>;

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
fn code<T>(r: &scaas_ua::wallet::Result<T>) -> String {
    match r {
        Ok(_) => "built".into(),
        Err(e) => e.code().into(),
    }
}

struct Rows {
    token: PqzPoolToken,
    rows: Vec<Value>,
}

fn state() -> Rows {
    let d = load("ua/payment_request_state_family2.json");
    Rows {
        token: PqzPoolToken {
            chain_uid: arr(&d["chainUid"]),
            token: arr(&d["token"]),
            set: PoolSet::from_name(pqz_ffi::stmt::SET).unwrap_or(PoolSet::N2304Kmax4096),
            matrix: PoolMatrix::Mds,
            pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
        },
        rows: d["rows"].as_array().unwrap().clone(),
    }
}

impl Rows {
    fn row(&self, name: &str) -> &Value {
        self.rows.iter().find(|r| r["name"] == name).unwrap()
    }
    fn check(
        &self,
        r: &Value,
        w: &[(Word, Word)],
        c: &Code,
    ) -> scaas_ua::wallet::Result<PqzPoolRequest> {
        PqzPoolRequest::published(
            w,
            c,
            &self.token,
            &arr(&r["payee"]),
            r["seq"].as_u64().unwrap() as u32,
            r["agreed"].as_bool().unwrap(),
        )
    }
    /// The row as served.
    fn run(&self, name: &str) -> scaas_ua::wallet::Result<PqzPoolRequest> {
        let r = self.row(name);
        self.check(r, &words(r), &ptrs(r))
    }
}

fn words(r: &Value) -> Vec<(Word, Word)> {
    r["words"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (arr(&w[0]), arr(&w[1])))
        .collect()
}
fn ptrs(r: &Value) -> Code {
    r["code"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (arr(&c[0]), bytes(&c[1])))
        .collect()
}

/// `aK` as the request form's eight `u64` words.
fn words8(a: &[u8]) -> [u64; 8] {
    core::array::from_fn(|i| u64::from_be_bytes(a[8 * i..8 * i + 8].try_into().unwrap()))
}

/// The genuine `aK` of the generator's input (`pqz-pool/n2048-kmax1024/requests.json`'s published rows).
fn ak(name: &str) -> [u64; 8] {
    let q = load("pqz-pool/n2048-kmax1024/requests.json");
    let r = q["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap();
    words8(&bytes(&r["fields"]["aK"]))
}

#[cfg(feature = "vectors")]
/// The slot of `payKem[payee][2][1]`'s pointer list (UAStoreLayout: slot 27): its length word.
fn kem_list(payee: &Word) -> Word {
    let at = |n: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&n.to_be_bytes());
        w
    };
    let map = |k: &Word, s: &Word| keccak256(&[&k[..], &s[..]].concat());
    map(&at(1), &map(&at(2), &map(payee, &at(27))))
}

#[cfg(feature = "vectors")]
/// `w + n` (an array element's slot; no carry past the low 8 bytes in these rows).
fn plus(w: &Word, n: u64) -> Word {
    let mut out = *w;
    let low = u64::from_be_bytes(out[24..].try_into().unwrap());
    out[24..].copy_from_slice(&low.checked_add(n).unwrap().to_be_bytes());
    out
}

/// Every row with its outcome, and the built form of one row per single-signature kind class (a kind that stores no
/// key, one that stores its key's prefix, `bls12381-multi`): the version, `k` and the record's `aK`.
#[test]
fn published_request_verified() {
    let s = state();
    assert_eq!(s.rows.len(), 25);
    for r in &s.rows {
        let name = r["name"].as_str().unwrap();
        assert_eq!(r["family"], 2, "{name}");
        let got = s.check(r, &words(r), &ptrs(r));
        assert_eq!(code(&got), r["outcome"].as_str().unwrap(), "{name}");
    }
    for name in ["secp256k1/honest", "musig2/full-key-data", "bls12381-multi"] {
        let q = s.run(name).unwrap();
        assert_eq!(
            (q.kem_version(), q.k(), q.a_k()),
            (1, 1, ak("published/genuine")),
            "{name}"
        );
        assert!(
            q.bundle().is_none(),
            "{name}: a published request is note-only"
        );
    }
}

/// The payment KEM record's pointer list is counted before any piece is read (controller call 106, fix round 2
/// R2-5): a single-key kind at one piece read, two refused; an `msig` at its two-level maximum (67, every pointer word
/// naming the record's one piece) read, all 67 pieces, then refused by its signature; 68 refused. Each refusal
/// `AnonRequestUnverified` with the piece counter at 0.
#[cfg(feature = "vectors")]
#[test]
fn kem_record_piece_count_at_its_bound_read_one_over_refused() {
    use scaas_ua::facade::pqz_pool::{
        published_kem_pieces_max, vectors_pqz_pool_published_pieces as pieces,
    };
    assert_eq!(published_kem_pieces_max(0x0108), 1);
    assert_eq!(published_kem_pieces_max(0x0110), 1);
    assert_eq!(published_kem_pieces_max(0x0121), 1);
    assert_eq!(published_kem_pieces_max(0x0120), 67);
    let s = state();
    // serves the list of `name`'s KEM record with `n` pointer words, each the genuine first one
    let served = |name: &str, n: u64| {
        let r = s.row(name);
        let list = kem_list(&arr(&r["payee"]));
        let base = keccak256(&list);
        let mut w = words(r);
        let first = w.iter().find(|(k, _)| *k == base).unwrap().1;
        assert_eq!(
            w.iter().find(|(k, _)| *k == list).unwrap().1[31],
            1,
            "{name}: one piece"
        );
        w.retain(|(k, _)| *k != list);
        let mut len = [0u8; 32];
        len[24..].copy_from_slice(&n.to_be_bytes());
        w.push((list, len));
        for i in 1..n {
            w.push((plus(&base, i), first));
        }
        let before = pieces();
        let got = code(&s.check(r, &w, &ptrs(r)));
        (got, pieces() - before)
    };
    for (name, n, want) in [
        ("secp256k1/honest", 1, ("built", 1)),
        ("secp256k1/honest", 2, ("AnonRequestUnverified", 0)),
        ("msig/never-updated/agreed", 1, ("built", 1)),
        (
            "msig/never-updated/agreed",
            67,
            ("AnonRequestUnverified", 67),
        ),
        (
            "msig/never-updated/agreed",
            68,
            ("AnonRequestUnverified", 0),
        ),
    ] {
        let (got, read) = served(name, n);
        assert_eq!((got.as_str(), read), want, "{name} at {n} pieces");
    }
}

/// `k = 2^32 − 1` taken (the generated row; R2-14), beside the zero refusal.
#[test]
fn published_k_max_accepted() {
    let s = state();
    let q = s.run("secp256k1/k-max").unwrap();
    assert_eq!(
        (q.kem_version(), q.k(), q.a_k()),
        (1, u32::MAX, ak("published/k-max"))
    );
    assert_eq!(code(&s.run("secp256k1/k-zero")), "Argument");
}

/// A genuine record at `k = 0` (the registry stores any `k`): refused by the published form (P-10), nothing built.
#[test]
fn published_k_zero_refused() {
    let s = state();
    let r = s.row("secp256k1/k-zero");
    assert_eq!(r["seq"], 1);
    assert_eq!(code(&s.run("secp256k1/k-zero")), "Argument");
    assert_eq!(
        code(&s.run("secp256k1/k-max")),
        "built",
        "the same payee's other request"
    );
}

/// ZAP-0054's request `kemPkHash` (owner 2026-12-13): a two-member group UA with two genuine family-2 records A and B
/// of version 1 (two registries); its request naming key A read with record B: `KemHashMismatch`, nothing built; with
/// A's record built (the control); a request with a zero word built with either record (the stated limit).
#[test]
fn request_naming_key_a_read_with_record_b_refused() {
    let s = state();
    assert_eq!(
        code(&s.run("kemPkHash/A-request/B-record")),
        "KemHashMismatch",
        "the request naming key A read with record B"
    );
    assert_eq!(code(&s.run("kemPkHash/A-request/A-record")), "built");
    assert_eq!(code(&s.run("kemPkHash/zero-request/A-record")), "built");
    assert_eq!(code(&s.run("kemPkHash/zero-request/B-record")), "built");
}

/// The key data is bounded against its kind's form before it is hashed (P-19): the blob's `keyRest` one byte longer, or
/// its length word far past the blob, and a `bls12381-multi` pointer naming 65 limbs (above `MAX_N`), each refused, no
/// panic; the unchanged rows built.
#[test]
fn key_data_over_its_bound_refused_before_hashing() {
    let s = state();
    let r = s.row("secp256k1/honest");
    let (w, c) = (words(r), ptrs(r));
    assert_eq!(code(&s.check(r, &w, &c)), "built");
    let mut head = [0u8; 32];
    head[31] = 0x40;
    let blob = c
        .iter()
        .position(|(_, b)| b.len() > 33 && b[1..33] == head)
        .unwrap();
    assert_eq!(c[blob].1[96], 64, "keyRest: 64 bytes");
    for len in [65u8, 0xff] {
        let mut long = c.clone();
        long[blob].1[96] = len;
        if len == 0xff {
            long[blob].1[65..90].fill(0xff);
        }
        assert_eq!(
            code(&s.check(r, &w, &long)),
            "AnonRequestUnverified",
            "keyRest {len}"
        );
    }
    let r = s.row("bls12381-multi");
    let (w, c) = (words(r), ptrs(r));
    assert_eq!(code(&s.check(r, &w, &c)), "built");
    let payee: Word = arr(&r["payee"]);
    // the key pointer: `ua ‖ compress(d)`, the limb count at byte 194 of the compressed form
    let mut more = c.clone();
    let p = more
        .iter_mut()
        .find(|(_, b)| b.len() > 33 && b[1..33] == payee)
        .unwrap();
    assert_eq!(p.1[1 + 32 + 194..1 + 32 + 196], [0, 3], "three limbs");
    p.1[1 + 32 + 195] = 65;
    assert_eq!(code(&s.check(r, &w, &more)), "AnonRequestUnverified");
}

/// A substituted `aK` (the request record's word changed): only the request's signature refuses it.
#[test]
fn substituted_ak_refused() {
    let s = state();
    assert_eq!(
        code(&s.run("secp256k1/substituted-aK")),
        "AnonRequestUnverified",
        "a substituted aK built"
    );
    assert_eq!(code(&s.run("secp256k1/honest")), "built");
}

/// Another canonical KEM key served as the payee's version 1 with its matching hash word, the request naming no key
/// (`secp256k1/older-request`, word zero): every hash agrees, only the KEM record's signature refuses it.
#[test]
fn substituted_kempk_with_matching_hash_refused() {
    let s = state();
    let r = s.row("secp256k1/older-request");
    let (mut w, mut c) = (words(r), ptrs(r));
    assert_eq!(code(&s.check(r, &w, &c)), "built");
    let other =
        bytes(&load("zether-pool/derivations.json")["paymentKem"][0]["versions"][0]["kemPk"]);
    let kem = c
        .iter_mut()
        .find(|(_, b)| b.len() == 1 + 1_601 + 65 && b[1] == 1)
        .unwrap();
    let genuine = keccak256(&kem.1[1..1 + 1_601]);
    assert_ne!(genuine, keccak256(&other));
    kem.1[1..1 + 1_601].copy_from_slice(&other);
    let hash = w.iter_mut().find(|(_, v)| *v == genuine).unwrap();
    hash.1 = keccak256(&other);
    assert_eq!(
        code(&s.check(r, &w, &c)),
        "AnonRequestUnverified",
        "another KEM key with its hash built"
    );
}

/// Key data of another UA: a node serving its own key as the payee's, every signature by that key over the payee's id
/// (only the key data hashed against the id refuses it), and another UA's key data and KEM record.
#[test]
fn key_data_of_other_ua_refused() {
    let s = state();
    assert_eq!(
        code(&s.run("secp256k1/another-key-signs-for-the-payee")),
        "AnonRequestUnverified",
        "another key's data accepted for the payee"
    );
    assert_eq!(
        code(&s.run("secp256k1/substituted-kemPk-and-key-data-of-another-ua")),
        "AnonRequestUnverified"
    );
    assert_eq!(code(&s.run("secp256k1/honest")), "built");
}

/// An older genuine request (seq 0 beside seq 1): verified (the residue).
#[test]
fn older_genuine_request_verified() {
    let s = state();
    let q = s.run("secp256k1/older-request").unwrap();
    assert_eq!((q.kem_version(), q.k()), (1, 1));
}

/// An `msig`'s version-0-tagged record at its current version 1, read from one node: refused (CTR-UA-0074's reader rule
/// needs the agreement); with it, built.
#[test]
fn msig_v0_record_at_current_v1_one_node_refused() {
    let s = state();
    assert_eq!(
        code(&s.run("msig/version-0-record-at-version-1/one-node")),
        "AnonRequestUnverified"
    );
    assert_eq!(
        code(&s.run("msig/version-0-record-at-version-1/agreed")),
        "built"
    );
}

/// An `msig` never updated: refused without the agreement (controller call 93), verified with it.
#[test]
fn msig_never_updated_refused_without_agreement_verified_with() {
    let s = state();
    assert_eq!(
        code(&s.run("msig/never-updated/one-node")),
        "AnonRequestUnverified",
        "an msig read from one node built"
    );
    assert_eq!(code(&s.run("msig/never-updated/agreed")), "built");
}

/// A genuine version-0 record that landed before an `updateMsig`, read with the agreement: verified.
#[test]
fn msig_v0_before_update_with_agreement_verified() {
    let s = state();
    let q = s.run("msig/version-0-record-at-version-1/agreed").unwrap();
    assert_eq!((q.kem_version(), q.k()), (1, 1));
}

/// MuSig2: verified from the blob's whole key data; the stored key `Q` alone (the blob withheld) refused.
#[test]
fn musig2_verified_from_key_data_refused_with_only_q() {
    let s = state();
    assert_eq!(
        code(&s.run("musig2/full-key-data")),
        "built",
        "musig2 not verified from the whole key data"
    );
    assert_eq!(
        code(&s.run("musig2/stored-key-only")),
        "AnonRequestUnverified",
        "Q alone accepted"
    );
}

/// A quorum needing an ERC-1271 member: refused, with the agreement too (controller call 94).
#[test]
fn erc1271_member_refused() {
    let s = state();
    let r = s.row("msig/erc1271-quorum/agreed");
    assert_eq!(r["agreed"], true);
    assert_eq!(
        code(&s.run("msig/erc1271-quorum/agreed")),
        "AnonRequestUnverified"
    );
}

/// `bls12381-multi`: the key data expanded from the pointer's 48-byte-limb form; verified.
#[test]
fn bls12381_multi_verified() {
    let s = state();
    let q = s.run("bls12381-multi").unwrap();
    assert_eq!((q.kem_version(), q.k()), (1, 1));
}

/// Codex P2-1 (row 8; PQP-0115: an `msig` payee is refused only without agreement): an `msig` with a derived member (a
/// secp256k1 UA) and one with an `msig` member, each read with its members' registrations (and the inner `msig`'s
/// structures and accepted word): built. The derived member's registration served as another UA's (its key data does not
/// hash to its id), and the member's reads left out: refused.
#[test]
fn msig_with_a_derived_or_nested_member_verified() {
    let s = state();
    assert_eq!(
        code(&s.run("msig/derived-member/agreed")),
        "built",
        "a derived member"
    );
    assert_eq!(
        code(&s.run("msig/nested-member/agreed")),
        "built",
        "an msig member"
    );
    assert_eq!(
        code(&s.run("msig/derived-member/substituted-key/agreed")),
        "AnonRequestUnverified",
        "the member's key substituted"
    );
    assert_eq!(
        code(&s.run("msig/derived-member/member-not-read/agreed")),
        "AnonRequestUnverified",
        "the member not read"
    );
}

/// Codex P2-2 (row 9; CTR-UA-0074, `updateMsig` has no cap): an `msig` updated to version 300 whose records carry the tag 5.
/// One call takes fewer pointers than the walk from 300 down to 5 needs (`Argument`); the resumable steps read it, the
/// carry public between them: two steps and three give the one same request, each step's reads within one call's bounds.
/// Each field of a carry changed alone is refused (`Argument` for another state, `AnonRequestUnverified` for a link
/// that does not hold).
#[test]
fn msig_of_300_updates_read_in_steps() {
    let s = state();
    let r = s.row("msig/300-updates-record-at-5/agreed");
    let (w, c, payee) = (words(r), ptrs(r), arr::<32>(&r["payee"]));
    assert_eq!(code(&s.check(r, &w, &c)), "Argument", "one call");
    // an `updateMsig` blob of two slots: STOP, 76 bytes of structure, enabled, version, prev
    let ver =
        |b: &[u8]| (b.len() == 137).then(|| u64::from_be_bytes(b[109..117].try_into().unwrap()));
    let (blobs, base): (Code, Code) = c.iter().cloned().partition(|(_, b)| ver(b).is_some());
    let at = |v: u64| {
        blobs
            .iter()
            .find(|(_, b)| ver(b) == Some(v))
            .unwrap()
            .clone()
    };
    let step = |code: &Code, carry: Option<&PublishedCarry>| {
        PqzPoolRequest::published_step(&w, code, &s.token, &payee, 0, true, carry)
    };
    // the reads of a step: the base, the current blob, `window` blobs from `hi` down, the carry's found ones
    let reads = |hi: u64, window: u64, carry: Option<&PublishedCarry>| {
        let mut code = base.clone();
        code.push(at(300));
        for v in (hi.saturating_sub(window - 1).max(5)..=hi).rev() {
            code.push(at(v));
        }
        for (v, _) in carry.map(|k| k.found.clone()).unwrap_or_default() {
            code.push(at(v));
        }
        code.sort();
        code.dedup();
        assert!(code.len() <= 256, "one call's bound");
        code
    };
    let walk = |window: u64| {
        let (mut carry, mut steps) = (None::<PublishedCarry>, 0);
        loop {
            steps += 1;
            let hi = carry.as_ref().map_or(299, |k| k.next.1);
            match step(&reads(hi, window, carry.as_ref()), carry.as_ref()).unwrap() {
                PqzPoolPublishedStep::Done(q) => return (q, steps),
                PqzPoolPublishedStep::More(k) => carry = Some(k),
            }
        }
    };
    let (two, n2) = walk(250);
    let (three, n3) = walk(100);
    assert_eq!((n2, n3), (2, 3), "the steps taken");
    assert_eq!(two, three, "two steps give what three give");
    assert_eq!((two.kem_version(), two.k()), (1, 1));
    // the carry after the first of three steps, each field changed alone
    let PqzPoolPublishedStep::More(k) = step(&reads(299, 100, None), None).unwrap() else {
        panic!("a first step")
    };
    assert_eq!((k.lowest, k.next.1, k.current.1), (5, 199, 300));
    let rest = |k: &PublishedCarry| reads(k.next.1.min(199), 250, Some(k));
    assert!(
        matches!(step(&rest(&k), Some(&k)), Ok(PqzPoolPublishedStep::Done(_))),
        "control"
    );
    let other = at(150).0;
    for (what, x, want) in [
        (
            "current's pointer",
            PublishedCarry {
                current: (other, 300),
                ..k.clone()
            },
            "Argument",
        ),
        (
            "current's version",
            PublishedCarry {
                current: (k.current.0, 299),
                ..k.clone()
            },
            "Argument",
        ),
        (
            "lowest",
            PublishedCarry {
                lowest: 4,
                ..k.clone()
            },
            "Argument",
        ),
        (
            "next's pointer",
            PublishedCarry {
                next: (other, 199),
                ..k.clone()
            },
            "AnonRequestUnverified",
        ),
        (
            "next's version",
            PublishedCarry {
                next: (k.next.0, 198),
                ..k.clone()
            },
            "AnonRequestUnverified",
        ),
        (
            "a found version on another blob",
            PublishedCarry {
                found: vec![(7, at(8).0)],
                ..k.clone()
            },
            "AnonRequestUnverified",
        ),
    ] {
        let mut code = rest(&x);
        code.extend([at(8), at(199)]);
        code.sort();
        code.dedup();
        let got = step(&code, Some(&x)).map(|_| ());
        assert_eq!(code_of(&got), want, "{what}");
    }
}

fn code_of(r: &scaas_ua::wallet::Result<()>) -> String {
    match r {
        Ok(()) => "built or more".into(),
        Err(e) => e.code().into(),
    }
}
