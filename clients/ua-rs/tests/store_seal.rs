// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What both pool families seal for the caller's store and the tag a payment is known again by (`wallet/store_seal.rs`): the
//! PQZ handle's index, names and tag, and the two families apart over one seed. The Zether handle's own cases are
//! `zether_pool_delivery.rs`'s and `facade_zether.rs`'s. UNAUDITED.
use scaas_ua::facade::pqz_pool::{PqzPoolRecordScope, POOL_INDEX_RECORD, POOL_RECORD_MAX};
use scaas_ua::wallet::{Error, Wallet};

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const UA: [u8; 32] = [0xA1; 32];
const CHAIN: [u8; 32] = [7; 32];
const TOKEN: [u8; 20] = [9; 20];
const POOL: PqzPoolRecordScope = PqzPoolRecordScope::Pool {
    chain_uid: CHAIN,
    token: TOKEN,
};

fn wallet() -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(WORDS, "").unwrap()
}

/// `s` with the first byte of its ciphertext another.
fn changed(s: &str) -> String {
    let at = s.find("\"ct\":\"").unwrap() + 6;
    let mut b = s.to_owned().into_bytes();
    b[at] = if b[at] == b'A' { b'B' } else { b'A' };
    String::from_utf8(b).unwrap()
}

#[test]
fn pqz_store_index_is_its_own_form() {
    let w = wallet();
    let h = w.pqz_pool_spend(UA).unwrap();
    // longer than a record may be, opened by a restore of the same words
    let plain = vec![b'x'; POOL_RECORD_MAX + 1];
    let sealed = h.pool_index_seal(&POOL, &plain).unwrap();
    let restored = wallet();
    let again = restored.pqz_pool_spend(UA).unwrap();
    assert_eq!(*again.pool_index_open(&POOL, &sealed).unwrap(), plain);
    let stranger = Wallet::generate().unwrap().0;
    let theirs = stranger.pqz_pool_spend(UA).unwrap();
    let other_ua = w.pqz_pool_spend([0xA2; 32]).unwrap();
    let other_token = PqzPoolRecordScope::Pool {
        chain_uid: CHAIN,
        token: [8; 20],
    };
    let other_chain = PqzPoolRecordScope::Pool {
        chain_uid: [8; 32],
        token: TOKEN,
    };
    for (what, r) in [
        ("another wallet", theirs.pool_index_open(&POOL, &sealed)),
        ("another UA", other_ua.pool_index_open(&POOL, &sealed)),
        ("another token", h.pool_index_open(&other_token, &sealed)),
        ("another chain", h.pool_index_open(&other_chain, &sealed)),
        (
            "the UA's scope",
            h.pool_index_open(&PqzPoolRecordScope::Ua, &sealed),
        ),
        ("one byte", h.pool_index_open(&POOL, &changed(&sealed))),
        ("no form", h.pool_index_open(&POOL, "{}")),
    ] {
        assert_eq!(r.unwrap_err(), Error::Argument, "{what}");
    }
    let long = vec![0; (11 << 20) + 1];
    assert_eq!(
        h.pool_index_seal(&POOL, &long).unwrap_err(),
        Error::Argument
    );
}

/// An index is no record and a record no index, of every type and on every tier.
#[test]
fn pqz_index_and_record_never_cross() {
    let w = wallet();
    let h = w.pqz_pool_spend(UA).unwrap();
    let index = h.pool_index_seal(&POOL, b"index").unwrap();
    for t in 0..=255u8 {
        assert!(h.pool_record_open(t, &POOL, &index).is_err(), "type {t}");
        let r = h.pool_record_seal(t, &POOL, b"record");
        assert_eq!(r.is_ok(), t != POOL_INDEX_RECORD, "type {t}");
        if let Ok(r) = r {
            assert!(h.pool_record_open(t, &POOL, &r).is_ok(), "control, {t}");
            assert!(h.pool_index_open(&POOL, &r).is_err(), "type {t}");
        }
    }
    let full = h.full_view().unwrap();
    assert!(full
        .pool_record_seal(POOL_INDEX_RECORD, &POOL, b"index")
        .is_err());
}

#[test]
fn pqz_store_names_are_the_seeds() {
    let w = wallet();
    let h = w.pqz_pool_spend(UA).unwrap();
    let name = h.pool_store_name(&POOL, b"index").unwrap();
    let restored = wallet();
    let again = restored.pqz_pool_spend(UA).unwrap();
    assert_eq!(again.pool_store_name(&POOL, b"index").unwrap(), name);
    let stranger = Wallet::generate().unwrap().0;
    let theirs = stranger.pqz_pool_spend(UA).unwrap();
    let other_ua = w.pqz_pool_spend([0xA2; 32]).unwrap();
    for other in [
        theirs.pool_store_name(&POOL, b"index"),
        other_ua.pool_store_name(&POOL, b"index"),
        h.pool_store_name(&PqzPoolRecordScope::Ua, b"index"),
        h.pool_store_name(&POOL, b"head"),
    ] {
        assert_ne!(other.unwrap(), name);
    }
    w.lock();
    assert!(h.pool_store_name(&POOL, b"index").is_err(), "locked");
}

/// A payment's tag is known again by its own key and data alone, is another each time, and dies with the wallet's lock.
#[test]
fn pqz_payment_tag_known_to_its_key_alone() {
    let w = wallet();
    let (k, other) = (w.pqz_key(0, 0).unwrap(), w.pqz_key(1, 0).unwrap());
    let (a, b) = (k.payment_tag(b"p").unwrap(), k.payment_tag(b"p").unwrap());
    // no tie: neither the prefix nor the rest of one is the other's
    assert_ne!(a[..16], b[..16]);
    assert_ne!(a[16..], b[16..]);
    for t in [&a, &b] {
        assert!(k.is_payment_tag(t, b"p").unwrap());
        assert!(!k.is_payment_tag(t, b"q").unwrap());
        assert!(!other.is_payment_tag(t, b"p").unwrap());
        for i in [0, 15, 16, 47] {
            let mut t = *t;
            t[i] ^= 1;
            assert!(!k.is_payment_tag(&t, b"p").unwrap(), "byte {i}");
        }
        for n in [0, 15, 16, 47] {
            assert!(!k.is_payment_tag(&t[..n], b"p").unwrap(), "{n} bytes");
        }
        assert!(!k.is_payment_tag(&[&t[..], &[0]].concat(), b"p").unwrap());
    }
    w.lock();
    assert!(k.is_payment_tag(&a, b"p").is_err());
}

/// Two families over one seed, one UA and one pool: neither opens the other's index or knows its tag, and their names differ.
#[test]
fn families_apart_over_one_seed() {
    let w = wallet();
    let p = w.pqz_pool_spend(UA).unwrap();
    let z = w.zether_pool_spend(UA, CHAIN, TOKEN).unwrap();
    assert_ne!(
        p.pool_store_name(&POOL, b"index").unwrap(),
        z.store_name(b"index").unwrap()
    );
    let (ps, zs) = (
        p.pool_index_seal(&POOL, b"v").unwrap(),
        z.seal_index(false, b"v").unwrap(),
    );
    assert!(p.pool_index_open(&POOL, &zs).is_err());
    assert!(z.open_index(false, &ps).is_err());
    assert!(p.pool_index_open(&POOL, &ps).is_ok(), "control");
    assert!(z.open_index(false, &zs).is_ok(), "control");
    let (pk, zk) = (w.pqz_key(0, 0).unwrap(), w.zether_key(60, 0, 7).unwrap());
    let (pt, zt) = (pk.payment_tag(b"p").unwrap(), zk.payment_tag(b"p").unwrap());
    assert!(!pk.is_payment_tag(&zt, b"p").unwrap());
    assert!(!zk.is_payment_tag(&pt, b"p").unwrap());
}

/// The labels alone keep the families apart: over one secret, each is another key, name and tag.
#[test]
fn labels_alone_keep_the_families_apart() {
    const NAMES: [&str; 2] = ["SCAAS-ZAP-STORE-NAME-V1", "SCAAS-PQZ-POOL-STORE-NAME-V1"];
    const TAGS: [&str; 2] = ["scaas/zether/v1/payment-tag", "scaas/pqz/v1/payment-tag"];
    let src = |p: &str| {
        std::fs::read_to_string(format!("{}/src/{p}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    };
    let (zn, pn) = (src("wallet/pool/kept.rs"), src("facade/pqz_pool/read.rs"));
    let (zt, pt) = (src("facade/zether.rs"), src("facade/pqz.rs"));
    for (labels, files) in [(NAMES, [zn, pn]), (TAGS, [zt, pt])] {
        for (label, file) in labels.iter().zip(files) {
            assert!(file.contains(&format!("b\"{label}\"")), "{label}");
        }
        assert!(!labels[0].starts_with(labels[1]) && !labels[1].starts_with(labels[0]));
    }
    assert!(src("facade/pqz_pool/read.rs").contains("b\"pqz-pool-record\""));
}
