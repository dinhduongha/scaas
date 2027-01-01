// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The key an operator holds for an `msig`'s record with the opening (`pqz3k/handle/held.rs`; MOK-0001, MOK-0003, MOK-0014): the
//! draw, what lock, backup and link keep, the one use of a seed, the record that admits it. UNAUDITED.
use super::*;
use scaas_ua::pqz3k::{GroupRecord, GroupWrite, HeldOpeningKey};
use scaas_ua::wallet::{
    ContainerExpect, ExpectedSender, LinkSession, Manifest, PqzHeldEntry, PqzHeldOpening,
    Recipient, UaKey, PURPOSE_BACKUP, PURPOSE_LINK,
};

pub(super) const GROUP: [u8; 32] = [0x6d; 32];
const CU: [u8; 32] = [0xC5; 32];
const T1: [u8; 20] = [0xa1; 20];
const SCOPES: [PqzHeldOpening; 2] = [
    PqzHeldOpening {
        chain_uid: CU,
        token: None,
    },
    PqzHeldOpening {
        chain_uid: CU,
        token: Some(T1),
    },
];

fn wallet() -> (Wallet, UaKey) {
    unlock();
    let w = Wallet::generate().unwrap().0;
    let k = w.ua_key(0x0130, 0, 0).unwrap();
    (w, k)
}
fn draw(w: &Wallet, o: &PqzHeldOpening, version: u64) -> HeldOpeningKey {
    w.draw_pqz_opening_key(&GROUP, version, o).unwrap()
}
fn entry(k: &HeldOpeningKey, o: &PqzHeldOpening) -> PqzHeldEntry {
    PqzHeldEntry {
        ua: k.ua(),
        version: k.version(),
        pqz_key_hash: k.pqz_key_hash(),
        opening: Some(*o),
    }
}
fn label(e: &PqzHeldEntry) -> String {
    let o = e.opening.unwrap();
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    format!(
        "pqz-held:{}:{}:{}:{}:{}",
        hx(&e.ua),
        e.version,
        hx(&e.pqz_key_hash),
        hx(&o.chain_uid),
        o.token.map_or("shared".into(), |t| hx(&t))
    )
}
/// The registry's record of `k`, read from a strict majority, current and proven.
pub(super) fn record(k: &HeldOpeningKey) -> GroupRecord {
    GroupRecord {
        ua: k.ua(),
        kind: 0x0120,
        key_class: if k.scope() == [0; 20] { 2 } else { 3 },
        chain_uid: CU,
        token: k.scope(),
        opening: true,
        version: k.version(),
        pqz_key_hash: k.pqz_key_hash(),
        open_kem_hash: keccak256(&k.open_kem_pk()),
        proof_stored: true,
        current: k.version(),
        latest: k.version(),
        reads: READF,
    }
}
/// The registry-class facade does not know the key.
fn facade_refuses(w: &Wallet, k: &[u8; 32]) {
    assert_eq!(w.pqz_held_key(k).err(), Some(Error::Argument));
}

/// MOK-0001: when the draw returns, the key is listed with its record and held; each draw is another seed; a record already drawn
/// for is refused; the zero token is no scope.
#[test]
fn draw_installs_before_return() {
    let (w, _) = wallet();
    let mut all = vec![];
    for o in &SCOPES {
        for version in [0, 1] {
            let k = draw(&w, o, version);
            let e = entry(&k, o);
            assert_eq!(w.manifest().pqz_held.last(), Some(&e));
            assert_eq!(
                w.pqz_opening_key(&e.pqz_key_hash).unwrap().open_kem_pk(),
                k.open_kem_pk()
            );
            assert_eq!(
                scaas_ua::key_hash_of(scaas_ua::PQZ_SCHEME, &k.pk()).unwrap(),
                Some(e.pqz_key_hash)
            );
            facade_refuses(&w, &e.pqz_key_hash);
            assert_eq!(
                w.draw_pqz_opening_key(&GROUP, version, o).err(),
                Some(Error::Argument),
                "one seed per record and version"
            );
            all.push(e);
        }
    }
    assert_eq!(w.manifest().pqz_held, all);
    let zero = PqzHeldOpening {
        token: Some([0; 20]),
        ..SCOPES[1]
    };
    assert_eq!(
        w.draw_pqz_opening_key(&GROUP, 0, &zero).err(),
        Some(Error::Argument)
    );
    let m = w.manifest();
    assert_eq!(Manifest::from_json(m.to_json().as_bytes()).unwrap(), m);
    w.lock();
    assert_eq!(
        w.draw_pqz_opening_key(&GROUP, 9, &SCOPES[0]).err(),
        Some(Error::WalletLocked)
    );
}

/// A manifest that lists one key hash for two uses, or half of a record, is malformed.
#[test]
fn a_manifest_lists_one_use_per_seed() {
    let (w, _) = wallet();
    let k = draw(&w, &SCOPES[1], 0);
    let e = entry(&k, &SCOPES[1]);
    let mut m = w.manifest();
    let bad = |m: &Manifest| Manifest::from_json(m.to_json().as_bytes()).err();
    for opening in [None, Some(SCOPES[0])] {
        m.pqz_held = vec![e, PqzHeldEntry { opening, ..e }];
        assert_eq!(bad(&m), Some(Error::Argument), "{opening:?}");
    }
    m.pqz_held = vec![e];
    assert_eq!(bad(&m), None, "control");
    let j = m.to_json();
    for cut in [
        format!(",\"chainUid\":\"0x{}\"", hex::encode(CU)),
        format!(",\"token\":\"0x{}\"", hex::encode(T1)),
    ] {
        let x = j.replace(&cut, "");
        assert_ne!(x, j);
        assert_eq!(
            Manifest::from_json(x.as_bytes()).err(),
            Some(Error::Argument)
        );
    }
}

/// `lock()` revokes the key; its vault, whose label names the record, holds it again for that record and no other.
#[test]
fn drawn_seed_survives_lock_unlock() {
    let (w, _) = wallet();
    for o in &SCOPES {
        let k = draw(&w, o, 1);
        let e = entry(&k, o);
        let seed_v = w.seal_vault(PASS, None).unwrap();
        let v = w.seal_label_vault(&label(&e), PASS, None).unwrap();
        let plain = format!(
            "pqz-held:0x{}:1:0x{}",
            hex::encode(GROUP),
            hex::encode(e.pqz_key_hash)
        );
        assert_eq!(
            w.seal_label_vault(&plain, PASS, None).err(),
            Some(Error::Argument),
            "no vault holds it as a registry key"
        );
        w.lock();
        assert_eq!(
            k.prove_reg(&pqz_ffi::PQZL_ID).err(),
            Some(Refused::KeyRevoked)
        );
        assert_eq!(
            w.pqz_opening_key(&e.pqz_key_hash).err(),
            Some(Error::WalletLocked)
        );
        w.unlock(&seed_v, Unlock::VaultPassphrase(PASS), "")
            .unwrap();
        assert_eq!(
            w.pqz_opening_key(&e.pqz_key_hash).err(),
            Some(Error::Argument),
            "listed, not held before its vault opens"
        );
        w.open_label_vault(&v, Unlock::VaultPassphrase(PASS))
            .unwrap();
        let again = w.pqz_opening_key(&e.pqz_key_hash).unwrap();
        assert_eq!((again.pk(), again.open_kem_pk()), (k.pk(), k.open_kem_pk()));
        again.admit(&record(&k)).unwrap();
        facade_refuses(&w, &e.pqz_key_hash);
    }
}

/// The backup and the link carry the seed with its record: the other wallet holds the same key for it, the facade does not.
#[test]
fn drawn_seed_survives_restore_and_link() {
    let (w, key) = wallet();
    let ks = SCOPES.map(|o| draw(&w, &o, 2));
    let (w2, k2) = wallet();
    let kk = k2.kem_key(0).unwrap();
    let to = Recipient::ua(0x0130, &k2.key_data(), 0, &kk.kem_pk()).unwrap();
    let c = w.backup_seal(&key, &[to]).unwrap().remove(0);
    let from = [key.ua().unwrap()];
    let restored = Wallet::restore_backup(
        &kk,
        &c,
        &ContainerExpect {
            purpose: PURPOSE_BACKUP,
            sender: ExpectedSender::Set(&from),
            recipient: kk.recipient(),
        },
        &|_| None,
        &|_| None,
        None,
        None,
        None,
        "",
    )
    .unwrap()
    .unwrap();
    let s = LinkSession::new().unwrap();
    let c = w.link_seal(&key, &s.kem_pk(), &s.short_code()).unwrap();
    let recipient = s.recipient();
    let x = ContainerExpect {
        purpose: PURPOSE_LINK,
        sender: ExpectedSender::Ua(from[0]),
        recipient,
    };
    let linked = Wallet::from_link(s, &c, &x, &|_| None, &|_| None, None, "").unwrap();
    for other in [&restored, &linked] {
        assert_eq!(other.manifest().pqz_held, w.manifest().pqz_held);
        for k in &ks {
            let h = other.pqz_opening_key(&k.pqz_key_hash()).unwrap();
            assert_eq!((h.pk(), h.open_kem_pk()), (k.pk(), k.open_kem_pk()));
            h.admit(&record(k)).unwrap();
            facade_refuses(other, &k.pqz_key_hash());
        }
    }
    assert!(w2.manifest().pqz_held.is_empty());
}

/// The registration state registers: the proof is of the record's own words. That it does nothing else is its type
/// (`HeldOpeningKey`'s compile-fail rows).
#[test]
fn registration_state_only_registers() {
    let (w, _) = wallet();
    for (o, class) in SCOPES.iter().zip([2, 3]) {
        let k = draw(&w, o, 1);
        let r = k.prove_reg(&pqz_ffi::PQZL_ID).unwrap();
        let token = o.token.unwrap_or_default();
        let m = pqz3k::scoped_reg_message(&GROUP, class, &CU, &token, 1, &k.pqz_key_hash());
        assert_eq!((r.pqz_key_hash, r.message), (k.pqz_key_hash(), m.unwrap()));
        assert_eq!(pqzl::verify_fast(3, &r.stmt, &r.proof).ok(), Some(true));
        let again = k.prove_reg(&pqz_ffi::PQZL_ID).unwrap();
        assert_eq!(again.stmt, r.stmt, "one statement");
        assert_ne!(again.proof, r.proof, "two registration proofs of one key");
    }
}

/// MOK-0003: the record must be the group's own of exactly this key, on a strict majority's word; the admitted handle checks a
/// credit made for the record's keys and reads its amount.
#[test]
fn held_handle_needs_its_record() {
    let (w, _) = wallet();
    for o in &SCOPES {
        let k = draw(&w, o, 3);
        let (hash, good) = (k.pqz_key_hash(), record(&k));
        let admit = |r: &GroupRecord| w.pqz_opening_key(&hash).unwrap().admit(r);
        let with = |f: &dyn Fn(&mut GroupRecord)| {
            let mut r = good;
            f(&mut r);
            r
        };
        let mut bad = vec![
            with(&|r| r.ua[0] ^= 1),
            with(&|r| r.kind = 0x0130),
            with(&|r| r.key_class = 5 - r.key_class),
            with(&|r| r.key_class = 1),
            with(&|r| r.chain_uid[0] ^= 1),
            with(&|r| r.token[0] ^= 1),
            with(&|r| r.version += 1),
            with(&|r| r.pqz_key_hash[0] ^= 1),
            with(&|r| r.open_kem_hash[0] ^= 1),
        ];
        if o.token.is_some() {
            bad.push(with(&|r| r.opening = false));
        }
        for r in bad {
            assert_eq!(admit(&r).err(), Some(Refused::NotThisHandle), "{r:?}");
        }
        let one = with(&|r| r.reads = READ1);
        assert_eq!(admit(&one).err(), Some(Refused::Unconfirmed));

        let h = admit(&good).unwrap();
        assert_eq!((h.secret_loads(), h.keygens()), (0, 0));
        let code = credit_to(&h, &GROUP, &CU, &T1, 0x1234, Plant::Honest, 1);
        accepted(h.check(&credit(T1, 0, &code)), 0x1234);
        let junk = credit_to(&h, &GROUP, &CU, &T1, 0x1234, Plant::Junk, 1);
        assert!(matches!(
            h.check(&credit(T1, 0, &junk)),
            Ok(Checked::Skip(_))
        ));
    }
}

/// The group's own value goes only under its current, proven version whose key this wallet holds; a shield also needs no later
/// record. A member's wallet, with no seed of the group, proposes nothing.
#[test]
fn no_value_under_unadmitted_version() {
    let (w, _) = wallet();
    let k = draw(&w, &SCOPES[1], 1);
    let good = record(&k);
    let both = [GroupWrite::Shield, GroupWrite::Migration];
    for g in both {
        w.may_credit_group(&good, g).unwrap();
        let refused = |f: &dyn Fn(&mut GroupRecord), why: Refused| {
            let mut r = good;
            f(&mut r);
            assert_eq!(w.may_credit_group(&r, g).err(), Some(why));
        };
        let lacking = Refused::Wallet(Error::Argument);
        refused(&|r| r.pqz_key_hash[0] ^= 1, lacking);
        refused(&|r| r.open_kem_hash[0] ^= 1, Refused::NotThisHandle);
        refused(&|r| r.reads = READ1, Refused::Unconfirmed);
        refused(&|r| r.current = 2, Refused::NotCurrent);
        refused(&|r| r.proof_stored = false, Refused::ProofNotStored);
        assert_eq!(wallet().0.may_credit_group(&good, g).err(), Some(lacking));
    }
    let later = GroupRecord { latest: 2, ..good };
    let asked = both.map(|g| w.may_credit_group(&later, g));
    assert_eq!(asked, [Err(Refused::LaterRecord), Ok(())]);
}

/// MOK-0014: no derived handle of an `msig`'s UA, so neither its record nor a check of its credits comes from one.
#[test]
fn msig_record_from_derived_handle_refused() {
    let (w, _) = wallet();
    for token in [None, Some(T1)] {
        let s = scope(GROUP, CU, token, 0);
        assert!(w.pqz_scoped_key(&s).is_ok(), "control: a single key's");
        let msig = Scope { kind: 0x0120, ..s };
        assert_eq!(w.pqz_scoped_key(&msig).err(), Some(Error::Argument));
    }
}

#[cfg(feature = "vectors")]
mod vectors {
    use super::*;
    use scaas_ua::wallet::Vault;

    fn open(w: &Wallet, label: &str, seed: &[u8]) -> Result<(), Error> {
        let v = Vault::vectors_seal(&w.vault_id().unwrap(), label, seed, PASS).unwrap();
        w.open_label_vault(&v, Unlock::VaultPassphrase(PASS))
    }

    /// A generator that fails or leaves zeros: an error, nothing held or listed. The key is the one of the drawn bytes, its opening
    /// key derived from them (MOK-0002).
    #[test]
    fn draw_refuses_a_broken_generator() {
        let (w, _) = wallet();
        let o = &SCOPES[1];
        let with = |f: &dyn Fn(&mut [u8]) -> Result<(), Error>| {
            w.vectors_draw_pqz_opening_key(&GROUP, 0, o, f)
        };
        assert_eq!(
            with(&|b| {
                b.fill(7);
                Err(Error::Rng)
            })
            .err(),
            Some(Error::Rng)
        );
        assert_eq!(with(&|_| Ok(())).err(), Some(Error::Rng), "zeros");
        assert!(w.manifest().pqz_held.is_empty());
        let k = with(&|b| {
            b.fill(7);
            Ok(())
        })
        .unwrap();
        let ok = pqz3k::held_open_kem_seed(&[7; 32], &GROUP, &CU, o.token.as_ref(), 0);
        assert_eq!(k.open_kem_pk(), op::open_kem_pk(&ok));
        assert_eq!(k.pk(), pqzl::keygen(&[7; 32]).unwrap().pk.to_vec());
    }

    /// One seed, one use: a seed listed for an opening record is not installed as a registry key, nor a registry key as an opening
    /// one; a registry key makes no opening handle; a vault whose seed is another key's, or whose label is not canonical, holds
    /// nothing.
    #[test]
    fn a_held_seed_has_one_use() {
        let seed = [7u8; 32];
        let (w, _) = wallet();
        let k = w
            .vectors_draw_pqz_opening_key(&GROUP, 0, &SCOPES[1], |b| {
                b.fill(7);
                Ok(())
            })
            .unwrap();
        let e = entry(&k, &SCOPES[1]);
        let shared = PqzHeldEntry {
            opening: Some(SCOPES[0]),
            ..e
        };
        let plain = format!(
            "pqz-held:0x{}:0:0x{}",
            hex::encode(GROUP),
            hex::encode(e.pqz_key_hash)
        );
        assert_eq!(open(&w, &plain, &seed).err(), Some(Error::Argument));
        assert_eq!(
            open(&w, &label(&shared), &seed).err(),
            Some(Error::Argument)
        );
        assert_eq!(w.manifest().pqz_held, [e]);
        facade_refuses(&w, &e.pqz_key_hash);

        let (r, _) = wallet();
        open(&r, &plain, &seed).unwrap();
        r.pqz_held_key(&e.pqz_key_hash).expect("control");
        assert_eq!(
            r.pqz_opening_key(&e.pqz_key_hash).err(),
            Some(Error::Argument)
        );
        assert_eq!(open(&r, &label(&e), &seed).err(), Some(Error::Argument));

        let (f, _) = wallet();
        let l = label(&e);
        assert_eq!(open(&f, &l, &[8; 32]).err(), Some(Error::Argument));
        for bad in [
            format!("{l}:"),
            l.replace(&hex::encode(T1), &hex::encode([0; 20])),
            l.replace(&format!(":0x{}", hex::encode(T1)), ""),
        ] {
            assert_ne!(bad, l);
            assert_eq!(open(&f, &bad, &seed).err(), Some(Error::Argument), "{bad}");
        }
        assert!(f.manifest().pqz_held.is_empty());
        open(&f, &l, &seed).unwrap();
        assert_eq!(f.manifest().pqz_held, [e]);
    }
}
