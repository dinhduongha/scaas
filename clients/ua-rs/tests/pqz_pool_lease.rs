// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3, Codex P1-01 (CLI-UAL-0009, T21 L82): every use of a pool slot's secret, or of a value derived from one, runs
//! under the lease of its store, so `lock()` returns only after the last use. One test per kind of use: `lock()` on another
//! thread does not return while the use is paused at its last step, the use's result is whole, and the same use after it is
//! `KeyRevoked`. The uses of a deposit (rebuilt, signed, proved) and the outside signers are `pqz_pool_deposit`'s. And the
//! module's source: a slot's secret is reached in one place. UNAUDITED.
use std::path::Path;

#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
mod lock_during;

fn source(f: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/facade/pqz_pool")
        .join(f);
    std::fs::read_to_string(p).unwrap()
}
/// The code of `s`: no comment line.
fn code_of(s: &str) -> String {
    let code = |l: &&str| !l.trim_start().starts_with("//");
    s.lines().filter(code).collect::<Vec<_>>().join("\n")
}
/// The names of the functions in every `impl <name>` block of `s` (a block ends at a `}` in its own column).
fn fns_of(s: &str, name: &str) -> Vec<String> {
    let (mut out, mut inside) = (vec![], None::<usize>);
    for l in s.lines() {
        let indent = l.len() - l.trim_start().len();
        let t = l.trim_start();
        if t.strip_prefix("impl ")
            .is_some_and(|x| x.trim_end_matches(" {") == name)
        {
            inside = Some(indent);
        } else if inside == Some(indent) && t == "}" {
            inside = None;
        } else if let (Some(at), Some(i)) = (inside, t.find("fn ")) {
            let head = &t[..i];
            if indent == at + 4 && (head.is_empty() || head.starts_with("pub")) {
                out.push(t[i + 3..].split(['(', '<']).next().unwrap().to_string());
            }
        }
    }
    out
}

/// What reaches a slot's secret without the helper is refused by its text: a handle's bytes (`.secret`), a lease taken by
/// hand, the derivations over a seed, a new method of `Slot` (it holds the secret and no lease). A function of the module
/// that copies a secret takes `&Leased` or this test names it.
#[test]
fn a_secret_is_reached_through_the_helper_alone() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/facade/pqz_pool");
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert!(files.len() >= 12 && files.contains(&"keys.rs".to_string()));
    for f in &files {
        let s = code_of(&source(f));
        let count = |x: &str| s.matches(x).count();
        // the helper takes the slot's lease; an import leases the store it is about to put its bytes in
        let leases = usize::from(["keys.rs", "viewkey.rs"].contains(&f.as_str()));
        assert_eq!(count(".lease()"), leases, "{f}: a lease taken by hand");
        if f != "keys.rs" {
            // `Parsed.secret`: the imported bytes, no slot's
            let parsed = count("p.secret")
                + if f == "viewkey.rs" {
                    count(".secret\n")
                } else {
                    0
                };
            let all =
                count(".secret.") + count(".secret)") + count(".secret,") + count(".secret\n");
            assert!(all <= parsed, "{f}: a slot's secret read outside keys.rs");
            assert!(
                !s.contains("wallet::Handle") && !s.contains(" Handle,"),
                "{f}: a store handle"
            );
            for x in [
                "pool_seed(",
                "branch(pool",
                "derive::{at",
                "derive::derive",
                "derive::raw",
            ] {
                assert!(
                    f == "derive.rs" || !s.contains(x),
                    "{f}: a derivation over a seed ({x})"
                );
            }
        }
        let on_slot: Vec<String> = fns_of(&s, "Slot");
        let allowed: &[&str] = match f.as_str() {
            "keys.rs" => &[
                "new",
                "one_wallet",
                "leased",
                "vectors_slot",
                "vectors_derive",
            ],
            "delivery.rs" => &["open_delivery"],
            "request.rs" => &["issue_request"],
            _ => &[],
        };
        assert_eq!(
            on_slot, allowed,
            "{f}: a method of Slot, which holds no lease"
        );
    }
    // the control: the reader finds a method, and a hand-made read of a slot
    let bad = "impl Slot {\n    pub(super) fn leak(&self) {\n        self.secret.with(|s| s.to_vec())\n    }\n}\n";
    assert_eq!(fns_of(bad, "Slot"), ["leak"]);
    assert!(bad.contains(".secret."));
}

#[cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
mod v {
    use super::lock_during::lock_during;
    use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
    use pqz_ffi::pqzl::keygen;
    use scaas_ua::facade::pqz_pool::{
        Elem, MemoId, PqzPoolCustodyRecord, PqzPoolCustodyShown, PqzPoolDeliveryAt,
        PqzPoolIssueRead, PqzPoolKemRead, PqzPoolKemRecord, PqzPoolNote, PqzPoolPayoutKeys,
        PqzPoolPayoutOp, PqzPoolPublishRead, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolSpend,
        PqzPoolToken, PqzPoolUse, PqzPoolViewTerms, ViewKeyAsk, POOL_NO_DEPOSIT,
    };
    use scaas_ua::ua_portable::PaymentRequestRecord;
    use scaas_ua::wallet::{Error, PaymentKemRecord, RequestShown, Result, UaKey, Wallet};
    use scaas_ua::{derive_ua, keccak256};
    use serde_json::json;

    const WORDS: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const KIND: u16 = 0x0131;

    fn wallet() -> Wallet {
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        Wallet::from_mnemonic(WORDS, "").unwrap()
    }
    /// The wallet's first key, its UA and that UA's spend handle.
    fn owner(w: &Wallet) -> (UaKey, [u8; 32], PqzPoolSpend) {
        let k = w.ua_key(KIND, 0, 0).unwrap();
        let ua = derive_ua(KIND, &k.key_data(), false).unwrap();
        let h = w.pqz_pool_spend(ua).unwrap();
        (k, ua, h)
    }
    fn token() -> PqzPoolToken {
        PqzPoolToken {
            chain_uid: [0xC1; 32],
            token: [0x70; 20],
            set: PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(),
            matrix: PoolMatrix::Mds,
            pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
        }
    }

    /// [`leased`] of an `op` made of two leased parts, each giving a public value: `lock()` waits for the part it met and may
    /// come before the next, so the answer is whole or `KeyRevoked`.
    fn leased_in_parts<S: Sync, T: Send + core::fmt::Debug>(
        points: &[PqzPoolUse],
        make: impl Fn(&Wallet) -> S,
        op: impl Fn(&S) -> Result<T> + Sync,
    ) {
        for p in points {
            let w = wallet();
            let s = make(&w);
            assert!(op(&s).is_ok(), "control");
            let r = lock_during(*p, &w, || op(&s));
            let whole = matches!(r, Ok(_) | Err(Error::KeyRevoked));
            assert!(whole, "{p:?}: whole or refused: {r:?}");
            assert_eq!(op(&s).err(), Some(Error::KeyRevoked), "{p:?}: after lock()");
        }
    }
    /// The use `op` whole while `lock()` waits at each of `points` (a fresh wallet each, made by `make`), then refused.
    fn leased<S: Sync, T: Send>(
        points: &[PqzPoolUse],
        make: impl Fn(&Wallet) -> S,
        op: impl Fn(&S) -> Result<T> + Sync,
    ) {
        for p in points {
            let w = wallet();
            let s = make(&w);
            let r = lock_during(*p, &w, || op(&s));
            assert!(r.is_ok(), "{p:?}: the result whole: {:?}", r.err());
            assert_eq!(op(&s).err(), Some(Error::KeyRevoked), "{p:?}: after lock()");
        }
    }

    fn issue_read(h: &PqzPoolSpend) -> PqzPoolIssueRead {
        PqzPoolIssueRead {
            kem_pk_hash: h.payment_kem_key(1).unwrap().kem_pk_hash(),
            record: None,
            reads_agreed: true,
        }
    }
    fn request(h: &PqzPoolSpend) -> PqzPoolRequest {
        let f = h
            .issue_request(&token(), 1, 1, &issue_read(h), None)
            .unwrap();
        PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap()
    }
    const ANCHOR: Elem = [3; 8];
    fn note() -> PqzPoolNote {
        PqzPoolNote {
            v: 1_000,
            beta: false,
            rho: [5; 8],
            deposit_no: POOL_NO_DEPOSIT,
            seed_leg: [0; 32],
        }
    }
    /// A delivery to the handle's own request.
    fn delivery(h: &PqzPoolSpend) -> PqzPoolDeliveryAt {
        let id = MemoId::Deposit([1; 16]);
        let d = h
            .vectors_seal_os(&request(h), &token(), &note(), &ANCHOR, &id)
            .unwrap();
        PqzPoolDeliveryAt {
            chain_uid: [0xC1; 32],
            token: [0x70; 20],
            deposit_no: 4,
            kem_version: 1,
            kem_ct: d.kem_ct,
            sealed_note: d.sealed_note,
            commitment: Some(ANCHOR),
            leaf: None,
        }
    }

    /// A delivery's open, to the note's last read, on each tier.
    #[test]
    fn lock_waits_open_delivery() {
        let points = [PqzPoolUse::Copy, PqzPoolUse::Open];
        let spend = |w: &Wallet| {
            let h = owner(w).2;
            let d = delivery(&h);
            (h, d)
        };
        leased(&points, spend, |(h, d)| h.open_delivery(d));
        let full = |w: &Wallet| {
            let (h, d) = spend(w);
            (h.full_view().unwrap(), d)
        };
        leased(&points, full, |(h, d)| h.open_delivery(d));
        let incoming = |w: &Wallet| {
            let (h, d) = spend(w);
            (h.incoming_view(Some(1)).unwrap(), d)
        };
        leased(&points, incoming, |(h, d)| h.open_delivery(d));
    }

    /// A delivery's seal, to the creator memo under the seed's key.
    #[test]
    fn lock_waits_seal_delivery() {
        let make = |w: &Wallet| {
            let h = owner(w).2;
            let r = request(&h);
            (h, r)
        };
        leased(&[PqzPoolUse::Seal], make, |(h, r)| {
            h.vectors_seal_os(r, &token(), &note(), &ANCHOR, &MemoId::Deposit([2; 16]))
        });
    }

    /// An address, of `o` and `d`, on each tier; a payment KEM key; a view handle made.
    #[test]
    fn lock_waits_derive() {
        let t = token();
        let points = [PqzPoolUse::Copy, PqzPoolUse::Derive];
        let spend = |w: &Wallet| owner(w).2;
        leased(&points, spend, |h| h.address(t.set, t.matrix, 1, 3));
        let full = |w: &Wallet| spend(w).full_view().unwrap();
        leased(&points, full, |h| h.address(t.set, t.matrix, 1, 3));
        let incoming = |w: &Wallet| spend(w).incoming_view(None).unwrap();
        leased(&points, incoming, |h| h.address(t.set, t.matrix, 1, 3));
        leased(&points[..1], spend, |h| h.payment_kem_key(1));
        leased(&points[..1], full, |h| h.payment_kem_key(1));
        leased(&points[..1], incoming, |h| h.payment_kem_key(1));
    }

    /// A request issued, on each tier, and a published one signed.
    #[test]
    fn lock_waits_issue_request() {
        let t = token();
        let points = [PqzPoolUse::Copy, PqzPoolUse::Derive];
        let spend = |w: &Wallet| {
            let h = owner(w).2;
            let r = issue_read(&h);
            (h, r)
        };
        leased_in_parts(&points, spend, |(h, r)| h.issue_request(&t, 1, 2, r, None));
        let full = |w: &Wallet| {
            let (h, r) = spend(w);
            (h.full_view().unwrap(), r)
        };
        leased_in_parts(&points, full, |(h, r)| h.issue_request(&t, 1, 2, r, None));
        let incoming = |w: &Wallet| {
            let (h, r) = spend(w);
            (h.incoming_view(None).unwrap(), r)
        };
        leased_in_parts(&points, incoming, |(h, r)| {
            h.issue_request(&t, 1, 2, r, None)
        });

        // the published request: `lock()` waits for the check; the key, asked after it, is revoked by then
        for p in points {
            let w = wallet();
            let (k, ua, h) = owner(&w);
            let hash = issue_read(&h).kem_pk_hash;
            let a: Vec<u8> = h
                .address(t.set, t.matrix, 1, 2)
                .unwrap()
                .iter()
                .flat_map(|x| x.to_be_bytes())
                .collect();
            let r = PaymentRequestRecord {
                ua,
                family: 2,
                chain_uid: t.chain_uid,
                token: t.token,
                seq: 0,
                kem_version: 1,
                kem_pk_hash: hash,
                k: 2,
                a_k: a,
            };
            let read = PqzPoolPublishRead {
                kem_pk_hash: hash,
                request_count: 0,
                reads_agreed: true,
            };
            let shown = RequestShown {
                chain_uid: t.chain_uid,
                token: t.token,
                version: 1,
                k: 2,
                kem_pk_hash: hash,
                zero_limit: false,
            };
            let sign = || h.sign_payment_request(&k, &t, &r, &read, &shown);
            assert!(sign().is_ok(), "control");
            let got = lock_during(p, &w, sign);
            assert!(
                matches!(got, Ok(_) | Err(Error::KeyRevoked)),
                "{p:?}: {got:?}"
            );
            assert_eq!(sign().err(), Some(Error::KeyRevoked), "after lock()");
        }
    }

    /// The attestation of a KEM record (role 2): this seed's key rebuilt under the lease, the signature after it.
    #[test]
    fn lock_waits_custody_attest() {
        let w = wallet();
        let (k, ua, _) = owner(&w);
        let h = w.pqz_pool_spend([0x44; 32]).unwrap();
        let kem_pk = h.payment_kem_key(1).unwrap().kem_pk();
        let r = PaymentKemRecord {
            ua: [0x44; 32],
            family: 2,
            version: 1,
            kem_pk_hash: keccak256(&kem_pk),
            kem_pk,
        };
        let shown = PqzPoolCustodyShown {
            msig: [0x44; 32],
            member: ua,
            role: 2,
            payee: None,
        };
        let attest = || h.custody_attest(&k, &PqzPoolCustodyRecord::KemRecord(&r), &shown);
        assert!(attest().is_ok(), "control");
        // the signer is asked after the lease: `lock()` may come between, never during the rebuild
        let got = lock_during(PqzPoolUse::Copy, &w, attest);
        assert!(matches!(got, Ok(_) | Err(Error::KeyRevoked)), "{got:?}");
        assert_eq!(attest().err(), Some(Error::KeyRevoked), "after lock()");
    }

    /// A payout: its encryption's seed and randomness, to the openings.
    #[test]
    fn lock_waits_payout() {
        let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
        let pk = keygen(&[2; 32]).unwrap().pk.to_vec();
        let keys = PqzPoolPayoutKeys::read(&json!({"recipient": hx(&[0x11; 32]),
            "keyVersion": hx(&3u64.to_be_bytes()), "pqzKey": hx(&pk[..])}))
        .unwrap();
        let points = [PqzPoolUse::Copy, PqzPoolUse::Payout];
        leased(
            &points,
            |w| owner(w).2,
            |h| {
                h.vectors_payout(&token(), PqzPoolPayoutOp::Withdraw, &[1; 8], &keys, 7)
                    .map(|p| p.salt)
            },
        );
        // the leg seed rebuilt by the full view
        leased(
            &points[..1],
            |w| owner(w).2.full_view().unwrap(),
            |h| h.vectors_payout_leg_seed(&token(), false, &[1; 8], [4; 16], &keys),
        );
    }

    /// A view key's export from each tier that has one, to its bytes; and an import, until the arena holds the key.
    #[test]
    fn lock_waits_view_key() {
        let points = [PqzPoolUse::Copy, PqzPoolUse::Export];
        let ask = |version: Option<u64>, confirmed: Option<&'static PqzPoolViewTerms>| ViewKeyAsk {
            tier: 1,
            version,
            dedications: &[],
            known_versions: version.is_none().then_some(&[1]),
            confirmed,
        };
        let spend = |w: &Wallet| owner(w).2;
        leased(&points, spend, |h| {
            h.view_key_export(&ask(Some(1), None)).map(|e| e.terms)
        });
        leased(
            &points,
            |w| spend(w).full_view().unwrap(),
            |h| h.view_key_export(&ask(None, None)).map(|e| e.terms),
        );
        leased(
            &points,
            |w| spend(w).incoming_view(None).unwrap(),
            |h| h.view_key_export(&ask(Some(1), None)).map(|e| e.terms),
        );

        let w = wallet();
        let (_, ua, h) = owner(&w);
        let terms = h.view_key_export(&ask(None, None)).unwrap().terms;
        let shown: &'static PqzPoolViewTerms = Box::leak(Box::new(terms));
        let bytes = h
            .view_key_export(&ask(None, Some(shown)))
            .unwrap()
            .bytes
            .unwrap();
        let records = [PqzPoolKemRecord {
            version: 1,
            kem_pk_hash: issue_read(&h).kem_pk_hash,
        }];
        let import = || {
            let read = PqzPoolKemRead {
                records: &records,
                reads_agreed: true,
            };
            w.pqz_pool_view_import(&bytes, ua, [7; 32], &read)
                .map(|i| i.check)
        };
        assert_eq!(lock_during(PqzPoolUse::Copy, &w, import), Ok(shown.check));
        assert_eq!(import().err(), Some(Error::WalletLocked), "after lock()");
    }
}
