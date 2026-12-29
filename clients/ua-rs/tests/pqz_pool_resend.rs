// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pool_resend` (the PQZ pool's L6 plan, Task 21; PQP-0039, PQP-0115): the opening of an own payment sealed once more to the
//! request it paid, read by the payee's own import against the words at its position. UNAUDITED.
#![cfg(all(feature = "pqz", not(feature = "pqz-set-n2816-kmax65536")))]
use pqz_ffi::pool::hash as ph;
use scaas_ua::facade::pqz_pool::{
    deposit_lines, Elem, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolDomain, PqzPoolHandles,
    PqzPoolIdentity, PqzPoolIssueRead, PqzPoolModes, PqzPoolPages, PqzPoolPaid, PqzPoolPublicArgs,
    PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolResend, PqzPoolScanned, PqzPoolSpend,
    PqzPoolToken,
};
use scaas_ua::wallet::{Error, Expect, PqzPoolPayee, Result, Wallet};
use serde_json::{json, Value};

#[path = "support/pool_body.rs"]
mod pool_body;
include!("support/pool_history.rs");
include!("support/pool_payee.rs");

/// `f` over the whole read `h`, its delivery records left out.
fn over<T>(h: &History, creator: bool, f: impl Fn(&PqzPoolPages<'_>) -> Result<T>) -> Result<T> {
    let mut h = h.clone();
    h.deliveries.clear();
    let (l, d) = (h.leaves(), h.deposits());
    f(&h.pages(&l, &d, &[], &[], creator))
}
fn deposit<'a>((deposit_no, _, salt): (u64, u32, [u8; 16]), value: u64) -> PqzPoolPaid<'a> {
    PqzPoolPaid::Deposit {
        deposit_no,
        salt,
        value,
    }
}

/// A landed deposit's opening, under both rules: the note the delivery would have given, at the payee's import, through the wire
/// form.
#[test]
fn a_deposits_opening_is_sealed_again() {
    for creator in [false, true] {
        let mut w = world();
        let at = w.pay_salted(1, 7, creator);
        let q = w.request(1, 7);
        let r = over(&w.hist, creator, |p| {
            w.payer.pool_resend(&q.1, &deposit(at, V), p)
        })
        .unwrap();
        assert_eq!(
            (r.deposit_no(), r.leaf_index(), r.kem_version()),
            (at.0, at.1, 1)
        );
        let r = PqzPoolResend::read(&r.fields()).unwrap();
        let got = over(&w.hist, creator, |p| w.payee.pool_import(&r, p)).unwrap();
        let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
        let read = w.hist.pages(&l, &d, &v, &[], creator);
        assert_eq!(got.notes, w.payee.pool_scan(&read).unwrap().notes);
        assert_eq!((got.notes[0].v, got.notes[0].k), (V, 7));
    }
}

/// The whole read of `h`, its delivery records left out, as a command names it.
fn pages_json(h: &History, versions: &[(u64, [u8; 32])], creator: bool) -> Value {
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let ex = |e: &Elem| hx(&e.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<_>>());
    let t = &h.token;
    json!({
        "token": {"chainUid": hx(&t.chain_uid), "token": hx(&t.token), "set": t.set.name(), "hashMatrix": t.matrix as u8,
            "poolPsid": hx(&t.pool_psid)},
        "creator": creator, "opening": false, "readsAgreed": true, "nextIndex": h.next_index,
        "depositCount": h.deposit_count, "deliveryCount": 0, "firstDelivery": 0, "deliveries": [],
        "leaves": h.leaves().iter().map(|(i, l)| json!({"index": i, "leaf": ex(l)})).collect::<Vec<_>>(),
        "deposits": h.deposits().iter().map(|(n, d)| json!({"depositNo": n, "commitment": ex(&d.commitment),
            "leafIndex": d.leaf_index, "source": d.source, "status": d.status})).collect::<Vec<_>>(),
        "versions": versions.iter().map(|(v, h)| json!({"version": v, "kemPkHash": hx(h)})).collect::<Vec<_>>(),
        "kept": [],
    })
}

/// `poolResend` by name, each field of its body read; its answer is the wire form `poolImport` takes, and gives the payee the
/// note.
#[test]
fn resend_by_name() {
    let mut w = world();
    let (no, _, salt) = w.pay_salted(1, 7, false);
    let q = w.request(1, 7);
    let body = json!({"request": q.0, "pages": pages_json(&w.hist, &[], false),
        "paid": {"deposit": {"depositNo": no, "salt": format!("0x{}", hex::encode(salt)), "value": V.to_string()}}});
    let none = PqzPoolHandles::default();
    let objects = [
        "",
        "/request",
        "/paid",
        "/paid/deposit",
        "/pages",
        "/pages/token",
        "/pages/leaves/0",
        "/pages/deposits/0",
    ];
    let got = pool_body::decoded("poolResend", &body, &objects, &[], |b| {
        w.payer.pool_call("poolResend", b, &none)
    });
    let import =
        json!({"resend": got["resend"], "pages": pages_json(&w.hist, &w.versions(), false)});
    let got = w
        .payee
        .pool_call("poolImport", import.to_string().as_bytes(), &none)
        .unwrap();
    let got: Value = serde_json::from_str(&got).unwrap();
    let note = &got["notes"][0];
    assert_eq!(
        (&note["v"], &note["k"], &note["depositNo"]),
        (&json!(V.to_string()), &json!(7), &json!(no.to_string()))
    );
    // the kept head's form of `paid`: its one field read, an entry that is none refused
    let mut change = body.clone();
    change["paid"] = json!({"change": {"entry": "not an entry"}});
    let r = w
        .payer
        .pool_call("poolResend", change.to_string().as_bytes(), &none);
    assert_eq!(r.err(), Some(Error::Argument));
}

/// PQP-0039: to the request's version, whatever version the UA is at; another version of the same `k` is another owner.
#[test]
fn sealed_to_the_requests_version() {
    let mut w = world();
    let at = w.pay_salted(1, 3, false);
    let seal = |q: &Req| {
        over(&w.hist, false, |p| {
            w.payer.pool_resend(&q.1, &deposit(at, V), p)
        })
    };
    assert_eq!(seal(&w.request(1, 3)).unwrap().kem_version(), 1);
    assert_eq!(seal(&w.request(2, 3)).err(), Some(Error::Argument));
}

/// A deposit in the sink names no leaf and is held to its commitment; its resend is taken there and once its leaf is in the tree.
#[test]
fn a_pending_deposits_opening() {
    let mut w = world();
    let (n, _, salt) = w.pay_salted(1, 3, false);
    let hs = w.hist.hash();
    let p = w.hist.deposits[&n].commitment;
    let sunk = w.hist.deposit(hs.commit(&p, false), HISTORY_PENDING, 1);
    let q = w.request(1, 3);
    let paid = deposit((sunk, 0, salt), V);
    let r = over(&w.hist, false, |p| w.payer.pool_resend(&q.1, &paid, p)).unwrap();
    assert_eq!((r.deposit_no(), r.leaf_index()), (sunk, HISTORY_PENDING));
    let got = |w: &World| over(&w.hist, false, |p| w.payee.pool_import(&r, p)).unwrap();
    assert_eq!((got(&w).notes[0].position, got(&w).notes[0].v), (None, V));
    let leaf = hs.leaf(V, false, u32::try_from(sunk).unwrap(), &p);
    let i = w.hist.push_leaf(leaf);
    w.hist.land(sunk, i);
    let x = got(&w).notes[0];
    assert_eq!(
        (x.identity, x.position),
        (PqzPoolIdentity::Deposit(sunk), Some(i))
    );
    // under `CREATOR` the commitment holds the flag: this one was made without
    let other = over(&w.hist, true, |p| w.payer.pool_resend(&q.1, &paid, p));
    assert_eq!(other.err(), Some(Error::Argument));
}

/// Nothing is sealed that this seed did not make as the words there say it.
#[test]
fn only_an_own_payment() {
    let mut w = world();
    let at = w.pay_salted(1, 3, false);
    let next = w.pay_salted(1, 3, false);
    let q = w.request(1, 3);
    let on = |h: &History, by: &PqzPoolSpend, q: &Req, paid: PqzPoolPaid<'_>| {
        over(h, false, |p| by.pool_resend(&q.1, &paid, p)).err()
    };
    assert_eq!(on(&w.hist, &w.payer, &q, deposit(at, V)), None, "control");
    let refused = Some(Error::Argument);
    let mut other = w.hist.clone();
    other.leaves.insert(at.1, [3; 8]);
    let mut no_leaf = w.hist.clone();
    no_leaf.leaves.remove(&at.1);
    let mut no_record = w.hist.clone();
    no_record.deposits.remove(&at.0);
    for (what, got) in [
        ("another seed", on(&w.hist, &w.payee, &q, deposit(at, V))),
        (
            "another value",
            on(&w.hist, &w.payer, &q, deposit(at, V + 1)),
        ),
        (
            "another salt",
            on(&w.hist, &w.payer, &q, deposit((at.0, at.1, next.2), V)),
        ),
        (
            "another deposit",
            on(&w.hist, &w.payer, &q, deposit((next.0, at.1, at.2), V)),
        ),
        (
            "another request",
            on(&w.hist, &w.payer, &w.request(1, 4), deposit(at, V)),
        ),
        ("another leaf", on(&other, &w.payer, &q, deposit(at, V))),
        ("no leaf", on(&no_leaf, &w.payer, &q, deposit(at, V))),
        ("no record", on(&no_record, &w.payer, &q, deposit(at, V))),
        (
            "no such deposit",
            on(&w.hist, &w.payer, &q, deposit((next.0 + 1, 0, at.2), V)),
        ),
    ] {
        assert_eq!(got, refused, "{what}");
    }
    let beside = |p: &PqzPoolPages<'_>| w.payer.pool_resend(&q.1, &deposit(at, V), p);
    let (l, d) = (w.hist.leaves(), w.hist.deposits());
    assert_eq!(
        beside(&w.hist.pages(&l, &d, &[], &[], false)).err(),
        refused,
        "a delivery record beside it"
    );
    let mut foreign = w.request(1, 3).0;
    foreign["token"] = json!(format!("0x{}", hex::encode([0x77; 20])));
    let foreign = PqzPoolRequest::read(&foreign, PqzPoolRequestOrigin::OffChain).unwrap();
    let got = over(&w.hist, false, |p| {
        w.payer.pool_resend(&foreign, &deposit(at, V), p)
    });
    assert_eq!(got.err(), Some(Error::AnonRequestForeign));
}

/// A change passed on, by its line's kept head.
#[cfg(feature = "vectors")]
#[test]
fn a_passed_changes_opening_is_sealed_again() {
    use scaas_ua::facade::pqz_pool::{PqzPoolEntry, POOL_ENTRY_HEAD, POOL_ENTRY_IMPORTED};
    let mut w = world();
    let own = w.pay_salted(1, 3, true);
    let q = w.request(1, 5);
    let (hs, rho) = (w.hist.hash(), [11; 8]);
    let leaf = hs.leaf(
        V,
        true,
        u32::try_from(own.0).unwrap(),
        &hs.pre(&q.terms().a_k, &rho),
    );
    let i = w.hist.push_leaf(leaf);
    let head = PqzPoolEntry {
        mark: POOL_ENTRY_HEAD,
        by_deposit: false,
        deposit_no: own.0,
        leaf_index: i,
        version: 0,
        k: 0,
        v: V,
        beta: true,
        rho,
        seed_leg: [0; 32],
        other: true,
        word: q.terms().a_k,
    };
    let resent = |h: &History, by: &PqzPoolSpend, q: &Req, e: &PqzPoolEntry, opening| {
        let entry = w.payer.vectors_keep_entry(&w.t(), e).unwrap();
        over(h, true, |p| {
            let p = PqzPoolPages { opening, ..*p };
            by.pool_resend(&q.1, &PqzPoolPaid::Change { entry: &entry }, &p)
        })
    };
    let r = resent(&w.hist, &w.payer, &q, &head, false).unwrap();
    assert_eq!((r.deposit_no(), r.leaf_index()), (u64::MAX, i));
    // by name, each field read
    let entry = w.payer.vectors_keep_entry(&w.t(), &head).unwrap();
    let body = json!({"request": q.0, "pages": pages_json(&w.hist, &[], true), "paid": {"change": {"entry": entry}}});
    let named = pool_body::decoded(
        "poolResend",
        &body,
        &["", "/paid", "/paid/change"],
        &[],
        |b| {
            w.payer
                .pool_call("poolResend", b, &PqzPoolHandles::default())
        },
    );
    let named = PqzPoolResend::read(&named["resend"]).unwrap();
    assert_eq!((named.deposit_no(), named.leaf_index()), (u64::MAX, i));
    let got = over(&w.hist, true, |p| w.payee.pool_import(&r, p)).unwrap();
    let x = got.notes[0];
    assert_eq!(
        (x.identity, x.position),
        (PqzPoolIdentity::Leaf(i), Some(i))
    );
    assert_eq!((x.v, x.deposit_no, x.beta, x.k), (V, own.0, true, 5));

    // on a token with openings the line's step-1 seed goes with it, and one that is not held is not hidden from the payee
    let mut sunk = w.hist.clone();
    sunk.deposits.get_mut(&own.0).unwrap().source = 1;
    assert!(resent(&w.hist, &w.payer, &q, &head, true).is_ok());
    let refused = Some(Error::Argument);
    assert_eq!(resent(&sunk, &w.payer, &q, &head, true).err(), refused);
    let with = PqzPoolEntry {
        seed_leg: [4; 32],
        ..head.clone()
    };
    assert!(resent(&sunk, &w.payer, &q, &with, true).is_ok());

    let of = |f: &dyn Fn(&mut PqzPoolEntry)| {
        let mut e = head.clone();
        f(&mut e);
        resent(&w.hist, &w.payer, &q, &e, false).err()
    };
    let no_label = w.hist.without_last_insert();
    for (what, got) in [
        ("the wallet's own note", of(&|e| e.other = false)),
        ("another value", of(&|e| e.v += 1)),
        ("another secret", of(&|e| e.rho[0] += 1)),
        ("an imported entry", of(&|e| e.mark = POOL_ENTRY_IMPORTED)),
        ("another request", {
            resent(&w.hist, &w.payer, &w.request(1, 6), &head, false).err()
        }),
        ("another seed's box", {
            resent(&w.hist, &w.payee, &q, &head, false).err()
        }),
        ("a leaf past the count", {
            resent(&no_label, &w.payer, &q, &head, false).err()
        }),
    ] {
        assert_eq!(got, refused, "{what}");
    }
    // a deposit's own leaf goes as the deposit it is
    let q = w.request(1, 3);
    let salted = over(&w.hist, true, |p| {
        w.payer.pool_resend(&q.1, &deposit(own, V), p)
    });
    assert_eq!(salted.unwrap().deposit_no(), own.0, "control");
    let e = {
        // the head `poolRecover` seals of that root, keyed by its leaf
        let r = over(&w.hist, true, |p| {
            w.payer.pool_resend(&q.1, &deposit(own, V), p)
        })
        .unwrap();
        let got = over(&w.hist, true, |p| w.payee.pool_import(&r, p)).unwrap();
        w.payee
            .vectors_entry_fields(&w.t(), &got.kept[0].entry)
            .unwrap()
    };
    let root = PqzPoolEntry {
        mark: POOL_ENTRY_HEAD,
        by_deposit: false,
        leaf_index: own.1,
        version: 0,
        k: 0,
        other: true,
        word: q.terms().a_k,
        ..e
    };
    let got = resent(&w.hist, &w.payer, &q, &root, false);
    assert_eq!(got.err(), refused);
}
