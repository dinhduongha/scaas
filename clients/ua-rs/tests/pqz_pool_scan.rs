// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 16 (PQP-0112, PQP-0092's per-record scan, PQP-0126's versions; controller call 11; R2-1, R2-6, X5-3; A-4):
//! `poolScan` over the words of `entries.json`'s scripted history replayed by `tests/support/pool_history.rs`, extended by
//! deliveries the product's payer sealed to the payee; each note's leaf rebuilt before it is reported; the kept entries sealed
//! per handle, rechecked against the read's words and counts before any use; the SDK's own records in their second form.
//! UNAUDITED.
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
use pqz_ffi::pool::hash as ph;
use scaas_ua::facade::pqz_pool::{
    deposit_lines, Elem, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolDomain, PqzPoolIdentity,
    PqzPoolIssueRead, PqzPoolModes, PqzPoolPages, PqzPoolPublicArgs, PqzPoolRecordScope,
    PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolScanned, PqzPoolSpend, PqzPoolToken,
    POOL_SCAN_MAX,
};
use scaas_ua::wallet::{Error, Expect, PqzPoolPayee, Wallet};
use serde_json::Value;

include!("support/pool_history.rs");

const PAYER: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PAYEE: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const PAYER_UA: [u8; 32] = [0x51; 32];
const PAYEE_UA: [u8; 32] = [0x52; 32];
const VARIANT: &str = "k4-precompile-mds-all-A0C0L0U0";
const V: u64 = 10_000_000_000_007;

fn wallet(words: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}
fn elem(b: &[u8]) -> Elem {
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

/// The payer, the payee and the replayed history.
struct World {
    _w: (Wallet, Wallet),
    payer: PqzPoolSpend,
    payee: PqzPoolSpend,
    hist: History,
}
fn world() -> World {
    let (a, b) = (wallet(PAYER), wallet(PAYEE));
    World {
        payer: a.pqz_pool_spend(PAYER_UA).unwrap(),
        payee: b.pqz_pool_spend(PAYEE_UA).unwrap(),
        _w: (a, b),
        hist: History::entries(VARIANT),
    }
}

/// A request the payee issued, read as the payer reads it.
struct Req(Value, PqzPoolRequest);
impl Req {
    fn terms(&self) -> PqzPoolPayee {
        let b = |k: &str| history_hex(&self.0[k]);
        PqzPoolPayee {
            recipient: b("recipient").try_into().unwrap(),
            kem_version: u64::from_be_bytes(b("kemVersion").try_into().unwrap()),
            kem_pk_hash: b("kemPkHash").try_into().unwrap(),
            k: u32::from_be_bytes(b("k").try_into().unwrap()),
            a_k: elem(&b("aK")),
        }
    }
}

impl World {
    fn t(&self) -> PqzPoolToken {
        self.hist.token
    }
    fn hash(&self, version: u64) -> [u8; 32] {
        self.payee.payment_kem_key(version).unwrap().kem_pk_hash()
    }
    fn request(&self, version: u64, k: u32) -> Req {
        let read = PqzPoolIssueRead {
            kem_pk_hash: self.hash(version),
            record: None,
            reads_agreed: true,
        };
        let f = self
            .payee
            .issue_request(&self.t(), version, k, &read, None)
            .unwrap();
        let r = PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap();
        Req(f, r)
    }
    /// The payer's public deposit of `V` to the request `(version, k)`, landed on the history: its `(depositNo, leafIndex)`.
    fn pay(&mut self, version: u64, k: u32, creator: bool) -> (u64, u32) {
        let q = self.request(version, k);
        let t = self.t();
        let domain = PqzPoolDomain {
            contract: t.token,
            chain_id: 22779,
            chain_uid: t.chain_uid,
        };
        let modes = PqzPoolModes {
            creator,
            named_asp: false,
            reads_agreed: true,
        };
        let a = PqzPoolPublicArgs {
            token: &t,
            domain: &domain,
            modes,
            denomination: V,
            payee: Some(&q.1),
            batch: "0",
            nonce: "1",
            valid_until_block: 900,
        };
        let e = Expect::PqzPoolPublicDeposit {
            token: t.token,
            chain_id: 22779,
            chain_uid: t.chain_uid,
            depositor: PAYER_UA,
            denomination: V,
            creator,
            payee: Some(q.terms()),
            batch: "0".into(),
            nonce: "1".into(),
            valid_until_block: 900,
        };
        let l = deposit_lines(modes, true, false, false, None, None, None);
        let d = self
            .payer
            .seal_and_sign_public_deposit(&a, &e, &l, None)
            .unwrap()
            .deposit;
        let x = |k: &str| history_hex(&d["delivery"][k]);
        let p = history_digest(&d["precommitment"]);
        self.hist.public_deposit(
            p,
            V,
            creator,
            Some((x("kemCt"), x("sealedNote"), x("creatorMemo"))),
        )
    }
    fn versions(&self) -> Vec<(u64, [u8; 32])> {
        vec![(1, self.hash(1)), (2, self.hash(2))]
    }
}

/// A scan of `h`'s read by `f(handle)`: every word of the history given.
fn scan_all(
    w: &World,
    hist: &History,
    kept: &[&str],
    f: impl Fn(&PqzPoolPages) -> scaas_ua::wallet::Result<PqzPoolScanned>,
) -> scaas_ua::wallet::Result<PqzPoolScanned> {
    let (l, d, v) = (hist.leaves(), hist.deposits(), w.versions());
    f(&hist.pages(&l, &d, &v, kept, false))
}

#[test]
fn scan_finds_received_notes() {
    let mut w = world();
    let before = w.hist.next_index;
    let (n1, i1) = w.pay(1, 1, false);
    let (n2, i2) = w.pay(1, 2, false);
    assert_eq!(u64::from(i1), before, "landed after the replayed history");
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let got: Vec<_> = s
        .notes
        .iter()
        .map(|n| {
            (
                n.identity,
                n.position,
                n.v,
                n.beta,
                n.k,
                n.kem_version,
                n.deposit_no,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (PqzPoolIdentity::Deposit(n1), Some(i1), V, false, 1, 1, n1),
            (PqzPoolIdentity::Deposit(n2), Some(i2), V, false, 2, 1, n2),
        ]
    );
    assert_eq!(s.kept.len(), 2);
    assert!(s.unmatched.is_empty());
    // the payer's root rebuilds none of the payee's hashes: no version taken, nothing found
    let s = scan_all(&w, &w.hist, &[], |p| w.payer.pool_scan(p)).unwrap();
    assert!(s.notes.is_empty() && s.kept.is_empty());
}

#[test]
fn scan_drops_a_note_whose_leaf_does_not_rebuild() {
    let mut w = world();
    let (_, i) = w.pay(1, 1, false);
    let control = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(control.notes.len(), 1, "control: the canonical leaf");
    let mut other = w.hist.clone();
    other.leaves.insert(i, [7; 8]);
    let s = scan_all(&w, &other, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert!(
        s.notes.is_empty() && s.kept.is_empty(),
        "another leaf there: dropped, nothing kept"
    );
    // the deposit record's commitment changed, the leaf as landed: dropped (R2-1)
    let mut other = w.hist.clone();
    let n = other.deposit_count - 1;
    other.deposits.get_mut(&n).unwrap().commitment = [5; 8];
    let s = scan_all(&w, &other, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert!(s.notes.is_empty(), "another commitment: dropped");
}

#[test]
fn scan_incoming_handle_returns_no_nullifier() {
    let mut w = world();
    w.pay(1, 1, false);
    for creator in [false, true] {
        let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
        let p = w.hist.pages(&l, &d, &v, &[], creator);
        let spend = w.payee.pool_scan(&p).unwrap();
        assert!(
            spend.notes[0].nullifier.is_some(),
            "control: the spend handle's"
        );
        let full = w.payee.full_view().unwrap().pool_scan(&p).unwrap();
        assert_eq!(
            full.notes[0].nullifier, spend.notes[0].nullifier,
            "the full handle's is the same"
        );
        for inc in [
            w.payee.incoming_view(None).unwrap(),
            w.payee.incoming_view(Some(1)).unwrap(),
        ] {
            let s = inc.pool_scan(&p).unwrap();
            assert_eq!(s.notes.len(), 1, "the incoming handle finds the note");
            assert_eq!(
                s.notes[0].nullifier, None,
                "creator {creator}: no nullifier on an incoming handle"
            );
        }
    }
}

#[test]
fn scan_returns_the_opening_version() {
    let mut w = world();
    let (n1, _) = w.pay(1, 4, false);
    let (n2, _) = w.pay(2, 4, false);
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let got: Vec<_> = s
        .notes
        .iter()
        .map(|n| (n.deposit_no, n.k, n.kem_version))
        .collect();
    assert_eq!(
        got,
        [(n1, 4, 1), (n2, 4, 2)],
        "one k under two versions told apart"
    );
}

#[test]
fn scan_takes_a_new_version_only_when_the_root_rebuilds_it() {
    let mut w = world();
    w.pay(2, 1, false);
    let (l, d) = (w.hist.leaves(), w.hist.deposits());
    let wrong = [(1, w.hash(1)), (2, [0xEE; 32])];
    let s = w
        .payee
        .pool_scan(&w.hist.pages(&l, &d, &wrong, &[], false))
        .unwrap();
    assert!(
        s.notes.is_empty(),
        "version 2 read under another hash: not taken"
    );
    let right = [(1, w.hash(1)), (2, w.hash(2))];
    let s = w
        .payee
        .pool_scan(&w.hist.pages(&l, &d, &right, &[], false))
        .unwrap();
    assert_eq!(s.notes.len(), 1, "control: its own hash");
    // a per-version handle takes its own version only
    let s = w
        .payee
        .incoming_view(Some(1))
        .unwrap()
        .pool_scan(&w.hist.pages(&l, &d, &right, &[], false))
        .unwrap();
    assert!(
        s.notes.is_empty(),
        "version 1's handle: version 2's note not opened"
    );
}

#[test]
fn scan_refuses_bad_pages_before_the_key() {
    let mut w = world();
    w.pay(1, 1, false);
    let (l, d, v) = (w.hist.leaves(), w.hist.deposits(), w.versions());
    let good = w.hist.pages(&l, &d, &v, &[], false);
    assert_eq!(w.payee.pool_scan(&good).unwrap().notes.len(), 1, "control");
    let bad_rec = {
        let mut r = w.hist.deliveries.clone();
        r[0].kem_ct.pop();
        r
    };
    let q = ph::constants(w.t().set, w.t().matrix).q;
    let bad_leaf = {
        let mut l = l.clone();
        l[0].1[0] = q;
        l
    };
    let twice = [l.clone(), l[..1].to_vec()].concat();
    let cases: Vec<(&str, PqzPoolPages)> = vec![
        (
            "no reads agreed",
            PqzPoolPages {
                reads_agreed: false,
                ..good
            },
        ),
        (
            "no leaf count",
            PqzPoolPages {
                next_index: None,
                ..good
            },
        ),
        (
            "no deposit count",
            PqzPoolPages {
                deposit_count: None,
                ..good
            },
        ),
        (
            "past the delivery count",
            PqzPoolPages {
                delivery_count: 0,
                ..good
            },
        ),
        (
            "kemCt short",
            PqzPoolPages {
                deliveries: &bad_rec,
                ..good
            },
        ),
        (
            "a word >= q",
            PqzPoolPages {
                leaves: &bad_leaf,
                ..good
            },
        ),
        (
            "a leaf given twice",
            PqzPoolPages {
                leaves: &twice,
                ..good
            },
        ),
    ];
    for (name, p) in cases {
        assert_eq!(
            w.payee.pool_scan(&p).unwrap_err(),
            Error::Argument,
            "{name}"
        );
    }
    let opening = PqzPoolPages {
        opening: true,
        ..good
    };
    assert_eq!(
        w.payee.pool_scan(&opening).unwrap_err(),
        Error::KindUnavailable,
        "openings: not built"
    );
}

// ------------------------------------------------------------------ the kept entries

#[test]
fn kept_box_round_trips() {
    let mut w = world();
    let (n1, _) = w.pay(1, 1, false);
    let (n2, _) = w.pay(1, 2, false);
    let first = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let mut bare = w.hist.clone();
    bare.deliveries.clear();
    // each earlier entry, handed back alone, is still used (no entry displaced; R2-6)
    for (k, n) in first.kept.iter().zip([n1, n2]) {
        let s = scan_all(&w, &bare, &[k.entry.as_str()], |p| w.payee.pool_scan(p)).unwrap();
        assert_eq!(s.notes.len(), 1, "from the box alone, the record withheld");
        assert_eq!(s.notes[0].identity, PqzPoolIdentity::Deposit(n));
        assert_eq!(
            s.notes[0].nullifier,
            first.notes[if n == n1 { 0 } else { 1 }].nullifier
        );
        assert!(
            s.kept.is_empty() && s.unmatched.is_empty(),
            "nothing new, nothing unmatched"
        );
    }
    // the box beside the records: one note each, not two
    let both: Vec<&str> = first.kept.iter().map(|k| k.entry.as_str()).collect();
    let s = scan_all(&w, &w.hist, &both, |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.notes.len(), 2);
    assert!(s.kept.is_empty(), "already kept: not sealed again");
}

#[test]
fn kept_box_of_another_handle_refused() {
    let mut w = world();
    w.pay(1, 1, false);
    let full = w.payee.full_view().unwrap();
    let spent = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let viewed = scan_all(&w, &w.hist, &[], |p| full.pool_scan(p)).unwrap();
    let (s, f) = (spent.kept[0].entry.as_str(), viewed.kept[0].entry.as_str());
    assert!(
        scan_all(&w, &w.hist, &[s], |p| w.payee.pool_scan(p)).is_ok(),
        "control: its own box"
    );
    assert!(
        scan_all(&w, &w.hist, &[f], |p| full.pool_scan(p)).is_ok(),
        "control: the full handle's own"
    );
    assert_eq!(
        scan_all(&w, &w.hist, &[f], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "the full handle's box on the spend handle of one UA"
    );
    assert_eq!(
        scan_all(&w, &w.hist, &[s], |p| full.pool_scan(p)).unwrap_err(),
        Error::Argument
    );
    assert_eq!(
        scan_all(&w, &w.hist, &[s], |p| w.payer.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "another UA's"
    );
    // another pool: the associated data holds chainUid and token
    let mut other = w.hist.clone();
    other.token.token = [0x99; 20];
    assert_eq!(
        scan_all(&w, &other, &[s], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "another pool's"
    );
}

#[test]
fn kept_box_one_byte_off_and_over_its_bounds_refused() {
    let mut w = world();
    w.pay(1, 1, false);
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    let at = k.find("\"ct\":\"").unwrap() + 10;
    let mut off = k.clone().into_bytes();
    off[at] = if off[at] == b'A' { b'B' } else { b'A' };
    let off = String::from_utf8(off).unwrap();
    assert_eq!(
        scan_all(&w, &w.hist, &[&off], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "one byte off"
    );
    let long = format!("{k} ");
    assert_eq!(
        scan_all(&w, &w.hist, &[&long], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "over its length"
    );
    let many = vec![k.as_str(); POOL_SCAN_MAX + 1];
    assert_eq!(
        scan_all(&w, &w.hist, &many, |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "one entry over"
    );
    let most = vec![k.as_str(); POOL_SCAN_MAX];
    assert_eq!(
        scan_all(&w, &w.hist, &most, |p| w.payee.pool_scan(p))
            .unwrap()
            .notes
            .len(),
        1,
        "control: at the count"
    );
}

#[test]
fn kept_entry_rechecked_after_replay() {
    let mut w = world();
    let (n, i) = w.pay(1, 1, false);
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    let mut other = w.hist.clone();
    other.deliveries.clear();
    other.leaves.insert(i, [3; 8]);
    let s = scan_all(&w, &other, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert!(s.notes.is_empty(), "another leaf: not used");
    assert_eq!(
        s.unmatched,
        [PqzPoolIdentity::Deposit(n)],
        "named by its key"
    );
    // the deposit record's leaf index changed, the leaf word as kept: unmatched (R2-1)
    let mut other = w.hist.clone();
    other.deliveries.clear();
    // the record names another index, whose word is this note's leaf: a replacement branch moved the deposit
    other.deposits.get_mut(&n).unwrap().leaf_index = i - 1;
    let own = other.leaves[&i];
    other.leaves.insert(i - 1, own);
    let s = scan_all(&w, &other, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 1),
        "another leaf index in the record"
    );
    let mut other = w.hist.clone();
    other.deliveries.clear();
    other.deposits.get_mut(&n).unwrap().commitment = [4; 8];
    let s = scan_all(&w, &other, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 1),
        "another commitment in the record"
    );
    let s = scan_all(&w, &w.hist, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (1, 0),
        "control: the canonical words"
    );
}

#[test]
fn kept_entry_past_the_canonical_end_unmatched() {
    let mut w = world();
    let (n, i) = w.pay(1, 1, false);
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    let id = PqzPoolIdentity::Deposit(n);
    let own_leaf = w.hist.leaves[&i];
    let v = w.versions();
    let run = |h: &History, l: &[(u32, Elem)], d: &[(u64, PqzPoolDepositWords)]| {
        w.payee.pool_scan(&h.pages(l, d, &v, &[&k], false)).unwrap()
    };
    // the last insert gone (the deposit record kept): the leaf count at its leaf index
    let cut = {
        let mut h = w.hist.clone();
        h.next_index = u64::from(i);
        h.leaves.remove(&i);
        h.deliveries.clear();
        h
    };
    let d = cut.deposits();
    for (name, l) in [
        ("no leaf word", cut.leaves()),
        ("a zero word", [cut.leaves(), vec![(i, [0; 8])]].concat()),
        (
            "the entry's own leaf word",
            [cut.leaves(), vec![(i, own_leaf)]].concat(),
        ),
    ] {
        let s = run(&cut, &l, &d);
        assert_eq!(
            (s.notes.len(), s.unmatched.clone()),
            (0, vec![id]),
            "leaf count at it, {name}"
        );
    }
    let below = History {
        next_index: u64::from(i) - 1,
        ..cut.clone()
    };
    assert_eq!(
        run(&below, &below.leaves(), &d).unmatched,
        [id],
        "leaf count below it"
    );
    // the last deposit gone: the deposit count at its number
    let gone = w.hist.without_last_deposit();
    for h in [
        gone.clone(),
        History {
            deposit_count: gone.deposit_count - 1,
            ..gone.clone()
        },
    ] {
        let s = run(&h, &h.leaves(), &[(n, w.hist.deposits[&n])]);
        assert_eq!(
            (s.notes.len(), s.unmatched.clone()),
            (0, vec![id]),
            "deposit count at or below it"
        );
    }
    // controls: the counts above it with the canonical words, used; with the words withheld, not used and not named
    let s = run(&w.hist, &w.hist.leaves(), &w.hist.deposits());
    assert_eq!((s.notes.len(), s.unmatched.len()), (1, 0));
    let s = run(&w.hist, &[], &w.hist.deposits());
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 0),
        "its leaf word withheld"
    );
    let s = run(&w.hist, &w.hist.leaves(), &[]);
    assert_eq!(
        (s.notes.len(), s.unmatched.len()),
        (0, 0),
        "its deposit record withheld"
    );
}

#[test]
fn entry_under_another_name_not_used_there() {
    let mut w = world();
    let (n1, _) = w.pay(1, 1, false);
    let (n2, _) = w.pay(1, 2, false);
    let first = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let mut only2 = w.hist.clone();
    only2.deliveries.retain(|d| d.deposit_no == n2);
    // the entry of n1 handed beside n2's record: the answer names it by its sealed key, n1
    let s = scan_all(&w, &only2, &[first.kept[0].entry.as_str()], |p| {
        w.payee.pool_scan(p)
    })
    .unwrap();
    let ids: Vec<_> = s.notes.iter().map(|n| n.identity).collect();
    assert_eq!(
        ids,
        [PqzPoolIdentity::Deposit(n1), PqzPoolIdentity::Deposit(n2)]
    );
    assert_eq!(s.kept.len(), 1, "n2 newly kept");
    assert_eq!(s.kept[0].identity, PqzPoolIdentity::Deposit(n2));
}

#[test]
fn scan_answer_holds_no_secret_in_debug() {
    let mut w = world();
    w.pay(1, 1, false);
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let dbg = format!("{:?}", s.notes);
    assert!(
        !dbg.contains(&V.to_string()),
        "Debug shows no amount: {dbg}"
    );
}

/// The kept entry is sealed: neither `ρ` nor the note's words appear in its bytes.
#[cfg(feature = "vectors")]
#[test]
fn kept_box_holds_no_clear_entry() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use scaas_ua::facade::pqz_pool::PqzPoolDeliveryAt;
    let mut w = world();
    let (n, _) = w.pay(1, 1, false);
    let r = &w.hist.deliveries[0];
    let at = PqzPoolDeliveryAt {
        chain_uid: w.t().chain_uid,
        token: w.t().token,
        deposit_no: n,
        kem_version: 1,
        kem_ct: r.kem_ct.clone(),
        sealed_note: r.sealed_note.clone(),
        commitment: Some(w.hist.deposits[&n].commitment),
        leaf: None,
    };
    let note = w.payee.vectors_open_note(&at).unwrap();
    let rho: Vec<u8> = note.rho.iter().flat_map(|x| x.to_be_bytes()).collect();
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    let k: Value = serde_json::from_str(&s.kept[0].entry).unwrap();
    let ct = Base64UrlUnpadded::decode_vec(k["ct"].as_str().unwrap()).unwrap();
    assert!(
        !ct.windows(8).any(|x| rho.chunks(8).any(|r| r == x)),
        "no word of ρ in the box"
    );
    // two scans of one content seal under two IVs
    let s2 = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert_ne!(
        s.kept[0].entry, s2.kept[0].entry,
        "a fresh IV at every seal"
    );
}

/// A change delivered at the next leaf (the payer's seal, the leaf as the contract computes it) is kept under its leaf index;
/// a pending deposit's recheck is not needed for it.
#[cfg(feature = "vectors")]
#[test]
fn change_kept_under_its_leaf_index() {
    use scaas_ua::facade::pqz_pool::{MemoId, PqzPoolNote};
    let mut w = world();
    let q = w.request(1, 5);
    let rho = [11, 12, 13, 14, 15, 16, 17, 18];
    let no = 0u32; // the replayed history's deposit 0
    let hs = w.hist.hash();
    let leaf = hs.leaf(V, true, no, &hs.pre(&q.terms().a_k, &rho));
    let note = PqzPoolNote {
        v: V,
        beta: true,
        rho,
        deposit_no: no.into(),
        seed_leg: [0; 32],
    };
    let d = w
        .payer
        .vectors_seal_os(
            &q.1,
            &w.t(),
            &note,
            &leaf,
            &MemoId::Passed {
                nf: [1; 8],
                salt: [2; 16],
            },
        )
        .unwrap();
    let i = w
        .hist
        .change(leaf, (d.kem_ct, d.sealed_note, d.creator_memo));
    let s = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.notes.len(), 1);
    let n = &s.notes[0];
    assert_eq!(
        (n.identity, n.position, n.deposit_no, n.beta, n.k),
        (PqzPoolIdentity::Leaf(i), Some(i), 0, true, 5)
    );
    // its label's deposit past the count: unmatched (X5-3, a pass's sealed number)
    let k = s.kept[0].entry.clone();
    let mut h = w.hist.clone();
    h.deliveries.clear();
    h.deposit_count = 0;
    let s = scan_all(&w, &h, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.unmatched, [PqzPoolIdentity::Leaf(i)]);
}

// ------------------------------------------------------------------ the SDK's own records (A-4)

#[test]
fn record_round_trip_after_restart() {
    let w = world();
    let r = w
        .payee
        .pool_record_seal(2, &PqzPoolRecordScope::Ua, b"a role-2 attestation")
        .unwrap();
    drop(w);
    let restarted = wallet(PAYEE);
    let again = restarted.pqz_pool_spend(PAYEE_UA).unwrap();
    assert_eq!(
        &**again
            .pool_record_open(2, &PqzPoolRecordScope::Ua, &r)
            .unwrap(),
        b"a role-2 attestation"
    );
}

#[test]
fn record_refused_under_other_ua_type_or_scope() {
    let w = world();
    let t = w.t();
    let pool = PqzPoolRecordScope::Pool {
        chain_uid: t.chain_uid,
        token: t.token,
    };
    let r = w.payee.pool_record_seal(2, &pool, b"x").unwrap();
    assert!(w.payee.pool_record_open(2, &pool, &r).is_ok(), "control");
    let other = PqzPoolRecordScope::Pool {
        chain_uid: t.chain_uid,
        token: [0x77; 20],
    };
    for (name, got) in [
        ("another type", w.payee.pool_record_open(3, &pool, &r)),
        (
            "another scope",
            w.payee.pool_record_open(2, &PqzPoolRecordScope::Ua, &r),
        ),
        ("another pool", w.payee.pool_record_open(2, &other, &r)),
        ("another UA", w.payer.pool_record_open(2, &pool, &r)),
        (
            "another tier",
            w.payee.full_view().unwrap().pool_record_open(2, &pool, &r),
        ),
    ] {
        assert_eq!(got.unwrap_err(), Error::Argument, "{name}");
    }
    assert_eq!(
        w.payee
            .pool_record_seal(
                2,
                &pool,
                &vec![0; scaas_ua::facade::pqz_pool::POOL_RECORD_MAX + 1]
            )
            .unwrap_err(),
        Error::Argument
    );
}

#[test]
fn entry_and_record_never_cross() {
    let mut w = world();
    w.pay(1, 1, false);
    let t = w.t();
    let pool = PqzPoolRecordScope::Pool {
        chain_uid: t.chain_uid,
        token: t.token,
    };
    let k = scan_all(&w, &w.hist, &[], |p| w.payee.pool_scan(p))
        .unwrap()
        .kept[0]
        .entry
        .clone();
    for kind in 0..=255u8 {
        assert!(
            w.payee.pool_record_open(kind, &pool, &k).is_err(),
            "an entry refused by the record call"
        );
    }
    // a record of an entry's plaintext length has an entry's form length: refused by the associated data, not the length
    let r = w.payee.pool_record_seal(1, &pool, &[0; 194]).unwrap();
    assert_eq!(r.len(), scaas_ua::facade::pqz_pool::POOL_ENTRY_LEN);
    assert_eq!(
        scan_all(&w, &w.hist, &[&r], |p| w.payee.pool_scan(p)).unwrap_err(),
        Error::Argument,
        "a record refused as an entry"
    );
}

/// A deposit's delivery kept while pending (leaf index 2^32 − 1) is not re-keyed when its step 2 lands: the scan finds it at its
/// leaf through the deposit record and returns it sealed again with that leaf index, under the same key.
#[cfg(feature = "vectors")]
#[test]
fn pending_entry_sealed_again_once_landed() {
    use scaas_ua::facade::pqz_pool::{PqzPoolDeliveryAt, PqzPoolEntry, POOL_ENTRY_REOPENABLE};
    let mut w = world();
    let (n, i) = w.pay(1, 1, false);
    let r = w.hist.deliveries[0].clone();
    let at = PqzPoolDeliveryAt {
        chain_uid: w.t().chain_uid,
        token: w.t().token,
        deposit_no: n,
        kem_version: 1,
        kem_ct: r.kem_ct,
        sealed_note: r.sealed_note,
        commitment: Some(w.hist.deposits[&n].commitment),
        leaf: None,
    };
    let o = w.payee.vectors_open_note(&at).unwrap();
    let pending = PqzPoolEntry {
        mark: POOL_ENTRY_REOPENABLE,
        by_deposit: true,
        deposit_no: n,
        leaf_index: u32::MAX,
        version: 1,
        k: 1,
        v: o.v,
        beta: o.beta,
        rho: o.rho,
        seed_leg: o.seed_leg,
        other: false,
        word: [0; 8],
    };
    let k = w.payee.vectors_keep_entry(&w.t(), &pending).unwrap();
    let mut bare = w.hist.clone();
    bare.deliveries.clear();
    let s = scan_all(&w, &bare, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!((s.notes.len(), s.notes[0].position), (1, Some(i)));
    assert_eq!(s.kept.len(), 1, "sealed again");
    assert_eq!(
        s.kept[0].identity,
        PqzPoolIdentity::Deposit(n),
        "the same key"
    );
    let again = scan_all(&w, &bare, &[&s.kept[0].entry], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(
        (again.notes.len(), again.kept.len()),
        (1, 0),
        "the landed entry: used, nothing to seal"
    );
    // an entry that names another leaf index than the record's: unmatched
    let moved = PqzPoolEntry {
        leaf_index: i - 1,
        ..pending
    };
    let k = w.payee.vectors_keep_entry(&w.t(), &moved).unwrap();
    let s = scan_all(&w, &bare, &[&k], |p| w.payee.pool_scan(p)).unwrap();
    assert_eq!(s.unmatched, [PqzPoolIdentity::Deposit(n)]);
}
