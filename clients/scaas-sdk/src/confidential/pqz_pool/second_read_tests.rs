// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a second auditor of a PQZ payment reads itself, over the scripted pool of the scan's tests: a hidden payout whose copies
//! `scaas-ua` encrypted. Every other stored form is read by `scaas-ua`'s own tests, over the contracts' rows. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::pqz_second_read::*;
use super::handoff::tests::VERIFIER;
use super::world::*;
use crate::op::{hex, KeyRef};
use crate::SdkError;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

impl World {
    /// The registry's record of `ua`'s key at version 1 points to the bytes `at` ([`World::keyed_own`]).
    fn holds(&self, ua: &[u8; 32], at: u8) {
        use crate::confidential::{pqz::key_maps, words::map_slot};
        let mut one = [0; 32];
        one[31] = 1;
        let keys = key_maps(&[0; 32], &TOKEN, ua).0;
        let slot = (low(REG), hex(&map_slot(&one, &keys)));
        let ptr = [&[0; 12][..], &[at; 20]].concat();
        self.node.c.lock().unwrap().storage.insert(slot, hex(&ptr));
    }
}

/// A payout of 300 to [`OTHER`] that names the wallet's own UA as its second auditor, at the position 5 of its list.
async fn landed() -> (World, [u8; 32], PqzSecondAuditorReadRequest) {
    let mut w = World::payee(false).await;
    let own = wallet(PAYEE);
    let ua = own.ua_key(0x0131, 0, 0).unwrap().ua().unwrap();
    w.keyed(1);
    let n = w.sim.public(1_000);
    let me = own.pqz_pool_spend(PAYEE_UA).unwrap();
    w.merged_to(&n, 300, &me, Some(ua));
    w.land();
    w.holds(&ua, 0x4d);
    let r = *w.node.s.lock().unwrap().second.keys().next().unwrap();
    let mut count = [0; 32];
    count[31] = 6;
    for (view, word) in [
        ("secondAuditorEntryCount(bytes32)", count),
        ("secondAuditorEntryAt(bytes32,uint64)", r),
    ] {
        w.answers(view, &word);
    }
    let q = PqzSecondAuditorReadRequest {
        second_auditor: KeyRef::Ua {
            seed: w.r.seed.clone(),
            kind: 0x0131,
            account: 0,
            index: 0,
        },
        chain: "local".into(),
        token: low(TOKEN),
        entry_ref: hex(&r),
    };
    (w, ua, q)
}

/// SAU-0040, SAU-0042: the list holds the entry at its own position alone, the read gives the leg, the reference and no payer, and the
/// disclosure opens that one copy.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_auditor_lists_reads_and_discloses() {
    let (w, ua, q) = landed().await;
    let c = w.sdk.confidential();
    let ask = |from| PqzSecondAuditorListRequest {
        chain: q.chain.clone(),
        token: q.token.clone(),
        ua: hex(&ua),
        from,
    };
    let l = c.pqz_second_auditor_list(ask(0)).await.unwrap();
    // the node answers one reference at every position: it is an entry at the one its own words name
    assert_eq!(
        (l.refused, l.next, l.complete),
        (vec![0, 1, 2, 3, 4], 6, true)
    );
    assert_eq!(l.entries.len(), 1);
    let e = &l.entries[0];
    assert_eq!((e.index, &e.entry_ref), (5, &q.entry_ref));
    assert_eq!((e.form, e.legs), (PqzSecondAuditorForm::PoolWithdraw, 1));
    assert_eq!((e.state_copy, e.landed_block), (false, 77));
    assert_eq!(code(c.pqz_second_auditor_list(ask(7)).await), "Argument");

    let a = c.pqz_second_auditor_read(q.clone()).await.unwrap();
    assert_eq!(a.payer, None, "a payout names no payer");
    assert_eq!(a.pay_id, hex(&[0x1d; 32]));
    assert_eq!(a.legs.len(), 1);
    assert_eq!(a.legs[0].amount.as_deref(), Some("300"));
    assert_eq!(
        (&a.place.entry_ref, a.place.landed_block),
        (&q.entry_ref, 77)
    );
    assert!(!format!("{a:?}").contains("300"), "no amount in a log");

    let of = |index| PqzSecondAuditorDisclosureRequest {
        entry: q.clone(),
        index,
    };
    let d = c.pqz_second_auditor_disclose(of(0)).await.unwrap();
    assert_eq!((d.amount.as_str(), d.key_version), ("300", 1));
    assert!(d.opening.len() > 2 && !format!("{d:?}").contains("300"));
    assert_eq!(code(c.pqz_second_auditor_disclose(of(1)).await), "Argument");
}

/// Each refusal of the read, by its name, beside the control that the same entry is read.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_auditor_s_read_is_refused_by_name() {
    let (w, ua, q) = landed().await;
    let c = w.sdk.confidential();
    let read = |q: PqzSecondAuditorReadRequest| c.pqz_second_auditor_read(q);
    assert_eq!(code(read(q.clone()).await), "ok", "control");
    let unknown = PqzSecondAuditorReadRequest {
        entry_ref: hex(&[9; 32]),
        ..q.clone()
    };
    assert_eq!(code(read(unknown).await), "Argument", "no such entry");
    let mut other = q.clone();
    if let KeyRef::Ua { index, .. } = &mut other.second_auditor {
        *index = 1;
    }
    assert_eq!(code(read(other).await), "Argument", "another UA's entry");
    // the two words name this one, and the list another reference at their position
    let was = {
        let mut c = w.node.c.lock().unwrap();
        let at = c.answers.last_mut().unwrap();
        std::mem::replace(&mut at.2, hex(&[9; 32]))
    };
    assert_eq!(code(read(q.clone()).await), "Argument", "not in the list");
    w.node.c.lock().unwrap().answers.last_mut().unwrap().2 = was;
    let pk = wallet(OWNER).pqz_key_version(0, 3, 1).unwrap().pk();
    w.keyed_own(ua, 0x6d, &pk);
    w.holds(&ua, 0x6d);
    assert_eq!(code(read(q.clone()).await), "LegKeyMismatch", "another key");
    // a token whose proofs its verifier checks: one name, before the key
    w.offchain(VERIFIER);
    assert_eq!(code(read(q).await), "PoolReleaseUnsupported");
}
