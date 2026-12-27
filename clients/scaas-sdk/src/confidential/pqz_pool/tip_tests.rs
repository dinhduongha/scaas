// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
use super::super::door::free;
use super::super::pages::{El, NAMED_ASP, SUNK};
use super::super::scan::PqzAnonAspLists;
use super::super::world::{token_words, World};
use crate::text::hex;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::PqzPoolHandles;
use serde_json::{json, Value};

/// The root the path `p` leads to.
fn top(p: &Value) -> Value {
    let b = json!({"token": token_words(), "path": p});
    free("poolPathRoot", &b, &PqzPoolHandles::default()).unwrap()["root"].clone()
}

/// PQP-0116: a note's path is rebuilt from the kept leaves and what the head added, and leads to the head's newest root. The request
/// names the first leaf not kept, never the note's.
#[tokio::test(flavor = "multi_thread")]
async fn the_path_of_a_note_leads_to_the_heads_newest_root() {
    let mut w = World::payee(false).await;
    for k in [5, 6] {
        w.sim.paid(400, false, (1, k));
    }
    w.land();
    w.scan().await;
    for k in [7, 8, 9] {
        w.sim.paid(400, false, (1, k));
    }
    w.land();
    w.asked();
    w.at_tip(async |t, _, kept| {
        assert_eq!((kept.len(), t.leaves.len()), (2, 3));
        for i in [0, 1] {
            let n = t.note(&token_words(), kept, i).unwrap();
            assert_eq!(n["path"]["index"], json!(i));
            assert_eq!(n["path"]["leaf"], json!(hex(kept[i as usize].as_slice())));
            assert_eq!(top(&n["path"]), json!(hex(t.head.roots[0].as_slice())));
            assert_eq!(
                (&n["roots"][0], &n["leafCount"]),
                (&top(&n["path"]), &json!(5))
            );
        }
        // leaves that are not the root's
        let other = [kept[1], kept[0]];
        assert!(matches!(
            t.note(&token_words(), &other, 0),
            Err(SdkError::Rpc(_))
        ));
    })
    .await;
    let asked = w.asked();
    let leaves: Vec<&String> = asked.iter().filter(|l| l.contains("leaves")).collect();
    assert!(
        leaves.len() == 1 && leaves[0].ends_with("leaves 2+3"),
        "{asked:?}"
    );
}

/// PQP-0092: a label's path at either association step; an excluded label has none, nor has a deposit still in the sink.
#[tokio::test(flavor = "multi_thread")]
async fn the_path_of_a_label_leads_to_the_association_root() {
    for step in [1, 2] {
        let mut w = World::payee(false).await;
        w.node.s.lock().unwrap().step = step;
        for k in [5, 6, 7] {
            w.sim.paid(400, false, (1, k));
        }
        w.excluded.insert(1);
        w.land();
        w.scan().await;
        w.at_tip(async |mut t, kept, _| {
            for no in [0, 2] {
                let a = t.association(&token_words(), kept, no).await.unwrap();
                assert_eq!(a["path"]["index"], json!(no), "step {step}");
                assert_eq!(top(&a["path"]), json!(hex(t.head.assoc[0].as_slice())));
                assert_eq!(a["roots"][0], top(&a["path"]));
            }
            let of = async |t: &super::Tip, no| t.association(&token_words(), kept, no).await;
            assert!(matches!(of(&t, 1).await, Err(SdkError::Argument)));
            assert!(matches!(of(&t, 3).await, Err(SdkError::Argument)));
            t.deposits[2].status = SUNK;
            assert!(matches!(of(&t, 2).await, Err(SdkError::Argument)));
            // a root that is not the deposits'
            t.head.assoc[0] = El::repeat_byte(1);
            assert!(matches!(of(&t, 0).await, Err(SdkError::Rpc(_))));
        })
        .await;
    }
}

/// PQP-0092: under `NAMED_ASP` the proof uses the newest of the head's roots whose kept list names the label, one the final block does
/// not have among them.
#[tokio::test(flavor = "multi_thread")]
async fn a_label_is_proved_in_the_newest_list_of_the_head_that_names_it() {
    let mut w = World::payee(false).await;
    w.node.s.lock().unwrap().association = NAMED_ASP;
    for k in [5, 6, 7] {
        w.sim.paid(400, false, (1, k));
    }
    w.land();
    let label = |no| super::super::asp::label(&token_words(), no).unwrap();
    let list = |l: &[(u32, El)]| {
        let one = |(p, l): &(u32, El)| [&p.to_be_bytes()[..], l.as_slice()].concat();
        let b: Vec<u8> = l.iter().flat_map(one).collect();
        let a = super::super::asp::parse(&token_words(), &b, u64::MAX).unwrap();
        (hex(&b), a.root)
    };
    let (both, r0) = list(&[(0, label(0)), (u32::MAX, label(1))]);
    let (one, r1) = list(&[(7, label(0))]);
    {
        let mut s = w.node.s.lock().unwrap();
        (s.asp, s.asp_head) = (vec![r0], vec![r1]);
    }
    w.r.asp = Some(PqzAnonAspLists {
        limit: 1 << 20,
        lists: vec![both, one],
    });
    w.scan().await;
    w.at_tip(async |t, kept, _| {
        for (no, root, at) in [(0, r1, 7), (1, r0, u32::MAX)] {
            let a = t.association(&token_words(), kept, no).await.unwrap();
            assert_eq!(a["path"]["index"], json!(at));
            assert_eq!(top(&a["path"]), json!(hex(root.as_slice())));
            assert_eq!(a["roots"], json!([hex(r1.as_slice()), hex(r0.as_slice())]));
        }
        let none = t.association(&token_words(), kept, 2).await;
        assert!(matches!(none, Err(SdkError::Argument)));
    })
    .await;
}
