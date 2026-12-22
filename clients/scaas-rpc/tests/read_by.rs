// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A kept answer under the current list and policy (`Pool::accepts`, ARCH-POS-0031 "Read policy for delivery replay").
use scaas_rpc::pool::{Pool, ReadBy};
use scaas_rpc::{Class, Endpoint, Policy, Purpose};

fn by(agreed: bool, s: &[&str]) -> ReadBy {
    ReadBy {
        agreed,
        sources: s.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn accepted_only_by_a_policy_that_would_take_it() {
    use Class::{Discovered as D, Named as N};
    use Policy::{Failover as F, StrictMajority as M};
    let one = by(false, &["a"]);
    let two = by(true, &["a", "b"]);
    // two sources named with no agreement between them (no read gives it: one endpoint answers alone)
    let apart = by(false, &["a", "b"]);
    for (what, classes, ids, policy, r, ok) in [
        ("the same source", vec![N], vec!["a"], F, &one, true),
        (
            "another first, the source still listed",
            vec![N, N],
            vec!["b", "a"],
            F,
            &one,
            true,
        ),
        ("the source removed", vec![N], vec!["b"], F, &one, false),
        (
            "the source now discovered",
            vec![N, D],
            vec!["b", "a"],
            F,
            &one,
            false,
        ),
        (
            "one source to the majority",
            vec![N, N, N],
            vec!["a", "b", "c"],
            M,
            &one,
            false,
        ),
        (
            "the majority to one of its members",
            vec![N],
            vec!["b"],
            F,
            &two,
            true,
        ),
        (
            "the majority to none of them",
            vec![N],
            vec!["c"],
            F,
            &two,
            false,
        ),
        (
            "the same majority",
            vec![N, N, N],
            vec!["a", "b", "c"],
            M,
            &two,
            true,
        ),
        (
            "a member replaced",
            vec![N, N, N],
            vec!["a", "d", "c"],
            M,
            &two,
            false,
        ),
        (
            "a list it is half of",
            vec![N; 4],
            vec!["a", "b", "c", "d"],
            M,
            &two,
            false,
        ),
        (
            "two sources that did not agree",
            vec![N, N, N],
            vec!["a", "b", "c"],
            M,
            &apart,
            false,
        ),
        (
            "no trusted member",
            vec![D, D, N],
            vec!["a", "b", "c"],
            M,
            &two,
            false,
        ),
    ] {
        let p = Pool::of_classes(&classes, policy, 1_000, true).unwrap();
        let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
        assert_eq!(p.accepts(&ids, r, Purpose::FeedsDecryption), ok, "{what}");
    }
}

/// The name tells endpoints apart as the list does and shows nothing of the URL; the query, where a key may stand, is not
/// in it.
#[test]
fn source_id_shows_nothing() {
    let id = |u: &str| Endpoint::named(u).unwrap().source_id();
    let a = id("https://node.example:8545/v2/k3y?apikey=s3cret");
    assert_eq!(a.len(), 64);
    assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(a, id("https://node.example:8545/v2/k3y?apikey=other"));
    for other in [
        "http://node.example:8545/v2/k3y",
        "https://node.example:8546/v2/k3y",
        "https://node2.example:8545/v2/k3y",
        "https://node.example:8545/v2/other",
    ] {
        assert_ne!(a, id(other), "{other}");
    }
}
