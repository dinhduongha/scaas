# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 24: the public signing key and KEM keys of a served UA, read after the answer (VS-0027)."""

_KEPT, _CHECKS = (f"{SVC}/src/{f}.rs" for f in ("kept", "checks"))
_ALL, _AGAIN = (
    "a_served_uas_public_keys_are_kept_by_default",
    "views_are_read_again_after_a_start_or_a_day_and_not_before",
)
_JOINS, _MAJORITY = "kept_key_joins_no_request_and_names_no_other_ua", "under_majority_an_item_is_what_most_nodes_gave"
_KEYS_OF = "self.kept.keys_of(nodes, self.registry, block, uas, now);"


def _m(name, edits, test):
    return (name, edits, svc("lean_keep", test), test)


TASKS["24"] = [
    _m(
        "answer-waits-for-the-keeping-read",
        [(_CHECKS, _KEYS_OF, _KEYS_OF + " self.kept.settled().await;")],
        "answer_is_given_before_the_keeping_read_ends",
    ),
    _m(
        "kem-key-kept-for-a-refused-request",
        [
            (
                _CHECKS,
                "let outcome = s.verdict_of(at, r, &t, hash).await?.into();",
                "let nodes = (s.chain.clone(), s.strict.clone());\n        "
                "s.kept.keys_of(nodes, s.registry, at.block, uas.clone(), (s.clock)());\n        "
                "let outcome = s.verdict_of(at, r, &t, hash).await?.into();",
            )
        ],
        "refused_request_keeps_no_key_of_its_uas_and_reads_none",
    ),
    _m(
        "kept-key-holds-the-request-id",
        [
            (_CHECKS, _KEYS_OF, "self.kept.keys_of(nodes, self.registry, block, uas, now, r.id);"),
            (_KEPT, "        now: u64,\n    ) {", "        now: u64,\n        request: B256,\n    ) {"),
            (
                _KEPT,
                "Ok(items) => kept.put_keys(items).await,",
                "Ok(items) => kept.put_keys(items.into_iter().map(|(k, id, i)| (k, id, [&i[..], &request[..]].concat())).collect()).await,",
            ),
        ],
        _JOINS,
    ),
    _m(
        "read-time-in-the-store",
        [
            (
                _KEPT,
                "Ok(items) => kept.put_keys(items).await,",
                "Ok(items) => kept.put_keys(items.into_iter().map(|(k, id, i)| (k, id, [&i[..], &now.to_be_bytes()].concat())).collect()).await,",
            )
        ],
        _JOINS,
    ),
    _m(
        "ua-read-again-within-the-day",
        [(_KEPT, "now < t.saturating_add(AGAIN)", "now < t.saturating_add(AGAIN - 1)")],
        _AGAIN,
    ),
    _m(
        "ua-never-read-again",
        [(_KEPT, "read.get(&ua).is_some_and(|t| now < t.saturating_add(AGAIN))", "read.contains_key(&ua)")],
        _AGAIN,
    ),
    _m(
        "rotated-key-overwrites-the-old-item",
        [
            (
                _KEPT,
                "[&ua[..], &registry[..], &[family], &v, &hash[..]].concat()",
                "let _ = (&v, hash);\n                [&ua[..], &registry[..], &[family]].concat()",
            ),
            (
                _KEPT,
                '" ORDER BY at DESC LIMIT 1), 0), ?, ?) ON CONFLICT DO NOTHING"',
                '" ORDER BY at DESC LIMIT 1), 0), ?, ?) ON CONFLICT (id) DO UPDATE SET item = excluded.item"',
            ),
        ],
        _AGAIN,
    ),
    (
        "kept-key-id-without-the-chain",
        [(_KEPT, "[&[kind], of, &self.chain_uid[..]].concat()", "[&[kind], of].concat()")],
        svc("--lib", "a_registrys_own_key_stands_by_its_record"),
        "a_registrys_own_key_stands_by_its_record",
    ),
    _m("zether-family-read", [(_KEPT, "const PQZ_POOL: u8 = 2;", "const PQZ_POOL: u8 = 1;")], _ALL),
    _m(
        "payment-family-read-where-it-is-not-listed",
        [
            (
                _KEPT,
                "if read_at(at, registry, listed).await?.bit(PQZ_POOL.into()) {",
                "if !read_at(at, registry, listed).await?.is_zero() || PQZ_POOL > 0 {",
            )
        ],
        "the_pools_payment_key_is_read_where_the_release_lists_its_family",
    ),
    _m(
        "item-kept-on-one-node-under-majority",
        [(_KEPT, "let read = match &strict {", "let read = match &strict.as_ref().filter(|_| false) {")],
        _MAJORITY,
    ),
    _m(
        "keeping-read-at-the-pools-own-block",
        [(_KEPT, "(BlockChoice::Depth(1), Some(block))", "(BlockChoice::Depth(1), None)")],
        _MAJORITY,
    ),
    _m(
        "keeping-read-at-the-head",
        [
            (
                _KEPT,
                "None => of.by_the_first_node(&*chain, block).await,",
                "None => {\n                        let _ = block;\n                        of.by_the_first_node(&*chain, Block::Number(101)).await\n                    }",
            )
        ],
        _ALL,
    ),
    _m(
        "served-uas-without-the-subject",
        [(_CHECKS, "uas.push(r.subject);", "uas.retain(|u| *u != r.subject);")],
        _JOINS,
    ),
    _m(
        "failed-ua-read-twice-for-a-request",
        [(_KEPT, "uas.into_iter().collect::<HashSet<_>>()", "uas")],
        "keeping_read_that_fails_keeps_nothing_and_changes_no_verdict",
    ),
    _m(
        "part-of-a-ua-kept-when-a-read-fails",
        [
            (
                _KEPT,
                "let r = read_at(at, registry, IUARegistry::kemKeyOfCall { ua }).await?;",
                "let Ok(r) = read_at(at, registry, IUARegistry::kemKeyOfCall { ua }).await else { return Ok(items) };",
            )
        ],
        "keeping_read_that_fails_keeps_nothing_and_changes_no_verdict",
    ),
]
