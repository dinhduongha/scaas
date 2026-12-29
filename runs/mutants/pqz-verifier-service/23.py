# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 23: the kept PQZ key: a hit stands only by its version's record, read on every request (VS-0027)."""

_KEPT, _LIB, _CHECKS = (f"{SVC}/src/{f}.rs" for f in ("kept", "lib", "checks"))
_OF = "KeyOf { ua, scope: scope.map(|s| s.at), version, h }"
_NONE = "Proven { ptr: Address::ZERO, pop_hash: B256::ZERO }"
# an id without the policy, the record's pointer or its proof's hash; an item found by its key alone, whatever its record's words
_ID = "[of, &strict, &record.ptr[..], &record.pop_hash[..]]"
_NO_PTR = (_KEPT, _ID, "[of, &strict, &record.pop_hash[..]]")
_NO_POP = (_KEPT, _ID, "[of, &strict, &record.ptr[..]]")
_ANY = [
    (_KEPT, _ID, "[of, &strict]"),
    (_KEPT, "WHERE id = ? AND item = ?", "WHERE id = ? AND ? IS NOT NULL"),
]
_EARLY = (
    f"if self.strict.is_none() && self.kept.has_pqz_key(&self.key_id(&{_OF}), &{_NONE}, pk).await "
    f"{{ return Ok(({_NONE}, true)); }}\n        "
)
_RECORD = "let (ptr, pop_hash) = match scope {"
_OWNER = "let owner = self\n            .read(at, registry, IUARegistry::keyOwnerCall { keyHash: h })"
_LEAN, _RESTART = (
    "record_that_left_or_changed_is_no_hit_on_a_lean_route",
    "kept_key_spares_its_reads_and_its_check_after_a_restart",
)
_AGAIN = "a_registrys_own_key_stands_by_its_record"


def _m(name, edits, test):
    return (name, edits, svc("lean_keep", test), test)


TASKS["23"] = [
    _m("hit-skips-the-version-record", [*_ANY, (_LIB, _RECORD, _EARLY + _RECORD)], _LEAN),
    _m(
        "hit-with-another-pop-hash",
        [_NO_POP, (_KEPT, "WHERE id = ? AND item = ?", "WHERE id = ? AND substr(item, 1, 20) = substr(?, 1, 20)")],
        _LEAN,
    ),
    _m(
        "hit-with-another-pointer",
        [_NO_PTR, (_KEPT, "WHERE id = ? AND item = ?", "WHERE id = ? AND substr(item, 21) = substr(?, 21)")],
        _LEAN,
    ),
    _m(
        "memory-hit-skips-the-version-record",
        [
            (
                _LIB,
                _RECORD,
                f"if self.strict.is_none() && self.keys.lock().unwrap().ok.iter().any(|x| x.0 == {_OF}) "
                f"{{ return Ok(({_NONE}, true)); }}\n        " + _RECORD,
            )
        ],
        _LEAN,
    ),
    _m(
        "unread-record-is-a-hit",
        [
            (
                _LIB,
                ".await?;\n                (r.ptr, r.pqzPopHash)\n            }\n            None => {",
                ".await;\n                let Ok(r) = r else { return Ok((" + _NONE + ", true)) };\n                "
                "(r.ptr, r.pqzPopHash)\n            }\n            None => {",
            )
        ],
        "owner_or_record_unread_is_no_hit",
    ),
    _m(
        "unread-owner-is-no-owner",
        [(_LIB, _OWNER + "\n            .await?;", _OWNER + "\n            .await.unwrap_or_default();")],
        "owner_or_record_unread_is_no_hit",
    ),
    _m("hit-skips-key-owner", [*_ANY, (_LIB, _OWNER, _EARLY + _OWNER)], "kept_key_another_ua_owns_is_refused"),
    _m(
        "hit-skips-a-read-under-majority",
        [(_LIB, "if passed && self.strict.is_none() {", "if passed {")],
        _RESTART,
    ),
    _m(
        "hit-by-ua-and-version-without-the-hash",
        [
            (_LIB, "&of.version.to_be_bytes(), &of.h[..]", "&of.version.to_be_bytes()"),
            (_KEPT, "WHERE id = ? AND item = ?", "WHERE id = ? AND substr(item, 1, 52) = substr(?, 1, 52)"),
        ],
        "item_of_other_bytes_than_the_key_in_hand_is_no_hit",
    ),
    _m(
        "hit-skips-the-claim",
        [
            (
                _CHECKS,
                "if at.reads_only {\n                continue;",
                "if at.reads_only || passed {\n                continue;",
            )
        ],
        "kept_key_another_ua_owns_is_refused",
    ),
    _m(
        "dropped-item-drops-its-claim",
        [
            (
                _KEPT,
                "old.execute(&mut *tx).await?;",
                "if old.execute(&mut *tx).await?.rows_affected() > 0 {\n                "
                'sqlx::raw_sql("DELETE FROM claims WHERE key NOT IN (SELECT substr(id, 62, 32) FROM kept_keys)")'
                ".execute(&mut *tx).await?;\n            }",
            )
        ],
        "key_bounds_are_apart",
    ),
    _m(
        "full-key-bound-refuses-a-key",
        [
            (_KEPT, "    keys: u64,\n", "    pub keys: u64,\n"),
            (
                _CHECKS,
                "let (h, max) = (pqz_key_hash(pk), self.key_claims_max);",
                "let (h, max) = (pqz_key_hash(pk), self.key_claims_max);\n            "
                'if self.kept.keys < 3 * (52 + pk.len() as u64) { return Err(refuse("KEY_RECORD_FULL", "")); }',
            ),
        ],
        "key_bounds_are_apart",
    ),
    _m(
        "item-kept-for-a-key-that-failed",
        [
            (
                _LIB,
                "if !passed\n            && self",
                "self.kept.pqz_key(&self.key_id(&of), &record, pk);\n        if !passed\n            && self",
            )
        ],
        "key_that_failed_is_not_kept",
    ),
    _m(
        "kept-route-hit-by-another-record",
        _ANY,
        "record_that_left_or_changed_is_no_hit_on_the_kept_route",
    ),
    _m(
        "one-nodes-word-is-a-majoritys",
        [(_KEPT, _ID, "[of, &record.ptr[..], &record.pop_hash[..]]")],
        "key_kept_on_one_nodes_word_is_no_hit_for_a_majority",
    ),
    ("version-at-another-pointer-is-not-kept-beside", [_NO_PTR], svc("--lib", _AGAIN), _AGAIN),
    ("version-by-another-proof-is-not-kept-beside", [_NO_POP], svc("--lib", _AGAIN), _AGAIN),
    (
        "lookup-without-its-time-limit",
        [(_KEPT, "LOOKUP: Duration = Duration::from_secs(1)", "LOOKUP: Duration = Duration::from_secs(60)")],
        svc("--lib", "held_store_is_a_miss_within_the_limit"),
        "held_store_is_a_miss_within_the_limit",
    ),
]
