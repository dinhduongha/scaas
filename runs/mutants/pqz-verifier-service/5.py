# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 5: the durable record store and the key claims (VS-0011, VS-0023)."""

_R = f"{SVC}/src/records.rs"


def _m(name, old, new, test):
    return (name, [(_R, old, new)], svc("lean_records", test), test)


TASKS["5"] = [
    _m(
        "create-overwrites",
        "VALUES (?, ?, ?) ON CONFLICT (id) DO NOTHING",
        "VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET encoding = excluded.encoding",
        "create_if_absent_one_winner",
    ),
    _m("finalise-twice-allowed", " AND result IS NULL", "", "final_once_second_finalise_refused"),
    _m(
        "claim-last-writer-wins",
        "ON CONFLICT (key) DO NOTHING",
        "ON CONFLICT (key) DO UPDATE SET ua = excluded.ua, version = excluded.version",
        "claim_or_compare_second_ua_refused",
    ),
    _m(
        "claims-evicted-at-capacity",
        "        // the capacity is counted",
        """        sqlx::query("DELETE FROM claims WHERE (SELECT count(*) FROM claims) >= ? AND key <> ?")
            .bind(int(max))
            .bind(key.as_slice())
            .execute(self.0.get().await?)
            .await?;
        // the capacity is counted""",
        "full_claim_store_refuses_a_new_key_and_passes_a_claimed_one",
    ),
    _m(
        "claims-dropped-with-retention",
        """        Ok(tx.commit().await?)""",
        """        sqlx::query("DELETE FROM claims").execute(&mut *tx).await?;
        Ok(tx.commit().await?)""",
        "claim_or_compare_across_a_reopen",
    ),
    _m(
        "pending-bound-never-fires",
        "result IS NULL AND until <= ?",
        "result IS NULL AND until < 0 AND until <= ?",
        "pending_past_its_bound_finalised_verifier_fault_by_another_handle",
    ),
    # the marks and the destinations (VS-0031, VS-0036), beside the six the plan names
    _m(
        "mark-never-ends",
        "DELETE FROM marks WHERE ends <= ?",
        "DELETE FROM marks WHERE ends < 0 AND ends <= ?",
        "processed_mark_gone_after_request_max_secs",
    ),
    _m(
        "retention-one-second-short",
        "result IS NOT NULL AND until <= ?",
        "result IS NOT NULL AND until <= 1 + ?",
        "retention_ends_then_unknown",
    ),
    (
        "busy-switch-to-wal-not-asked-again",
        [(_R, "if !busy(&e) || Instant::now() >= end {", "if !busy(&e) || Instant::now() < end {")],
        svc("--lib", "handles_that_make_a_new_store_together_all_write"),
        "database is locked",
    ),
    (
        "held-store-asked-without-end",
        [(_R, "if !busy(&e) || Instant::now() >= end {", "if !busy(&e) {")],
        svc("lean_checks", "store_held_past_the_wait_verifier_fault_nothing_signed"),
        "bounded",
    ),
]
