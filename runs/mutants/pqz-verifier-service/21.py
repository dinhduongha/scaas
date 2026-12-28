# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 21: the link proof store (VS-0027)."""


def _m(name, path, old, new, test):
    return (name, [(f"{SVC}/src/{path}", old, new)], svc("lean_link_store", test), test)


TASKS["21"] = [
    _m(
        "item-kept-for-a-refused-request",
        "checks.rs",
        "self.links.as_ref().filter(|_| ok)",
        "self.links.as_ref().filter(|_| ok || true)",
        "refused_link_another_entry_and_the_option_off_leave_none",
    ),
    _m(
        "item-kept-with-the-option-off",
        "lib.rs",
        ".filter(|_| cfg.link_keep)",
        "",
        "refused_link_another_entry_and_the_option_off_leave_none",
    ),
    _m(
        "full-store-drops-a-kept-item",
        "links.rs",
        "self.expire(now).await?;",
        "self.expire(u64::MAX).await?;",
        "full_store_keeps_no_new_item_and_changes_no_verdict",
    ),
    _m(
        "item-kept-over-the-bound-of-all",
        "links.rs",
        "SELECT coalesce(sum(length(item)), 0) FROM links",
        "SELECT 0",
        "full_store_keeps_no_new_item_and_changes_no_verdict",
    ),
    _m(
        "fetch-runs-a-proof-check",
        "checks.rs",
        "let item = links.get(",
        "let _ = self.precompile(vec![0]).await;\n        let item = links.get(",
        "fetch_reads_no_chain_checks_no_proof_signs_nothing_and_is_rate_limited",
    ),
    _m(
        "item-served-past-its-age",
        "links.rs",
        "AND ends > ?",
        "AND ? > 0",
        "item_past_its_age_is_gone",
    ),
]
