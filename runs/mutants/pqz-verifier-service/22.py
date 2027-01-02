# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 22: every checked proof but a disclosure's kept by default, the oldest dropped first (VS-0027)."""


def _m(name, path, old, new, test, file="lean_keep"):
    return (name, [(f"{SVC}/src/{path}", old, new)], svc(file, test), test)


TASKS["22"] = [
    _m(
        "disclosure-kept",
        "held.rs",
        "            Plan::Disclose(_) | Plan::DiscloseSecond(_) => return None,\n",
        "",
        "every_checked_proof_but_a_disclosures_leaves_one_item",
    ),
    _m(
        "item-kept-for-a-refused-request",
        "checks.rs",
        "if ok {\n            if outcome.held().is_none() {\n                self.kept.proof(r);",
        "if ok || true {\n            if outcome.held().is_none() {\n                self.kept.proof(r);",
        "refused_request_and_the_switch_off_leave_none",
    ),
    _m(
        "item-kept-with-the-switch-off",
        "kept.rs",
        "cfg.keep_proofs.then_some(cfg.keep_proofs_bytes)",
        "Some(cfg.keep_proofs_bytes)",
        "refused_request_and_the_switch_off_leave_none",
    ),
    _m(
        "item-holds-the-statement",
        "lean.rs",
        "            self.op.part(),\n            dynamic(self.proof),\n        ])",
        "            self.op.part(),\n            dynamic(self.proof),\n            dynamic(self.statement),\n        ])",
        "every_checked_proof_but_a_disclosures_leaves_one_item",
    ),
    _m(
        "full-store-drops-the-newest",
        "kept.rs",
        '" WHERE at < (SELECT at + length(item) FROM ",',
        '" WHERE at >= (SELECT at + length(item) FROM ",',
        "full_store_drops_its_oldest_items_alone",
    ),
    _m(
        "full-store-drops-nothing",
        "kept.rs",
        "bind(int(bound));",
        "bind(int(bound).saturating_mul(9));",
        "full_store_drops_its_oldest_items_alone",
    ),
    _m(
        "full-store-drops-a-record",
        "kept.rs",
        "old.execute(&mut *tx).await?;",
        'old.execute(&mut *tx).await?;\n            sqlx::raw_sql("DELETE FROM records WHERE rowid = 1").execute(&mut *tx).await?;',
        "full_store_drops_its_oldest_items_alone",
    ),
    _m(
        "item-over-the-whole-bound-empties-the-store",
        "kept.rs",
        " || item.len() as u64 > bound",
        "",
        "full_store_drops_its_oldest_items_alone",
    ),
    _m(
        "other-entry-served-by-the-link-route",
        "kept.rs",
        "&[link.into()]].concat()",
        "&[u8::from(link || !record.is_zero())]].concat()",
        "refused_link_another_entry_and_the_switch_off_serve_none",
        "lean_link_store",
    ),
    _m(
        "fetch-runs-a-proof-check",
        "checks.rs",
        "let item = self.kept.link_proof(",
        "let _ = self.precompile(vec![0]).await;\n        let item = self.kept.link_proof(",
        "fetch_reads_no_chain_checks_no_proof_signs_nothing_and_is_rate_limited",
        "lean_link_store",
    ),
]
