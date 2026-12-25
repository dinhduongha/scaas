# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A refused payment built again on the nonce it holds (OPL-0005's Change of 2026-12-25, ABS-0007, ZTX-0005), and its record
# sealed at rest.
_NR = "clients/scaas-sdk/src/op/rebuild.rs"
_NS = "clients/scaas-sdk/src/op/state.rs"
_NU = "clients/scaas-sdk/src/op/submit.rs"
_NZ = "clients/scaas-sdk/src/confidential/zether.rs"
_NT_READ = "clients/scaas-sdk/src/confidential/zether_tax_read.rs"
_NC = "--test confidential zether_rebuild_"
_NT = "--lib confidential::zether_tax::tests::"
TASKS["N"] = [
    ("any-refusal-opens", [(_NR, "why.contains(LIMIT) || known.into_iter().any(|e| names(why, e))", "why.contains(LIMIT) || known.into_iter().count() > 0")], sdk_test(_NC + "after_a_named_refusal_only", POOL), "Paused"),
    ("lost-answer-keeps-the-refusal", [(_NU, "if row.attempt.is_some() && row.refusal.take()", "if row.attempt.is_none() && row.refusal.take()")], sdk_test(_NC + "after_a_named_refusal_only", POOL), "LaneCommitted"),
    ("tag-not-compared", [(_NR, "a.group == self.group && same(&a.tag)?", "a.group == self.group && same(&a.tag).is_ok()")], sdk_test(_NC + "is_the_same_payment", POOL), "amount"),
    ("tag-without-the-amount", [(_NZ, "p.others.iter().map(|u| (*u, a.clone())).collect()", "p.others.iter().map(|u| (*u, a[..0].to_owned())).collect()")], sdk_test(_NC + "is_the_same_payment", POOL), "amount"),
    ("two-rebuilds-open", [(_NS, "if !ops.iter().filter(live).all(open) {", "if !ops.iter().filter(live).any(open) {")], sdk_test(_NC + "followed_beside_the_first", POOL), "one open at a time"),
    ("spent-nonce-is-a-landing", [(_NR, "false => SdkError::PaymentNonceSpent,", "false => SdkError::PaymentLanded,")], sdk_test(_NC + "followed_beside_the_first", POOL), "PaymentNonceSpent"),
    ("worthless-proof-opens", [(_NR, ".is_some_and(proof) && !holds(r))", ".is_some_and(proof) && !holds(r) && false)")], sdk_test(_NT + "ztax_proof_rejected_reads_once", POOL), "a proof of no worth"),
    ("another-reference-is-the-same", [("clients/scaas-sdk/src/confidential/zether_tax.rs", "json!([r.payment, p.record.meta.map(|(s, n)| (hex(&s), hex(&n)))])", "json!([r.payment])")], sdk_test(_NT + "ztax_rebuilt_with_other_terms_confirmed", POOL), "another reference"),
    ("record-kept-in-clear", [(_NT_READ, "record: h.seal_record(PAID_RECORD, true, &plain)?,", "record: String::from_utf8_lossy(&plain).into_owned(),")], sdk_test(_NT + "ztax_record_sealed_at_rest", POOL), "after the review"),
    ("lost-record-forgets-its-operations", [(_NT_READ, "r.built = Record::of_lost(place, payment).await?;", "r.built = vec![];")], sdk_test(_NT + "ztax_record_that_does_not_open_is_lost", POOL), "in flight"),
]
