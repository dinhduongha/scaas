# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A refused payment built again on the nonce it holds (OPL-0005's Change of 2026-12-25, ABS-0007, ZTX-0005), and its record
# sealed at rest.
_NR = "clients/scaas-sdk/src/op/rebuild.rs"
_NS = "clients/scaas-sdk/src/op/state.rs"
_NU = "clients/scaas-sdk/src/op/submit.rs"
_NZ = "clients/scaas-sdk/src/confidential/zether.rs"
_NTX = "clients/scaas-sdk/src/confidential/zether_tax.rs"
_NT_READ = "clients/scaas-sdk/src/confidential/zether_tax_read.rs"
_NC = "--test confidential zether_rebuild_"
_NT = "--lib confidential::zether_tax::tests::"
TASKS["N"] = [
    ("any-refusal-opens", [("clients/scaas-sdk/src/op/row.rs", "known.into_iter().any(|e| names(why, e))", "known.into_iter().count() > 0")], sdk_test(_NC + "after_a_named_refusal_only", POOL), "Paused"),
    ("lost-answer-keeps-the-refusal", [(_NU, "if row.attempt.is_some()\n        && row.refusal.take()", "if row.attempt.is_none()\n        && row.refusal.take()")], sdk_test(_NC + "after_a_named_refusal_only", POOL), "LaneCommitted"),
    # the named operation's tag is compared first, then that of every attempt on the nonce: each alone, and both
    ("tag-not-compared", [(_NR, "if !named.map_or(Ok(false), |a| same(&a.tag))? {", "if !named.map_or(Ok(false), |a| same(&a.tag).map(|_| true))? {"), (_NR, "a.group == self.group && same(&a.tag)?", "a.group == self.group && same(&a.tag).is_ok()")], sdk_test(_NC + "is_the_same_payment", POOL), "amount"),
    ("named-tag-not-compared", [(_NR, "if !named.map_or(Ok(false), |a| same(&a.tag))? {", "if !named.map_or(Ok(false), |a| same(&a.tag).map(|_| true))? {")], sdk_test(_NC + "of_an_expired_one_is_the_same_payment", POOL), 'right: "Argument"'),
    ("other-attempts-tag-not-compared", [(_NR, "a.group == self.group && same(&a.tag)?", "a.group == self.group && same(&a.tag).is_ok()")], sdk_test(_NT + "ztax_rebuilt_beside_its_own_attempts_only", POOL), "an earlier one of another tag"),
    ("tag-without-the-amount", [(_NZ, "p.others.iter().map(|u| (*u, a.clone())).collect()", "p.others.iter().map(|u| (*u, a[..0].to_owned())).collect()")], sdk_test(_NC + "is_the_same_payment", POOL), "amount"),
    ("two-rebuilds-open", [(_NS, "ops.iter().filter(live).all(open)", "ops.iter().filter(live).any(open)")], sdk_test(_NC + "followed_beside_the_first", POOL), "one open at a time"),
    ("spent-nonce-is-a-landing", [(_NR, "false => SdkError::PaymentNonceSpent,", "false => SdkError::PaymentLanded,")], sdk_test(_NC + "followed_beside_the_first", POOL), "PaymentNonceSpent"),
    ("worthless-proof-opens", [(_NR, ".is_some_and(proof) && !holds(r))", ".is_some_and(proof) && !holds(r) && false)")], sdk_test(_NT + "ztax_proof_rejected_reads_once", POOL), "a proof of no worth"),
    # the tag's reference is behind two guards: the record's own (list O, another-reference-replaces-the-kept) and the lost record's;
    # the lost record's is alone for a payment without a reference, whose tag has no salt
    ("another-reference-is-the-same", [(_NTX, "json!([r.payment, p.record.meta.map(|(s, n)| (hex(&s), hex(&n)))])", "json!([r.payment])"), (_NTX, "    if p.tries.lost(&p.record) {", "    if p.tries.lost(&p.record) && false {")], sdk_test(_NT + "taxpay_refused_without_its_record", POOL), "another reference, its record lost"),
    ("refused-one-opens-without-its-record", [(_NTX, "    if p.tries.lost(&p.record) {", "    if p.tries.lost(&p.record) && false {")], sdk_test(_NT + "taxpay_refused_without_its_record", POOL), "no reference, its record lost"),
    ("record-kept-in-clear", [(_NT_READ, "record: h.seal_record(PAID_RECORD, true, &plain)?,", "record: String::from_utf8_lossy(&plain).into_owned(),")], sdk_test(_NT + "ztax_record_sealed_at_rest", POOL), "after the review"),
]
