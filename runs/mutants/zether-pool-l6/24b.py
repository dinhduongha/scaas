# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 24b (a group's ragequit through the cooperative exit's two halves: ZAP-0053, ZAP-0077's row): each mutant drops one
# thing a signer of the group is held to or shown.
_R = "clients/scaas-sdk/src/confidential/pool_ragequit.rs"
_G = "--lib confidential::pool_ragequit::tests::group"
_LEAVES = sdk_test(f"{_G}::msig_leaves_by_the_cooperative_exit", POOL)
_REFUSED = sdk_test(f"{_G}::a_member_signs_no_other_handoff", POOL)
TASKS["24b"] = [
    ("group-ragequit-still-argument", [(_R, "Some((ua, _)) => (ua, None),", "Some(_) => return Err(SdkError::Argument),")], _LEAVES, "Argument"),
    # the first build's defect: the empty signature a key's exit carries until `submit`, taken for the group's own
    ("group-ragequit-signature-left-empty", [(_R, "let unsigned = x.by.map(|(_, kind)| (Value::Null, kind));", "let unsigned = Some((Value::Null, x.by.map_or(0, |b| b.1)));")], _LEAVES, "signed and posted"),
    # the first of the handoffs that the proof alone refuses, signed
    ("group-ragequit-proof-not-checked", [(_R, "    verify(&at, front.0.creator, &now, &f)\n        .await\n        .map_err(other)?;", "    if by.is_some() {\n        verify(&at, front.0.creator, &now, &f).await.map_err(other)?;\n    }")], _REFUSED, 'another leaf\n  left: "Ok"'),
    ("group-ragequit-bound-not-shown", [(_R, '        review.push(field("bound", &until.to_string(), &left, Source::Derived));', "        let _ = left;")], _LEAVES, "the bound is shown"),
    # the name lost: the kinds without a signer refused as any other bad key
    ("group-ragequit-musig-as-argument", [(_R, "match group_of(&r.key)? {", "match group_of(&r.key).map_err(|_| SdkError::Argument)? {")], _REFUSED, "0x0110"),
    ("group-ragequit-record-not-the-groups", [(_R, "let matches = now.depositor(&label) == Some(ua)\n", "let matches = (by.is_none() || now.depositor(&label) == Some(ua))\n")], _REFUSED, "another's deposit"),
]
