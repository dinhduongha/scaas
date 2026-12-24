# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 15 (group custody: ZAP-0053, ZAP-0077's row): each mutant drops one of the facts a cosigner's check is held to.
_C = "clients/scaas-sdk/src/confidential/pool_custody.rs"
_T = "--lib confidential::pool_custody::tests"
_ROWS = sdk_test(f"{_T}::custody_check_rows", POOL)
_KEPT = sdk_test(f"{_T}::custody_kept_for_the_landed_version", POOL)
_PAYEE = sdk_test(f"{_T}::role1_check_refuses_a_swapped_request", POOL)
_ATT = sdk_test(f"{_T}::custody_attest_rows", POOL)
TASKS["15"] = [
    # the record asked not compared with the one attested
    ("cust-digest-unbound", [(_C, "Ok(shown(2, verdict(g, &q, a)?, None, Member, Nobody))", 'Ok(shown(2, verdict(g, &q, a).or_else(|_| Ok::<_, SdkError>(a.get("member").and_then(Value::as_str).map(str::to_owned)))?, None, Member, Nobody))')], _KEPT, "custody_kept_for_the_landed_version"),
    # a request's member not compared with the version's
    ("cust-role3-member-unchecked", [(_C, "if let Some(m) = ask(Some(&k))? {", "if let Ok(Some(m)) = ask(Some(&k)).or(Ok::<_, SdkError>(Some(hex(&g.msig)))) {")], _ROWS, "role3/A-for-a-version-B-made"),
    # with none kept the attested member shown as verified
    ("cust-unverified-approves", [(_C, "let mut member = ask(None)?;", 'let mut member = ask(None)?.or(a.get("member").and_then(Value::as_str).map(str::to_owned));')], _ROWS, "role3/none-kept"),
    # a record this seed did not build: the refusal swallowed, an answer given
    ("cust-attests-foreign-record", [(_C, 'let out = h.door("poolCustodyAttest", &b, &handles)?;', 'let out = h.door("poolCustodyAttest", &b, &handles).unwrap_or_else(|_| "{}".into());')], _ATT, "called `Result::unwrap_err()`"),
    # the kept attestation held to its own record, not to the registered one
    ("cust-ignores-registered-hash", [(_C, '"registered": hex(registered)', '"registered": record.get("kemPkHash").cloned().unwrap_or(json!(hex(registered)))')], _KEPT, "the losing proposal's approval"),
    ("cust-role1-payee-unchecked", [(_C, "                1,\n                verdict(g, &q, a)?,", '                1,\n                verdict(g, &q, a).or_else(|_| Ok::<_, SdkError>(a.get("member").and_then(Value::as_str).map(str::to_owned)))?,')], _PAYEE, "another payee"),
    # an attestation of another record approved and kept
    ("cust-approves-unchecked", [(_C, "let member = check(at, h, g, asked, a).await?.member;", 'let member = a.get("member").and_then(Value::as_str).map(str::to_owned);')], _KEPT, "custody_kept_for_the_landed_version"),
    ("cust-refusal-unnamed", [(_C, '"Argument" => SdkError::CustodyAttestationRefused,', '"Argument" => SdkError::Argument,')], _ROWS, "names-C-signed-by-A"),
    # the payee's note shown as the group's own, and a group's ragequit where there is no deposit
    ("cust-payee-spend-shown-as-members", [(_C, "let spends = if payee.is_some() { Payee } else { Member };", "let spends = if payee.is_some() && false { Payee } else { Member };")], _PAYEE, "role1_check_refuses_a_swapped_request"),
    ("cust-request-ragequit-shown", [(_C, "Ok(shown(3, member, None, Member, Nobody))", "Ok(shown(3, member, None, Member, TheGroup))")], _ROWS, "who holds it"),
    ("cust-version-ragequit-shown", [(_C, "Ok(shown(2, verdict(g, &q, a)?, None, Member, Nobody))", "Ok(shown(2, verdict(g, &q, a)?, None, Member, TheGroup))")], _ROWS, "who holds it"),
    # an approval that is not kept, and one kept under another record's name
    ("cust-approval-not-kept", [(_C, "    put(at, &name, sealed.ok_or(SdkError::Internal)?).await", "    let _ = (at, &name);\n    sealed.ok_or(SdkError::Internal).map(|_| ())")], _KEPT, "custody_kept_for_the_landed_version"),
    ("cust-second-approval-replaces-the-first", [(_C, 'format!("{digest}{member}")', 'format!("{version}")')], _KEPT, "both kept"),
]
