# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 24 (group custody through the public calls, a group's deposit: ZAP-0053, ZAP-0077's rows): each mutant drops one fact a
# cosigner or a proposal is held to. The first group is the `msig` as the registry holds it; the second the proposal; the
# third L4 Task 15's six, killed again through the public calls.
_C = "clients/scaas-sdk/src/confidential/pool_custody.rs"
_D = "clients/scaas-sdk/src/confidential/pool_deposit.rs"
_M = "clients/scaas-sdk/src/account/msig.rs"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_RULE = "clients/ua-rs/src/wallet/pool/custody_rule.rs"
_PUB = "--lib confidential::pool_custody::tests::public"
_DEP = "--lib confidential::pool_deposit::tests"
_MEMBERS = sdk_test(f"{_PUB}::custody_members_are_the_registrys", POOL)
_ROLE1 = sdk_test(f"{_PUB}::custody_of_an_msig_deposit", POOL)
_ROLE23 = sdk_test(f"{_PUB}::custody_of_a_version_and_its_request", POOL)
_VIEW = sdk_test(f"{_PUB}::custody_on_a_view_key", POOL)
_REFUSALS = sdk_test(f"{_DEP}::group::msig_deposit_refusals_sign_nothing", POOL)
_SEALED = sdk_test(f"{_DEP}::group::proposal_returns_nothing_before_its_record_is_sealed", POOL)
_TOLD = sdk_test(f"{_DEP}::group::proposal_tells_its_builder_first", POOL)
_BLS = sdk_test(f"{_DEP}::group::bls_multi_deposit_shows_its_terms", POOL)
_BUILT = sdk_test(f"{_DEP}::group::msig_deposit_through_a_proposal", POOL)
_KINDS = sdk_test(f"{_DEP}::group_key_kinds_are_refused_by_name", POOL)
TASKS["24"] = [
    # the structure held before `updateMsig`
    ("custody-members-from-an-earlier-read", [(_M, "        first: v.first,\n        current: v.current,\n", "        first: v.first.clone(),\n        current: v.first,\n")], _MEMBERS, "added before it attested"),
    ("custody-disabled-member-accepted", [(_M, "        enabled: v.enabled,\n        members,", "        enabled: [0xff; 32],\n        members,")], _MEMBERS, "custody_members_are_the_registrys"),
    ("custody-read-at-the-head", [(_M, "let last = crate::op::final_block(&chain_profile);\n    let slot = kem;\n    let read = |pool: Arc<EvmPool>, at: At, line: Line| async move {\n        let Some(v) = view_at(&pool, &at, &line, &ua)", "let _ = &chain_profile;\n    let last = scaas_rpc::pool::BlockChoice::Latest;\n    let slot = kem;\n    let read = |pool: Arc<EvmPool>, at: At, line: Line| async move {\n        let Some(v) = view_at(&pool, &at, &line, &ua)")], _MEMBERS, "a final one"),
    ("custody-foreign-msig-accepted", [(_RULE, "if a.msig != *msig || a.role != role ||", "if a.role != role ||")], _MEMBERS, "another msig"),
    ("custody-role-not-compared", [(_RULE, "if a.msig != *msig || a.role != role ||", "if a.msig != *msig ||")], _MEMBERS, "another role"),
    # the proposal
    ("proposal-leaf-taken-as-stated", [(_D, "if !same(leaf, &g.leaf) || !same(label, &g.label) {", "if !same(label, &g.label) {")], _REFUSALS, "another leaf"),
    ("proposal-label-taken-as-stated", [(_D, "if !same(leaf, &g.leaf) || !same(label, &g.label) {", "if !same(leaf, &g.leaf) {")], _REFUSALS, "another label"),
    ("proposal-before-the-record-is-sealed", [(_D, "        seal_keep(&at, &k).await?;", "        let _ = seal_keep(&at, &k).await;")], _SEALED, "proposal_returns_nothing_before_its_record_is_sealed"),
    ("proposal-on-a-view-handle", [(_D, "        if from.is_some() {\n            return Err(SdkError::AnonTierRefused);\n        }", "        let _ = &from;")], _VIEW, "custody_on_a_view_key"),
    ("proposal-builder-not-told", [(_D, "        if !told {", "        if !told && false {")], _TOLD, "proposal_tells_its_builder_first"),
    ("group-key-deposit-as-argument", [(_D, "return Err(SdkError::Ua(scaas_ua::wallet::Error::KindUnavailable))", "return Err(SdkError::Argument)")], _KINDS, "0x0110"),
    ("bls-multi-deposit-terms-not-shown", [(_D, 'const GROUP_TERMS: &str = "group.terms";', 'const GROUP_TERMS: &str = "group.other";')], _BLS, "bls_multi_deposit_shows_its_terms"),
    # the builder's own scan of the group: its record attributes the deposit it built
    ("built-deposit-record-not-handed", [(_N, "            outgoing: &outgoing,\n", "            outgoing: &[],\n")], _BUILT, "Unattributed"),
    # L4 Task 15's six
    ("cust-digest-unbound", [(_C, "Ok(shown(2, verdict(g, &q, a)?, None, Member, Nobody))", 'Ok(shown(2, verdict(g, &q, a).or_else(|_| Ok::<_, SdkError>(a.get("member").and_then(Value::as_str).map(str::to_owned)))?, None, Member, Nobody))')], _ROLE23, "custody_of_a_version_and_its_request"),
    ("cust-role1-payee-unchecked", [(_C, "                1,\n                verdict(g, &q, a)?,", '                1,\n                verdict(g, &q, a).or_else(|_| Ok::<_, SdkError>(a.get("member").and_then(Value::as_str).map(str::to_owned)))?,')], _ROLE1, "custody_of_an_msig_deposit"),
    ("cust-role3-member-unchecked", [(_C, "if let Some(m) = ask(Some(&k))? {", "if let Ok(Some(m)) = ask(Some(&k)).or(Ok::<_, SdkError>(Some(hex(&g.msig)))) {")], _ROLE23, "custody_of_a_version_and_its_request"),
    ("cust-unverified-approves", [(_C, "let mut member = ask(None)?;", 'let mut member = ask(None)?.or(a.get("member").and_then(Value::as_str).map(str::to_owned));')], _ROLE23, "custody_of_a_version_and_its_request"),
    # through the public call the member is shown what the door decoded first: the refusal is there
    ("cust-attests-foreign-record", [(_C, 'let out = h.door("poolCustodyAttest", &b, &PoolHandles::default())?;', 'let out = h.door("poolCustodyAttest", &b, &PoolHandles::default()).unwrap_or_else(|_| r#"{"record":{}}"#.into());')], _ROLE1, "custody_of_an_msig_deposit"),
    ("cust-ignores-registered-hash", [(_C, '"registered": hex(registered)', '"registered": record.get("kemPkHash").cloned().unwrap_or(json!(hex(registered)))')], _ROLE23, "custody_of_a_version_and_its_request"),
]
