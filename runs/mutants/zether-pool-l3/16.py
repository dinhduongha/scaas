# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 16 (1/3): the signing routes (plan review U-6; R2-5, R3-4, R4-1, R4-6, R5-4, R5-5; controller call 13), each
# killed by its row of tests/zether_pool_routes.rs (the chain-bound app route by tests/app_core.rs).
_S = f"{UA}/src/wallet/sign.rs"
_U = f"{UA}/src/wallet/uasig.rs"
_P = f"{UA}/src/wallet/policy.rs"
_ZS = "clients/zether-prover/src/schnorr.rs"
_ZA = "clients/zether-prover/src/api.rs"
_DIG = ua_test("--test zether_pool_routes digest_routes_refuse_the_pool_purpose")
_FIX = ua_test("--test zether_pool_routes fixed_routes_sign_under_their_own_purpose")
_REC = ua_test("--test zether_pool_routes record_routes_refuse_the_payment_records")
_QUORUM = "    no_payment_record(record)?;\n    msig_build(first, current, inner, purpose, digest, slots, || {\n"
_SLOT = "    no_payment_record(record)?;\n    let ua = derive_ua(MSIG, first, false)?;\n"
_BY_PURPOSE = "    if *purpose == crate::ua_portable::purpose_payment_kem() {\n        no_payment_record(record)?;\n    }\n"

TASKS["16"] = [
    # class (b): one per check site (sign_ua, ua_sig on a UA key, the JSON key form and webauthn share ua_request's)
    (
        "digest-route-signs-pool-purpose-ua_request",
        [(_S, "    check_told_purpose(purpose)?;\n    Ok(request(", "    check_purpose(purpose)?;\n    Ok(request(")],
        _DIG,
        "sign_ua",
    ),
    (
        "digest-route-signs-pool-purpose-ua_sig-native",
        [
            (
                _U,
                "        check_told_purpose(purpose)?;\n        let id = native_id",
                "        super::sign::check_purpose(purpose)?;\n        let id = native_id",
            )
        ],
        _DIG,
        "ua_sig, native key",
    ),
    (
        "digest-route-signs-pool-purpose-msig_sig",
        [
            (
                _U,
                "    check_told_purpose(purpose)?;\n    msig_members_current(",
                "    super::sign::check_purpose(purpose)?;\n    msig_members_current(",
            )
        ],
        _DIG,
        "msig_sig, native",
    ),
    (
        "digest-route-signs-pool-purpose-msig_slot",
        [
            (
                _U,
                "    check_told_purpose(purpose)?;\n    no_payment_record(record)?;",
                "    super::sign::check_purpose(purpose)?;\n    no_payment_record(record)?;",
            )
        ],
        _DIG,
        "msig_slot_sig_current, native",
    ),
    (
        # the Zether facade's uaSig forwards to zether-prover's command: one list, both doors
        "digest-route-signs-pool-purpose-uaSig",
        [
            (_ZA, "            const PURPOSES: [&str; 8] = [", "            const PURPOSES: [&str; 9] = ["),
            (_ZA, '                "trade",\n            ];', '                "trade",\n                "zether-pool",\n            ];'),
        ],
        _DIG,
        "facade uaSig zether-pool",
    ),
    # class (a), the generic route: the deposit structs left signing (a native key and a bls-multi member sign them)
    (
        "dep-generic-route-signs",
        [(_P, '        "ZetherPoolDepositPublic"\n            | "ZetherPoolDepositHidden"\n            | ', "        ")],
        ua_test("--test zether_pool_routes generic_route_refuses_the_pool_structs"),
        "sign_scaas, native key",
    ),
    # class (b′): the fixed tag replaced by the pool's
    (
        "fixed-route-under-pool-purpose-ownerAuth",
        [
            (
                _ZS,
                '        &ua_message::<C>(&purpose_tag("zether-owner"), digest),',
                '        &ua_message::<C>(&purpose_tag("zether-pool"), digest),',
            )
        ],
        _FIX,
        "ownerAuth under zether-owner",
    ),
    (
        "fixed-route-under-pool-purpose-pop",
        [
            (
                _ZS,
                "        &ua_message::<C>(&pop_tag(), &zether_registration_digest::<C>(&key.ua())),",
                '        &ua_message::<C>(&purpose_tag("zether-pool"), &zether_registration_digest::<C>(&key.ua())),',
            )
        ],
        _FIX,
        "pop verifies as the PoP",
    ),
    (
        "fixed-route-under-pool-purpose-auditorPop",
        [
            (
                _ZS,
                "    Ok(auditor_pop_with_k::<C>(&key.x, d, &k))",
                '    if d.len() == 32 {\n        return sign(key, &ua_message::<C>(&purpose_tag("zether-pool"), d), rng);\n    }\n'
                "    Ok(auditor_pop_with_k::<C>(&key.x, d, &k))",
            )
        ],
        _FIX,
        "auditorPop verifies as its proof",
    ),
    (
        "fixed-route-under-pool-purpose-app",
        [
            (
                _S,
                "        ua_message(kind, &crate::ua_portable::app_purpose(app_id)?, digest)?,",
                '        ua_message(kind, &purpose_tag("zether-pool")?, digest)?,',
            ),
        ],
        _FIX,
        "sign_ua_app under appPurpose(appId)",
    ),
    (
        "fixed-route-under-pool-purpose-msig_app",
        [(_U, "    let purpose = app_purpose(app_id)?;\n", '    let purpose = purpose_tag("zether-pool")?;\n')],
        _FIX,
        "msig_sig_app under appPurpose(appId)",
    ),
    # the chain-bound app route (no fixed tag): the pool's purpose accepted
    (
        "app-route-accepts-pool-purpose",
        [
            (
                _U,
                "pub fn is_scaas_purpose(purpose: &[u8; 32]) -> bool {\n",
                "pub fn is_scaas_purpose(purpose: &[u8; 32]) -> bool {\n"
                '    if *purpose == keccak256(b"scaas.ua.purpose.zether-pool.v1") {\n'
                "        return false;\n"
                "    }\n",
            )
        ],
        ua_test("--features app-core,vectors --test app_core app_record_paths_and_refusals"),
        "PURPOSE_ZETHER_POOL",
    ),
    # the record routes (R4-1): the check removed; (R5-5): the check made only under PURPOSE_PAYMENT_KEM
    (
        "record-route-signs-payment-kem-quorum",
        [(_U, _QUORUM, _QUORUM.replace("    no_payment_record(record)?;\n", ""))],
        _REC,
        "under payment-kem, quorum",
    ),
    (
        "record-route-signs-payment-kem-slot",
        [(_U, _SLOT, _SLOT.replace("    no_payment_record(record)?;\n", ""))],
        _REC,
        "under payment-kem, slot",
    ),
    (
        "record-route-checks-by-purpose-quorum",
        [(_U, _QUORUM, _QUORUM.replace("    no_payment_record(record)?;\n", _BY_PURPOSE))],
        _REC,
        "under pop v2, quorum",
    ),
    (
        "record-route-checks-by-purpose-slot",
        [(_U, _SLOT, _SLOT.replace("    no_payment_record(record)?;\n", _BY_PURPOSE))],
        _REC,
        "under pop v2, slot",
    ),
]

# Task 16 (2/3): the public deposit's checked call, each killed by its row of tests/zether_pool_deposit.rs
_DP = f"{UA}/src/wallet/pool/deposit.rs"
_KP = f"{UA}/src/wallet/pool/kept.rs"


def _dep(name):
    return ua_test(f"--features vectors --test zether_pool_deposit {name}")


TASKS["16"] += [
    (
        "dep-shown-amount-unchecked",
        [(_DP, "    if shown.amount != amount {", "    if shown.amount != amount && false {")],
        _dep("shown_terms_changed_by_one_refused"),
        "amount",
    ),
    (
        "dep-shown-payee-unchecked",
        [(_DP, "        payee_shown(shown.payee.as_ref(), args.payee)?;\n", "")],
        _dep("shown_terms_changed_by_one_refused"),
        "payee",
    ),
    (
        "disp-payee-kemhash-unchecked",
        [(_DP, "                && s.kem_pk_hash == r.kem_pk_hash\n", "")],
        _dep("deposit_refused_on_replaced_kem_key"),
        "left: (None, 1)",
    ),
    (
        "disp-payee-k-unchecked",
        [(_DP, "                && s.k == r.k\n", "")],
        _dep("deposit_refused_on_replaced_k"),
        "left: (None, 1)",
    ),
    (
        "dep-native-registry-domain-unchecked",
        [(_DP, "                registry_of(registry, &self.chain_uid)?;\n", "")],
        _dep("native_id_public_deposit_under_the_registry_domain"),
        "left: (None, 2)",
    ),
    (
        "dep-groupkey-terms-unrequired",
        [(_DP, "    if !shown.group_terms {", "    if !shown.group_terms && false {")],
        _dep("group_partial_needs_the_custody_terms"),
        "left: (None, 1)",
    ),
    (
        "dep-group-not-depositor",
        [
            (
                _DP,
                "    if crate::derive_ua(BLS_MULTI, key_data, false).ok() != Some(*depositor) {",
                "    if crate::derive_ua(BLS_MULTI, key_data, false).ok() != Some(*depositor) && false {",
            )
        ],
        _dep("group_partial_needs_the_custody_terms"),
        "another group",
    ),
    (
        "dep-ua-key-not-depositor",
        [
            (
                _DP,
                "                if crate::derive_ua(kind, &key_data, false).ok() != Some(self.ua) {",
                "                if crate::derive_ua(kind, &key_data, false).ok() != Some(self.ua) && false {",
            )
        ],
        _dep("public_deposit_signed_by_the_depositor"),
        "left: (None, 1)",
    ),
    (
        "dep-msig-attesting-unchecked",
        [(_DP, "            if shown.attesting != Some(member) {", "            if shown.attesting != Some(member) && false {")],
        _dep("msig_slots_sign_over_the_attestation"),
        "another member shown",
    ),
    (
        "dep-msig-registry-unchecked",
        [(_DP, "                registry_of(r, &chain_uid)?;\n", "")],
        _dep("msig_slots_sign_over_the_attestation"),
        "foreign registry",
    ),
    (
        "dep-cosign-single-key",
        [
            (
                _DP,
                "        DepositSigner::Ua(_) | DepositSigner::Native { .. } => return Err(Error::Argument),",
                "        DepositSigner::Ua(_) | DepositSigner::Native { .. } => {}",
            )
        ],
        _dep("msig_slots_sign_over_the_attestation"),
        "right: Some(Argument)",
    ),
    (
        "dep-outgoing-entry-dropped",
        [(_DP, "            (Some(req), false) => Some(OutgoingEntry {", "            (Some(req), true) => Some(OutgoingEntry {")],
        _dep("outgoing_entry_kept"),
        "an outgoing entry",
    ),
    (
        "dep-outgoing-entry-named-by-label",
        [(_DP, "                label: lbl,\n                leaf,\n", "                label: lbl,\n                leaf: lbl,\n")],
        _dep("outgoing_attempts_named_apart"),
        "assertion `left != right` failed",
    ),
    (
        "outgoing-name-any-mark",
        [
            (
                _KP,
                "        if e.mark != POOL_MARK_OUTGOING || e.position != POOL_POSITION_UNKNOWN {",
                "        if e.position != POOL_POSITION_UNKNOWN && false {",
            )
        ],
        _dep("outgoing_entry_kept"),
        "mark 1",
    ),
]
