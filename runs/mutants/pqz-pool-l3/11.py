# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 11 (PQP-0109, PQP-0112, PQP-0114; controller call 12): the shown terms, the proof hash, the holder, the purpose and
# the signing routes, each mutant killed by its named test of tests/pqz_pool_typed.rs, run alone, with that test's own
# failure text. The chain-bound app route's runs with feature app-core.
_T = f"{UA}/src/facade/pqz_pool/typed.rs"
_P = f"{UA}/src/wallet/policy.rs"
_U = f"{UA}/src/wallet/uasig.rs"
_S = f"{UA}/src/wallet/sign.rs"
_E = f"{UA}/src/wallet/eip712.rs"


def _t11(path, features="vectors"):
    return ua_test(f"--features {features} --test pqz_pool_typed -- --exact {path}")


_DEP = _t11("deposit::sign_public_deposit_refused_on_changed_term")
_RAG = _t11("sign_ragequit_refused_on_changed_term")
_GEN = _t11("generic_routes_refuse_the_pool_structs")
_SINK = _t11("generic_routes_refuse_the_pool_sink")
# the exact names this task added to policy.rs pool_struct
_NAMES = ("ZetherPoolCustody", "ZetherPoolCustodyDeposit", "UAPqzPoolDepositHidden", "UAPqzPoolExclude", "PqzVerifyRequest")
_KEM = _t11("record_routes_refuse_an_unchecked_payment_kem_record")
_CUS = _t11("record_routes_refuse_an_unchecked_custody_record")
_QUORUM = "    no_payment_record(purpose, record)?;\n    msig_build(first, current, inner, purpose, digest, slots, || {\n"
_SLOT = "    no_payment_record(purpose, record)?;\n    let ua = derive_ua(MSIG, first, false)?;\n"
_CHECK = "    no_payment_record(purpose, record)?;\n"
_BY_PURPOSE = "    if *purpose == crate::ua_portable::purpose_payment_kem() {\n    " + _CHECK + "    }\n"
_NOT_CUSTODY = (
    '    if !record.is_some_and(|r| r.primary_type().contains("PoolCustody")) {\n    ' + _CHECK + "    }\n"
)


def _route(anchor, by):
    return [(_U, anchor, anchor.replace(_CHECK, by))]


TASKS["11"] = [
    (
        "expect-skips-denomination",
        [(_P, '                ("denomination", (*denomination).into()),\n', "")],
        _DEP,
        "4: denomination",
    ),
    (
        "expect-skips-payout",
        [(_P, '                    terms.extend([("payout", 1.into()), ("amount", (*value).into())]);', "                    let _ = value;")],
        _RAG,
        "false: payout",
    ),
    (
        "expect-skips-credit-key-version",
        [(_P, '                    ("keyVersion", (*key_version).into()),\n', "")],
        _RAG,
        "true: payout",
    ),
    (
        "deposit-skips-payee-terms",
        [(_T, "Expect::PqzPoolPublicDeposit { payee, .. } if *payee == paid => {}", "Expect::PqzPoolPublicDeposit { payee, .. } if payee.is_some() == paid.is_some() => {}")],
        _DEP,
        "7: payee",
    ),
    (
        "deposit-skips-precommitment",
        [(_T, '        own["precommitment"] = pool_digest(&pre);\n', "        let _ = pool_digest(&pre);\n")],
        _DEP,
        "the payee shown, the note this UA's",
    ),
    (
        "ragequit-auth-takes-caller-hash",
        [
            (_T, "    if proof.is_empty() {\n        return Err(Error::Argument);\n    }\n", ""),
            (
                _T,
                '&json!({"op": op, "proofHash": to_hex(&crate::keccak256(proof))}),',
                '&json!({"op": op, "proofHash": to_hex(&<[u8; 32]>::try_from(proof).unwrap_or_default())}),',
            ),
        ],
        _t11("ragequit_auth_needs_the_proof"),
        "right: Some(Argument)",
    ),
    (
        "pool-sign-any-kind",
        [(_T, "if !crate::is_pqz_holder(kind) {", "if false {")],
        _t11("non_holder_kind_refused"),
        "right: Some(Ua(PqzHolder(264)))",
    ),
    (
        "pool-sign-any-msig",
        [(_T, "if !msig_holds_pqz(first, current, inner)? {", "if false {")],
        _t11("non_holder_kind_refused"),
        "not eligible",
    ),
    (
        "pool-sign-first-structure",
        [(_U, "        let (d, enabled, _) = now(id, first, current);\n", "        let (d, enabled, _) = now(id, first, &|_, _| None);\n")],
        _t11("non_holder_kind_refused"),
        "eligible once, not now",
    ),
    (
        "pool-sign-purpose-metatx",
        [(_S, "            PoolFamily::Pqz => Ok(crate::pqz_pool_purpose_tag()),", '            PoolFamily::Pqz => Ok(purpose_tag("metatx")?),')],
        _t11("purpose_is_pqz_pool"),
        "under PURPOSE_PQZ_POOL",
    ),
    (
        "builder-zeroes-a-missing-field",
        [(_E, "    if !complete(&td.types, primary, message) {", "    if false {")],
        _t11("ctx_rows"),
        "a field missing",
    ),
    (
        "generic-route-signs-pool-struct",
        [(_P, 'td.primary_type().starts_with("PqzPool")', "false")],
        _GEN,
        "sign_scaas, UA key: PqzPoolRagequitAuth",
    ),
    *(
        (
            f"generic-route-signs-{name}",
            [(_P, f'            | "{name}"\n', "")],
            _GEN,
            f"sign_scaas, UA key: {name}",
        )
        for name in _NAMES
    ),
    (
        "generic-route-signs-to-the-sink",
        [(_P, "        || td.names_word(&crate::pqz_pool_sink())\n", "")],
        _SINK,
        "sign_scaas, UA key: PqzAuth/to = 0x",
    ),
    (
        "sink-read-by-its-spelling",
        [
            (
                _E,
                'None => ty == "bytes32" && encode_atom(ty, Some(v)).is_ok_and(|x| x == *w),',
                "None => v.as_str() == Some(to_hex(w).as_str()),",
            )
        ],
        _SINK,
        "sign_scaas, UA key: PqzAuth/to = 0xCB12",
    ),
    (
        "sink-not-looked-for-in-a-list",
        [(_E, ".is_some_and(|a| a.iter().any(|x| self.word_in(elem, x, w, p)));", ".is_some_and(|a| a.iter().any(|x| elem.is_empty() && self.word_in(elem, x, w, p)));")],
        _SINK,
        "UAPqzTransfer/args/legs/0/ua = 0x",
    ),
    (
        "record-routes-sign-a-pool-struct",
        [(_U, "                || super::policy::pool_struct(r) =>\n", "                || false =>\n")],
        _t11("record_routes_refuse_the_pool_sink"),
        "PqzAuth to the sink",
    ),
    (
        "deposit-signs-any-delivery",
        [(_T, "    (have == want).then_some(()).ok_or(Error::Argument)", "    let _ = have == want;\n    Ok(())")],
        _DEP,
        "a payee, none",
    ),
    (
        "deposit-signs-a-record-for-self",
        [(_T, "    let want = if payee {", "    let want = if payee || scheme == Some(1) {")],
        _DEP,
        "self, a record",
    ),
    (
        "holder-asks-for-a-disabled-member",
        [(_U, "            .retain(|_| i.next().is_some_and(|i| on(&enabled, i)));", "            .retain(|_| i.next().is_some_and(|i| on(&enabled, i) || i < 256));")],
        _t11("non_holder_kind_refused"),
        "an unsupplied msig slot disabled",
    ),
    (
        "pool-purpose-in-generic-list",
        [
            (
                _S,
                "    let known = portable_record_purposes().contains(purpose)\n",
                "    let known = portable_record_purposes().contains(purpose)\n        || *purpose == crate::pqz_pool_purpose_tag()\n",
            )
        ],
        _t11("pool_purposes_refused_on_digest_routes"),
        "pqz-pool: sign_ua, secp256k1",
    ),
    ("record-route-signs-payment-kem-quorum", _route(_QUORUM, ""), _KEM, "quorum (msig_sig_current): UAPaymentKemRecord under"),
    ("record-route-signs-payment-kem-slot", _route(_SLOT, ""), _KEM, "slot: UAPaymentKemRecord under"),
    (
        "record-route-checks-by-purpose-quorum",
        _route(_QUORUM, _BY_PURPOSE),
        _KEM,
        "quorum (msig_sig_current): UAPaymentKemRecord under pop v2",
    ),
    ("record-route-checks-by-purpose-slot", _route(_SLOT, _BY_PURPOSE), _KEM, "slot: UAPaymentKemRecord under pop v2"),
    ("record-route-signs-custody-quorum", _route(_QUORUM, _NOT_CUSTODY), _CUS, "quorum (msig_sig_current): PqzPoolCustody under"),
    ("record-route-signs-custody-slot", _route(_SLOT, _NOT_CUSTODY), _CUS, "slot: PqzPoolCustody under"),
    (
        "app-route-accepts-pool-purpose",
        [(_U, "        || *purpose == crate::pqz_pool_purpose_tag()\n", "")],
        _t11("chain_bound_app_route_refuses_the_pool_purposes", "app-core,vectors"),
        "failed: pqz-pool",
    ),
    (
        "app-route-accepts-verify-request-purpose",
        [(_U, "        || *purpose == crate::pqz_verify_request_purpose_tag()\n", "")],
        _t11("chain_bound_app_route_refuses_the_pool_purposes", "app-core,vectors"),
        "failed: pqz-verify-request",
    ),
]
