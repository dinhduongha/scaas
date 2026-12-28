# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 23: an auditor's read of a balance entry, and of the pool's hidden payout on an opening token.
_A = "clients/scaas-sdk/src/confidential/pqz_audit.rs"
_P = "clients/scaas-sdk/src/confidential/pqz_pool/audit.rs"
_H = "clients/ua-rs/src/pqz3k/handle/audit.rs"
# an integration test runs without `vectors`, whose build refuses every facade call until its test unlocks it
_F = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,test-hooks"
_V = _F + ",vectors"


def _t(name):
    return sdk_test(f"--test confidential_tax_sent audit_read::pqz_audit_read_{name}", _F)


_REFUSES = _t("refuses_before_the_key")
_OWN = _t("own_key_needs_the_acceptance")
_PAYOUT = sdk_test("--lib pqz_pool::audit::world_tests::pqz_anon_audit_scan_reads_an_opening_payout", _V)

TASKS["23"] = [
    (
        "audit-read-present-auditor",
        [(_A, 'match epoch == field(&raw.slot0, "auditorEpoch") {', 'match epoch <= field(&raw.slot0, "auditorEpoch") {')],
        _t("opens_the_named_entry"),
        "Argument",
    ),
    (
        # the facade's own compare is left: another name, after the key was used
        "audit-read-version-not-compared",
        [(_A, "        if raw.key.pk() != key.pk() {", "        if raw.key.pk().len() > key.pk().len() {")],
        _REFUSES,
        "another key registered",
    ),
    (
        "audit-read-unreadable-as-zero",
        [(_A, "            amount: n.map(|n| n.to_string()),", "            amount: Some(n.unwrap_or_default().to_string()),")],
        _t("unreadable_is_reported"),
        "left: [",
    ),
    (
        "audit-read-word-from-a-view",
        [
            (
                _A,
                "    raw.auditor = t.word(&raw.slot).await?;\n",
                "    raw.auditor = t.word(&raw.slot).await?;\n"
                '    let view = alloy::primitives::keccak256("auditorUA()")[..4].to_vec();\n'
                "    let view = pool.call_at(at, token, view.into()).await;\n"
                "    if let Some(w) = view.ok().and_then(|v| W::try_from(&v[..]).ok()) {\n"
                "        raw.auditor = w;\n"
                "    }\n",
            )
        ],
        _t("final_block_only"),
        "left: String(",
    ),
    (
        "audit-read-request-after-the-reader",
        [
            (
                _A,
                "    sdk.heavy(move || {\n        let key = reader.key(class, parts.version, accepted)?;",
                "    let held = *key;\n    let out = sdk.heavy(move || {\n        let key = reader.key(class, parts.version, accepted)?;",
            ),
            (
                _A,
                "            block_hash: hex(&raw.hash),\n        })\n    })\n    .await\n",
                "            block_hash: hex(&raw.hash),\n        })\n    })\n    .await;\n"
                "    if out.as_ref().is_ok_and(|o| o.legs.iter().any(|l| l.amount.is_none())) {\n"
                "        let again = |b: At| fetch(p, b, at, &held);\n"
                "        let _ = pool.read_at_block(final_block(&chain_profile), PURPOSE, again).await;\n"
                "    }\n"
                "    out\n",
            ),
        ],
        _t("same_requests"),
        "an unreadable copy",
    ),
    (
        "audit-read-leg-from-the-caller",
        [
            (
                _A,
                "    pub accept_token_key_exposure: bool,\n}",
                "    pub accept_token_key_exposure: bool,\n    #[serde(default, skip_deserializing)]\n    pub leg: (),\n}",
            ),
            (
                "clients/scaas-sdk/tests/common/pqz_audit_read.rs",
                "        accept_token_key_exposure: class == Own,\n",
                "        accept_token_key_exposure: class == Own,\n        leg: (),\n",
            ),
        ],
        _t("takes_no_words"),
        "left: [",
    ),
    (
        "audit-read-key-class-not-the-token's",
        [(_A, "        (1, 1, 0) => Ok(Class::TokenKey),", "        (1, 1, 0) => Ok(Class::Registry),")],
        _OWN,
        "LegKeyMismatch",
    ),
    (
        "audit-read-token-not-catalogued",
        [(_A, "    if class != CLASS_TOKEN || !PQZ_KINDS.contains(&kind) {", "    if class > CLASS_TOKEN && !PQZ_KINDS.contains(&kind) {")],
        _REFUSES,
        "not catalogued",
    ),
    (
        # the copy under the auditor's key decrypts whatever its opening is
        "audit-scan-payout-decrypted",
        [
            (
                _H,
                "                Ok(_) => Ok(None),",
                "                Ok(_) => self.leased(SEED, |s| {\n"
                "                    let s = s.try_into().map_err(|_| Refused::KeyRevoked)?;\n"
                "                    Ok(decrypted(s, &[&u[..], &v_a[..]].concat()).ok())\n"
                "                }),",
            )
        ],
        _PAYOUT,
        "another's opening",
    ),
    (
        "audit-scan-payout-unreadable-as-zero",
        [
            (
                _P,
                "        None => PqzAnonAuditAmount::Refused,\n",
                '        None => PqzAnonAuditAmount::Value { amount: "0".into() },\n',
            )
        ],
        _PAYOUT,
        "another's opening",
    ),
    (
        "audit-read-accepts-the-exposure-itself",
        [(_A, "            Class::TokenKey if !accepted =>", "            Class::TokenKey if !accepted && version == 0 =>")],
        _OWN,
        "TokenKeyExposureNotAccepted",
    ),
    (
        "audit-read-exposure-not-said",
        [(_A, "(class == Class::TokenKey).then(", "(class == Class::Registry && accepted).then(")],
        _OWN,
        "None",
    ),
]
