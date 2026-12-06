# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Part S review round 1's fixes' mutants (plan 2026-12-05-pqz-anonymity-l2, S-end Step 3), loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). One or
more per new check, named by the finding. UNAUDITED tooling."""

KINDS = "smartcontracts/evm/src/ua/UAKinds.sol"
PRQ = "test/ua/PaymentRequest.t.sol"
CK_PR = "clients/clientkeys/src/payment-request.js"
UAP = "clients/ua-rs/src/ua_portable.rs"
PAY = "smartcontracts/evm/src/ua/UARegistryPayLib.sol"
PK = "test/ua/PaymentKem.t.sol"
REG = "smartcontracts/evm/src/ua/UARegistryRegLib.sol"
PKR = "test/ua/PaymentKemRegister.t.sol"
GUARD = "scaas-node/src/guard.rs"


def ck(test_file):
    """One clientkeys test file (node:test; no build)."""
    return f"cd clients/clientkeys && node --test {test_file}"


def uars(test, name):
    return f'cd clients/ua-rs && "$CAPPED" cargo test -j 2 --test {test} -- {name} --exact'


MUTANTS = [
    # C-1: the payment KEM record's digest has a second implementation and vector rows; drift on either side is caught
    (
        "c1-contract-kem-record-family-version-swapped",
        [
            (
                KINDS,
                "abi.encode(UA_PAYMENT_KEM_RECORD_TYPEHASH, ua, family, version, uint8(kemPk[0]), keccak256(kemPk))",
                "abi.encode(UA_PAYMENT_KEM_RECORD_TYPEHASH, ua, version, family, uint8(kemPk[0]), keccak256(kemPk))",
            )
        ],
        forge(PRQ, "test_kemRecordDigest_rows", "ua"),
        "test_kemRecordDigest_rows",
    ),
    (
        "c1-clientkeys-kem-record-scheme-dropped",
        [(CK_PR, "      word(pk[0]),\n      keccak_256(pk),\n", "      word(0),\n      keccak_256(pk),\n")],
        ck("test/payment-request.test.js"),
        "the file is the generator's",
    ),
    (
        "c1-ua-rs-kem-record-version-at-family-width",
        [(UAP, "        &word(family as u64),\n        &word(version),\n", "        &word(family as u64),\n        &word(version as u8 as u64),\n")],
        uars("ua_portable", "payment_kem_record_rows"),
        "payment_kem_record_rows",
    ),
    # F-2: an msig's later payment writes by its current accepted quorum (msigOk), version tag and no keyData
    (
        "f2-msig-by-portableok",
        [
            (
                PAY,
                "ok = _core(abi.encodeWithSelector(UARegistryCoreLib.msigOk.selector, ua, md, rd, d, sig.members));",
                "ok = _core(abi.encodeWithSelector(UARegistryCoreLib.portableOk.selector, kind, d, ua, UAKinds.PURPOSE_PAYMENT_KEM, rd, sig)); md;",
            )
        ],
        forge(PK, "test_classicalMsig_acceptedQuorum_publishes", "ua"),
        "test_classicalMsig_acceptedQuorum_publishes",
    ),
    (
        "f2-msig-version-tag-unchecked",
        [(PAY, " || !UAStore.verOk(sig.signature, d)) {", ") {")],
        forge(PK, "test_classicalMsig_acceptedQuorum_publishes", "ua"),
        "test_classicalMsig_acceptedQuorum_publishes",
    ),
    (
        "f2-msig-keydata-unchecked",
        [(PAY, " || sig.keyData.length != 0 || ", " || ")],
        forge(PK, "test_classicalMsig_acceptedQuorum_publishes", "ua"),
        "test_classicalMsig_acceptedQuorum_publishes",
    ),
    (
        "f2-msig-purpose-pop",
        [(PAY, "UAKinds.uaMessage(UAKinds.MSIG, UAKinds.PURPOSE_PAYMENT_KEM, rd)", "UAKinds.uaMessage(UAKinds.MSIG, UAKinds.PURPOSE_POP_V2, rd)")],
        forge(PK, "test_msigMember_messageSensitive", "ua"),
        "test_msigMember_messageSensitive",
    ),
    # A-1 + E-2: the registration entry's msig arm (RegLib `_entry`)
    (
        "pk-msig-purpose-pop",
        [
            (
                REG,
                "UARegistryCoreLib.portableOk.selector, kind, d, ua, UAKinds.PURPOSE_PAYMENT_KEM, rd, e.sig",
                "UARegistryCoreLib.portableOk.selector, kind, d, ua, kind == UAKinds.MSIG ? UAKinds.PURPOSE_POP_V2 : UAKinds.PURPOSE_PAYMENT_KEM, rd, e.sig",
            )
        ],
        forge(PK, "test_msigMember_messageSensitive", "ua"),
        "test_msigMember_messageSensitive",
    ),
    (
        "e2-reglib-classical-msig-guard-dropped",
        [(REG, "        if (kind == UAKinds.MSIG && e.sig.members.length == 0) revert IUARegistry.UAUnauthorized(ua);\n", "")],
        forge(PKR, "test_msig_classicalDominant_refused", "ua"),
        "test_msig_classicalDominant_refused",
    ),
    # Codex F-1: the node checks each entry before any cache part
    (
        "f1-entries-unchecked",
        [(GUARD, "    for e in &c.attrs.paymentKems {\n", "    for e in c.attrs.paymentKems.iter().take(0) {\n")],
        node("submit::tests::mldsa_register_with_a_bad_entry_sends_no_part"),
        "mldsa_register_with_a_bad_entry_sends_no_part",
    ),
    (
        "f1-family-not-against-target",
        [(GUARD, "        if families & bit == alloy::primitives::U256::ZERO\n            || seen", "        if seen")],
        node("submit::tests::mldsa_register_with_a_bad_entry_sends_no_part"),
        "mldsa_register_with_a_bad_entry_sends_no_part",
    ),
    # Codex F-3: clientkeys payment-request.js takes integers by intOf
    (
        "f3-bigint-coercion",
        [(CK_PR, "  const n = intOf(v, what);\n", "  const n = BigInt(v);\n")],
        ck("test/payment-request.test.js"),
        "review Codex F-3",
    ),
]
