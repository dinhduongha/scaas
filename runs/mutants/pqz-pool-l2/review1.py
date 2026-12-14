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
TYPED_RS = "scaas-node/src/typed.rs"
UAJSON = "clients/ua-rs/src/json.rs"
ABI_RS = "scaas-node/src/abi.rs"
SUBMIT = "scaas-node/src/submit.rs"
UAPT = "smartcontracts/evm/test/ua/UARegistryUaPortable.t.sol"
UAPT_T = "test/ua/UARegistryUaPortable.t.sol"
CK_EVM = "clients/clientkeys/src/evm.js"
CK_FACTORY = "clients/clientkeys/src/factory.js"
SDKGAS = "smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json"  # as in 25a.py
SDKREG = "test/gas/SdkGasRegistry.t.sol"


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
    # B-2: the node's bound at 256 entries, held at the bound and one past it
    (
        "b2-bound-257",
        [(TYPED_RS, 'if el == "UAPaymentKemAttr" && a.len() > 256 {', 'if el == "UAPaymentKemAttr" && a.len() > 257 {')],
        node("typed::tests::ua_attrs_payment_kems_named"),
        "ua_attrs_payment_kems_named",
    ),
    (
        "b2-bound-255",
        [(TYPED_RS, 'if el == "UAPaymentKemAttr" && a.len() > 256 {', 'if el == "UAPaymentKemAttr" && a.len() > 255 {')],
        node("typed::tests::ua_attrs_payment_kems_named"),
        "ua_attrs_payment_kems_named",
    ),
    # C-3: ua-rs writes an entry's version as decimal digits
    (
        "c3-version-as-number",
        [(UAJSON, '"version": e.version.to_string(),', '"version": e.version,')],
        'cd clients/ua-rs && "$CAPPED" cargo test -j 2 --features pq,json --lib -- json::tests::payment_kem_entry_version_is_a_decimal_string --exact',
        "payment_kem_entry_version_is_a_decimal_string",
    ),
    # A-3: the one-transaction registration's entry rows are pinned (the row's key renamed: its pin missing)
    (
        "a3-register-entries-row-missing",
        [(SDKGAS, '  "payment-kem-two_register_fresh_mldsa87_regular": ', '  "payment-kem-two_register_fresh_mldsa87_regular_gone": ')],
        forge(SDKREG, "test_gas_register_paymentKems", "gas"),
        "test_gas_register_paymentKems",
    ),
    # D-5: the node's literal selector pins (a parameter moved in the node's `sol!` alone; the forge side's pin cannot be
    # mutated alone: the interface and the registry would not compile apart)
    (
        "d5-node-setPaymentKemKey-version-u32",
        [(ABI_RS, "function setPaymentKemKey(bytes32 ua, uint8 family, uint64 version,", "function setPaymentKemKey(bytes32 ua, uint8 family, uint32 version,")],
        node("submit::tests::ua_portable_registry_writes_are_call_jobs"),
        "ua_portable_registry_writes_are_call_jobs",
    ),
    (
        "d5-node-setPaymentRequest-k-u64",
        [(ABI_RS, "bytes32 kemPkHash, uint32 k, bytes aK, UASig sig) external;", "bytes32 kemPkHash, uint64 k, bytes aK, UASig sig) external;")],  # Task 25d: `kemPkHash` before `k`
        node("submit::tests::ua_portable_registry_writes_are_call_jobs"),
        "ua_portable_registry_writes_are_call_jobs",
    ),
    # B-7 / E-6 / E-7 (round 1-2): retired at round 3; the class rule removed the count read and the per-error arms they
    # mutated (`b7-version-dead`, `b7-seq-ahead-dead`, `e6-equal-dead`, `e6-unread-dead`, `e7-any-calldata`)
    # round 3 class rule: on the registry's two payment rows any simulation refusal waits; dead only past the deadline
    # or at intake; the rule scoped to the registry's own entries (E-7)
    (
        "r3-class-rule-dropped",
        [(GUARD, "    if is_payment_row(&w.data) && reason.starts_with(PAYMENT_WRITE_REFUSED) {\n        return Verdict::Requeue(reason);\n    }\n", "")],
        node("submit::tests::payment_rows_refusals_wait_queued"),
        "payment_rows_refusals_wait_queued",
    ),
    (
        "r3-kem-writer-dropped",
        [(GUARD, "s == setPaymentKemKeyCall::SELECTOR || s == setPaymentRequestCall::SELECTOR", "(s == setPaymentKemKeyCall::SELECTOR && false) || s == setPaymentRequestCall::SELECTOR")],
        node("submit::tests::payment_rows_refusals_wait_queued"),
        "payment_rows_refusals_wait_queued",
    ),
    (
        "r3-any-calldata",
        [(GUARD, "s == setPaymentKemKeyCall::SELECTOR || s == setPaymentRequestCall::SELECTOR", "s == setPaymentKemKeyCall::SELECTOR || s == setPaymentRequestCall::SELECTOR || !s.is_empty()")],
        node("submit::tests::payment_rows_refusals_wait_queued"),
        "payment_rows_refusals_wait_queued",
    ),
    (
        "r3-deadline-ignored",
        # both deadline checks of a plain job (before the fill and in `send`, before its simulation); one alone survives
        [
            (SUBMIT, "        if w.envelope_until < now() {\n            return match self.consumed(&w).await {", "        if w.envelope_until < now() && w.meta.is_some() {\n            return match self.consumed(&w).await {"),
            (SUBMIT, "    async fn send(&mut self, w: Work, guard: Option<InflightGuard>) {\n        if w.valid_until < now() {", "    async fn send(&mut self, w: Work, guard: Option<InflightGuard>) {\n        if w.valid_until < now() && w.meta.is_some() {"),
        ],
        node("submit::tests::payment_rows_dead_past_their_deadline"),
        "payment_rows_dead_past_their_deadline",
    ),
    (
        "r3-intake-short-bytes32",
        [(TYPED_RS, "                if n.parse() != Ok(b.len()) {", "                if n.parse::<usize>().map_or(true, |n| b.len() > n) {")],
        node("submit::tests::payment_rows_intake_refusal_is_dead"),
        "payment_rows_intake_refusal_is_dead",
    ),
    # round 3 fix check R3-2 (closes R3-1): the class rule takes the registry's answer only, as `gas_capped` tags it
    (
        "r32-tag-dropped",
        [(GUARD, 'return Err(SimError::Revert(format!("{PAYMENT_WRITE_REFUSED}: {r}")))', "return Err(SimError::Revert(r))")],
        node("submit::tests::payment_rows_refusals_wait_queued"),
        "payment_rows_refusals_wait_queued",
    ),
    (
        "r32-arm-untagged",
        [(GUARD, "    if is_payment_row(&w.data) && reason.starts_with(PAYMENT_WRITE_REFUSED) {", "    if is_payment_row(&w.data) {")],
        node("submit::tests::payment_rows_over_the_lane_cap_are_dead"),
        "payment_rows_over_the_lane_cap_are_dead",
    ),
    (
        "r32-arm-untagged-hedera",
        [(GUARD, "    if is_payment_row(&w.data) && reason.starts_with(PAYMENT_WRITE_REFUSED) {", "    if is_payment_row(&w.data) {")],
        node("adapters::hedera::tests::the_hedera_lane_ends_payment_writes_the_node_refuses"),
        "the_hedera_lane_ends_payment_writes_the_node_refuses",
    ),
    (
        "r32-rpc-gas-text-tagged",
        [(GUARD, '\n                && !r.starts_with("over the 2^24 regular gas")', "")],
        node("submit::tests::payment_rows_over_the_lane_cap_are_dead"),
        "payment_rows_over_the_lane_cap_are_dead",
    ),
    # fix check R3b-1: `UAKeyNotCached` on a payment write keeps its own name (NODE-JOB-29), never the class rule's tag
    (
        "r3b1-key-not-cached-tagged",
        [(GUARD, '\n                && !r.starts_with("UAKeyNotCached") =>', " =>")],
        node("submit::tests::payment_rows_key_not_cached_waits_by_its_name"),
        "payment_rows_key_not_cached_waits_by_its_name",
    ),
    # round 3 fix check N-3: the row gas-measured before the snapshot's revert is checked (its n2304 pin lowered by 1)
    (
        "n3-pqzpop-row-pin-lowered",
        [(UAPT, '"register mldsa65 with pqzPop n2304-kmax4096")) return (3617688, 87997950)', '"register mldsa65 with pqzPop n2304-kmax4096")) return (3617687, 87997950)')],
        forge(UAPT_T, "test_T_GAS_storePqzPop", "ua"),
        "test_T_GAS_storePqzPop",
    ),
    # round 2 E-10: the registry's payment refusals decode by name
    (
        "e10-length-error-dropped",
        [(ABI_RS, "        error UAPaymentRequestLength(uint256 length);\n", "")],
        node("abi::tests::registry_payment_refusals_decode_by_name"),
        "registry_payment_refusals_decode_by_name",
    ),
    # round 2 E-5: an msig payment KEM record is never verified off-chain
    (
        "e5-msig-checked",
        [(UAP, "    if kind == 0x0120 {\n        return Err(UAError::NotVerifiable);\n    }\n    if !is_record_of(kind, key_data, ua)? {", "    if !is_record_of(kind, key_data, ua)? {")],
        uars("ua_portable", "payment_kem_record_msig_not_verifiable"),
        "payment_kem_record_msig_not_verifiable",
    ),
    # round 2 E-8: a uint field's JS number past 2^53 is refused, never rounded
    (
        "e8-unsafe-number-rounded",
        [(CK_EVM, ' || (typeof v === "number" && !Number.isSafeInteger(v))) refuse(', ") refuse(")],
        ck("test/typed-ops.test.js"),
        "CTR-GOV-34: UAPqzPoolExclude, UAZetherPoolExclude",
    ),
    # round 2 E-9: a factory config's uint is an integer as given ("" / false never 0)
    (
        "e9-pool-mode-bigint",
        [(CK_FACTORY, "const n = intOf(v, path);", "const n = BigInt(v);")],
        ck("test/typed-ops.test.js"),
        "the router creations: the named config vector binds initHash",
    ),
]
