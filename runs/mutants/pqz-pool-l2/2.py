# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 2's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

GRPE = "test/governance/GovRouterPoolExclude.t.sol"
MUTANTS = [
    (
        "router-path-hash-skips-member",
        [(RTR, "for (uint256 i; i < path.length; ++i) {\n            h[i]", "for (uint256 i = 1; i < path.length; ++i) {\n            h[i]")],
        forge(GRPE, "test_pqzExclude_forwardsNamedArgs", "governance"),
        "test_pqzExclude_forwardsNamedArgs",
    ),
    (
        "router-siblings-hash-of-31",
        [
            (
                RTR,
                "abi.encode(label, ref, keccak256(abi.encodePacked(siblings)), chainUid)",
                "abi.encode(label, ref, keccak256(_first31(siblings)), chainUid)",
            ),
            (
                RTR,
                "    // ------------------------------------------------------------------ the lists (round 3s",
                "    function _first31(bytes32[32] calldata s) private pure returns (bytes memory b) {\n"
                "        for (uint256 i; i < 31; ++i) b = bytes.concat(b, s[i]);\n    }\n\n"
                "    // ------------------------------------------------------------------ the lists (round 3s",
            ),
        ],
        forge(GRPE, "test_zetherExclude_forwardsNamedArgs", "governance"),
        "test_zetherExclude_forwardsNamedArgs",
    ),
    (
        "router-chainword-unsigned",
        [
            (
                RTR,
                "abi.encode(depositNo, ref, keccak256(abi.encodePacked(h)), chainUid)",
                "abi.encode(depositNo, ref, keccak256(abi.encodePacked(h)), CHAIN_UID)",
            )
        ],
        forge(GRPE, "test_exclude_siblingChainWord_refused", "governance"),
        "test_exclude_siblingChainWord_refused",
    ),
    (
        "router-forwards-other-selector",
        [(RTR, "abi.encodeWithSelector(T.POOL_EXCLUDE_PQZ_SELECTOR,", "abi.encodeWithSelector(T.POOL_EXCLUDE_ZETHER_SELECTOR,")],
        forge(GRPE, "test_pqzExclude_forwardsNamedArgs", "governance"),
        "test_pqzExclude_forwardsNamedArgs",
    ),
    (
        "router-relayer-in-digest",
        [
            (
                PIPE,
                "                    e.mode,\n                    _canon(e.mode, MetaTxLib.MODE_RESTRICT_RELAYER, e.relayer),",
                "                    e.mode,\n                    e.relayer,",
            )
        ],
        forge(GRPE, "test_relayedDigest_nonZeroRelayerAndFeeRecipient_equalsZeroedForm", "governance"),
        "test_relayedDigest_nonZeroRelayerAndFeeRecipient_equalsZeroedForm",
    ),
    (
        "guard-path-31-accepted",
        [(TYPED, "matches!(a.len(), 0 | POOL_PATH_LEN)", "matches!(a.len(), 0 | 31 | POOL_PATH_LEN)")],
        node("guard::tests::pool_exclude_path_is_empty_or_32"),
        "pool_exclude_path_is_empty_or_32",
    ),
    (
        "guard-path-33-accepted",
        [(TYPED, "matches!(a.len(), 0 | POOL_PATH_LEN)", "matches!(a.len(), 0 | POOL_PATH_LEN | 33)")],
        node("guard::tests::pool_exclude_path_is_empty_or_32"),
        "pool_exclude_path_is_empty_or_32",
    ),
    (
        "guard-siblings-31-accepted",
        [(TYPED, "        if a.len() != k {\n", "        if a.len() != k && a.len() + 1 != k {\n")],
        node("guard::tests::pool_exclude_siblings_are_32"),
        "pool_exclude_siblings_are_32",
    ),
]
