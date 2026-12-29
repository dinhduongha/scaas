// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

/// @title PQ signing kinds: tags, the PQ message and the precompile probe (accounts.md CTR-UA-0023).
/// @notice ML-DSA and SLH-DSA sign `pq_msg = keccak256(TAG(kind) ‖ ua_msg)` with the empty FIPS 204 / FIPS 205
///         context, so the signed message is `M' = 0x00 ‖ 0x00 ‖ pq_msg`; FN-DSA (Falcon) signs `ua_msg` itself,
///         the 32-byte message of EIP-8052. A precompile is used only when it answers a known vector exactly:
///         a valid input ⇒ 32 bytes equal to 1, a one-bit-flipped input ⇒ 32 bytes equal to 0 (EIP-8355
///         "Security Considerations"); an empty account, another precompile at a contested address (EIP-7932 and
///         EIP-8051 also claim 0x12) or a different message convention fails the probe.
library PqUA {
    uint16 internal constant MLDSA44 = 0x0130;
    uint16 internal constant MLDSA65 = 0x0131;
    uint16 internal constant FNDSA512 = 0x0132;
    uint16 internal constant SLHDSA128S = 0x0133;
    uint16 internal constant MLDSA87 = 0x0134;
    uint16 internal constant FNDSA1024 = 0x0135;

    bytes32 internal constant MSG_TAG = keccak256("scaas.ua.msg.v1");

    /// `probeOverhead` per kind (FP-6), measured in the pool L2 plan's Task U1 at the cap `DeployBase` installs: the least
    /// overhead at which `verify` and `verifyPop`, each called with exactly the cap in a transaction of its own (cold
    /// accounts), still answer both words from a backend that needs `cap − overhead`: `mldsa44` 9,971 at 200,000, `mldsa65`
    /// 10,345 at 200,000, `mldsa87` 11,563 at 250,000, `fndsa512` 43,428 at 2,500,000, `fndsa1024` 86,692 at 5,250,000 (the
    /// 1/64 EIP-150 keeps back dominates Falcon's); each plus 1,000, rounded up to a multiple of 1,000.
    uint256 internal constant OVERHEAD_MLDSA44 = 11_000;
    uint256 internal constant OVERHEAD_MLDSA65 = 12_000;
    uint256 internal constant OVERHEAD_MLDSA87 = 13_000;
    uint256 internal constant OVERHEAD_FNDSA512 = 45_000;
    uint256 internal constant OVERHEAD_FNDSA1024 = 88_000;

    error PqUAUnknownKind(uint16 kind);

    /// The parts of an ML-DSA kind's expanded-key cache (owner 2026-11-15, CTR-UA-0023 / CTR-UA-0039 Q1): `mldsa44` 1 (20,544 B),
    /// `mldsa65` 2 (`Â` rows 0–2 | rows 3–5 ‖ tr ‖ t̂1: 15,360 / 21,568 B), `mldsa87` 3 (rows 0–2 | 3–5 | 6–7 ‖ tr ‖ t̂1:
    /// 21,504 / 21,504 / 22,592 B), each one SSTORE2 blob under EIP-170 and one transaction under 2^24; 0 for every other
    /// kind (no cache). The one source of the count: `MldsaVerifier.expandedKeyParts`, the registry's `cacheExpandedKey` and
    /// `UAStore.expanded` read it here.
    function mldsaParts(uint16 kind) internal pure returns (uint256) {
        return kind == MLDSA44 ? 1 : kind == MLDSA65 ? 2 : kind == MLDSA87 ? 3 : 0;
    }

    /// `TAG(kind) = keccak256(kind_tag)`, `kind_tag = "scaas.ua.<name>.v1"` (accounts.md §1.6).
    function tag(uint16 kind) internal pure returns (bytes32) {
        if (kind == MLDSA44) return keccak256("scaas.ua.mldsa44.v1");
        if (kind == MLDSA65) return keccak256("scaas.ua.mldsa65.v1");
        if (kind == FNDSA512) return keccak256("scaas.ua.fndsa512.v1");
        if (kind == SLHDSA128S) return keccak256("scaas.ua.slhdsa128s.v1");
        if (kind == MLDSA87) return keccak256("scaas.ua.mldsa87.v1");
        if (kind == FNDSA1024) return keccak256("scaas.ua.fndsa1024.v1");
        revert PqUAUnknownKind(kind);
    }

    /// `ua_msg = keccak256(MSG_TAG ‖ TAG(kind) ‖ purposeTag ‖ digest)` (CTR-UA-0012).
    function uaMessage(bytes32 kindTag, bytes32 purposeTag, bytes32 digest) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(MSG_TAG, kindTag, purposeTag, digest));
    }

    /// `pq_msg = keccak256(TAG(kind) ‖ ua_msg)` (CTR-UA-0023).
    function pqMessage(bytes32 kindTag, bytes32 uaMsg) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(kindTag, uaMsg));
    }

    /// FIPS 204 / FIPS 205 pure signing with the empty context: `M' = 0x00 ‖ 0x00 ‖ pq_msg`.
    function emptyContext(bytes32 pqMsg) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes2(0), pqMsg);
    }

    /// True iff `target` answers `valid` with exactly the 32-byte word 1 and `invalid` with exactly the word 0.
    function probe(address target, bytes memory valid, bytes memory invalid) internal view returns (bool) {
        return probe(target, valid, invalid, gasleft());
    }

    /// `probe` with each of its two calls limited to `callGas` (fndsa-precompile spec FP-6: a verifier's constructor probes
    /// its candidate under `probeGas`, so the gas of its kind's registry cap is part of its CREATE2 address).
    function probe(address target, bytes memory valid, bytes memory invalid, uint256 callGas)
        internal
        view
        returns (bool)
    {
        if (target == address(0)) return false;
        return _answer(target, valid, callGas) == 1 && _answer(target, invalid, callGas) == 0;
    }

    /// FP-6 (§0 item 7 (c)), the cap in the address: the gas a precompile-backed verifier of `kind` probes its candidate
    /// with, one function of the registry cap `cap` of that kind: the cap less the wrapper's own overhead
    /// (`probeOverhead`). A backend that answers within it answers `verify` and `verifyPop` called with exactly `cap`
    /// (`UAStore.capped`'s forwarding); `test/ua/FnDsaVectors.t.sol` and `test/ua/MlDsa.t.sol` (`test_cap_property`) pin
    /// it at each cap `DeployBase` installs. Its Python twin: `script/pq_probe_gas.py`.
    function probeGas(uint16 kind, uint256 cap) internal pure returns (uint256) {
        return cap - probeOverhead(kind);
    }

    /// The wrapper's overhead of `kind` between the registry's call and its precompile call: the dispatch, the input's copy,
    /// the cold account access and the 1/64 the call keeps back (EIP-150) at the kind's largest installed cap, measured
    /// (pool L2 plan Task U1) and rounded up to a multiple of 1,000. A kind without a precompile path reverts.
    function probeOverhead(uint16 kind) internal pure returns (uint256) {
        if (kind == MLDSA44) return OVERHEAD_MLDSA44;
        if (kind == MLDSA65) return OVERHEAD_MLDSA65;
        if (kind == MLDSA87) return OVERHEAD_MLDSA87;
        if (kind == FNDSA512) return OVERHEAD_FNDSA512;
        if (kind == FNDSA1024) return OVERHEAD_FNDSA1024;
        revert PqUAUnknownKind(kind);
    }

    /// The 32-byte answer of `target` to a call with at most `callGas`, or 2 (neither 0 nor 1) on a failed call or any other
    /// returndata length.
    function _answer(address target, bytes memory input, uint256 callGas) private view returns (uint256 w) {
        assembly ("memory-safe") {
            mstore(0, 2)
            let ok := staticcall(callGas, target, add(input, 0x20), mload(input), 0, 0x20)
            w := mload(0)
            if iszero(and(ok, eq(returndatasize(), 0x20))) { w := 2 }
        }
    }

    /// One precompile call on the verify path: true only on exactly 32 bytes equal to 1 (EIP-8355 output rule).
    function callBool(address target, bytes memory input) internal view returns (bool ok) {
        assembly ("memory-safe") {
            mstore(0, 0)
            let s := staticcall(gas(), target, add(input, 0x20), mload(input), 0, 0x20)
            ok := and(and(s, eq(returndatasize(), 0x20)), eq(mload(0), 1))
        }
    }
}
