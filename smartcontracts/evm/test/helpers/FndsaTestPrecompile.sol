// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Falcon} from "../../src/ua/FnDsa.sol";
import {PqUA} from "../../src/ua/PqUA.sol";
import {Shake} from "../../src/ua/Shake.sol";
import {UAStore} from "../../src/ua/UAStore.sol";

/// A test precompile with FP-2's interface (fndsa-precompile spec) over `Falcon.verify`: `pk ‖ sig ‖ msg` split at the
/// kind's fixed lengths, any message length, ⇒ always exactly the 32-byte word 1 or 0; an input shorter than `PK + SIG` is
/// the word 0. Etched at a candidate address in forge (its runtime code keeps `LOGN`). It serves the vector rows only: its
/// cost is the Solidity path's, so the cap property uses `MeteredPqBackend`. Test code. UNAUDITED.
contract FndsaTestPrecompile {
    uint256 internal immutable LOGN;

    constructor(uint256 logn) {
        LOGN = logn;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        (uint256 pk, uint256 sig) = LOGN == 9 ? (uint256(897), Falcon.SIG_LEN_512) : (1793, Falcon.SIG_LEN_1024);
        if (input.length < pk + sig) return abi.encode(uint256(0));
        Shake.reserve();
        return abi.encode(Falcon.verify(LOGN, input[:pk], input[pk + sig:], input[pk:pk + sig]) ? 1 : 0);
    }
}

/// A metered test backend (FP-6's cap property): it answers only when the call gives it at least `NEED` gas at its first
/// instructions (else it reverts with nothing), then the word 1 for exactly `VALID`'s bytes and 0 for any other input. Its
/// least working call gas is `NEED` plus a constant of its own code, which the test measures. Test code. UNAUDITED.
contract MeteredPqBackend {
    uint256 internal immutable NEED;
    bytes32 internal immutable VALID;

    constructor(uint256 need, bytes32 validHash) {
        NEED = need;
        VALID = validHash;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (gasleft() < NEED) revert();
        return abi.encode(keccak256(input) == VALID ? 1 : 0);
    }
}

/// The registry's forwarding of a verifier call (`UAStore.capped` with the hold, as the registry calls a PQ verifier):
/// true iff the call with exactly `cap` gas returns exactly one word equal to `expect`. Its functions are not `view`, so
/// forge (`isolate = true`) runs each call from a test as its own transaction: every account it reaches is cold, as in a
/// registry call of its own transaction (a warm candidate would save the 2,500 of a cold access).
contract CapForwarder {
    uint256 internal calls;

    function capped(address target, uint256 cap, bytes calldata data, uint256 expect) external returns (bool) {
        ++calls;
        return UAStore.capped(target, cap, data, expect, true);
    }

    /// True iff `target` answers `input` with 32 bytes when the call gets `callGas`.
    function works(address target, uint256 callGas, bytes calldata input) external returns (bool ok) {
        ++calls;
        bytes memory d = input;
        assembly ("memory-safe") {
            let s := staticcall(callGas, target, add(d, 0x20), mload(d), 0, 0x20)
            ok := and(s, eq(returndatasize(), 0x20))
        }
    }
}

/// FP-6's cap property (fndsa-precompile spec, §0 item 7 (c)), one kind at one registry cap, the metered backend placed at
/// the boundary: a backend whose least working call gas is exactly `PqUA.probeGas(kind, cap)` passes the constructor's
/// probe, and then `verify` and `verifyPop` called with exactly `cap` (`UAStore.capped`'s forwarding) answer the words 1
/// and 0; a backend that needs one gas more makes the constructor revert with the verifier's probe failure. Test code.
abstract contract PqCapProperty is Test {
    /// One verifier kind's case: its creation code, the probe failure's selector, the call's fields.
    struct CapCase {
        uint16 kind;
        uint256 cap;
        address candidate;
        bytes creationCode;
        bytes4 probeFailed;
        bytes keyData;
        bytes sig;
        bytes32 message; // the `ua_msg` `verify` takes
        bytes32 wireMsg; // the 32 bytes the verifier appends (Falcon: `ua_msg`; ML-DSA: `pq_msg`)
    }

    CapForwarder internal fwd;

    /// The least call gas with which `backend` answers `input` (32 bytes back), searched in `[lo, lo + 20,000]`.
    function _leastGas(address backend, bytes memory input, uint256 lo) internal returns (uint256) {
        uint256 hi = lo + 20_000;
        require(fwd.works(backend, hi, input), "metered backend: no answer at the search's top");
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (fwd.works(backend, mid, input)) hi = mid;
            else lo = mid + 1;
        }
        return lo;
    }

    function _create(CapCase memory c, bytes memory valid, bytes memory invalid, uint256 probeGas)
        external
        returns (address v)
    {
        bytes memory init = abi.encodePacked(c.creationCode, abi.encode(c.kind, c.candidate, valid, invalid, probeGas));
        assembly ("memory-safe") {
            v := create(0, add(init, 0x20), mload(init))
            if iszero(v) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
        }
    }

    function _capProperty(CapCase memory c) internal {
        if (address(fwd) == address(0)) fwd = new CapForwarder();
        uint256 probeGas = PqUA.probeGas(c.kind, c.cap);
        bytes memory valid = abi.encodePacked(c.keyData, c.sig, c.wireMsg);
        bytes memory invalid = abi.encodePacked(c.keyData, c.sig, ~c.wireMsg);
        // the backend's own constant: its least working gas less `NEED`
        vm.etch(c.candidate, address(new MeteredPqBackend(probeGas, keccak256(valid))).code);
        uint256 own = _leastGas(c.candidate, valid, probeGas) - probeGas;
        // at the boundary: the least working call gas is exactly `probeGas`
        vm.etch(c.candidate, address(new MeteredPqBackend(probeGas - own, keccak256(valid))).code);
        assertTrue(fwd.works(c.candidate, probeGas, valid), "boundary: answers at probeGas");
        assertFalse(fwd.works(c.candidate, probeGas - 1, valid), "boundary: not one gas below");
        address v = this._create(c, valid, invalid, probeGas);
        assertEq(IPqVerifierPrecompile(v).PRECOMPILE(), c.candidate, "the probe passed");
        bytes4[2] memory fns = [IPqVerifierPrecompile.verify.selector, IPqVerifierPrecompile.verifyPop.selector];
        for (uint256 f; f < 2; ++f) {
            bytes memory yes = abi.encodeWithSelector(fns[f], c.keyData, c.message, c.sig);
            bytes memory no = abi.encodeWithSelector(fns[f], c.keyData, ~c.message, c.sig);
            assertTrue(fwd.capped(v, c.cap, yes, 1), f == 0 ? "verify at the cap: the word 1" : "verifyPop: the word 1");
            assertTrue(fwd.capped(v, c.cap, no, 0), f == 0 ? "verify at the cap: the word 0" : "verifyPop: the word 0");
        }
        // one gas more: the constructor reverts
        vm.etch(c.candidate, address(new MeteredPqBackend(probeGas - own + 1, keccak256(valid))).code);
        vm.expectRevert(abi.encodeWithSelector(c.probeFailed, c.candidate));
        this._create(c, valid, invalid, probeGas);
        vm.etch(c.candidate, "");
    }
}

interface IPqVerifierPrecompile {
    function PRECOMPILE() external view returns (address);
    function verify(bytes calldata keyData, bytes32 message, bytes calldata sig) external view returns (bool);
    function verifyPop(bytes calldata keyData, bytes32 message, bytes calldata sig) external view returns (bool);
}

/// pq-kind-path KP-10: a stand-in that answers `VALID`'s bytes with `LEN` bytes whose first word is 1 (32: the word 1,
/// a precompile's answer) and any other input with the word 0. Test code. UNAUDITED.
contract LenStandIn {
    bytes32 internal immutable VALID;
    uint256 internal immutable LEN;

    constructor(bytes32 validHash, uint256 len) {
        (VALID, LEN) = (validHash, len);
    }

    fallback(bytes calldata input) external returns (bytes memory r) {
        if (keccak256(input) != VALID) return abi.encode(uint256(0));
        r = new bytes(LEN);
        r[31] = 0x01;
    }
}

/// KP-10: a stand-in of another call form (the key and signature in one call, the message in a second): it reverts on
/// the one-call input `pk ‖ sig ‖ msg` (`FULL` bytes) and answers the word 1 to anything shorter. Test code. UNAUDITED.
contract TwoCallStandIn {
    uint256 internal immutable FULL;

    constructor(uint256 full) {
        FULL = full;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        require(input.length < FULL);
        return abi.encode(uint256(1));
    }
}
