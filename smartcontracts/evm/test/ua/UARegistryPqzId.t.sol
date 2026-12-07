// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {UARegistry} from "../../src/ua/UARegistry.sol";
import {UAKinds} from "../../src/ua/UAKinds.sol";
import {PqzSet} from "../../src/pqz/PqzSet.sol";
import {PqzRegistryBase, PQZ_UID} from "../pqz/helpers/PqzRegistryBase.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// `PROOF_SYSTEM_ID()` answers `raw` exactly (any length), or reverts when `raw` is empty.
contract PsidStandIn {
    bytes internal raw;

    constructor(bytes memory r) {
        raw = r;
    }

    function PROOF_SYSTEM_ID() external view returns (bytes32) {
        bytes memory r = raw;
        if (r.length == 0) revert();
        assembly ("memory-safe") {
            return(add(r, 0x20), mload(r))
        }
    }
}

/// cx C-8: `PROOF_SYSTEM_ID()` answers a buffer as large as its gas allows; a caller that copies the whole answer runs out
/// of gas with the 1/64 it kept.
contract HugeReplyStandIn {
    function PROOF_SYSTEM_ID() external view returns (bytes32) {
        uint256 words = Math.sqrt(512 * (gasleft() - 100_000)) * 9 / 10;
        assembly {
            return(0, mul(words, 32))
        }
    }
}

/// CTR-UA-0043 (core-l0 CPZ-5, owner 2026-12-03): a registry with a `0x0142` row is constructed only if that verifier answers
/// `PROOF_SYSTEM_ID()` with the build's PQZL id (`PqzSet.PQZL_ID`); a failing call, another length or another id is
/// `UAConfig(0x0142)`; a registry without the row is unchanged. UNAUDITED.
contract UARegistryPqzIdTest is PqzRegistryBase {
    function _reg(address v) internal returns (UARegistry) {
        UARegistry.KindConfig[] memory k = new UARegistry.KindConfig[](v == address(0) ? 0 : 1);
        if (v != address(0)) k[0] = UARegistry.KindConfig(UAKinds.PQZ_MLWE, v, CAP_PQZ, false, 0);
        return new UARegistry(PQZ_UID, address(0), false, 12_000_000, 1 << 24, address(0), true, k);
    }

    function _refused(address v) internal {
        vm.expectRevert(abi.encodeWithSelector(UARegistry.UAConfig.selector, UAKinds.PQZ_MLWE));
        _reg(v);
    }

    /// Control: the set's PQZL `PqzKeyVerifier` is taken.
    function test_pqzlVerifier_constructs() public {
        assertTrue(_reg(address(_newPqzVerifier(PqzSet.PQZL_ID))).kindHome(UAKinds.PQZ_MLWE) != address(0));
    }

    /// Red before CPZ-5: a `PqzKeyVerifier` of the set's PQZH id deployed as the `0x0142` verifier.
    function test_pqzhVerifier_refused() public {
        vm.skip(!PqzSet.HAS_PQZH);
        _refused(address(_newPqzVerifier(PqzSet.PQZH_ID)));
    }

    /// Control: no `0x0142` row, unchanged.
    function test_noPqzRow_unchanged() public {
        assertEq(_reg(address(0)).kindHome(UAKinds.PQZ_MLWE), address(0));
    }

    /// Stand-ins: the PQZL id word is taken; another id, a revert, a missing getter, 31 or 64 bytes are refused.
    function test_standIns() public {
        bytes32 l = PqzSet.PQZL_ID;
        _reg(address(new PsidStandIn(abi.encode(l))));
        _refused(address(new PsidStandIn(abi.encode(PqzSet.PQZH_ID))));
        _refused(address(new PsidStandIn(abi.encode(l ^ bytes32(uint256(1))))));
        _refused(address(new PsidStandIn(abi.encode(bytes32(0)))));
        _refused(address(new PsidStandIn(""))); // reverts
        _refused(address(new PsidStandIn(abi.encodePacked(bytes31(l)))));
        _refused(address(new PsidStandIn(abi.encode(l, l))));
        _refused(address(new PsidStandIn(abi.encode(l, uint256(0)))));
        _refused(address(this)); // no getter: the call fails
    }

    /// cx C-8: a reply as large as the verifier's gas allows is refused by name (`UAConfig(0x0142)`): the registry reads one
    /// word of the answer, never copies the whole buffer (as `UAStore.noPrecompile`).
    function test_hugeReply_refusedByName() public {
        _refused(address(new HugeReplyStandIn()));
    }
}
