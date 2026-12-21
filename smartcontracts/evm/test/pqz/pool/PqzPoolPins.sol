// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {sgPinKey} from "../../gas/SdkGasOps.sol";

/// @notice The pool's pinned gas rows (PQP-0120): `test/vectors/pqz-pool-gas/<set>.json` (`POOL_GAS_WRITE=true` writes) and,
///         at the design set, the SDK's `test/vectors/sdk_gas/PqzToken.json` (`sgPinKey`). `PqzPoolGas.t.sol` pins the
///         entries, `PqzPoolRelease.t.sol` the creations, which the deploy's fit check reads
///         (`DeployBase._checkPqzCreationFit`). UNAUDITED.
abstract contract PqzPoolPins is Test {
    /// one row's figures
    struct Fig {
        uint256 tx;
        uint256 reg;
        uint256 state;
        uint256 len;
        uint256 cg;
    }

    function _cdGas(bytes memory cd) internal pure returns (uint256 c) {
        for (uint256 i; i < cd.length; ++i) {
            c += cd[i] == 0 ? 4 : 16;
        }
    }

    function _pinFile() internal view returns (string memory) {
        return string.concat(vm.projectRoot(), "/test/vectors/pqz-pool-gas/", PqzSet.NAME, ".json");
    }

    function _pin(string memory k, uint256 v) internal {
        string memory f = _pinFile();
        if (vm.envOr("POOL_GAS_WRITE", false)) {
            if (vm.exists(f)) vm.serializeJson(f, vm.readFile(f));
            vm.writeJson(vm.serializeUint(f, k, v), f);
            return;
        }
        uint256 want = vm.parseJsonUint(vm.readFile(f), string.concat(".", k));
        if (v != want) revert(string.concat(k, ": ", vm.toString(v), " != ", vm.toString(want)));
    }

    function _pins(string memory key, Fig memory f) internal {
        _pin(string.concat(key, "_tx"), f.tx);
        _pin(string.concat(key, "_regular"), f.reg);
        _pin(string.concat(key, "_state"), f.state);
        _pin(key, f.reg + f.state);
        _pin(string.concat(key, "_calldata"), f.len);
        _pin(string.concat(key, "_calldataGas"), f.cg);
        if (keccak256(bytes(PqzSet.NAME)) == keccak256("n2304-kmax4096")) {
            sgPinKey(string.concat(key, "_regular"), f.reg);
            sgPinKey(string.concat(key, "_state"), f.state);
            sgPinKey(key, f.reg + f.state);
            // a router row's table is the router's (`poolGasSplit`'s rule: no `_calldata` there)
            if (!vm.contains(key, "gov_router_")) sgPinKey(string.concat(key, "_calldata"), f.len);
        }
        console2.log(
            string.concat(
                "GAS ",
                PqzSet.NAME,
                " | ",
                key,
                " | tx ",
                vm.toString(f.tx),
                " | regular ",
                vm.toString(f.reg),
                " | state ",
                vm.toString(f.state),
                " | calldata ",
                vm.toString(f.len)
            )
        );
    }
}
