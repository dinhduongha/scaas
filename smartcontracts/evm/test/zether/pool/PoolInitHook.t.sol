// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {NormalZetherTokenT} from "../../../src/zether/NormalZetherTokenModules.sol";
import {WrappedZetherTokenT} from "../../../src/zether/WrappedZetherTokenModules.sol";
import {NormalZetherRegulatedTokenT} from "../../../src/regulated/NormalZetherRegulatedTokenModules.sol";
import {WrappedZetherRegulatedTokenT} from "../../../src/regulated/WrappedZetherRegulatedTokenModules.sol";
import {IZetherToken} from "../../../src/zether/IZetherToken.sol";
import {PoseidonBls} from "../../../src/zether/pool/PoseidonBls.sol";
import {ZetherPoolTypes} from "../../../src/zether/pool/ZetherPoolTypes.sol";
import {kindModuleNames} from "../../../script/KindModules.sol";
import {regArgs} from "../../helpers/Catalogue.sol";

contract Hook2 is NormalZetherTokenT {
    constructor() NormalZetherTokenT(address(1), "") {}

    function hook(bytes calldata a) external {
        _initPool(a);
    }
}

contract Hook3 is WrappedZetherTokenT {
    constructor() WrappedZetherTokenT(address(1), "") {}

    function hook(bytes calldata a) external {
        _initPool(a);
    }
}

contract Hook10 is NormalZetherRegulatedTokenT {
    constructor() NormalZetherRegulatedTokenT(address(1), regArgs()) {}

    function hook(bytes calldata a) external {
        _initPool(a);
    }
}

contract Hook11 is WrappedZetherRegulatedTokenT {
    constructor() WrappedZetherRegulatedTokenT(address(1), regArgs()) {}

    function hook(bytes calldata a) external {
        _initPool(a);
    }
}

/// @notice The hook of the pool's part of the init (`ZetherLayer._initPool`): module A alone overrides it and alone answers
///         `initialize`; on every other module of a Zether kind it is the layer's, which reverts. UNAUDITED.
contract PoolInitHookTest is Test {
    function test_default_reverts() public {
        address[4] memory h = [address(new Hook2()), address(new Hook3()), address(new Hook10()), address(new Hook11())];
        for (uint256 i; i < 4; ++i) {
            vm.expectRevert(IZetherToken.BadInit.selector);
            Hook2(h[i]).hook("");
        }
    }

    /// From the generated sources and the artifacts: one override a kind, in module A; `initialize` in no other module.
    function test_moduleA_alone() public view {
        string[4] memory src = [
            "src/zether/NormalZetherTokenModules.sol",
            "src/zether/WrappedZetherTokenModules.sol",
            "src/regulated/NormalZetherRegulatedTokenModules.sol",
            "src/regulated/WrappedZetherRegulatedTokenModules.sol"
        ];
        uint8[4] memory kinds = [2, 3, 10, 11];
        for (uint256 i; i < 4; ++i) {
            string[] memory parts = vm.split(vm.readFile(src[i]), "\ncontract ");
            string[] memory n = kindModuleNames(kinds[i]);
            assertEq(parts.length, n.length + 1, "every module of the kind");
            uint256 found;
            for (uint256 m; m < n.length; ++m) {
                string[] memory p = vm.split(n[m], ":");
                bytes memory name = bytes(p[1]);
                bool a = name[name.length - 1] == "A";
                assertEq(
                    vm.contains(_part(parts, p[1]), "function _initPool("), a, string.concat(p[1], ": the override")
                );
                string memory j =
                    vm.readFile(string.concat(vm.envOr("FOUNDRY_OUT", string("out")), "/", p[0], "/", p[1], ".json"));
                bool init = vm.keyExistsJson(j, ".methodIdentifiers['initialize(bytes32,uint64,bytes)']");
                assertEq(init, a, string.concat(p[1], ": initialize"));
                if (a) ++found;
            }
            assertEq(found, 1);
        }
    }

    function _part(string[] memory parts, string memory name) internal pure returns (string memory) {
        for (uint256 i = 1; i < parts.length; ++i) {
            if (vm.indexOf(parts[i], string.concat(name, " is ")) == 0) return parts[i];
        }
        revert(string.concat("no source of ", name));
    }

    /// `ZetherPoolTypes` holds the modulus as a literal, so that no face compiles the hash's library: the two are one number.
    function test_poolModulus_isPoseidons() public pure {
        assertEq(ZetherPoolTypes.R, PoseidonBls.R);
    }
}
