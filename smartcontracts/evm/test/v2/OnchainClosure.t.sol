// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IFactoryToken} from "../../src/factory/IFactoryToken.sol";
import {IOpenFactory} from "../../src/factory/IOpenFactory.sol";
import {WrapLimitsSetup} from "../../script/onchain/WrapLimits.s.sol";
import {PqzKeysSetup} from "../../script/onchain/PqzKeys.s.sol";
import {closureLibs} from "../helpers/Catalogue.sol";

contract WrapLimitsEnv is WrapLimitsSetup {
    function envOf(uint256 i) external view returns (uint8 kind, IFactoryToken.Env memory e) {
        IFactoryToken.Env memory base;
        return (_kind(i), _env(i, base, new address[](0)));
    }
}

contract PqzKeysEnv is PqzKeysSetup {
    function envOf(uint8 k_) external view returns (IFactoryToken.Env memory) {
        IFactoryToken.Env memory base;
        return _envOf(k_, base, new address[](0));
    }
}

/// @notice pqz-pool L2 review G-9 (PQP-0004, PQP-0120): the on-chain run's own PQZ releases (`WrapLimits.s.sol` kinds 5 and
///         13, `PqzKeys.s.sol` kinds 4, 5, 12, 13) pin the release's link closure (`closureLibs`, held to the artifacts' link
///         references by `LinkClosure.t.sol`), the eight pool libraries with it though their one zero dependency gives no
///         token a pool; `WrapLimits`' kind 1 its own. UNAUDITED.
contract OnchainClosureTest is Test {
    function _same(IFactoryToken.Env memory e, uint8 kind) internal view {
        address[] memory want = closureLibs(IOpenFactory.TokenKind(kind));
        string memory k = vm.toString(uint256(kind));
        assertEq(e.libs, want, string.concat("kind ", k, ": the closure"));
        for (uint256 i; i < want.length; ++i) {
            assertGt(want[i].code.length, 0, "a library deployed");
            assertEq(e.libCodeHashes[i], want[i].codehash, string.concat("kind ", k, ": a code hash"));
        }
    }

    function test_wrapLimits_pinsTheReleaseClosure() public {
        WrapLimitsEnv h = new WrapLimitsEnv();
        for (uint256 i; i < 3; ++i) {
            (uint8 kind, IFactoryToken.Env memory e) = h.envOf(i);
            _same(e, kind);
            assertEq(e.deps.length, kind == 1 ? 0 : 1, "no pool");
        }
    }

    function test_pqzKeys_pinsTheReleaseClosure() public {
        PqzKeysEnv h = new PqzKeysEnv();
        uint8[4] memory ks = [uint8(4), 5, 12, 13];
        for (uint256 i; i < 4; ++i) {
            IFactoryToken.Env memory e = h.envOf(ks[i]);
            _same(e, ks[i]);
            assertEq(e.deps.length, 1, "no pool");
        }
    }
}
