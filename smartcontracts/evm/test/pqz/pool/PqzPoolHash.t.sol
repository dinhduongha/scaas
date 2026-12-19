// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzPoolPermMds} from "../../../src/pqz/pool/PqzPoolPermMds.sol";
import {PqzPoolPermP2} from "../../../src/pqz/pool/PqzPoolPermP2.sol";

/// The pool hash's Solidity permutations (PQP-0010; pqz-pool L0 Task 3) against the generator's hash rows of the build's
/// set (smartcontracts/vectors/pqz-pool/<set>/hash-<m>.json, PQP-0119 row 1); at a set without the pool hash
/// (n2816-kmax65536) both refuse with PoolUnsupportedSet(). UNAUDITED.
contract PqzPoolHashTest is Test {
    function permuteMds(uint256[16] memory s) external pure returns (uint256[16] memory) {
        PqzPoolPermMds.permute(s);
        return s;
    }

    function permuteP2(uint256[16] memory s) external pure returns (uint256[16] memory) {
        PqzPoolPermP2.permute(s);
        return s;
    }

    /// the set decides (PqzSet.HAS_POOL), never the installed libraries (L0 review V-11): at a pool set both libraries
    /// carry the set's q, at a set without the pool both are the stub (q = 0)
    function _noPool() internal pure returns (bool) {
        uint256 q = PqzSet.HAS_POOL ? PqzSet.Q : 0;
        assertEq(PqzPoolPermMds.Q, q, "q of the installed MDS library");
        assertEq(PqzPoolPermP2.Q, q, "q of the installed P2 library");
        return !PqzSet.HAS_POOL;
    }

    function _permute(bool p2, uint256[16] memory s) internal view returns (uint256[16] memory) {
        return p2 ? this.permuteP2(s) : this.permuteMds(s);
    }

    function _rows(bool p2) internal {
        uint256[16] memory s;
        if (_noPool()) {
            vm.expectRevert(PqzPoolPermMds.PoolUnsupportedSet.selector);
            _permute(p2, s);
            return;
        }
        string memory j = vm.readFile(
            string.concat(
                vm.projectRoot(), "/../vectors/pqz-pool/", PqzSet.NAME, p2 ? "/hash-p2.json" : "/hash-mds.json"
            )
        );
        assertEq(p2 ? PqzPoolPermP2.Q : PqzPoolPermMds.Q, vm.parseJsonUint(j, ".q"), "q of the installed library");
        uint256 n;
        while (vm.keyExistsJson(j, string.concat(".permute[", vm.toString(n), "]"))) {
            string memory k = string.concat(".permute[", vm.toString(n), "]");
            uint256[] memory a = vm.parseJsonUintArray(j, string.concat(k, ".input"));
            uint256[] memory b = vm.parseJsonUintArray(j, string.concat(k, ".output"));
            assertEq(a.length, 16);
            for (uint256 i; i < 16; ++i) {
                s[i] = a[i];
            }
            uint256[16] memory o = _permute(p2, s);
            for (uint256 i; i < 16; ++i) {
                assertEq(o[i], b[i], string.concat("permute row ", vm.toString(n)));
            }
            ++n;
        }
        assertGe(n, 12, "every permutation row");
    }

    function test_permutationRows_mds() public {
        _rows(false);
    }

    function test_permutationRows_p2() public {
        _rows(true);
    }

    function test_refusesWordNotBelowQ() public {
        uint256[16] memory s;
        if (_noPool()) {
            vm.expectRevert(PqzPoolPermMds.PoolUnsupportedSet.selector);
            this.permuteMds(s);
            vm.expectRevert(PqzPoolPermP2.PoolUnsupportedSet.selector);
            this.permuteP2(s);
            return;
        }
        s[0] = PqzPoolPermMds.Q - 1;
        this.permuteMds(s); // positive control: q - 1 is canonical
        s[0] = PqzPoolPermMds.Q;
        vm.expectRevert(PqzPoolPermMds.NonCanonical.selector);
        this.permuteMds(s);
        s[0] = 0;
        s[15] = PqzPoolPermP2.Q;
        vm.expectRevert(PqzPoolPermP2.NonCanonical.selector);
        this.permuteP2(s);
    }
}
