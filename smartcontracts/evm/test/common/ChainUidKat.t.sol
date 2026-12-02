// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ChainUid} from "../../src/common/ChainUid.sol";

/// NET-ALL-22: `ChainUid.derive` against every row of `smartcontracts/vectors/chainuid/chain_uid.json` (its generator:
/// `gen_chain_uid.py`). A positive row's word is the row's `chainUid`; a negative row's word for its inputs is not the word
/// of the named mistake. The counts checked equal the file's and the literals here.
contract ChainUidKatTest is Test {
    string internal constant KAT = "../vectors/chainuid/chain_uid.json";

    function test_chainUidKat() public view {
        string memory j = vm.readFile(KAT);
        uint256 pos;
        for (; vm.keyExistsJson(j, _at("rows", pos)); ++pos) {
            string memory r = _at("rows", pos);
            assertEq(
                ChainUid.derive(_b32(j, r, ".genesisHash"), uint256(_b32(j, r, ".chainId"))),
                _b32(j, r, ".chainUid"),
                vm.parseJsonString(j, string.concat(r, ".name"))
            );
        }
        uint256 neg;
        for (; vm.keyExistsJson(j, _at("negatives", neg)); ++neg) {
            string memory r = _at("negatives", neg);
            assertNotEq(
                ChainUid.derive(_b32(j, r, ".genesisHash"), uint256(_b32(j, r, ".chainId"))),
                _b32(j, r, ".wrongChainUid"),
                vm.parseJsonString(j, string.concat(r, ".mistake"))
            );
        }
        assertEq(pos, vm.parseJsonUint(j, ".positive"), "positive count");
        assertEq(neg, vm.parseJsonUint(j, ".negative"), "negative count");
        assertEq(pos, 16, "positive literal");
        assertEq(neg, 13, "negative literal");
    }

    function _at(string memory list, uint256 i) internal pure returns (string memory) {
        return string.concat(".", list, "[", vm.toString(i), "]");
    }

    function _b32(string memory j, string memory r, string memory f) internal pure returns (bytes32) {
        return vm.parseJsonBytes32(j, string.concat(r, f));
    }
}
