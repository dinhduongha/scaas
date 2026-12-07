// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ChainUid} from "../../src/common/ChainUid.sol";

/// NET-ALL-0022: `ChainUid.derive` against every row of `smartcontracts/vectors/chainuid/chain_uid.json` (its generator:
/// `gen_chain_uid.py`). A positive row's word is the row's `chainUid`; a negative row's word for its inputs is not the word
/// of the named mistake. The counts checked equal the file's and the literals here; the non-EVM `family` section is counted
/// only.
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
        assertEq(pos, 40, "positive literal");
        assertEq(neg, 13, "negative literal");
        // the `family` section (NET-ALL-0022, non-EVM) is not this reader's: only its size, a literal (spec §9 "Rows")
        uint256 other;
        for (; vm.keyExistsJson(j, _at("family.rows", other)); ++other) {}
        for (uint256 i; vm.keyExistsJson(j, _at("family.negatives", i)); ++i) {
            ++other;
        }
        assertEq(other, 37, "family rows, not this reader's");
    }

    function _at(string memory list, uint256 i) internal pure returns (string memory) {
        return string.concat(".", list, "[", vm.toString(i), "]");
    }

    function _b32(string memory j, string memory r, string memory f) internal pure returns (bytes32) {
        return vm.parseJsonBytes32(j, string.concat(r, f));
    }
}
