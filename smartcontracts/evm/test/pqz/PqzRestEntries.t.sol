// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {WrappedPqzToken} from "../../src/pqz/WrappedPqzToken.sol";
import {NormalPqzRegulatedToken} from "../../src/regulated/NormalPqzRegulatedToken.sol";
import {WrappedPqzRegulatedToken} from "../../src/regulated/WrappedPqzRegulatedToken.sol";
import {RestEntries} from "./helpers/RestEntries.sol";

/// @notice No entry with a verdict is missed by `REST` and `REST_FLOOR` (CTR-PQZ-0028): every entry of the four PQZ faces' built ABI
///         whose signature holds a `PqzSignedVerdict` is in `RestEntries._entries`, with the test that measures it or the reason it has
///         none, and every entry of that list is in the ABI. UNAUDITED.
contract PqzRestEntriesTest is RestEntries {
    /// `PqzSignedVerdict` and `UAEnvelope` as the ABI spells them
    string internal constant VERDICT =
        "((address,uint256,bytes32,bytes32,bytes32,uint32,uint64),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
    string internal constant ENVELOPE = "((bytes32,uint256,uint256,uint256,uint32,address,uint256,address),";

    bytes4[] private found;
    string[] private names;
    bool[] private signed;

    function test_everyVerdictEntry_isMeasuredOrExcepted() public {
        // the faces are imported so that their artifacts are this build's
        _read(type(NormalPqzToken).name);
        _read(type(WrappedPqzToken).name);
        _read(type(NormalPqzRegulatedToken).name);
        _read(type(WrappedPqzRegulatedToken).name);
        Entry[] memory e = _entries();
        for (uint256 i; i < found.length; ++i) {
            // a signed overload: its row is the direct entry's, measured relayed, the same body under the same envelope's fields. No
            // longer than the relayed call, which `PqzTaxedRest.t.sol` holds for op 19, the dearest debit
            bytes4 sel = signed[i] ? _direct(names[i]) : found[i];
            bool on;
            for (uint256 k; k < e.length; ++k) {
                if (e[k].sel == sel) on = e[k].by != 0 || bytes(e[k].why).length != 0;
            }
            assertTrue(on, string.concat("an entry with a verdict and neither a row nor a reason: ", names[i]));
        }
        for (uint256 k; k < e.length; ++k) {
            bool on;
            for (uint256 i; i < found.length; ++i) {
                if (found[i] == e[k].sel) on = true;
            }
            assertTrue(on, string.concat("listed and in no face: ", vm.toString(abi.encodePacked(e[k].sel))));
        }
        assertEq(found.length, 34, "the faces' entries with a verdict");
    }

    function _read(string memory face) private {
        string memory j =
            vm.readFile(string.concat(vm.envOr("FOUNDRY_OUT", string("out")), "/", face, ".sol/", face, ".json"));
        string[] memory sigs = vm.parseJsonKeys(j, ".methodIdentifiers");
        for (uint256 i; i < sigs.length; ++i) {
            if (!vm.contains(sigs[i], VERDICT)) continue;
            bytes4 sel = bytes4(keccak256(bytes(sigs[i])));
            bool on;
            for (uint256 k; k < found.length; ++k) {
                if (found[k] == sel) on = true;
            }
            if (on) continue;
            string memory name = vm.split(sigs[i], "(")[0];
            found.push(sel);
            names.push(name);
            signed.push(vm.indexOf(sigs[i], string.concat(name, ENVELOPE)) == 0);
        }
    }

    /// The selector of the entry `name` whose first argument is no envelope.
    function _direct(string memory name) private view returns (bytes4) {
        for (uint256 i; i < found.length; ++i) {
            if (!signed[i] && keccak256(bytes(names[i])) == keccak256(bytes(name))) return found[i];
        }
        revert(string.concat("a signed overload alone: ", name));
    }
}
