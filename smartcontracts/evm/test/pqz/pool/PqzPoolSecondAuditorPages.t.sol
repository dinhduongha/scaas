// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolSecondAuditorTaxKit} from "./PqzPoolSecondAuditorTax.t.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzPoolSpendRecord} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @notice SAU-0033, SAU-0074: the pool's pages a wallet's scan reads, whole, with every nullifier kind (4, 5) and every event (7 to 10)
///         of a payout with a second auditor, and a built step A beside them; on tokens of kind 12. The proofs are mocked: a page
///         holds none. `SPENDS_VECTORS=1` writes `smartcontracts/vectors/pqz-pool/spends-second-auditor.json` at the default set
///         (the commit in `CONTRACT_COMMIT`), which no gate step reads; without it the test holds the file to this build, but for the
///         commit's two lines. UNAUDITED.
contract PqzPoolSecondAuditorPagesTest is PqzPoolSecondAuditorTaxKit {
    bytes32 internal constant PAY_ID_PAGE = keccak256("invoice");

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _denylist() internal pure override returns (bool) {
        return true;
    }

    /// The token's two pages over its whole spend log, and each position's event and nullifier kind, which are `want`'s.
    function _pages(string memory form, uint8[2][] memory want) private view returns (string memory s) {
        (PqzPoolSpendRecord[] memory r, uint64 n) = _pool().poolSpends(0, 100);
        assertEq(n, want.length, "every spend");
        s = string.concat("{\"form\": \"", form, "\", \"token\": \"", vm.toString(abi.encodePacked(address(tok))));
        s = string.concat(s, "\", \"secondAuditorUA\": \"", vm.toString(cAud), "\",\n\"spends\": [");
        for (uint256 i; i < r.length; ++i) {
            assertEq(abi.encode(r[i].spendEvent, r[i].nullifier.kind), abi.encode(want[i][0], want[i][1]), "its event");
            s = string.concat(s, i == 0 ? "" : ", ", "{\"event\": ", vm.toString(uint256(want[i][0])));
            s = string.concat(s, ", \"kind\": ", vm.toString(uint256(want[i][1])));
            s = string.concat(s, ", \"consumed\": ", vm.toString(_done(i)), "}");
        }
        s = string.concat(s, "],\n\"poolSpends\": \"", vm.toString(_ret(abi.encodeCall(_pool().poolSpends, (0, 100)))));
        bytes memory c = abi.encodeCall(_second().poolSecondAuditorSpends, (0, 100));
        s = string.concat(s, "\",\n\"poolSecondAuditorSpends\": \"", vm.toString(_ret(c)), "\"}");
    }

    /// Whether the step A with C at position `i` has its step B.
    function _done(uint256 i) private view returns (bool) {
        (IPqzSecondAuditor.PqzPoolStepASecondAuditorRecord[] memory r,) =
            _second().poolSecondAuditorSpends(uint64(i), 1);
        return r[0].stepA.consumed;
    }

    function _ret(bytes memory data) private view returns (bytes memory r) {
        bool ok;
        (ok, r) = address(tok).staticcall(data);
        assertTrue(ok, "a page");
    }

    function test_pagesVectors() public {
        vm.skip(keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096"));
        _stepA(1, FEEB);
        _stepAC(2, FEEB, PAY_ID_PAGE);
        _landB(_stepBC(2));
        _stepAC(3, FEEB, 0);
        _landC(_payC(false, 3));
        _stepAC(4, 0, 0);
        uint8[2][] memory want = new uint8[2][](6);
        (want[0], want[1], want[2]) = ([uint8(3), 3], [uint8(7), 4], [uint8(8), 4]);
        (want[3], want[4], want[5]) = ([uint8(7), 4], [uint8(10), 4], [uint8(7), 4]);
        string memory out = string.concat("\"tokens\": [\n", _pages("two-step", want), ",\n");
        _useMerged("merged");
        _landMerged(_merged(5, PAY_ID_PAGE));
        want = new uint8[2][](1);
        want[0] = [uint8(9), 5];
        out = string.concat(out, _pages("merged", want), "\n]}\n");

        string memory path = string.concat(vm.projectRoot(), "/../vectors/pqz-pool/spends-second-auditor.json");
        if (!vm.envOr("SPENDS_VECTORS", false)) {
            assertEq(
                string.concat("\"tokens\": ", vm.split(vm.readFile(path), "\n\"tokens\": ")[1]),
                out,
                "the file is this build's"
            );
            return;
        }
        string memory commit = vm.envString("CONTRACT_COMMIT");
        string memory c = "smartcontracts/evm/test/pqz/pool/PqzPoolSecondAuditorPages.t.sol at contract commit ";
        c = string.concat("{\"_comment\": \"", c, commit, " (SPENDS_VECTORS=1); the proofs mocked; UNAUDITED\",\n");
        vm.writeFile(path, string.concat(c, "\"contractCommit\": \"", commit, "\",\n", out));
    }
}
