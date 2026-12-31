// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSecondAuditorTaxKit} from "./PqzSecondAuditorTax.t.sol";
import {PqzSecondAuditorTaxBefore} from "../../pqz/helpers/PqzSecondAuditorBefore.sol";
import {SameTrace} from "../../pqz/helpers/SameTrace.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzSecondAuditorTaxLib} from "../../../src/pqz/PqzSecondAuditorTaxLib.sol";

/// @notice `PqzSecondAuditorTaxLib` against its build before its buffers shared one memory, on every form. Set-sensitive. UNAUDITED.
contract PqzSecondAuditorTaxOneBufferTest is PqzSecondAuditorTaxKit, SameTrace {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _each(bool s, string memory what) private {
        bytes32 last;
        for (uint256 i; i < 8; ++i) {
            Pay2 memory k = _pay2(s, i & 1 != 0, i & 2 != 0, i + 1);
            if (s && i & 4 != 0) k.t.sealedRef = _blob(77, 80);
            if (!s) _envelopes(k.t, i & 4 != 0, i & 1 != 0);
            IPqzToken.PqzSignedVerdict memory v =
                s ? _signTax(_x().taxSecondAuditorStatement(k.t, k.a, 0), _sa().secondAuditorPsid()) : noVerdict();
            bytes32 h = _same(
                address(tok),
                address(PqzSecondAuditorTaxLib),
                address(PqzSecondAuditorTaxBefore),
                abi.encodeCall(
                    IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (k.t, k.a, PROOF, _pqAuth(), "", v)
                ),
                string.concat(what, vm.toString(i))
            );
            assertTrue(h != last, "control: another payment, another trace");
            last = h;
            _sameAnswer(
                address(PqzSecondAuditorTaxLib),
                address(PqzSecondAuditorTaxBefore),
                PqzSecondAuditorTaxLib.uaPayCall.selector,
                abi.encode(_envOf(false), k.t, k.a, PROOF, _pqAuth(), "", _pqAuth(), v),
                "the answer"
            );
        }
    }

    function test_everyForm() public {
        _each(false, "plain ");
    }

    function test_everyForm_compact() public {
        dMode = 1;
        _fresh("compact");
        _each(false, "compact ");
    }

    /// The proof's header in the log is read from the buffer after the blobs took its place.
    function test_everyForm_logged() public {
        pStore = 1;
        _fresh("log");
        _each(false, "logged ");
    }

    function test_everyForm_opening() public {
        _offchain(true, "open");
        _each(true, "opening ");
    }
}
