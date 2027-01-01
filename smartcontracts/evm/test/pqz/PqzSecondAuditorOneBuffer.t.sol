// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSecondAuditorBase} from "./PqzSecondAuditor.t.sol";
import {PqzSecondAuditorBefore} from "./helpers/PqzSecondAuditorBefore.sol";
import {SameTrace} from "./helpers/SameTrace.sol";
import {noVerdict} from "./helpers/PqzVerdicts.sol";
import {MetaTxLib} from "../../src/common/MetaTxLib.sol";
import {IPqzSecondAuditor} from "../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {PqzSecondAuditorLib} from "../../src/pqz/PqzSecondAuditorLib.sol";

/// @notice `PqzSecondAuditorLib` against the library before its buffers shared one memory, on every shape. Set-sensitive. UNAUDITED.
contract PqzSecondAuditorOneBufferTest is PqzSecondAuditorBase, SameTrace {
    function setUp() public {
        _up();
    }

    function _call(Pay memory k, IPqzToken.PqzSignedVerdict memory v, bytes memory proof)
        private
        pure
        returns (bytes memory)
    {
        return
            abi.encodeCall(IPqzSecondAuditor.mtxConfidentialTransferSecondAuditor, (k.t, k.a, proof, _pqAuth(), "", v));
    }

    function _run(NormalPqzToken t, bytes memory data, string memory what) private returns (bytes32) {
        return _same(address(t), address(PqzSecondAuditorLib), address(PqzSecondAuditorBefore), data, what);
    }

    function test_everyShape() public {
        bytes32 last;
        for (uint256 m = 1; m <= 8; m *= 2) {
            for (uint8 i; i < 4; ++i) {
                Pay memory k = _payC(address(tok8), alice, m, i & 1 != 0, i >> 1, 100 * m + i);
                k.t.beneficiaryUA = carol;
                bytes memory data = _call(k, noVerdict(), P18);
                bytes32 h = _run(tok8, data, string.concat(vm.toString(m), i & 1 != 0 ? " both" : " C alone"));
                assertTrue(h != last, "control: another payment, another trace");
                last = h;
                _sameAnswer(
                    address(PqzSecondAuditorLib),
                    address(PqzSecondAuditorBefore),
                    PqzSecondAuditorLib.uaTransferCall.selector,
                    abi.encode(_env(), k.t, k.a, P18, _pqAuth(), "", _pqAuth(), noVerdict()),
                    "the answer"
                );
            }
        }
    }

    /// The sum of a debited sender with an unrolled credit beside its reference.
    function test_theSecondDebit() public {
        _sendC(address(tok8), _payC(address(tok8), alice, 2, true, 1, 7));
        Pay memory k = _payC(address(tok8), alice, 4, true, 1, 8);
        _run(tok8, _call(k, noVerdict(), P18), "the second debit");
    }

    /// `OFFCHAIN`, both forms: the proof carried, and hashed where it stands.
    function test_offchain() public {
        for (uint256 i; i < 4; ++i) {
            bool open = i & 1 != 0;
            NormalPqzToken t = _off(open, bytes32(i + 1));
            Pay memory k = _payC(address(t), alice, 1, i & 2 != 0, 1, 9);
            _run(t, _call(k, _verdictOf(t, k, P18), P18), open ? "opening" : "offchain");
        }
    }

    /// The proof's header in the log is read from the buffer after the blobs took its place.
    function test_logged() public {
        pStore = 1;
        NormalPqzToken t = _newToken("log");
        _shieldOn(t, alice, 1000);
        _run(t, _call(_payC(address(t), alice, 4, true, 1, 9), noVerdict(), P18), "logged");
    }

    function _env() private view returns (MetaTxLib.UAEnvelope memory e) {
        (e.from, e.nonce, e.validUntil, e.relayer) = (alice, 3, block.timestamp + 9, address(this));
    }
}
