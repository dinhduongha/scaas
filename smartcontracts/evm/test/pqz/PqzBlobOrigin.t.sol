// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzToken} from "../../src/pqz/IPqzToken.sol";
import {PqzCt} from "../../src/pqz/PqzCt.sol";
import {NormalPqzToken} from "../../src/pqz/NormalPqzToken.sol";
import {PqzFixture} from "./helpers/PqzFixture.sol";
import {PQZ_UID} from "./helpers/PqzRegistryBase.sol";
import {PqzNamed} from "./helpers/PqzNamed.sol";
import {PqzOrigin} from "./helpers/PqzOrigin.sol";
import {noVerdict} from "./helpers/PqzVerdicts.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;

/// @notice PFS-0003 over the payments from a balance of an ordinary token (op 1, op 7) and the burn, which has none. The other ops are
///         checked by the same helper where their fixtures stand: op 1 on an opening token (`PqzThreeKeys`), op 16
///         (`PqzTax`), a hidden pool deposit (`PqzPoolDepositHidden`), op 10 (`PqzPoolWithdrawHidden`), op 11 (`PqzPoolTwoStep`), op 12
///         (`PqzPoolRagequit`), op 17 (`PqzPoolTax`). The PQZ precompile is mocked. UNAUDITED.
contract PqzBlobOriginTest is PqzFixture {
    bytes internal constant PROOF = hex"c0de";
    bytes32[7] internal xs;

    function setUp() public {
        _stack();
        _mockOp(7, 1);
        tok = _newToken("blob-origin");
        for (uint8 i; i < 7; ++i) {
            xs[i] = _pqzUA(_pk(20 + i), 10 + i);
        }
        _fund(tok, alice, 1000);
    }

    /// Slot `i` of `ua` leads to `ref`, `alice`'s payment at counter `k`.
    function _leads(bytes32 ua, uint256 i, bytes32 ref, uint256 k) internal view {
        IPqzToken t = IPqzToken(address(tok));
        PqzOrigin.check(PqzOrigin.blobAt(t, ua, 0, i), address(tok), PQZ_UID, ref, 1, alice, k, true);
        PqzOrigin.word(PqzOrigin.blobAt(t, ua, 0, i), address(tok), ref);
    }

    function test_origin_op1() public {
        bytes32[3] memory refs;
        for (uint256 k; k < 3; ++k) {
            bytes memory out;
            (refs[k], out) = _transfer(tok, alice, bob, bytes32(0), 5 + k, k == 1);
            _leads(bob, k, refs[k], k);
            assertEq(tok.transferEntry(refs[k]), _rOf(out, bob), "R does not move");
        }
        for (uint256 k; k < 3; ++k) {
            _leads(bob, k, refs[k], k); // a later payment writes no earlier entry
        }
    }

    function test_origin_op7() public {
        uint256[3] memory ms = [uint256(1), 2, 8];
        for (uint256 k; k < 6; ++k) {
            bytes32[] memory rec = new bytes32[](ms[k / 2]);
            for (uint256 j; j < rec.length; ++j) {
                rec[j] = j == 0 ? bob : xs[j - 1];
            }
            bool aud = k % 2 == 1;
            bytes memory out = _blob(20 + k, _outLen(rec.length, aud));
            bytes32 ref = tok.mtxConfidentialTransfer(
                _ms(_mpayload(tok.pqzAccount(alice, 0).pendingCount, 0, alice, bytes32(0), rec, out, "")),
                PROOF,
                _pqAuth(),
                "",
                noVerdict()
            );
            for (uint256 j; j < rec.length; ++j) {
                _leads(rec[j], tok.pqzAccount(rec[j], 0).pendingCount - 1, ref, k);
            }
        }
    }

    /// An unshield's blob has no reader but its sender: its count is 0 and what stands before it is `ownTag`.
    function test_burnHasNone() public {
        _transfer(tok, alice, bob, bytes32(0), 40, false);
        IPqzToken.PqzBurnArgs memory b = _bs(
            bytes.concat(abi.encode(uint256(1), block.number + 50, uint256(0), alice, bytes32(0)), _blob(41, PqzCt.CT))
        );
        b.ownTag = keccak256("tag");
        tok.mtxUnshield(b, 0, bytes32(0), PROOF, _pqAuth(), "", noVerdict());
        bytes memory c = tok.pqzAccount(alice, 0).accBlob.code;
        assertEq(c.length, 1 + PqzCt.CTP + 33, "no origin");
        assertEq(uint8(c[c.length - 1]), 0, "no reader");
        assertEq(bytes32(_slice(c, c.length - 33, 32)), b.ownTag, "ownTag before the count");
    }
}
