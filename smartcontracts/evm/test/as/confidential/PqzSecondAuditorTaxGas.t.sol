// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {PqzSecondAuditorTaxKit} from "./PqzSecondAuditorTax.t.sol";
import {GasBurner, RowBurner} from "../../pqz/PqzStateGas.t.sol";
import {ecdsa} from "../../metatx/NamedEntry.t.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzNamed} from "../../pqz/helpers/PqzNamed.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";

using PqzNamed for NormalPqzToken;

/// @notice `PqzTaxGas.t.sol`'s transaction with a second auditor C (SAU-0030, row 13): relayed by `mtxExecute` (an ECDSA envelope, outer
///         fee 0, the buyer's `mldsa65` authorization), regular and state gas apart, per form `(S, F, A)`, at `n2304-kmax4096`, without
///         envelopes. `PQZ` op 19 costs its calibrated row (`chain/engine-pqz.json`, 2026-12-31) and the input charge, `ML65` its
///         measured 151,718; the proof has the length of the form's row in `proof_pqzl_aud2.json`. Regular gas is held to 2^24
///         (EIP-7825); a form over a block of 60 M is named in the log, and every form is built (SAU-0061). The state measured: the
///         buyer never debited, one shield pending, C's first entry. UNAUDITED.
contract PqzSecondAuditorTaxGasTest is PqzSecondAuditorTaxKit {
    uint256 internal constant TX = uint256(1) << 24;

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    // `form`: S, F, A as bits 2, 1, 0; one test a transaction
    function test_S0F0A0() public {
        _row(0, 50_343, 6_765_927, 22_905_630);
    }

    function test_S0F0A1() public {
        _row(1, 51_004, 6_904_027, 23_199_390);
    }

    function test_S0F1A0() public {
        _row(2, 67_030, 9_093_312, 43_822_260);
    }

    function test_S0F1A1() public {
        _row(3, 68_296, 9_137_659, 44_269_020);
    }

    function test_S1F0A0() public {
        _row(4, 65_139, 7_406_488, 50_739_390);
    }

    function test_S1F0A1() public {
        _row(5, 65_821, 7_570_328, 53_554_590);
    }

    function test_S1F1A0() public {
        _row(6, 79_894, 9_642_904, 74_177_460);
    }

    function test_S1F1A1() public {
        _row(7, 80_975, 9_946_008, 79_667_100);
    }

    function _row(uint256 form, uint256 plen, uint256 regular, uint256 state) internal {
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) vm.skip(true, "pinned at the default set");
        bool s = form & 4 != 0;
        if (s) _offchain(true, "gas");
        (uint256 g, uint256 st) = _measure(_pay2(s, form & 2 != 0, form & 1 != 0, 1), plen);
        string memory name = string.concat(
            "AUD2TAXGAS S",
            s ? "1" : "0",
            "F",
            form & 2 != 0 ? "1" : "0",
            "A",
            form & 1 != 0 ? "1" : "0",
            g + st <= 60_000_000 ? " | fits 60 M" : " | OVER 60 M"
        );
        console2.log(name, g, st);
        assertLe(g, TX, string.concat(name, ": regular"));
        assertEq(g, regular, "regular");
        assertEq(st, state, "state");
    }

    /// The whole transaction's regular and state gas, every account and slot cold (`isolate`).
    function _measure(Pay2 memory k, uint256 plen) internal returns (uint256, uint256) {
        bytes memory proof = _random(plen);
        MetaTxLib.UAMetaTransaction memory m;
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        (m.from, m.batch, m.nonce, m.validUntil) = (u.from, u.batch, u.nonce, u.validUntil);
        bytes memory stmt = _x().taxSecondAuditorStatement(k.t, k.a, _uaBindingOf(tok, u));
        bool s = k.t.uFrom.length != 0;
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        if (s) {
            IPqzToken.PqzVerdict memory y = _verdict(tok, stmt, proof);
            y.proofSystemId = PqzSet.PQZL_AUD2_SPLIT_ID;
            v = _sign(tok, VKEY, y);
        }
        m.data = abi.encodeCall(
            IPqzSecondAuditorTax.mtxConfidentialPayWithTaxSecondAuditor, (k.t, k.a, proof, _sigBytes(), "", v)
        );
        bytes memory call = abi.encodeCall(tok.mtxExecute, (m, _uaSig(ecdsa(PK, tok.mtxDigest(m)))));
        vm.clearMockedCalls();
        // an opening token makes no precompile call
        if (!s) {
            vm.etch(PQZ, address(new RowBurner(_schedulePrice(19, PqzSet.PQZL_AUD2_ID, stmt.length))).code);
        }
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        (bool ok, bytes memory ret) = address(tok).call(call);
        Vm.Gas memory used = vm.lastCallGas();
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        assertEq(_sa().secondAuditorEntryCount(cAud), 1, "landed");
        return (used.gasTotalUsed, uint256(int256(used.gasStateUsed)));
    }

    function _random(uint256 n) internal pure returns (bytes memory p) {
        p = new bytes((n + 31) / 32 * 32);
        for (uint256 i; i < n; i += 32) {
            bytes32 w = keccak256(abi.encode("random", i));
            assembly ("memory-safe") { mstore(add(add(p, 32), i), w) }
        }
        assembly ("memory-safe") { mstore(p, n) }
    }

    function _sigBytes() internal pure returns (IUARegistry.UASig memory s) {
        s.signature = _random(3_309);
    }
}
