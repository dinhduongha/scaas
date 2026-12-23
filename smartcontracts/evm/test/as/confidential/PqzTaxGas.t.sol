// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {GasBurner} from "../../pqz/PqzStateGas.t.sol";
import {ecdsa} from "../../metatx/NamedEntry.t.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";

/// @notice PTX-0041, the spec's §8: the taxed payment as a relayed full transaction (`mtxExecute`, an ECDSA envelope, outer fee 0,
///         the buyer's `mldsa65` authorization), regular and state gas apart, per form `(S, F, A)` with its envelopes or its
///         reference, at `n2304-kmax4096` with proofs of the lengths `R_TX_TAX` measured there. Each figure is pinned and held to
///         its own limit: regular gas to `2^24` (EIP-7825), the sum to a block of 100 M (EIP-8037); whether it fits a block of
///         60 M is logged. The `PQZ` price of op 16 is not calibrated: a stand-in burns the provisional `R_TX` price (6,761,250
///         at 52,624 B) in proportion to the proof [estimate], `ML65` its measured 151,718. UNAUDITED.
contract PqzTaxGasTest is PqzTaxFixture {
    uint256 internal constant TX = uint256(1) << 24;
    uint256 internal constant BLOCK = 100_000_000;

    struct Row {
        bool s;
        bool f;
        bool a;
        uint8 env; // envelopes (S = 0), or 1 for the sealed reference (S = 1)
        uint256 regular;
        uint256 state;
    }

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    function _rows() internal pure returns (Row[] memory r) {
        r = new Row[](14);
        r[0] = Row(false, false, false, 0, 8_599_654, 22_200_300);
        r[1] = Row(false, false, true, 0, 8_748_266, 22_494_060);
        r[2] = Row(false, false, true, 1, 8_783_873, 25_076_700);
        r[3] = Row(false, false, true, 2, 8_819_213, 27_659_340);
        r[4] = Row(false, true, false, 0, 11_737_745, 43_152_120);
        r[5] = Row(false, true, true, 0, 11_981_488, 43_598_880);
        r[6] = Row(false, true, true, 1, 12_020_216, 46_181_520);
        r[7] = Row(false, true, true, 2, 12_067_494, 48_764_160);
        r[8] = Row(true, false, false, 0, 7_234_456, 47_512_620);
        r[9] = Row(true, false, true, 0, 7_402_392, 50_327_820);
        r[10] = Row(true, false, true, 1, 7_408_536, 50_450_220);
        r[11] = Row(true, true, false, 0, 9_474_968, 70_985_880);
        r[12] = Row(true, true, true, 0, 9_776_024, 76_475_520);
        r[13] = Row(true, true, true, 1, 9_782_168, 76_597_920);
    }

    /// The registry-key token's forms.
    function test_twoLimits_perForm() public {
        _limits(0, 8);
    }

    /// The opening token's forms, its verdict's signature with them.
    function test_twoLimits_perForm_opening() public {
        _useOffchain(true, "gas");
        _limits(8, 14);
    }

    function _limits(uint256 from, uint256 to) internal {
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) vm.skip(true, "pinned at the default set");
        Row[] memory r = _rows();
        uint256[8] memory plen = [uint256(50_018), 50_679, 66_713, 67_935, 64_718, 65_467, 79_549, 80_602];
        bool red;
        for (uint256 i = from; i < to; ++i) {
            uint256 snap = vm.snapshotState();
            (uint256 g, uint256 st) = _measure(r[i], plen[(r[i].s ? 4 : 0) + (r[i].f ? 2 : 0) + (r[i].a ? 1 : 0)]);
            vm.revertToState(snap);
            string memory name = string.concat(
                "TAXGAS S",
                r[i].s ? "1" : "0",
                "F",
                r[i].f ? "1" : "0",
                "A",
                r[i].a ? "1" : "0",
                " env ",
                vm.toString(r[i].env)
            );
            console2.log(string.concat(name, g + st <= 60_000_000 ? " | fits 60 M" : " | OVER 60 M"), g, st);
            assertLe(g, TX, string.concat(name, ": regular"));
            assertLe(g + st, BLOCK, string.concat(name, ": regular + state"));
            if (g != r[i].regular || st != r[i].state) red = true;
        }
        assertFalse(red, "a gas pin moved (TAXGAS rows)");
    }

    /// The whole transaction's regular and state gas, every account and slot cold (`isolate`).
    function _measure(Row memory x, uint256 plen) internal returns (uint256 g, uint256 st) {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(x.s, x.f, x.a, 1);
        if (x.s && x.env != 0) t.sealedRef = _blob(77, 80);
        if (!x.s && x.env != 0) _envelopes(t, true, x.env == 2);
        bytes memory proof = _blob(5, plen);
        MetaTxLib.UAMetaTransaction memory m;
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        (m.from, m.batch, m.nonce, m.validUntil) = (u.from, u.batch, u.nonce, u.validUntil);
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        if (x.s) {
            IPqzToken.PqzVerdict memory y = _verdict(tok, _tax().taxStatement(t, _uaBindingOf(tok, u)), proof);
            y.proofSystemId = PqzSet.PQZL_TAX_SPLIT_ID;
            v = _sign(tok, VKEY, y);
        }
        m.data = abi.encodeCall(IPqzTaxedPayment.mtxConfidentialPayWithTax, (t, proof, _pqAuth(), "", v));
        bytes memory call = abi.encodeCall(tok.mtxExecute, (m, _uaSig(ecdsa(PK, tok.mtxDigest(m)))));
        vm.clearMockedCalls();
        if (!x.s && x.env != 0) _envelopes(t, true, x.env == 2); // the registry's records only
        vm.etch(PQZ, address(new GasBurner(6_761_250 * plen / 52_624 - 2_900)).code);
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        (bool ok, bytes memory ret) = address(tok).call(call);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory used = vm.lastCallGas();
        (g, st) = (used.gasTotalUsed, uint256(int256(used.gasStateUsed)));
    }

    /// A proof over `MAX_PROOF` is `ProofRejected`: the entry has no length, gas or set branch of its own (PTX-0041).
    function test_noGasCondition_inEntry() public {
        IPqzTaxedPayment.PqzPayWithTaxArgs memory t = _pay(false, false, true, 1);
        bytes memory long = new bytes(98_305);
        bytes memory st = _tax().taxStatement(t, 0);
        // the bound is the precompile's: its answer to a longer proof is 0
        vm.mockCall(PQZ, abi.encodePacked(uint8(16), uint32(st.length), st, long), abi.encode(uint256(0)));
        IPqzTaxedPayment x = _tax();
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.ProofRejected.selector));
        x.mtxConfidentialPayWithTax(t, long, _pqAuth(), "", noVerdict());
        long = new bytes(98_304); // control: at the bound
        x.mtxConfidentialPayWithTax(t, long, _pqAuth(), "", noVerdict());
    }
}
