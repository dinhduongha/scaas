// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {GasBurner, RowBurner} from "../PqzStateGas.t.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolTaxFixture} from "./PqzPoolTaxFixture.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {PqzPoolDigest} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";

/// @notice The spec's §9.10 and §10: the pool's taxed step B as a full transaction (`mtxPoolPayWithTax`, PERMISSIONLESS), regular
///         and state gas apart, per form `(S, F, A)` with its envelopes or its reference, at `n2304-kmax4096` with proofs of op
///         17's greatest length there (`vectors/pqz-pool/<set>/max-proof-len.json`). Each figure is pinned and held to its own
///         limit: regular to `2^24` (EIP-7825), the sum to a block of 100 M (EIP-8037); whether it fits 60 M is logged. An opening
///         token's fee leg has its own group and exceeds `2^24` (the spec's `(1, 1, 2)`): its rows say so and the entry refuses
///         none (PTX-0041). `PQZ` op 17 costs its row of the tree's own schedule (`chain/engine-pqz.json`, calibrated 2026-12-26) and the
///         input charge; an opening token makes no precompile call. Every row stands on its calldata floor (EIP-7976), so op 17's
///         price moves none of them; what a registry-key form executes under its floor is measured by a dearer call. UNAUDITED.
contract PqzPoolTaxGasTest is PqzPoolTaxFixture {
    uint256 internal constant TX = uint256(1) << 24;
    uint256 internal constant BLOCK = 100_000_000;
    uint256 internal constant PROBE = 6_000_000; // added to op 17's price: the execution is then the larger side

    struct Row {
        bool f;
        uint8 env; // envelopes (S = 0), or 1 for the sealed reference (S = 1)
        uint256 plen;
        uint256 regular;
        uint256 state;
    }

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    /// The registry-key token's forms.
    function test_twoLimits_perForm() public {
        Row[] memory r = new Row[](4);
        r[0] = Row(false, 0, 207_688, 14_375_832, 22_224_780);
        r[1] = Row(false, 2, 207_688, 14_592_920, 27_390_060);
        r[2] = Row(true, 0, 208_408, 14_433_176, 22_665_420);
        r[3] = Row(true, 2, 208_408, 14_650_264, 27_830_700);
        _limits(false, true, r);
    }

    function test_twoLimits_perForm_noAuditor() public {
        aMode = 0;
        _fresh("gas");
        Row[] memory r = new Row[](2);
        r[0] = Row(false, 0, 207_688, 14_363_544, 21_931_020);
        r[1] = Row(true, 0, 208_408, 14_414_744, 22_230_900);
        _limits(false, false, r);
    }

    /// The opening token's forms, its verdict's signature with them.
    function test_twoLimits_perForm_opening() public {
        _useOffchain(true, "gas");
        Row[] memory r = new Row[](4);
        r[0] = Row(false, 0, 207_688, 14_695_320, 29_789_100);
        r[1] = Row(false, 1, 207_688, 14_701_464, 29_911_500);
        r[2] = Row(true, 0, 249_448, 18_437_016, 55_838_880);
        r[3] = Row(true, 1, 249_448, 18_443_160, 55_961_280);
        _limits(true, true, r);
    }

    function _limits(bool s, bool a, Row[] memory r) internal {
        if (keccak256(bytes(PqzSet.NAME)) != keccak256("n2304-kmax4096")) vm.skip(true, "pinned at the default set");
        bool red;
        for (uint256 i; i < r.length; ++i) {
            uint256 snap = vm.snapshotState();
            (uint256 g, uint256 st) = _measure(s, a, r[i], 0);
            vm.revertToState(snap);
            string memory name =
                string.concat("POOLTAXGAS S", s ? "1" : "0", "F", r[i].f ? "1" : "0", "A", a ? "1" : "0");
            name = string.concat(name, " env ", vm.toString(r[i].env));
            console2.log(string.concat(name, g + st <= 60_000_000 ? " | fits 60 M" : " | OVER 60 M"), g, st);
            // the fee leg's own group is over the per-transaction cap, and stated so; every other form is under it
            assertEq(g > TX, s && r[i].f, string.concat(name, ": regular against 2^24"));
            assertLe(g + st, BLOCK, string.concat(name, ": regular + state"));
            if (g != r[i].regular || st != r[i].state) red = true;
            if (s) continue;
            snap = vm.snapshotState();
            (uint256 dear,) = _measure(s, a, r[i], PROBE);
            vm.revertToState(snap);
            assertGt(dear, g, string.concat(name, ": control, the dearer call is above the floor"));
            uint256 exec = dear - PROBE;
            console2.log(
                string.concat(name, " | execution, under the floor by, under 2^24 by"), exec, g - exec, TX - exec
            );
            assertLe(exec, g, string.concat(name, ": the execution is above the floor"));
        }
        assertFalse(red, "a gas pin moved (POOLTAXGAS rows)");
    }

    /// The whole transaction's regular and state gas, every account and slot cold (`isolate`).
    function _measure(bool s, bool a, Row memory x, uint256 extra) internal returns (uint256 g, uint256 st) {
        _mockOp(9, 1); // the row before cleared the mocks
        PqzPoolDigest memory d = _c(0xD);
        vm.mockCall(PQZ, abi.encodePacked(uint8(13)), abi.encode(d, d));
        _stepA(2, x.f ? 0 : FEEB); // a hidden fee leg and `feeB` exclude each other
        Pay memory p = _pp(s, x.f, a, 2);
        if (s && x.env != 0) p.o.sealedRef = _blob(77, 80);
        if (!s && x.env != 0) _envs(p, true, true);
        bytes memory proof = _blob(5, x.plen);
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        if (s) {
            IPqzToken.PqzVerdict memory y = _verdict(tok, _ptax().poolPayWithTaxStatement(p.b, p.o), proof);
            y.proofSystemId = _ptax().poolTaxPsid();
            v = _sign(tok, VKEY, y);
        }
        bytes memory call = abi.encodeCall(IPqzPoolTax.mtxPoolPayWithTax, (p.b, p.o, proof, v));
        uint256 price =
            s ? 0 : _schedulePrice(17, _ptax().poolTaxPsid(), _ptax().poolPayWithTaxStatement(p.b, p.o).length);
        vm.clearMockedCalls();
        if (!s && x.env != 0) _envs(p, true, true); // the registry's records only
        if (!s) vm.etch(PQZ, address(new RowBurner(price + extra)).code);
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        (bool ok, bytes memory ret) = address(tok).call(call);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory used = vm.lastCallGas();
        (g, st) = (used.gasTotalUsed, uint256(int256(used.gasStateUsed)));
    }
}
