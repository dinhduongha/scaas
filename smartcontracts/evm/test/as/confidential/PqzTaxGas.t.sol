// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {console2, Vm} from "forge-std/Test.sol";
import {PqzTaxFixture} from "./PqzTaxFixture.sol";
import {GasBurner, RowBurner} from "../../pqz/PqzStateGas.t.sol";
import {ecdsa} from "../../metatx/NamedEntry.t.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {MetaTxLib} from "../../../src/common/MetaTxLib.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IUARegistry} from "../../../src/ua/IUARegistry.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {PqzTaxLib} from "../../../src/pqz/PqzTaxLib.sol";
import {deployKindModules} from "../../../script/KindModules.sol";
import {regArgs} from "../../helpers/Catalogue.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {PqzNamed} from "../../pqz/helpers/PqzNamed.sol";

using PqzNamed for NormalPqzToken;
using PqzNamed for IPqzToken;
using PqzNamed for IPqzTaxedPayment;

/// @notice PTX-0041, the spec's §8: the taxed payment as a relayed full transaction (`mtxExecute`, an ECDSA envelope, outer fee 0,
///         the buyer's `mldsa65` authorization), regular and state gas apart, per form `(S, F, A)` with its envelopes or its
///         reference, at `n2304-kmax4096` with proofs of the lengths `R_TX_TAX` measured there. Each figure is pinned and held to
///         its own limit: regular gas to `2^24` (EIP-7825), the sum to a block of 100 M (EIP-8037); whether it fits a block of
///         60 M is logged. `PQZ` op 16 costs its row of the tree's own schedule (`chain/engine-pqz.json`, calibrated
///         2026-12-26) and the input charge, `ML65` its measured 151,718; the proof and the buyer's signature are
///         pseudo-random bytes, as real ones cost. The state measured: the buyer never debited, one shield pending; KYC off;
///         the payment KEM records mocked. UNAUDITED.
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

    /// @dev ABS-0001, ABS-0010: the three signed words, their checks and the copies into the linked libraries, regular +6,144 to
    ///      +15,897 (S0F0A0 7,667,434 -> 7,675,583, S0F1A1 with both envelopes 9,523,546 -> 9,539,443); state unmoved.
    ///      ABS-0006 (the consent's key version, the linked library's layout): the six audited rows of S = 0, regular + 1
    ///      (7,978,161 -> 7,978,162 to 9,539,443 -> 9,539,444).
    ///      `UAKinds.name()` compares the derived kinds first: the eight rows of S = 0, regular -377 (7,675,583 -> 7,675,206 to
    ///      9,539,444 -> 9,539,067).
    ///      CTR-PQZ-0011 (#tax-calibration): op 16's calibrated prices for the provisional ones, the eight rows of S = 0 move by
    ///      their row's price: S0F0A0 -381,000, S0F0A1 -281,000, S0F1A0 +1,814,000, S0F1A1 +784,000 (7,675,206 -> 7,294,190 to
    ///      9,539,067 -> 10,323,021), less the 3 to 46 gas by which `RowBurner`'s last step ends differently; state unmoved.
    ///      The entry's pointer written alone and the blob's tail packed in one step (`PqzCore._entry`, `_putTail`): the eight rows of
    ///      S = 0, regular -830 to -1,370 (7,300,703 -> 7,299,873 to 10,329,394 -> 10,328,024); state unmoved. The rows of S = 1 are
    ///      the calldata floor's and stay.
    ///      CTR-PQZ-0083 (the proof's hash in the debit's record, one new slot): every row state +97,920; the eight rows of S = 0 regular
    ///      +12,392 (7,299,873 -> 7,312,265 to 10,328,024 -> 10,340,416); the rows of S = 1 are the calldata floor's, regular unmoved.
    ///      The proof's hash a field of `PqzCore.Op` and not a stack word (via-IR's depth): the eight rows of S = 0, regular +45 to +59
    ///      (7,312,265 -> 7,312,310 to 10,340,416 -> 10,340,475); state unmoved.
    ///      SAU-0037 (views moved to the face's declared forwarders, another dispatch tree): the eight rows of S = 0, regular
    ///      -141 to -136 (7,312,310 -> 7,312,173 to 10,340,475 -> 10,340,335); state unmoved.
    ///      SAU-0078 (the offset guard) and two entries more on the face: the eight rows of S = 0, regular
    ///      +346 to +432 (7,312,173 -> 7,312,519 to 10,340,335 -> 10,340,767); state unmoved.
    ///      2026-12-31, the entries of the taxed payment with a second auditor on the face (P10): the eight rows of S = 0, regular
    ///      +42 to +42 (7,312,519 -> 7,312,561 to 10,340,767 -> 10,340,809); state unmoved.
    ///      2027-01-01, the two disclosure entries of a second auditor on the face (P12): the eight rows of S = 0, regular +88
    ///      (7,312,539 -> 7,312,627 to 10,340,787 -> 10,340,875); state unmoved.
    function _rows() internal pure returns (Row[] memory r) {
        r = new Row[](14);
        r[0] = Row(false, false, false, 0, 7_312_627, 22_360_950);
        r[1] = Row(false, false, true, 0, 7_715_219, 22_654_710);
        r[2] = Row(false, false, true, 1, 7_750_902, 25_237_350);
        r[3] = Row(false, false, true, 2, 7_786_336, 27_819_990);
        r[4] = Row(false, true, false, 0, 10_211_042, 43_375_500);
        r[5] = Row(false, true, true, 0, 10_254_143, 43_822_260);
        r[6] = Row(false, true, true, 1, 10_292_997, 46_404_900);
        r[7] = Row(false, true, true, 2, 10_340_875, 48_987_540);
        r[8] = Row(true, false, false, 0, 7_240_600, 47_673_270);
        r[9] = Row(true, false, true, 0, 7_408_536, 50_488_470);
        r[10] = Row(true, false, true, 1, 7_414_680, 50_610_870);
        r[11] = Row(true, true, false, 0, 9_481_112, 71_209_260);
        r[12] = Row(true, true, true, 0, 9_782_168, 76_698_900);
        r[13] = Row(true, true, true, 1, 9_788_312, 76_821_300);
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
        bytes memory proof = _random(plen);
        MetaTxLib.UAMetaTransaction memory m;
        MetaTxLib.UAEnvelope memory u = _envOf(false);
        (m.from, m.batch, m.nonce, m.validUntil) = (u.from, u.batch, u.nonce, u.validUntil);
        IPqzToken.PqzSignedVerdict memory v = noVerdict();
        if (x.s) {
            IPqzToken.PqzVerdict memory y = _verdict(tok, _tax().taxStatement(t, _uaBindingOf(tok, u)), proof);
            y.proofSystemId = PqzSet.PQZL_TAX_SPLIT_ID;
            v = _sign(tok, VKEY, y);
        }
        m.data = abi.encodeCall(
            IPqzTaxedPayment.mtxConfidentialPayWithTax,
            (t, PqzNamed.aud(address(tok), t), 0, 0, proof, _sigBytes(), "", v)
        );
        bytes memory call = abi.encodeCall(tok.mtxExecute, (m, _uaSig(ecdsa(PK, tok.mtxDigest(m)))));
        vm.clearMockedCalls();
        if (!x.s && x.env != 0) _envelopes(t, true, x.env == 2); // the registry's records only
        if (!x.s) vm.etch(PQZ, address(new RowBurner(_price(x.f, x.a))).code); // an opening token makes no precompile call
        vm.etch(ML65, address(new GasBurner(151_718 - 2_900)).code);
        (bool ok, bytes memory ret) = address(tok).call(call);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        Vm.Gas memory used = vm.lastCallGas();
        (g, st) = (used.gasTotalUsed, uint256(int256(used.gasStateUsed)));
    }

    /// Op 16's price of the form with `S` = 0.
    function _price(bool f, bool a_) internal view returns (uint256) {
        uint256 len = f
            ? (a_ ? PqzSet.STMT_TRANSFER_TAX_011 : PqzSet.STMT_TRANSFER_TAX_010)
            : (a_ ? PqzSet.STMT_TRANSFER_TAX_001 : PqzSet.STMT_TRANSFER_TAX_000);
        return _schedulePrice(16, PqzSet.PQZL_TAX_ID, len);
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

    /// PTX-0041: the code a taxed payment runs, the library and every body module of the kind, reads no GASLIMIT and no GASPRICE.
    function test_noBlockOpcode_inEntry() public {
        assertEq(_blockOps(address(PqzTaxLib).code), 0, "PqzTaxLib");
        (address[] memory ms,) = deployKindModules(12, address(0xFAC), regArgs());
        for (uint256 i; i < ms.length; ++i) {
            assertEq(_blockOps(ms[i].code), 0, "a module");
        }
        assertEq(_blockOps(hex"6045453a00fe"), 2, "control: push data skipped, both opcodes counted");
    }

    /// GASPRICE (0x3a) and GASLIMIT (0x45) up to the last INVALID, push data skipped.
    function _blockOps(bytes memory c) internal pure returns (uint256 n) {
        uint256 end = c.length;
        while (end > 0 && c[end - 1] != 0xfe) --end;
        for (uint256 i; i < end; ++i) {
            uint8 op = uint8(c[i]);
            if (op == 0x3a || op == 0x45) ++n;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
    }

    /// The bound on a proof is the verifier's, not the entry's (PTX-0041): over `MAX_PROOF` the precompile answers 0
    /// (`ProofRejected`), and on an opening token form (1,1,1) lands on its verdict whatever the proof's length.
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
        _useOffchain(true, "length");
        t = _pay(true, true, true, 1);
        long = new bytes(98_305);
        IPqzToken.PqzVerdict memory y = _verdict(tok, _tax().taxStatement(t, 0), long);
        y.proofSystemId = PqzSet.PQZL_TAX_SPLIT_ID;
        IPqzToken.PqzSignedVerdict memory v = _sign(tok, VKEY, y);
        _tax().mtxConfidentialPayWithTax(t, long, _pqAuth(), "", v);
        assertEq(tok.pqzAccount(alice, 0).sendCounter, 1);
    }

    function schedulePrice(uint256 op, uint256 len) external view returns (uint256) {
        return _schedulePrice(op, PqzSet.PQZL_TAX_ID, len);
    }

    /// A row the schedule does not hold is named, not a JSON path past its end.
    function test_schedulePrice_noRowIsNamed() public {
        vm.expectRevert("engine-pqz.json: no price of op 16 at 1 bytes");
        this.schedulePrice(16, 1);
    }
}
