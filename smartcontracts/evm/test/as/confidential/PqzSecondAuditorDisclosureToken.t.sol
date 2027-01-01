// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzSecondAuditorTaxKit} from "./PqzSecondAuditorTax.t.sol";
import {noVerdict} from "../../pqz/helpers/PqzVerdicts.sol";
import {PqzOffchainBase} from "../../pqz/helpers/PqzOffchainBase.sol";
import {PqzSecondAuditorBase} from "../../pqz/PqzSecondAuditor.t.sol";
import {UACall} from "../../ua/UACall.sol";
import {IPqzSecondAuditor} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {NormalPqzToken} from "../../../src/pqz/NormalPqzToken.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzSet} from "../../../src/pqz/PqzSet.sol";
import {SSTORE2} from "../../../src/common/SSTORE2.sol";

/// Rows 11 and 14 of SAU-0080 on real tokens: a payment with C lands, and its legs are opened through the token's own entries.
/// Mocked precompile, signed verdicts. UNAUDITED.
abstract contract DisclosureCalls is PqzOffchainBase {
    uint256 internal constant SUM = 77;
    bytes internal constant OPENED = hex"d15c0050";

    function _ask(NormalPqzToken t, bytes32 ref, uint256 j, uint8 kind, uint64 v) internal view returns (bytes memory) {
        return IPqzSecondAuditor(address(t)).disclosureSecondAuditorStatement(ref, j, SUM, kind, v);
    }

    function _opens(NormalPqzToken t, bytes32 ref, uint256 j, uint8 kind, uint64 v) internal view returns (bool) {
        return IPqzSecondAuditor(address(t)).verifyTransferAmountSecondAuditor(ref, j, SUM, kind, v, OPENED);
    }

    /// The precompile takes `OPENED` for that statement alone.
    function _accept(bytes memory st, uint8 op) internal {
        _mockOp(4, 0);
        _mockOp(5, 0);
        vm.mockCall(PQZ, abi.encodePacked(op, uint32(st.length), st, OPENED), abi.encode(uint256(1)));
    }

    /// On an `OFFCHAIN` token: a verdict over `kind`'s statement is taken under `id` and under no other id.
    function _underItsId(NormalPqzToken t, bytes32 ref, uint8 kind, bytes32 id) internal {
        bytes32[4] memory ids = [PqzSet.PQZL_ID, PqzSet.PQZL_SPLIT_ID, PqzSet.PQZL_AUD2_ID, PqzSet.PQZL_AUD2_SPLIT_ID];
        IPqzToken.PqzVerdict memory v = _verdict(t, _ask(t, ref, 0, kind, 0), OPENED);
        bool seen;
        for (uint256 i; i < 4; ++i) {
            v.proofSystemId = ids[i];
            seen = seen || ids[i] == id;
            assertEq(_withVerdict(t, ref, SUM, kind, _sign(t, VKEY, v)), ids[i] == id, "the verdict's id");
        }
        assertTrue(seen);
        v.proofSystemId = id;
        assertFalse(_withVerdict(t, ref, SUM + 1, kind, _sign(t, VKEY, v)), "another amount");
        assertFalse(_withVerdict(t, ref, SUM, kind, noVerdict()), "no verdict");
        vm.expectRevert(IPqzToken.PqzVerdictRequired.selector);
        _opens(t, ref, 0, kind, 0);
    }

    function _withVerdict(
        NormalPqzToken t,
        bytes32 ref,
        uint256 amount,
        uint8 kind,
        IPqzToken.PqzSignedVerdict memory v
    ) internal view returns (bool) {
        return IPqzSecondAuditor(address(t)).verifyTransferAmountSecondAuditor(ref, 0, amount, kind, 0, OPENED, v);
    }
}

contract PqzSecondAuditorDisclosureKind4Test is PqzSecondAuditorBase, DisclosureCalls {
    function setUp() public {
        _up();
    }

    /// Four payees with both auditors, C's key changed since: every reader opens leg 2 to the copy the payer sent, C under the key of
    /// the payment; the built entries know no such entry.
    function test_everyKind_afterCRotated() public {
        Pay memory k = _payC(address(tok), alice, 4, true, FULL, 1);
        bytes32 ref = _sendC(address(tok), k);
        (address was,,) = reg.pqzKeyAt(cAud, 0);
        reg.setPqzKey(cAud, 1, _pk(202), keccak256("popC"), UACall.sig(new bytes(ML65_SIG)));
        reg.storePqzPop(cAud, 1, "popC");
        for (uint8 kind; kind < 4; ++kind) {
            bytes memory st = _ask(tok, ref, 2, kind, 0);
            assertEq(_slice(st, O_DU, PqzCt.PK), k.t.u[2 / PqzSet.S_AUD2], "u");
            bytes memory copy = kind == 3 ? k.a.vSecondAuditor[2] : kind == 2 ? k.t.legs[2].vAuditor : k.t.legs[2].v;
            assertEq(_slice(st, O_DV, PqzCt.V), copy, "the copy");
            if (kind == 3) assertEq(_slice(st, 288, PqzCt.PK), SSTORE2.read(was), "C's key at the payment");
            _accept(st, kind == 0 ? 4 : 5);
            assertTrue(_opens(tok, ref, 2, kind, 0));
            assertFalse(_opens(tok, ref, 1, kind, 0), "another leg");
            if (kind == 3) continue;
            assertFalse(tok.verifyTransferAmount(ref, 2, SUM, kind, 0, OPENED), "the built entry");
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.UnknownEntry.selector, ref));
            tok.disclosureStatement(ref, 2, SUM, kind, 0);
        }
        vm.expectRevert(abi.encodeWithSelector(IPqzToken.KeyVersionUnknown.selector, cAud, uint64(1)));
        _ask(tok, ref, 2, 3, 1);
    }

    /// Kinds 0 to 2 under the token's own id and C's under `secondAuditorPsid()`, each refused under every other.
    function test_verdictIds_withoutTheOpening() public {
        NormalPqzToken t = _off(false, "disclose-plain");
        Pay memory k = _payC(address(t), alice, 1, true, FULL, 1);
        IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, k, P18);
        bytes32 ref = _second(address(t)).mtxConfidentialTransferSecondAuditor(k.t, k.a, P18, _pqAuth(), "", v);
        for (uint8 kind; kind < 3; ++kind) {
            _underItsId(t, ref, kind, t.proofSystemId());
        }
        _underItsId(t, ref, 3, _second(address(t)).secondAuditorPsid());
    }

    /// An opening token has one kind, under its own id; any holder of the leg's seed proves it, C too.
    function test_verdictId_openingToken() public {
        NormalPqzToken t = _off(true, "disclose-open");
        Pay memory k = _payC(address(t), alice, 1, true, FULL, 1);
        IPqzToken.PqzSignedVerdict memory v = _verdictOf(t, k, P18);
        bytes32 ref = _second(address(t)).mtxConfidentialTransferSecondAuditor(k.t, k.a, P18, _pqAuth(), "", v);
        _underItsId(t, ref, 0, t.proofSystemId());
        for (uint8 kind = 1; kind < 4; ++kind) {
            vm.expectRevert(IPqzToken.OpUnsupported.selector);
            _ask(t, ref, 0, kind, 0);
        }
    }
}

abstract contract PqzSecondAuditorDisclosureTaxed is PqzSecondAuditorTaxKit, DisclosureCalls {
    /// The payee's leg for C, every leg for the others, the fee leg from its own blob; the built entries know no such entry.
    function test_taxedLegs() public {
        Pay2 memory k = _pay2(false, true, true, 1);
        bytes32 ref = _send(k);
        bytes[3] memory v = [k.t.vNet, k.t.vTax, k.t.vFee];
        bytes[3] memory va = [k.t.vNetAuditor, k.t.vTaxAuditor, k.t.vFeeAuditor];
        bool two = k.a.uTax.length != 0;
        bytes[3] memory u = [k.t.uPay, two ? k.a.uTax : k.t.uPay, two ? k.a.uTax : k.t.uFee];
        for (uint256 j; j < 3; ++j) {
            for (uint8 kind; kind < 3; ++kind) {
                bytes memory st = _ask(tok, ref, j, kind, 0);
                assertEq(_slice(st, O_DU, PqzCt.PK), u[j], "u");
                assertEq(_slice(st, O_DV, PqzCt.V), kind == 2 ? va[j] : v[j], "the copy");
            }
            if (j == 0) continue;
            vm.expectRevert(abi.encodeWithSelector(IPqzSecondAuditor.NoSecondAuditorCopy.selector, uint8(j)));
            _opens(tok, ref, j, 3, 0);
        }
        bytes memory c = _ask(tok, ref, 0, 3, 0);
        assertEq(_slice(c, O_DV, PqzCt.V), k.a.vNetSecondAuditor, "C's copy");
        _accept(c, 5);
        assertTrue(_opens(tok, ref, 0, 3, 0));
        assertFalse(_opens(tok, ref, 0, 2, 0), "another kind");
        assertFalse(tok.verifyTransferAmount(ref, 0, SUM, 1, 0, OPENED), "the built entry");
    }
}

contract PqzSecondAuditorDisclosureKind12Test is PqzSecondAuditorDisclosureTaxed {
    function _isWrapped() internal pure override returns (bool) {
        return false;
    }
}

contract PqzSecondAuditorDisclosureKind13Test is PqzSecondAuditorDisclosureTaxed {
    function _isWrapped() internal pure override returns (bool) {
        return true;
    }
}
