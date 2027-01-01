// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {PqzPoolSecondAuditorTaxKit} from "./PqzPoolSecondAuditorTax.t.sol";
import {ChainEnvCode} from "../../../src/factory/ChainEnvCode.sol";
import {IPqzSecondAuditor, IPqzSecondAuditorTax} from "../../../src/pqz/IPqzSecondAuditor.sol";
import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {PqzCore} from "../../../src/pqz/PqzCore.sol";
import {PqzCt} from "../../../src/pqz/PqzCt.sol";
import {PqzPoolSecondAuditorLib} from "../../../src/pqz/pool/PqzPoolSecondAuditorLib.sol";
import {PqzPoolSecondAuditorTaxLib} from "../../../src/pqz/pool/PqzPoolSecondAuditorTaxLib.sol";
import {
    PqzPoolPayWithTaxSecondAuditor,
    PqzPoolSecondAuditorTyped,
    PqzPoolTaxSecondAuditorOutput
} from "../../../src/pqz/pool/PqzPoolSecondAuditorTypes.sol";
import {PqzPoolStmtLib} from "../../../src/pqz/pool/PqzPoolStmtLib.sol";
import {PqzPoolStore} from "../../../src/pqz/pool/PqzPoolStore.sol";
import {
    PqzPoolDigest,
    PqzPoolDigestLib,
    PqzPoolOutput,
    PqzPoolWithdrawHidden,
    PqzPoolWithdrawStepB
} from "../../../src/pqz/pool/PqzPoolTypes.sol";

/// @dev The statements of ops 20 and 21 as they were built before the one buffer: joined step by step. This test's own copy, under the
///      library's entries, so its code can stand at the library's address.
library JoinedStatement {
    function poolWithdrawHiddenSecondAuditorStatement(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) external view returns (bytes memory s) {
        PqzPoolStmtLib._on();
        PqzPoolSecondAuditorLib.Payout memory p = PqzPoolSecondAuditorLib._ofHidden(w, a);
        bool creator = PqzPoolStore.layout().config.ragequitMode == 1;
        bytes32 tag = creator
            ? (p.aud
                    ? keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C1L0U1-V1")
                    : keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C1L0U0-V1"))
            : (p.aud
                    ? keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C0L0U1-V1")
                    : keccak256("SCAAS-PQZ-OP-POOL-WITHDRAW-HIDDEN-AUD2-A0C0L0U0-V1"));
        s = bytes.concat(
            PqzPoolSecondAuditorLib._head(
                tag,
                PqzPoolSecondAuditorLib.psid(),
                PqzPoolSecondAuditorTyped.ctxOfWithdrawHidden(w, a.secondAuditorUA, a.secondAuditorKeyVersion, a.payId)
            ),
            abi.encode(w.root, w.nullifier, w.changeLeaf)
        );
        if (creator) s = bytes.concat(s, PqzPoolSecondAuditorLib._memoSalt(w.vMemo.w0, w.salt));
        return bytes.concat(s, abi.encodePacked(w.fee), _readersAndOutput(p, out, a.vSecondAuditor));
    }

    function poolStepBSecondAuditorStatement(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a
    ) external view returns (bytes memory) {
        PqzPoolStmtLib._on();
        PqzPoolSecondAuditorLib.Payout memory p = PqzPoolSecondAuditorLib._ofStepB(b, a);
        bytes memory head = PqzPoolSecondAuditorLib._head(
            p.aud
                ? keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-AUD2-A0C0L0U1-V1")
                : keccak256("SCAAS-PQZ-OP-POOL-NOTE-OUT-AUD2-A0C0L0U0-V1"),
            PqzPoolSecondAuditorLib.psid(),
            PqzPoolSecondAuditorTyped.ctxOfWithdrawStepB(b, a.secondAuditorKeyVersion)
        );
        PqzPoolDigest memory cw = PqzPoolStore.layout().stepASecondAuditor[PqzPoolDigestLib.nfKey(b.nullifier)].a.cw;
        return bytes.concat(head, abi.encode(cw), _readersAndOutput(p, out, a.vSecondAuditor));
    }

    function _readersAndOutput(
        PqzPoolSecondAuditorLib.Payout memory p,
        PqzPoolOutput calldata out,
        bytes calldata vSecondAuditor
    ) private view returns (bytes memory s) {
        address reg = ChainEnvCode.registry();
        (address k,) = PqzCore._keyAtOf(reg, p.to, p.kv);
        s = PqzPoolStmtLib._sinkKey(k);
        if (p.aud) {
            (, k,) = PqzCore._keyOf(reg, p.auditorUA);
            s = bytes.concat(s, PqzPoolStmtLib._sinkKey(k));
        }
        (k,) = PqzCore._keyAtOf(reg, p.secondAuditorUA, p.secondAuditorKeyVersion);
        s = bytes.concat(s, PqzPoolStmtLib._sinkKey(k), PqzPoolStmtLib.unpack(out.u, PqzCt.PK / 32));
        uint256 vk = PqzCt.V / 32;
        return bytes.concat(
            s,
            PqzPoolStmtLib.unpack(out.vRecipient, vk),
            PqzPoolStmtLib.unpack(out.vAuditor, p.aud ? vk : 0),
            PqzPoolStmtLib.unpack(vSecondAuditor, vk)
        );
    }
}

/// @dev Op 22's, the same.
library JoinedTaxStatement {
    function poolPayWithTaxSecondAuditorStatement(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out
    ) external view returns (bytes memory) {
        PqzPoolStmtLib._on();
        PqzPoolSecondAuditorTaxLib.Obligation memory o =
            PqzPoolSecondAuditorTaxLib._obligationOf(b.nullifier, b.feePayee);
        bytes memory ct = _ciphertexts(out, o);
        PqzPoolSecondAuditorTaxLib._fields(b, out, o);
        bytes memory head = PqzPoolSecondAuditorLib._head(
            PqzPoolSecondAuditorTaxLib._tag(o),
            PqzPoolSecondAuditorTaxLib.psid(),
            PqzPoolSecondAuditorTyped.ctxOfPayWithTax(b)
        );
        PqzPoolDigest memory cw = PqzPoolStore.layout().stepASecondAuditor[PqzPoolDigestLib.nfKey(b.nullifier)].a.cw;
        return bytes.concat(head, abi.encode(cw), PqzPoolSecondAuditorTaxLib._block(b, out, o), _keys(b, o), ct);
    }

    function _keys(PqzPoolPayWithTaxSecondAuditor calldata b, PqzPoolSecondAuditorTaxLib.Obligation memory o)
        private
        view
        returns (bytes memory k)
    {
        address reg = ChainEnvCode.registry();
        k = bytes.concat(_key(reg, o.payee, b.payeeKeyVersion), _key(reg, b.taxAccount, b.taxKeyVersion));
        if (o.feeLeg) k = bytes.concat(k, _key(reg, b.feePayee, b.feeKeyVersion));
        if (o.aud) {
            (, address ka,) = PqzCore._keyOf(reg, o.auditorUA);
            k = bytes.concat(k, PqzPoolStmtLib._sinkKey(ka));
        }
        return bytes.concat(k, _key(reg, o.secondAuditorUA, b.secondAuditorKeyVersion));
    }

    function _key(address reg, bytes32 ua, uint64 v) private view returns (bytes memory) {
        (address p,) = PqzCore._keyAtOf(reg, ua, v);
        return PqzPoolStmtLib._sinkKey(p);
    }

    function _ciphertexts(PqzPoolTaxSecondAuditorOutput calldata x, PqzPoolSecondAuditorTaxLib.Obligation memory o)
        private
        pure
        returns (bytes memory c)
    {
        (uint256 pk, uint256 v, uint256 va) = (PqzCt.PK / 32, PqzCt.V / 32, o.aud ? PqzCt.V / 32 : 0);
        c = bytes.concat(
            PqzPoolStmtLib.unpack(x.uPay, pk),
            PqzPoolStmtLib.unpack(x.uFee, o.feeOwn ? pk : 0),
            PqzPoolStmtLib.unpack(x.uTax, o.split ? pk : 0),
            PqzPoolStmtLib.unpack(x.vNet, v)
        );
        c = bytes.concat(c, PqzPoolStmtLib.unpack(x.vNetAuditor, va), PqzPoolStmtLib.unpack(x.vNetSecondAuditor, v));
        c = bytes.concat(
            c,
            PqzPoolStmtLib.unpack(x.vTax, v),
            PqzPoolStmtLib.unpack(x.vTaxAuditor, va),
            PqzPoolStmtLib.unpack(x.vFee, o.feeLeg ? v : 0),
            PqzPoolStmtLib.unpack(x.vFeeAuditor, o.feeLeg ? va : 0)
        );
        if (
            PqzCt.isZero(x.uPay) || (x.uFee.length != 0 && PqzCt.isZero(x.uFee))
                || (x.uTax.length != 0 && PqzCt.isZero(x.uTax))
        ) revert IPqzToken.ZeroU();
    }
}

/// @dev Memory past the free pointer filled with ones before a statement is built, and the statement cut out of a precompile's whole
///      input with room for a proof: the entries' own way, in dirty memory.
library Dirty {
    uint256 internal constant PROOF_ROOM = 77;

    function fill() internal pure {
        assembly {
            let m := mload(0x40)
            for { let i := 0 } lt(i, 0x100000) { i := add(i, 32) } { mstore(add(m, i), not(0)) }
        }
    }

    /// The input's first five bytes and the untouched proof's room checked, the statement between them given back.
    function statementOf(PqzPoolSecondAuditorLib.ProofInput memory x, uint8 op, uint256 n)
        internal
        view
        returns (bytes memory s)
    {
        bool off = PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN;
        uint256 at = off ? 0 : 5;
        require(x.at == at + n && x.data.length == at + n + (off ? 0 : PROOF_ROOM), "the input's length");
        s = new bytes(n);
        for (uint256 i; i < n; i += 32) {
            bytes memory d = x.data;
            assembly { mstore(add(add(s, 32), i), mload(add(add(add(d, 32), at), i))) }
        }
        if (off) return s;
        for (uint256 i; i < PROOF_ROOM; ++i) {
            require(x.data[at + n + i] == 0, "the proof's room");
        }
        require(uint8(x.data[0]) == op, "the op");
        for (uint256 i; i < 4; ++i) {
            require(uint8(x.data[1 + i]) == uint8(n >> (24 - 8 * i)), "the statement's length");
        }
    }
}

library DirtyStatement {
    function poolWithdrawHiddenSecondAuditorStatement(
        PqzPoolWithdrawHidden calldata w,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawHiddenSecondAuditorArgs calldata a
    ) external view returns (bytes memory) {
        Dirty.fill();
        uint256 n = PqzPoolSecondAuditorLib._hiddenLength();
        PqzPoolSecondAuditorLib.ProofInput memory x = PqzPoolSecondAuditorLib._open(21, n, Dirty.PROOF_ROOM);
        PqzPoolSecondAuditorLib._hiddenStatement(x, w, out, a);
        return Dirty.statementOf(x, 21, n);
    }

    function poolStepBSecondAuditorStatement(
        PqzPoolWithdrawStepB calldata b,
        PqzPoolOutput calldata out,
        IPqzSecondAuditor.PqzPoolWithdrawStepBSecondAuditorArgs calldata a
    ) external view returns (bytes memory) {
        Dirty.fill();
        uint256 n = PqzPoolSecondAuditorLib._stepBLength();
        PqzPoolSecondAuditorLib.ProofInput memory x = PqzPoolSecondAuditorLib._open(20, n, Dirty.PROOF_ROOM);
        PqzPoolSecondAuditorLib._stepBStatement(x, b, out, a);
        return Dirty.statementOf(x, 20, n);
    }
}

library DirtyTaxStatement {
    function poolPayWithTaxSecondAuditorStatement(
        PqzPoolPayWithTaxSecondAuditor calldata b,
        PqzPoolTaxSecondAuditorOutput calldata out
    ) external view returns (bytes memory) {
        Dirty.fill();
        PqzPoolSecondAuditorTaxLib.Obligation memory o =
            PqzPoolSecondAuditorTaxLib._obligationOf(b.nullifier, b.feePayee);
        uint256 n = PqzPoolSecondAuditorTaxLib._length(o);
        PqzPoolSecondAuditorLib.ProofInput memory x = PqzPoolSecondAuditorLib._open(22, n, Dirty.PROOF_ROOM);
        PqzPoolSecondAuditorTaxLib._statement(x, b, out, o);
        return Dirty.statementOf(x, 22, n);
    }
}

/// @notice The statements with C written into one buffer of their exact length against the joined ones they replaced, over every shape a
///         token of the set gives: the same bytes, the same refusal of the same faulty call, from clean and from dirty memory. UNAUDITED.
contract PqzPoolSecondAuditorStatementTest is PqzPoolSecondAuditorTaxKit {
    uint256 internal compared;

    function _isWrapped() internal pure override returns (bool) {
        return false;
    }

    /// `call`, a statement's view, by the library, by `joined` and by `dirty` at its address: one answer.
    function _same(address lib, address joined, address dirty, bytes memory call, bool answers) internal {
        bytes memory own = lib.code;
        (bool ok, bytes memory got) = address(tok).staticcall(call);
        assertEq(ok, answers, "the call this test means");
        vm.etch(lib, joined.code);
        (bool okJ, bytes memory old) = address(tok).staticcall(call);
        vm.etch(lib, dirty.code);
        (bool okD, bytes memory fromDirty) = address(tok).staticcall(call);
        vm.etch(lib, hex"5f5ffd");
        (bool none,) = address(tok).staticcall(call);
        vm.etch(lib, own);
        assertFalse(none, "control: the code at the library's address answers");
        assertTrue(okJ == ok && keccak256(old) == keccak256(got), "the joined statement");
        assertTrue(okD == ok && keccak256(fromDirty) == keccak256(got), "from dirty memory");
        ++compared;
    }

    function _pool2(bytes memory call, bool answers) internal {
        _same(address(PqzPoolSecondAuditorLib), address(JoinedStatement), address(DirtyStatement), call, answers);
    }

    function _tax2(PayC memory p, bool answers) internal {
        _same(
            address(PqzPoolSecondAuditorTaxLib),
            address(JoinedTaxStatement),
            address(DirtyTaxStatement),
            abi.encodeCall(IPqzSecondAuditorTax.poolPayWithTaxSecondAuditorStatement, (p.b, p.o)),
            answers
        );
    }

    function test_entriesNamedAlike() public pure {
        assertTrue(
            JoinedStatement.poolWithdrawHiddenSecondAuditorStatement.selector
                    == PqzPoolSecondAuditorLib.poolWithdrawHiddenSecondAuditorStatement.selector
                && JoinedStatement.poolStepBSecondAuditorStatement.selector
                    == PqzPoolSecondAuditorLib.poolStepBSecondAuditorStatement.selector
                && JoinedTaxStatement.poolPayWithTaxSecondAuditorStatement.selector
                    == PqzPoolSecondAuditorTaxLib.poolPayWithTaxSecondAuditorStatement.selector
        );
    }

    /// `x` with one part a byte short, over `q`, absent, or where none belongs.
    function _faulty(Out memory x, uint256 k) internal pure returns (Out memory) {
        if (k == 0) x.o.u = _slice(x.o.u, 0, x.o.u.length - 1);
        if (k == 1) x.o.vRecipient = "";
        if (k == 2) x.o.vAuditor = x.o.vAuditor.length == 0 ? bytes(hex"01") : bytes("");
        if (k == 3) x.vC = _slice(x.vC, 0, x.vC.length - 1);
        if (k == 4) x.o.u = _ones(x.o.u.length);
        if (k == 5) (x.o.vRecipient, x.vC) = (_ones(x.o.vRecipient.length), "");
        return x;
    }

    function _ones(uint256 n) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = 0xff;
        }
    }

    function _hiddenCall(Merged memory m) internal pure returns (bytes memory) {
        return abi.encodeCall(IPqzSecondAuditor.poolWithdrawHiddenSecondAuditorStatement, (m.w, m.x.o, m.a));
    }

    function test_merged_asTheJoinedOne() public {
        for (uint256 i; i < 4; ++i) {
            (aMode, creator) = (i & 1 != 0 ? 2 : 0, i & 2 != 0);
            _useMerged(bytes32(0x5E0 + i));
            for (uint256 k; k < 2; ++k) {
                _pool2(_hiddenCall(_merged(k + 1, k == 0 ? bytes32(0) : PAY_ID)), true);
            }
            for (uint256 k; k < 6; ++k) {
                Merged memory m = _merged(3, 0);
                m.x = _faulty(m.x, k);
                m.a.vSecondAuditor = m.x.vC;
                _pool2(_hiddenCall(m), false);
            }
        }
        assertEq(compared, 32);
    }

    function _stepBCall(StepB memory s) internal pure returns (bytes memory) {
        return abi.encodeCall(IPqzSecondAuditor.poolStepBSecondAuditorStatement, (s.b, s.x.o, s.a));
    }

    function test_stepB_asTheJoinedOne() public {
        for (uint256 i; i < 8; ++i) {
            (aMode, pMatrix) = (i & 1 != 0 ? 2 : 0, uint8(i >> 2));
            if (i & 2 != 0) _useOff(true, bytes32(0x5F0 + i));
            else (vMode, vUA, vOwnKey, vOpening) = (0, 0, false, false);
            if (i & 2 == 0) _fresh(bytes32(0x5F0 + i));
            _stepAC(1, FEEB, PAY_ID);
            _pool2(_stepBCall(_stepBC(1)), true);
            for (uint256 k; k < 6; ++k) {
                StepB memory s = _stepBC(1);
                s.x = _faulty(s.x, k);
                s.a.vSecondAuditor = s.x.vC;
                _pool2(_stepBCall(s), false);
            }
        }
        assertEq(compared, 56);
    }

    /// Two faults at once: the ciphertexts' refusal comes before the fields', and the fields' before the envelopes'.
    function _taxFaults(bool f) internal {
        for (uint256 k; k < 6; ++k) {
            PayC memory p = _payC(f, 1);
            if (k == 0) p.o.uPay = _slice(p.o.uPay, 0, p.o.uPay.length - 1);
            if (k == 1) p.o.vNetSecondAuditor = "";
            if (k == 2) p.o.vTax = _ones(p.o.vTax.length);
            if (k == 3) p.o.vFee = f ? bytes("") : bytes(hex"01");
            if (k == 4) p.o.uPay = new bytes(p.o.uPay.length);
            if (k < 5) (p.b.feeRateLo, p.b.openingsHash) = (p.b.feeRateLo + 1, bytes32(uint256(1)));
            if (k == 5) (p.b.openingsHash, p.o.envTax) = (~p.b.openingsHash, hex"01");
            _tax2(p, false);
        }
    }

    function test_taxed_asTheJoinedOne() public {
        for (uint256 i; i < 8; ++i) {
            (aMode, pMatrix) = (i & 1 != 0 ? 2 : 0, uint8(i >> 2));
            if (i & 2 != 0) _useOff(true, bytes32(0x6F0 + i));
            else (vMode, vUA, vOwnKey, vOpening) = (0, 0, false, false);
            if (i & 2 == 0) _fresh(bytes32(0x6F0 + i));
            _stepAC(1, 0, PAY_ID);
            for (uint256 k; k < 4; ++k) {
                PayC memory p = _payC(k & 1 != 0, 1);
                if (k > 1 && _isOpen()) p.o.sealedRef = _blob(7, 80);
                if (k > 1 && !_isOpen()) _envsC(p, true, true);
                _tax2(p, true);
            }
            _taxFaults(false);
            _taxFaults(true);
        }
        assertEq(compared, 128);
    }
}
