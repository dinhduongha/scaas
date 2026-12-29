// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
pragma solidity ^0.8.24;

import {IPqzToken} from "../../../src/pqz/IPqzToken.sol";
import {IPqzTaxedPayment} from "../../../src/pqz/IPqzTaxedPayment.sol";
import {IPqzPool} from "../../../src/pqz/pool/IPqzPool.sol";
import {IPqzPoolTax} from "../../../src/pqz/pool/IPqzPoolTax.sol";
import {
    PqzPoolPayWithTax,
    PqzPoolPublicDeposit,
    PqzPoolTaxOutput,
    PqzPoolWithdrawStepA
} from "../../../src/pqz/pool/PqzPoolTypes.sol";
import {noVerdict} from "../helpers/PqzVerdicts.sol";
import {PqzPoolTwoStepBase} from "./PqzPoolTwoStep.t.sol";

/// @notice The scripted taxed payments (`entries.json`'s tokens `-TAX`, `-TAX-FEE`, `-TAX-FEE2`; the pqz-tax plan, Task PC6)
///         on the tokens they were made for: the public deposit, step A, then the taxed step B with the proofs' own statements,
///         and what the row says the token keeps. The precompile is the stand-in accepting exactly the row's input; the
///         verdict's signature is the registry mock's. The design set. UNAUDITED.
contract PqzPoolTaxRowsTest is PqzPoolTwoStepBase {
    function test_rows_everyForm() public {
        (V[] memory v, string[] memory suffix) = _taxVariants();
        assertEq(v.length, _set() ? 6 : 0);
        V[] memory before = _variants(); // the fixture makes them first: four holder keys on each OFFCHAIN one
        for (uint256 i; i < before.length; ++i) {
            if (before[i].off) keySeed += 4;
        }
        for (uint256 i; i < v.length; ++i) {
            this.replay(v[i], suffix[i]); // a frame per token: its files leave the memory
        }
    }

    function replay(V memory v, string memory suffix) external {
        string memory n = string.concat(_name(v), suffix);
        address t = _makeTaxed(v, suffix);
        _loadScript(n);
        (PqzPoolPublicDeposit memory d,,,,) = _rowPubAt(n, 0, 0);
        _give(t, d.depositor, uint256(d.denomination) * SCALE);
        _send(t, d);
        this.stepA(t, n);
        this.stepBTaxed(t, n, v.off);
    }

    function stepA(address t, string memory n) external {
        (string memory j, string memory r, bytes memory st, bytes memory proof) = _rowAt(n, 1, "mtxPoolWithdrawStepA");
        PqzPoolWithdrawStepA memory w = _argsA(j, r);
        assertEq(IPqzPool(t).poolStepAStatement(w), st, "step A's statement");
        pq.accept(abi.encodePacked(uint8(9), uint32(st.length), st, proof));
        IPqzPool(t).mtxPoolWithdrawStepA(w, proof, _verdictUnder(t, st, proof, IPqzPool(t).poolPsid()));
    }

    function stepBTaxed(address t, string memory n, bool off) external {
        (string memory j, string memory r, bytes memory st, bytes memory proof) = _rowAt(n, 2, "mtxPoolPayWithTax");
        PqzPoolPayWithTax memory b = _argsT(j, string.concat(r, ".args."));
        string memory f = vm.readFile(string.concat(_dir(), vm.parseJsonString(j, string.concat(r, ".rowFile"))));
        PqzPoolTaxOutput memory o = _outT(f);
        IPqzPoolTax x = IPqzPoolTax(t);
        assertEq(x.poolPayWithTaxStatement(b, o), st, "the taxed statement");

        IPqzToken.PqzSignedVerdict memory sv = noVerdict();
        if (off) {
            sv = _verdictUnder(t, st, proof, IPqzPool(t).poolPsid());
            _verdictIs(j, string.concat(r, ".refusedVerdict"), sv);
            vm.expectRevert(abi.encodeWithSelector(IPqzToken.PqzVerdictMismatch.selector, uint8(2)));
            x.mtxPoolPayWithTax(b, o, proof, sv);
            sv = _verdictUnder(t, st, proof, x.poolTaxPsid());
            _verdictIs(j, string.concat(r, ".verdict"), sv);
        } else {
            vm.mockCall(PQZ, abi.encodePacked(uint8(17)), abi.encode(uint256(0))); // the stand-in has no op 17
            vm.expectRevert(IPqzToken.ProofRejected.selector);
            x.mtxPoolPayWithTax(b, o, proof, sv);
            vm.mockCall(PQZ, abi.encodePacked(uint8(17), uint32(st.length), st, proof), abi.encode(uint256(1)));
        }
        x.mtxPoolPayWithTax(b, o, proof, sv);
        _kept(t, b, j, r, f);
    }

    function _verdictIs(string memory j, string memory k, IPqzToken.PqzSignedVerdict memory sv) internal pure {
        assertEq(sv.pqzVerdict.proofSystemId, vm.parseJsonBytes32(j, string.concat(k, ".proofSystemId")));
        assertEq(sv.pqzVerdict.statementHash, vm.parseJsonBytes32(j, string.concat(k, ".statementHash")));
        assertEq(sv.pqzVerdict.proofHash, vm.parseJsonBytes32(j, string.concat(k, ".proofHash")));
    }

    /// The obligation consumed; the entry's id, both blobs and the record as the row names them.
    function _kept(address t, PqzPoolPayWithTax memory b, string memory j, string memory r, string memory f)
        internal
        view
    {
        assertTrue(IPqzPool(t).poolStepA(b.nullifier).consumed);
        assertEq(IPqzPool(t).poolStepA(b.nullifier).recipient, vm.parseJsonBytes32(j, string.concat(r, ".payee")));
        (address main, IPqzTaxedPayment.TaxedBlobView memory v,) =
            IPqzTaxedPayment(t).taxedEntry(vm.parseJsonBytes32(j, string.concat(r, ".entryRef")));
        bytes memory blob = _slice(main.code, 1, main.code.length - 1);
        assertEq(blob, vm.parseJsonBytes(f, ".mainBlob"), "the main blob");
        assertEq(blob.length, vm.parseJsonUint(j, string.concat(r, ".mainBlobLen")));
        assertEq(keccak256(blob), vm.parseJsonBytes32(j, string.concat(r, ".mainBlobKeccak")));
        blob = v.other == address(0) ? bytes("") : _slice(v.other.code, 1, v.other.code.length - 1);
        assertEq(blob, vm.parseJsonBytes(f, ".feeBlob"), "the fee blob");
        assertEq(blob.length, vm.parseJsonUint(j, string.concat(r, ".feeBlobLen")));
        assertEq(keccak256(blob), vm.parseJsonBytes32(j, string.concat(r, ".feeBlobKeccak")));
        string memory q = string.concat(r, ".record.");
        assertEq(v.part, vm.parseJsonUint(j, string.concat(q, "part")));
        assertEq(v.taxClass, vm.parseJsonUint(j, string.concat(q, "taxClass")));
        assertEq(v.auditorEpoch, vm.parseJsonUint(j, string.concat(q, "auditorEpoch")));
        assertEq(v.auditorUA, vm.parseJsonBytes32(j, string.concat(q, "auditorUA")));
        assertEq(v.pool, vm.parseJsonBool(j, string.concat(q, "pool")));
        assertEq(v.feeShared, vm.parseJsonBool(j, string.concat(q, "feeShared")));
        assertEq(v.opening, vm.parseJsonBool(j, string.concat(q, "opening")));
        assertEq(v.auditorOn, vm.parseJsonBool(j, string.concat(q, "auditorOn")));
        assertEq(v.feeLeg, vm.parseJsonBool(j, string.concat(q, "feeLeg")));
        assertEq(v.envelope0, vm.parseJsonBool(j, string.concat(q, "envelope0")));
        assertEq(v.envelope1, vm.parseJsonBool(j, string.concat(q, "envelope1")));
        assertEq(v.sealedRef, vm.parseJsonBool(j, string.concat(q, "sealedRef")));
    }

    function _argsT(string memory j, string memory a) internal pure returns (PqzPoolPayWithTax memory b) {
        b.chainUid = vm.parseJsonBytes32(j, string.concat(a, "chainUid"));
        b.token = vm.parseJsonAddress(j, string.concat(a, "token"));
        b.nullifier = _dg(j, string.concat(a, "nullifier"));
        b.salt = bytes16(vm.parseJsonBytes(j, string.concat(a, "salt")));
        b.taxAccount = vm.parseJsonBytes32(j, string.concat(a, "taxAccount"));
        b.feePayee = vm.parseJsonBytes32(j, string.concat(a, "feePayee"));
        b.payeeKeyVersion = uint64(vm.parseJsonUint(j, string.concat(a, "payeeKeyVersion")));
        b.taxKeyVersion = uint64(vm.parseJsonUint(j, string.concat(a, "taxKeyVersion")));
        b.feeKeyVersion = uint64(vm.parseJsonUint(j, string.concat(a, "feeKeyVersion")));
        b.taxClass = uint8(vm.parseJsonUint(j, string.concat(a, "taxClass")));
        b.taxRateLo = uint32(vm.parseJsonUint(j, string.concat(a, "taxRateLo")));
        b.taxFloor = uint64(vm.parseJsonUint(j, string.concat(a, "taxFloor")));
        b.taxRateHi = uint32(vm.parseJsonUint(j, string.concat(a, "taxRateHi")));
        b.taxCap = uint64(vm.parseJsonUint(j, string.concat(a, "taxCap")));
        b.minAmt = uint64(vm.parseJsonUint(j, string.concat(a, "minAmt")));
        b.feeRateLo = uint32(vm.parseJsonUint(j, string.concat(a, "feeRateLo")));
        b.feeFloor = uint64(vm.parseJsonUint(j, string.concat(a, "feeFloor")));
        b.payId = vm.parseJsonBytes32(j, string.concat(a, "payId"));
        b.openingsHash = vm.parseJsonBytes32(j, string.concat(a, "openingsHash"));
        b.relayer = vm.parseJsonAddress(j, string.concat(a, "relayer"));
        b.feeRecipient = vm.parseJsonBytes32(j, string.concat(a, "feeRecipient"));
        b.validUntilBlock = uint64(vm.parseJsonUint(j, string.concat(a, "validUntilBlock")));
    }

    function _outT(string memory f) internal pure returns (PqzPoolTaxOutput memory o) {
        o.uPay = vm.parseJsonBytes(f, ".out.uPay");
        o.uFee = vm.parseJsonBytes(f, ".out.uFee");
        o.vNet = vm.parseJsonBytes(f, ".out.vNet");
        o.vNetAuditor = vm.parseJsonBytes(f, ".out.vNetAuditor");
        o.vTax = vm.parseJsonBytes(f, ".out.vTax");
        o.vTaxAuditor = vm.parseJsonBytes(f, ".out.vTaxAuditor");
        o.vFee = vm.parseJsonBytes(f, ".out.vFee");
        o.vFeeAuditor = vm.parseJsonBytes(f, ".out.vFeeAuditor");
        o.openingPayee = _openingAt(f, ".out.openingPayee");
        o.openingTax = _openingAt(f, ".out.openingTax");
        o.openingAuditor = _openingAt(f, ".out.openingAuditor");
        o.openingFee = _openingAt(f, ".out.openingFee");
        o.openingFeeAuditor = _openingAt(f, ".out.openingFeeAuditor");
    }

    function _openingAt(string memory f, string memory k) internal pure returns (IPqzToken.PqzOpening memory x) {
        x.mlkemCt = vm.parseJsonBytes(f, string.concat(k, ".mlkemCt"));
        x.x25519Eph = vm.parseJsonBytes32(f, string.concat(k, ".x25519Eph"));
        x.sealedSeed = vm.parseJsonBytes(f, string.concat(k, ".sealedSeed"));
    }
}
